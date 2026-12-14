package tiles

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/letsencrypt/boulder/bs3/bs3test"
	"github.com/letsencrypt/boulder/trees"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/subtree"
)

func TestPath(t *testing.T) {
	type testCase struct {
		name   string
		coords tlog.Tile
		want   string
	}

	// Note: our code always ignores H; we leave it unset
	testCases := []testCase{
		{"pk zero one", tlog.Tile{L: -2, N: 0, W: 1}, "tile/pubkeys/000.p/1"},
		{"pk zero 255", tlog.Tile{L: -2, N: 0, W: 255}, "tile/pubkeys/000.p/255"},
		{"pk zero 256", tlog.Tile{L: -2, N: 0, W: 256}, "tile/pubkeys/000"},
		{"pk ten 1000", tlog.Tile{L: -2, N: 10, W: 256}, "tile/pubkeys/010"},
		{"pk example", tlog.Tile{L: -2, N: 1234067, W: 256}, "tile/pubkeys/x001/x234/067"},
		{"pk example partial", tlog.Tile{L: -2, N: 1234067, W: 6}, "tile/pubkeys/x001/x234/067.p/6"},
		{"zero one", tlog.Tile{L: -1, N: 0, W: 1}, "tile/entries/000.p/1"},
		{"zero 255", tlog.Tile{L: -1, N: 0, W: 255}, "tile/entries/000.p/255"},
		{"zero 256", tlog.Tile{L: -1, N: 0, W: 256}, "tile/entries/000"},
		{"ten 1000", tlog.Tile{L: -1, N: 10, W: 256}, "tile/entries/010"},
		{"example", tlog.Tile{L: -1, N: 1234067, W: 256}, "tile/entries/x001/x234/067"},
		{"example partial", tlog.Tile{L: -1, N: 1234067, W: 6}, "tile/entries/x001/x234/067.p/6"},
		{"level 2 zero one", tlog.Tile{L: 2, N: 0, W: 1}, "tile/2/000.p/1"},
		{"level 2 zero 255", tlog.Tile{L: 2, N: 0, W: 255}, "tile/2/000.p/255"},
		{"level 2 zero 256", tlog.Tile{L: 2, N: 0, W: 256}, "tile/2/000"},
		{"level 2 ten 1000", tlog.Tile{L: 2, N: 10, W: 256}, "tile/2/010"},
		{"level 2 example", tlog.Tile{L: 2, N: 1234067, W: 256}, "tile/2/x001/x234/067"},
		{"level 2 example partial", tlog.Tile{L: 2, N: 1234067, W: 6}, "tile/2/x001/x234/067.p/6"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := tilePath(tc.coords)
			if p != tc.want {
				t.Errorf("tilePath(%#v): got %s, want %s",
					tc.coords, p, tc.want)
			}
		})
	}
}

// testEntryBody returns the marshaled MTCLogEntry bytes for index i: empty
// extensions, type tbs_cert_entry, and a unique value with length varying by
// index (not a real TBSCertificateLogEntry).
func testEntryBody(i int) []byte {
	return fmt.Appendf(nil, "\x00\x00\x00\x01entry-%d-%s", i, bytes.Repeat([]byte{'x'}, i%37))
}

// bundledEntry returns a body with length framing (entry bundle format).
func bundledEntry(body []byte) []byte {
	b := cryptobyte.NewBuilder(nil)
	b.AddUint16LengthPrefixed(func(child *cryptobyte.Builder) {
		child.AddBytes(body)
	})
	return b.BytesOrPanic()
}

// testEntry returns a unique MTCLogEntry for index `i`.
func testEntry(i int) *entry.MTCLogEntry {
	mtcle, _, err := entry.NewBundleReader(bundledEntry(testEntryBody(i))).ReadEntry()
	if err != nil {
		panic(err)
	}
	return mtcle
}

// testPubkey is a helper tests can use to generate and return a valid MTCPublicKey
func testPubkey() *pubkey.MTCPublicKey {
	testPubkeyGenerated, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		panic(err)
	}

	testPubkey, err := pubkey.FromCryptoPubkey(&testPubkeyGenerated.PublicKey)
	if err != nil {
		panic(err)
	}
	return testPubkey
}

// appendEntries appends test entries and test pubkeys [start, end) to `f`,
// flushing every `flushEvery` appends and once at the end.
func appendEntries(t *testing.T, f *Frontier, fs3 *bs3test.FakeS3, start, end int, prefix string, flushEvery int) {
	t.Helper()

	// just generate one test pubkey to re-use for the whole range of entries
	testPubkey := testPubkey()

	for i := start; i < end; i++ {
		_, err := f.AppendEntry(testEntry(i), testPubkey)
		if err != nil {
			t.Fatalf("AppendEntry(%d): %s", i, err)
		}
		if (i+1)%flushEvery == 0 {
			err := f.Publish(t.Context(), fs3, prefix)
			if err != nil {
				t.Fatalf("Flush after %d appends: %s", i+1, err)
			}
		}
	}
	err := f.Publish(t.Context(), fs3, prefix)
	if err != nil {
		t.Fatalf("final Flush: %s", err)
	}
}

// buildFrontier appends `n` test entries to a new Frontier, flushing every
// `flushEvery` appends and once at the end.
func buildFrontier(t *testing.T, fs3 *bs3test.FakeS3, n int, prefix string, flushEvery int) *Frontier {
	t.Helper()
	f := &Frontier{}
	appendEntries(t, f, fs3, 0, n, prefix, flushEvery)
	return f
}

// parseEntries splits an entries tile body into MTCLogEntry bytes
func parseEntries(t *testing.T, body []byte) [][]byte {
	t.Helper()
	var out [][]byte
	in := cryptobyte.String(body)
	for len(in) > 0 {
		var mtcleBytes cryptobyte.String
		if !in.ReadUint16LengthPrefixed(&mtcleBytes) {
			t.Fatalf("bad length")
		}
		out = append(out, mtcleBytes)
	}
	return out
}

// TestBundleCoords checks the bundle index and width at the boundaries of a
// full bundle and for a partial bundle.
func TestBundleCoords(t *testing.T) {
	for _, tc := range []struct {
		index, treeSize int64
		expectN         int64
		expectW         int
	}{
		{0, 1, 0, 1},
		{255, 256, 0, 256},
		{255, 300, 0, 256},
		{256, 300, 1, 44},
		{511, 512, 1, 256},
	} {
		got := bundleCoords(entryTilesLayer, tc.index, tc.treeSize)
		if got.N != tc.expectN || got.W != tc.expectW {
			t.Errorf("bundleCoords(%d, %d) = N %d W %d, want N %d W %d", tc.index, tc.treeSize, got.N, got.W, tc.expectN, tc.expectW)
		}
	}
}

func TestGetTile(t *testing.T) {
	fs3 := bs3test.New()
	gzipStr := "gzip"

	gz := func(data []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, err := w.Write(data)
		if err != nil {
			t.Fatal(err)
		}
		err = w.Close()
		if err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	raw := []byte("raw tile bytes")

	t.Run("missing tile", func(t *testing.T) {
		_, err := getTile(t.Context(), fs3, tlog.Tile{L: -1, N: 99, W: 1}, "")
		if err == nil {
			t.Errorf("getTile of nonexistent tile: got nil, want error")
		}
	})

	t.Run("no content encoding", func(t *testing.T) {
		fs3.Objects["tile/0/000.p/1"] = bs3test.StoredObject{Data: raw}
		got, err := getTile(t.Context(), fs3, tlog.Tile{L: 0, N: 0, W: 1}, "")
		if err != nil {
			t.Fatalf("getTile: %s", err)
		}
		if !bytes.Equal(got, raw) {
			t.Errorf("getTile: got %q, want %q", got, raw)
		}
	})

	t.Run("gzip", func(t *testing.T) {
		fs3.Objects["tile/entries/000.p/1"] = bs3test.StoredObject{Data: gz([]byte("compressed tile bytes")), ContentEncoding: &gzipStr}
		got, err := getTile(t.Context(), fs3, tlog.Tile{L: -1, N: 0, W: 1}, "")
		if err != nil {
			t.Fatalf("getTile: %s", err)
		}
		if !bytes.Equal(got, []byte("compressed tile bytes")) {
			t.Errorf("getTile: got %q, want %q", got, "compressed tile bytes")
		}
	})

	t.Run("corrupt gzip", func(t *testing.T) {
		fs3.Objects["tile/entries/000.p/2"] = bs3test.StoredObject{Data: []byte("not gzip"), ContentEncoding: &gzipStr}
		_, err := getTile(t.Context(), fs3, tlog.Tile{L: -1, N: 0, W: 2}, "")
		if err == nil {
			t.Errorf("getTile of corrupt gzip body: got nil, want error")
		}
	})

	t.Run("prefix", func(t *testing.T) {
		fs3.Objects["pre/tile/entries/000.p/3"] = bs3test.StoredObject{Data: gz([]byte("prefixed")), ContentEncoding: &gzipStr}
		got, err := getTile(t.Context(), fs3, tlog.Tile{L: -1, N: 0, W: 3}, "pre/")
		if err != nil {
			t.Fatalf("getTile with prefix: %s", err)
		}
		if !bytes.Equal(got, []byte("prefixed")) {
			t.Errorf("getTile: got %q, want %q", got, "prefixed")
		}
		_, err = getTile(t.Context(), fs3, tlog.Tile{L: -1, N: 0, W: 3}, "")
		if err == nil {
			t.Errorf("getTile without prefix of prefixed tile: got nil, want error")
		}
	})
}

// TestRoundTrip builds a Frontier, writes it, reads it, and checks for equality.
func TestRoundTrip(t *testing.T) {
	sizes := []int{1, 2, 100, 255, 256, 257, 511, 512, 513, 767, 768, 1000}
	for _, n := range sizes {
		t.Run(fmt.Sprintf("size %d", n), func(t *testing.T) {
			fs3 := bs3test.New()
			prefix := "p/"
			f := buildFrontier(t, fs3, n, prefix, 100)

			loaded, err := LoadFrontier(t.Context(), fs3, int64(n), prefix)
			if err != nil {
				t.Fatalf("Load(%d): %s", n, err)
			}
			if !reflect.DeepEqual(f, loaded) {
				t.Errorf("Load(%d): loaded frontier differs from flushed frontier:\ngot  %#v\nwant %#v",
					n, loaded, f)
			}
		})
	}
}

// TestStorageCorrectness verifies every tile written to storage against
// hashes computed in the test.
//
// Entry tiles must contain the appended entries, and the hash at each level
// must equal the MTH of all entries that the hash represents.
//
// Partway through, it simulates a restart: it reloads the frontier from
// storage and continues appending on the loaded frontier. The storage
// checks below therefore also check that appending to partial tiles
// loaded from storage works properly.
func TestStorageCorrectness(t *testing.T) {
	// Enough for three levels of hash tiles (n > 256*256).
	const n = 66000
	const reloadAt = 33333
	prefix := "tree/"

	bodies := make([][]byte, n)
	leafHashes := make([]tlog.Hash, n)
	for i := range bodies {
		bodies[i] = testEntryBody(i)
		leafHashes[i] = tlog.RecordHash(bodies[i])
	}

	fs3 := bs3test.New()
	buildFrontier(t, fs3, reloadAt, prefix, 999)

	f, err := LoadFrontier(t.Context(), fs3, reloadAt, prefix)
	if err != nil {
		t.Fatalf("Load at %d: %s", reloadAt, err)
	}
	appendEntries(t, f, fs3, reloadAt, n, prefix, 999)

	if f.TreeSize() != n {
		t.Errorf("TreeSize: got %d, want %d", f.TreeSize(), n)
	}

	// Verify the entry tiles.
	for tileIndex := 0; tileIndex*256 < n; tileIndex++ {
		width := min(256, n-tileIndex*256)
		coords := tlog.Tile{L: -1, N: int64(tileIndex), W: width}
		body, err := getTile(t.Context(), fs3, coords, prefix)
		if err != nil {
			t.Fatalf("reading entry tile %d: %s", tileIndex, err)
		}
		got := parseEntries(t, body)
		want := bodies[tileIndex*256 : tileIndex*256+width]
		if !reflect.DeepEqual(got, want) {
			t.Errorf("entry tile %d: entries don't match appended entries", tileIndex)
		}
	}

	// Verify the hash tiles. Read each tile that we expect to exist at final size.
	// For each hash in a tile, directly calculate the MTH of the leaves it represents
	// and compare.
	level := 0
	for layerSize := n; layerSize > 0; layerSize /= 256 {
		for tileIndex := 0; tileIndex*256 < layerSize; tileIndex++ {
			width := min(256, layerSize-tileIndex*256)
			coords := tlog.Tile{L: level, N: int64(tileIndex), W: width}
			body, err := getTile(t.Context(), fs3, coords, prefix)
			if err != nil {
				t.Fatalf("reading hash tile L=%d N=%d: %s", level, tileIndex, err)
			}
			if len(body) != width*tlog.HashSize {
				t.Fatalf("hash tile L=%d N=%d: got %d bytes, want %d", level, tileIndex, len(body), width*tlog.HashSize)
			}
			leavesPerHash := 1 << (8 * level)
			i := 0
			for got := range slices.Chunk(body, tlog.HashSize) {
				leafStart := (tileIndex*256 + i) * leavesPerHash
				leafEnd := leafStart + leavesPerHash
				want := subtree.MTH(leafHashes[leafStart:leafEnd])
				if !bytes.Equal(got, want[:]) {
					t.Errorf("hash tile L=%d N=%d index %d: got %s, want %s",
						level, tileIndex, i, base64.StdEncoding.EncodeToString(got), want)
				}
				i++
			}
		}
		level++
	}

	rootHash := f.RootHash()
	want, err := base64.StdEncoding.DecodeString("+AWMUCk19n0KCYumG1DKQ4dW3hcS8C/ygvZB7mP5NOU=")
	if err != nil {
		t.Fatal(err)
	}
	calculated := subtree.MTH(leafHashes)
	if !bytes.Equal(calculated[:], want) {
		t.Errorf("test assumptions failed: MTH(leafHashes) = %s, want %s", calculated, want)
	}
	if !bytes.Equal(rootHash[:], want) {
		t.Errorf("f.RootHash(): got %s, want %s", rootHash, want)
	}

	// Load and check equality with the in-memory copy one last time.
	loaded, err := LoadFrontier(t.Context(), fs3, n, prefix)
	if err != nil {
		t.Fatalf("Load: %s", err)
	}
	if !reflect.DeepEqual(f, loaded) {
		t.Errorf("Load: loaded frontier differs from flushed frontier")
	}
}

func TestLoadBadHashTile(t *testing.T) {
	fs3 := bs3test.New()
	buildFrontier(t, fs3, 1, "", 100)

	// Corrupt the level-0 hash tile so its length no longer matches its width.
	o := fs3.Objects["tile/0/000.p/1"]
	o.Data = o.Data[:len(o.Data)-1]
	fs3.Objects["tile/0/000.p/1"] = o

	_, err := LoadFrontier(t.Context(), fs3, 1, "")
	if err == nil {
		t.Errorf("Load with truncated hash tile: got nil, want error")
	}
}

// TestLoadBadEntryTile checks that Load rejects entry tiles whose contents
// don't parse as MTCLogEntries or don't match the tile width.
func TestLoadBadEntryTile(t *testing.T) {
	// A single validly-bundled test entry.
	bundled := bundledEntry(testEntryBody(0))

	testCases := []struct {
		name string
		body []byte
	}{
		{"garbage framing", []byte{0xff}},
		{"truncated entry", bundled[:len(bundled)-1]},
		{"unknown entry type", append([]byte{0x00, 0x04, 0x00, 0x00, 0x00, 0x02}, bundled...)},
		{"fewer entries than width", bundled},
		{"more entries than width", bytes.Repeat(bundled, 3)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fs3 := bs3test.New()
			buildFrontier(t, fs3, 2, "", 100)

			// Replace the entry tile with the bad body (uncompressed, so no
			// ContentEncoding).
			fs3.Objects["tile/entries/000.p/2"] = bs3test.StoredObject{Data: tc.body}

			_, err := LoadFrontier(t.Context(), fs3, 2, "")
			if err == nil {
				t.Errorf("Load with %s in entry tile: got nil, want error", tc.name)
			}
		})
	}
}

func TestLoadEmptyTree(t *testing.T) {
	_, err := LoadFrontier(t.Context(), bs3test.New(), 0, "")
	if err == nil {
		t.Errorf("Load(0): got nil, want error")
	}
}

func TestLoadInvalidTreeSize(t *testing.T) {
	// We check -256 because at multiples of 256 we don't load any tiles. Since we're testing
	// for an error, we want to make sure it's not masked by a different error.
	for _, size := range []int64{-1, -256, trees.MaxSize + 1} {
		_, err := LoadFrontier(t.Context(), bs3test.New(), size, "")
		if err == nil || !strings.Contains(err.Error(), "invalid tree size") {
			t.Errorf("LoadFrontier(%d): got %v, want \"invalid tree size\" error", size, err)
		}
	}
}

// TestAppendToFullTree checks that Frontier errors once it hits trees.MaxSize.
func TestAppendToFullTree(t *testing.T) {
	mtcpk := testPubkey()

	// Fake up an almost full Frontier.
	f := &Frontier{treeSize: trees.MaxSize - 1}
	_, err := f.AppendEntry(testEntry(0), mtcpk)
	if err != nil {
		t.Fatalf("AppendEntry to tree of size %d: %s", int64(trees.MaxSize-1), err)
	}
	if f.TreeSize() != trees.MaxSize {
		t.Fatalf("TreeSize: got %d, want %d", f.TreeSize(), int64(trees.MaxSize))
	}

	want := f.Clone()
	_, err = f.AppendEntry(testEntry(1), mtcpk)
	if err == nil {
		t.Errorf("AppendEntry to full tree: got nil, want error")
	}
	if !reflect.DeepEqual(f, want) {
		t.Errorf("AppendEntry to full tree changed the Frontier")
	}
}

// TestAppendMaxSizeEntry checks that a 65535-byte MTCLogEntry can be written.
func TestAppendMaxSizeEntry(t *testing.T) {
	body := append([]byte{0x00, 0x00, 0x00, 0x01}, bytes.Repeat([]byte{'v'}, 0xFFFF-4)...)
	mtcle, _, err := entry.NewBundleReader(bundledEntry(body)).ReadEntry()
	if err != nil {
		t.Fatalf("parsing max-size entry: %s", err)
	}

	mtcpk := testPubkey()

	f := &Frontier{}
	_, err = f.AppendEntry(mtcle, mtcpk)
	if err != nil {
		t.Fatalf("AppendEntry(65535-byte entry): %s", err)
	}
	err = f.Publish(t.Context(), bs3test.New(), "")
	if err != nil {
		t.Fatalf("Flush: %s", err)
	}
	if f.TreeSize() != 1 {
		t.Errorf("TreeSize: got %d, want 1", f.TreeSize())
	}
}

func TestFlushEmptyTree(t *testing.T) {
	f := &Frontier{}
	err := f.Publish(t.Context(), bs3test.New(), "")
	if err == nil {
		t.Errorf("Flush of empty tree: got nil, want error")
	}
}

// TestFlushClean checks the dirtyLevel behavior. After a Flush,
// a re-Flush should write nothing.
func TestFlushClean(t *testing.T) {
	fs3 := bs3test.New()
	f := buildFrontier(t, fs3, 10, "", 100)

	objectsBefore := len(fs3.Objects)
	err := f.Publish(t.Context(), fs3, "")
	if err != nil {
		t.Fatalf("second Flush: %s", err)
	}
	if len(fs3.Objects) != objectsBefore {
		t.Errorf("second Flush wrote %d objects, want 0", len(fs3.Objects)-objectsBefore)
	}
}

// TestRootHash checks RootHash against an MTH computed directly over the
// leaf hashes at a variety of interesting sizes, including sizes that are
// three tiles high.
func TestRootHash(t *testing.T) {
	n := 65792
	const checkAllUpTo = 600
	spotSizes := map[int]bool{65535: true, 65536: true, 65537: true, 65791: true, 65792: true}
	testPubkey := testPubkey()

	var leafHashes []tlog.Hash
	f := &Frontier{}
	for i := 0; i < n; i++ {
		mtcle := testEntry(i)
		mtcpk := testPubkey
		leafHashes = append(leafHashes, tlog.RecordHash(testEntryBody(i)))

		_, err := f.AppendEntry(mtcle, mtcpk)
		if err != nil {
			t.Fatalf("AppendEntry(%d): %s", i, err)
		}

		n := i + 1
		if n <= checkAllUpTo || spotSizes[n] {
			if got, want := f.RootHash(), subtree.MTH(leafHashes); got != want {
				t.Errorf("RootHash at size %d: got %s, want %s", n, got, want)
			}
		}
	}
}

func TestWriteTileThatAlreadyExists(t *testing.T) {
	fs3 := bs3test.New()
	coords := tlog.Tile{L: 0, N: 0, W: 1}
	body := bytes.Repeat([]byte{'h'}, tlog.HashSize)

	err := writeTile(t.Context(), fs3, "", coords, body, false)
	if err != nil {
		t.Fatalf("first writeTile: %s", err)
	}

	err = writeTile(t.Context(), fs3, "", coords, body, false)
	if !errors.Is(err, ErrTileExists) {
		t.Errorf("second writeTile: got %s, want ErrTileExists", err)
	}
}

// TestClone checks that a cloned Frontier shares no mutable state with the
// original: growing the clone across a full-tile boundary must leave the
// original unchanged, and appending the same entries to the original must
// produce an identical tree that publishes identical tiles.
func TestClone(t *testing.T) {
	// generate just one testing pubkey to re-use
	testPubkey := testPubkey()
	// Append more than one full tile's worth of entries, to exercise
	// fullHashesTiles, fullEntryTiles, and fullPubkeyTiles.
	frontier := &Frontier{}
	for i := range 260 {
		_, err := frontier.AppendEntry(testEntry(i), testPubkey)
		if err != nil {
			t.Fatalf("AppendEntry(%d): %s", i, err)
		}
	}

	clonedAt := frontier.TreeSize()

	candidate := frontier.Clone()
	if !reflect.DeepEqual(frontier, candidate) {
		t.Fatalf("clone differs from original:\ngot  %#v\nwant %#v", candidate, frontier)
	}

	rootBefore := frontier.RootHash()

	// Add another full tile's worth of entries.
	const growTo = 520
	for i := clonedAt; i < growTo; i++ {
		_, err := candidate.AppendEntry(testEntry(int(i)), testPubkey)
		if err != nil {
			t.Fatalf("AppendEntry(%d) to clone: %s", i, err)
		}
	}

	gotTreeSize := frontier.TreeSize()
	if gotTreeSize != clonedAt {
		t.Errorf("original TreeSize after appending to clone: got %d, want %d", gotTreeSize, clonedAt)
	}

	gotRootHash := frontier.RootHash()
	if gotRootHash != rootBefore {
		t.Errorf("original RootHash after appending to clone: got %s, want %s", gotRootHash, rootBefore)
	}

	// Append the same entries to the original and check for equality.
	for i := clonedAt; i < growTo; i++ {
		_, err := frontier.AppendEntry(testEntry(int(i)), testPubkey)
		if err != nil {
			t.Fatalf("AppendEntry(%d) to original: %s", i, err)
		}
	}
	if !reflect.DeepEqual(frontier, candidate) {
		t.Errorf("after identical appends, original differs from clone:\ngot  %#v\nwant %#v", frontier, candidate)
	}

	// Published tiles must be the same, too.
	fs3f, fs3c := bs3test.New(), bs3test.New()
	err := frontier.Publish(t.Context(), fs3f, "")
	if err != nil {
		t.Fatalf("publishing original: %s", err)
	}
	err = candidate.Publish(t.Context(), fs3c, "")
	if err != nil {
		t.Fatalf("publishing clone: %s", err)
	}
	if !reflect.DeepEqual(fs3f.Objects, fs3c.Objects) {
		t.Errorf("original and clone published different tiles")
	}
}

const testPrefix = "44947.4.1/3"

// publishedTree appends n null entries to an empty log in fs3 and publishes
// it, returning the resulting tree.
func publishedTree(t *testing.T, fs3 *bs3test.FakeS3, n int64) tlog.Tree {
	t.Helper()
	f := &Frontier{}
	for range n {
		_, err := f.AppendEntry(&entry.MTCLogEntry{}, &pubkey.MTCPublicKey{})
		if err != nil {
			t.Fatalf("AppendEntry: %s", err)
		}
	}
	err := f.Publish(t.Context(), fs3, testPrefix)
	if err != nil {
		t.Fatalf("Publish: %s", err)
	}
	return tlog.Tree{N: f.TreeSize(), Hash: f.RootHash()}
}

// TestTileReaderTreeHash checks that hashes read through TileReader
// reconstruct the published root, for both partial and full rightmost tiles,
// and after a log grows past tiles it published as partial.
func TestTileReaderTreeHash(t *testing.T) {
	for _, size := range []int64{1, 5, 256, 700} {
		fs3 := bs3test.New()
		tree := publishedTree(t, fs3, size)
		hash, err := tlog.TreeHash(tree.N, tlog.TileHashReader(tree, NewTileReader(t.Context(), fs3, testPrefix)))
		if err != nil {
			t.Fatalf("TreeHash at size %d: %s", size, err)
		}
		if hash != tree.Hash {
			t.Errorf("TreeHash at size %d = %v, want %v", size, hash, tree.Hash)
		}
	}

	fs3 := bs3test.New()
	f := &Frontier{}
	appendEntries(t, f, fs3, 0, 300, testPrefix, 300)
	appendEntries(t, f, fs3, 300, 700, testPrefix, 400)
	tree := tlog.Tree{N: f.TreeSize(), Hash: f.RootHash()}
	hash, err := tlog.TreeHash(tree.N, tlog.TileHashReader(tree, NewTileReader(t.Context(), fs3, testPrefix)))
	if err != nil {
		t.Fatalf("TreeHash after growth: %s", err)
	}
	if hash != tree.Hash {
		t.Errorf("TreeHash after growth = %v, want %v", hash, tree.Hash)
	}
}

// TestEntriesForPackage checks reading entry intervals back from stored
// bundles in wire form, from both full and partial bundles, and that invalid
// and bundle-spanning intervals are rejected.
func TestEntriesForPackage(t *testing.T) {
	fs3 := bs3test.New()
	f := buildFrontier(t, fs3, 700, testPrefix, 700)
	treeSize := f.TreeSize()

	for _, tc := range []struct{ start, end int64 }{
		{0, 256},
		{0, 1},
		{200, 256},
		{512, 700},
		{520, 600},
		{699, 700},
	} {
		entries, err := EntriesForPackage(t.Context(), fs3, tc.start, tc.end, treeSize, testPrefix)
		if err != nil {
			t.Fatalf("EntriesForPackage(%d, %d): %s", tc.start, tc.end, err)
		}
		var expect []byte
		for i := tc.start; i < tc.end; i++ {
			expect = append(expect, bundledEntry(testEntryBody(int(i)))...)
		}
		if !bytes.Equal(entries, expect) {
			t.Fatalf("EntriesForPackage(%d, %d) = %x, want %x", tc.start, tc.end, entries, expect)
		}
	}

	for _, tc := range []struct{ start, end int64 }{
		{-1, 5},
		{5, 5},
		{6, 5},
		{699, 701},
		{255, 257},
	} {
		_, err := EntriesForPackage(t.Context(), fs3, tc.start, tc.end, treeSize, testPrefix)
		if err == nil {
			t.Errorf("EntriesForPackage(%d, %d) = nil error, want error", tc.start, tc.end)
		}
	}
}

// treeOf returns the tree size and root hash of f.
func treeOf(f *Frontier) tlog.Tree {
	return tlog.Tree{N: f.TreeSize(), Hash: f.RootHash()}
}

func TestPendingTileFetches(t *testing.T) {
	testCases := []struct {
		oldTreeSize, newTreeSize int64
		want                     []pendingTileFetch
	}{
		// No change in tree size means nothing to fetch.
		{1, 1, nil},
		{256, 256, nil},
		// Within the first tile.
		{0, 1, []pendingTileFetch{{n: 0, skip: 0, width: 1}}},
		{1, 2, []pendingTileFetch{{n: 0, skip: 1, width: 2}}},
		{1, 255, []pendingTileFetch{{n: 0, skip: 1, width: 255}}},
		// Ending exactly on a tile boundary fetches a full tile.
		{200, 256, []pendingTileFetch{{n: 0, skip: 200, width: 256}}},
		// Starting exactly on a tile boundary skips nothing.
		{256, 300, []pendingTileFetch{{n: 1, skip: 0, width: 44}}},
		{256, 512, []pendingTileFetch{{n: 1, skip: 0, width: 256}}},
		// Crossing a tile boundary.
		{255, 257, []pendingTileFetch{{n: 0, skip: 255, width: 256}, {n: 1, skip: 0, width: 1}}},
		{300, 512, []pendingTileFetch{{n: 1, skip: 44, width: 256}}},
		// Crossing two boundaries: only the first tile skips, only the last is partial.
		{250, 600, []pendingTileFetch{
			{n: 0, skip: 250, width: 256},
			{n: 1, skip: 0, width: 256},
			{n: 2, skip: 0, width: 88},
		}},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprintf("%d to %d", tc.oldTreeSize, tc.newTreeSize), func(t *testing.T) {
			got := pendingTileFetches(tc.oldTreeSize, tc.newTreeSize)
			if !slices.Equal(got, tc.want) {
				t.Errorf("pendingTileFetches(%d, %d) = %+v, want %+v", tc.oldTreeSize, tc.newTreeSize, got, tc.want)
			}
		})
	}
}

// stageCandidate clones base, appends test entries until the clone has n
// entries, and stages it. The entry at index i is testEntry(i + offset), so two
// candidates staged with different offsets have different contents.
func stageCandidate(t *testing.T, base *Frontier, fs3 *bs3test.FakeS3, n int, offset int, prefix string) *Frontier {
	t.Helper()
	candidate := base.Clone()
	pk := testPubkey()
	for i := int(base.TreeSize()); i < n; i++ {
		_, err := candidate.AppendEntry(testEntry(i+offset), pk)
		if err != nil {
			t.Fatalf("AppendEntry(%d): %s", i, err)
		}
	}
	err := candidate.Stage(t.Context(), fs3, prefix)
	if err != nil {
		t.Fatalf("staging candidate of size %d: %s", n, err)
	}
	return candidate
}

// pendingDir returns the key prefix under which a Frontier with the given tree
// is staged.
func pendingDir(prefix string, tree tlog.Tree) string {
	return fmt.Sprintf("pending/%s/%d-%x/", prefix, tree.N, tree.Hash[:])
}

// TestWithPendingEntries checks that a frontier at the live tree size can be
// rolled forward from staged tiles alone, both from the in-memory frontier and
// from one freshly loaded from storage, and that publishing the result produces
// a loadable tree.
func TestWithPendingEntries(t *testing.T) {
	testCases := []struct {
		oldTreeSize, newTreeSize int
	}{
		{1, 2},
		{1, 6},
		{5, 6},
		{200, 256},
		{255, 256},
		{255, 257},
		{256, 257},
		{256, 512},
		{200, 300},
		{250, 600},
		// Enough to add a level to the tree.
		{65530, 65540},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprintf("%d to %d", tc.oldTreeSize, tc.newTreeSize), func(t *testing.T) {
			fs3 := bs3test.New()
			prefix := "p"
			base := buildFrontier(t, fs3, tc.oldTreeSize, prefix, 100000)
			baseTree := treeOf(base)
			want := treeOf(stageCandidate(t, base, fs3, tc.newTreeSize, 0, prefix))

			loaded, err := LoadFrontier(t.Context(), fs3, baseTree.N, prefix)
			if err != nil {
				t.Fatalf("LoadFrontier(%d): %s", baseTree.N, err)
			}

			for name, receiver := range map[string]*Frontier{"in-memory": base, "loaded": loaded} {
				got, err := receiver.WithPendingEntries(t.Context(), fs3, prefix, want)
				if err != nil {
					t.Fatalf("WithPendingEntries on %s frontier: %s", name, err)
				}
				if treeOf(got) != want {
					t.Errorf("WithPendingEntries on %s frontier: got size %d root %s, want size %d root %s",
						name, got.TreeSize(), got.RootHash(), want.N, want.Hash)
				}
				if treeOf(receiver) != baseTree {
					t.Errorf("WithPendingEntries modified its %s receiver: now size %d root %s, want size %d root %s",
						name, receiver.TreeSize(), receiver.RootHash(), baseTree.N, baseTree.Hash)
				}

			}

			got, err := loaded.WithPendingEntries(t.Context(), fs3, prefix, want)
			if err != nil {
				t.Fatalf("WithPendingEntries: %s", err)
			}
			err = got.Publish(t.Context(), fs3, prefix)
			if err != nil {
				t.Fatalf("publishing the result: %s", err)
			}
			published, err := LoadFrontier(t.Context(), fs3, want.N, prefix)
			if err != nil {
				t.Fatalf("loading the published tree: %s", err)
			}
			if treeOf(published) != want {
				t.Errorf("published tree: got size %d root %s, want size %d root %s",
					published.TreeSize(), published.RootHash(), want.N, want.Hash)
			}
		})
	}
}

func TestWithPendingEntriesErrors(t *testing.T) {
	prefix := "p"
	const oldTreeSize = 250
	const newTreeSize = 260

	// setup returns storage holding a published tree of oldTreeSize and a
	// staged candidate of newTreeSize, the frontier of the former, and the tree
	// of the latter.
	setup := func(t *testing.T) (*bs3test.FakeS3, *Frontier, tlog.Tree) {
		t.Helper()
		fs3 := bs3test.New()
		base := buildFrontier(t, fs3, oldTreeSize, prefix, 100000)
		staged := treeOf(stageCandidate(t, base, fs3, newTreeSize, 0, prefix))
		return fs3, base, staged
	}

	t.Run("same tree size", func(t *testing.T) {
		fs3, base, _ := setup(t)
		_, err := base.WithPendingEntries(t.Context(), fs3, prefix, treeOf(base))
		if err == nil {
			t.Error("WithPendingEntries to the same tree size: got nil, want error")
		}
	})

	t.Run("smaller tree size", func(t *testing.T) {
		fs3, base, staged := setup(t)
		_, err := base.WithPendingEntries(t.Context(), fs3, prefix, tlog.Tree{N: oldTreeSize - 1, Hash: staged.Hash})
		if err == nil {
			t.Error("WithPendingEntries to a smaller tree size: got nil, want error")
		}
	})

	t.Run("nothing staged for that root hash", func(t *testing.T) {
		fs3, base, staged := setup(t)
		_, err := base.WithPendingEntries(t.Context(), fs3, prefix, tlog.Tree{N: staged.N, Hash: treeOf(base).Hash})
		if err == nil {
			t.Error("WithPendingEntries with nothing staged: got nil, want error")
		}
	})

	for _, layer := range []string{"entries", "pubkeys"} {
		t.Run("missing second "+layer+" tile", func(t *testing.T) {
			fs3, base, staged := setup(t)
			key := pendingDir(prefix, staged) + fmt.Sprintf("tile/%s/001.p/%d", layer, newTreeSize-256)
			_, ok := fs3.Objects[key]
			if !ok {
				t.Fatalf("test assumptions failed: no staged object at %q", key)
			}
			delete(fs3.Objects, key)
			_, err := base.WithPendingEntries(t.Context(), fs3, prefix, staged)
			if err == nil {
				t.Errorf("WithPendingEntries with a staged %s tile missing: got nil, want error", layer)
			}
		})
	}

	t.Run("staged entries don't hash to the expected root", func(t *testing.T) {
		fs3, base, staged := setup(t)
		// Stage a second candidate of the same size with different entries,
		// then put its tiles where the first candidate's tiles should be.
		other := treeOf(stageCandidate(t, base, fs3, newTreeSize, 1000, prefix))
		if other == staged {
			t.Fatal("test assumptions failed: candidates with different entries have the same tree")
		}
		replaced := 0
		for key, obj := range fs3.Objects {
			suffix, ok := strings.CutPrefix(key, pendingDir(prefix, other))
			if !ok {
				continue
			}
			fs3.Objects[pendingDir(prefix, staged)+suffix] = obj
			replaced++
		}
		if replaced == 0 {
			t.Fatal("test assumptions failed: no staged objects found to replace")
		}

		_, err := base.WithPendingEntries(t.Context(), fs3, prefix, staged)
		if err == nil || !strings.Contains(err.Error(), "root hash") {
			t.Errorf("WithPendingEntries over altered staged tiles: got %v, want a root hash error", err)
		}
	})

	t.Run("staged entry tile has too few entries", func(t *testing.T) {
		fs3, base, staged := setup(t)
		// Put a narrower tile's contents where the wider tile should be.
		narrower := treeOf(stageCandidate(t, base, fs3, newTreeSize-1, 0, prefix))
		from := pendingDir(prefix, narrower) + fmt.Sprintf("tile/entries/001.p/%d", newTreeSize-1-256)
		to := pendingDir(prefix, staged) + fmt.Sprintf("tile/entries/001.p/%d", newTreeSize-256)
		obj, ok := fs3.Objects[from]
		if !ok {
			t.Fatalf("test assumptions failed: no staged object at %q", from)
		}
		fs3.Objects[to] = obj

		_, err := base.WithPendingEntries(t.Context(), fs3, prefix, staged)
		if err == nil {
			t.Error("WithPendingEntries with a short staged entry tile: got nil, want error")
		}
	})

	t.Run("staged entry tile has too many entries", func(t *testing.T) {
		fs3, base, staged := setup(t)
		wider := treeOf(stageCandidate(t, base, fs3, newTreeSize+1, 0, prefix))
		from := pendingDir(prefix, wider) + fmt.Sprintf("tile/entries/001.p/%d", newTreeSize+1-256)
		to := pendingDir(prefix, staged) + fmt.Sprintf("tile/entries/001.p/%d", newTreeSize-256)
		obj, ok := fs3.Objects[from]
		if !ok {
			t.Fatalf("test assumptions failed: no staged object at %q", from)
		}
		fs3.Objects[to] = obj

		_, err := base.WithPendingEntries(t.Context(), fs3, prefix, staged)
		if err == nil || !strings.Contains(err.Error(), "leftover") {
			t.Errorf("WithPendingEntries with a long staged entry tile: got %v, want a leftover bytes error", err)
		}
	})
}
