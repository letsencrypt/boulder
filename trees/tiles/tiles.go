// Package tiles implements https://c2sp.org/tlog-tiles.
//
// Entry tiles contain up to 256 MTCLogEntry objects and are stored as compressed entry bundles.
//
// Hash tiles contain up to 256 32-byte SHA-256 hashes, concatenated. The tile represents up to
// 8 layers of the Merkle Tree, but only the bottom-most of those layers is actually stored. Higher
// layers are calculated from the tile contents as needed.
//
// Invariants:
//   - Tiles in storage are never empty.
//   - Tiles in storage are immutable.
//   - A hash is only appended to a tile when it will be permanent. Equivalently: only the hashes
//     of complete subtrees are appended to a tile.
//   - Any hash stored in a level L tile is equal to MTH(c), where c is a list of exactly 256
//     hashes stored in a child tile at level L-1 (for L > 0).
//   - Entry bundles in the entries layer have the exact same number of elements
//     as the pubkey bundles in the pubkeys layer.
package tiles

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/letsencrypt/boulder/trees"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/subtree"
)

// Tile Layer representation constants
const entryTilesLayer int = -1
const pubkeyTilesLayer int = -2

// The lowest Tile Layer, for dirtyLevel tracking
const lowestTilesLayer int = pubkeyTilesLayer

// simpleS3Reader matches the subset of the bs3.Client interface which reads
// use, to allow simpler mocking in tests.
type simpleS3Reader interface {
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	Bucket() string
}

// simpleS3 matches the subset of the bs3.Client interface which writes use, to
// allow simpler mocking in tests.
type simpleS3 interface {
	simpleS3Reader
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// Frontier contains all the tiles on the right edge of the tree,
// which may be partial or empty (but not full). It keeps track
// of which tiles have been modified and need to be written to
// storage.
//
// When a tile becomes full, it gets moved into a holding list of
// tiles that are not on the right edge but need to be written and
// its MTH gets appended to the tile above it.
//
// The zero value of Frontier represents an empty tree. Empty trees
// cannot be loaded or flushed.
//
// Frontier is not safe for concurrent access.
type Frontier struct {
	// The rightmost hash tiles in the tree, ordered from level 0
	// (leaf hashes) to the top of the tree.
	//
	// Will be empty only on an empty tree.
	//
	// Tiles in this list may be empty (coords.W == 0) but never
	// full (coords.W == 256).
	hashesTiles []*hashesTile

	// entryTile contains the rightmost tile in the entries layer.
	// May be empty but never full.
	entryTile *entryTile

	// pubkeyTile contains the rightmost tile in the pubkeys layer.
	// May be empty but never full.
	pubkeyTile *pubkeyTile

	// This level of hashes and all below it need writing to storage
	// (including entries and pubkeys).
	//
	// Setting this to the int representing the lowest level (lowestTilesLayer)
	// means nothing needs writing.
	dirtyLevel int

	// Tiles pushed off the frontier are stored here to be written. No particular order.
	// These have entries if and only if dirtyLevel > 0.
	fullHashesTiles []*hashesTile
	fullEntryTiles  []*entryTile
	fullPubkeyTiles []*pubkeyTile

	// treeSize is the current size of the tree. Guaranteed to be <= trees.MaxSize.
	treeSize int64
}

// Clone creates a copy of Frontier that doesn't share any memory with the original.
//
// During sequencing in the MTCA we want to use a temporary copy of the frontier, so
// that if we error out the original in-memory Frontier stays untouched.
func (f *Frontier) Clone() *Frontier {
	var hashesTiles []*hashesTile
	for _, ht := range f.hashesTiles {
		hashesTiles = append(hashesTiles, ht.clone())
	}

	var fullHashesTiles []*hashesTile
	for _, ht := range f.fullHashesTiles {
		fullHashesTiles = append(fullHashesTiles, ht.clone())
	}

	entries := f.entryTile.clone()

	var fullEntryTiles []*entryTile
	for _, et := range f.fullEntryTiles {
		fullEntryTiles = append(fullEntryTiles, et.clone())
	}

	pubkeys := f.pubkeyTile.clone()

	var fullPubkeyTiles []*pubkeyTile
	for _, pkt := range f.fullPubkeyTiles {
		fullPubkeyTiles = append(fullPubkeyTiles, pkt.clone())
	}

	return &Frontier{
		hashesTiles:     hashesTiles,
		entryTile:       entries,
		pubkeyTile:      pubkeys,
		dirtyLevel:      f.dirtyLevel,
		fullHashesTiles: fullHashesTiles,
		fullEntryTiles:  fullEntryTiles,
		fullPubkeyTiles: fullPubkeyTiles,
		treeSize:        f.treeSize,
	}
}

// hashesTile represents a tile containing hashes.
// It may be empty, partial, or full. If it's full it can only
// be part of fullHashesTiles.
type hashesTile struct {
	// Note we don't bother setting H because it's not encoded
	// in paths for tlog-tiles.
	coords tlog.Tile
	// Invariant: len(data) == coords.W
	data []tlog.Hash
}

func (h *hashesTile) clone() *hashesTile {
	return &hashesTile{
		coords: h.coords,
		data:   slices.Clone(h.data),
	}
}

func (h *hashesTile) append(val tlog.Hash) {
	h.coords.W++
	h.data = append(h.data, val)
}

// entryTile represents a tile containing entries.
// It may be empty, partial or full. If it's full it can only be
// part of fullEntryTiles.
type entryTile struct {
	coords tlog.Tile
	// data contains an entry bundle with coords.W entries.
	data []byte
}

func (e *entryTile) clone() *entryTile {
	if e == nil {
		return nil
	}
	return &entryTile{
		coords: e.coords,
		data:   bytes.Clone(e.data),
	}
}

func (e *entryTile) append(val []byte) {
	e.coords.W++
	e.data = append(e.data, val...)
}

// pubkeyTile represents a tile containing pubkeys.
// It may be empty, partial or full. If it's full it can only be
// part of fullPubkeyTiles.
type pubkeyTile struct {
	coords tlog.Tile
	// data contains a pubkey bundle with coords.W pubkeys.
	data []byte
}

func (pk *pubkeyTile) clone() *pubkeyTile {
	if pk == nil {
		return nil
	}
	return &pubkeyTile{
		coords: pk.coords,
		data:   bytes.Clone(pk.data),
	}
}

func (pk *pubkeyTile) append(val []byte) {
	pk.coords.W++
	pk.data = append(pk.data, val...)
}

// WithPendingEntries returns a new Frontier with the tiles from a pending area
// appended. It should be called on a Frontier that reflects the current live
// tree state. Does not modify its receiver.
//
// The newTree parameter is used in calculating the path for the
// pending area, and the loaded frontier is verified against its hash.
func (f *Frontier) WithPendingEntries(
	ctx context.Context,
	s3c simpleS3Reader,
	prefix string,
	newTree tlog.Tree,
) (*Frontier, error) {
	oldTreeSize := f.treeSize
	newTreeSize := newTree.N
	if oldTreeSize > newTreeSize {
		return nil, fmt.Errorf("can't load pending entries for tree size %d when current tree size is %d", newTreeSize, oldTreeSize)
	}
	if oldTreeSize == newTreeSize {
		return nil, fmt.Errorf("shouldn't happen: oldTreeSize == newTreeSize when loading pending entries")
	}

	newFrontier := f.Clone()

	pendingPrefix := fmt.Sprintf("pending/%s/%d-%x", prefix, newTreeSize, newTree.Hash[:])

	fetches := pendingTileFetches(oldTreeSize, newTreeSize)
	var entryTiles [][]byte
	var pubkeyTiles [][]byte

	// TODO: turn this loop into a parallel fetch.
	for _, ptf := range fetches {
		t, err := getTile(ctx, s3c, tlog.Tile{
			L: -1,
			N: ptf.n,
			W: ptf.width,
		}, pendingPrefix)
		if err != nil {
			return nil, err
		}

		entryTiles = append(entryTiles, t)

		t, err = getTile(ctx, s3c, tlog.Tile{
			L: -2,
			N: ptf.n,
			W: ptf.width,
		}, pendingPrefix)
		if err != nil {
			return nil, err
		}

		pubkeyTiles = append(pubkeyTiles, t)
	}

	for i, ptf := range fetches {
		br := entry.NewBundleReader(entryTiles[i])
		pkbr := pubkey.NewBundleReader(pubkeyTiles[i])

		br.Skip(ptf.skip)
		pkbr.Skip(ptf.skip)

		for j := range ptf.width - ptf.skip {
			mtcle, _, err := br.ReadEntry()
			if err != nil {
				return nil, fmt.Errorf("reading MTCLogEntry %d from entries tile %d: %s", ptf.skip+j, ptf.n, err)
			}
			mtcpk, _, err := pkbr.ReadPubkey()
			if err != nil {
				return nil, fmt.Errorf("reading MTCPublicKey %d from pubkeys tile %d: %s", ptf.skip+j, ptf.n, err)
			}

			// TODO: verify pubkey against TBSCertificateLogEntry's SPKI hash.
			_, err = newFrontier.AppendEntry(mtcle, mtcpk)
			if err != nil {
				return nil, err
			}
		}

		if !br.Empty() {
			return nil, fmt.Errorf("leftover bytes at end of entries bundle")
		}
		if !pkbr.Empty() {
			return nil, fmt.Errorf("leftover bytes at end of pubkey bundle")
		}
	}

	if newFrontier.TreeSize() != newTreeSize {
		return nil, fmt.Errorf("shouldn't happen: read incorrect number of tiles")
	}
	calculatedRootHash := newFrontier.RootHash()
	if calculatedRootHash != newTree.Hash {
		return nil, fmt.Errorf("loading pending tiles for tree size %d: got root hash %s, want %s",
			newTree.N, calculatedRootHash, newTree.Hash)
	}
	return newFrontier, nil
}

// pendingTileFetch stores information about a planned fetch for a pending entry
// tile and a pending pubkey tile. For the first tile in a given list, we'll
// `skip` some number of entries. For the last tile in a given list we need to
// know `width` for the common case of fetching a partial tile, and also so we
// know to read exactly `width` entries from the start of the tile.  The first
// and last tiles may commonly be the same. Tiles other than first or last will
// have width == 256 and skip == 0.
type pendingTileFetch struct {
	n     int64
	skip  int
	width int
}

// pendingTileFetches generates the list of information needed to fetch pending
// pubkey and entry tiles for a given tree update.
func pendingTileFetches(oldTreeSize, newTreeSize int64) []pendingTileFetch {
	if oldTreeSize == newTreeSize {
		return nil
	}
	var out []pendingTileFetch
	for n := oldTreeSize / 256; n*256 < newTreeSize; n++ {
		skip := 0
		width := 256
		if n == oldTreeSize/256 {
			skip = int(oldTreeSize % 256)
		}
		remaining := newTreeSize - n*256
		if remaining < 256 {
			width = int(remaining)
		}
		out = append(out, pendingTileFetch{
			n:     n,
			width: width,
			skip:  skip,
		})
	}
	return out
}

// LoadFrontier loads the current frontier from storage, given the current tree size.
//
// Succeeds only if all the frontier tiles for that tree size exist in storage
// and produce a root hash that matches the provided tree.
func LoadFrontier(ctx context.Context, s3c simpleS3Reader, tree tlog.Tree, prefix string) (*Frontier, error) {
	treeSize := tree.N
	if !(0 < treeSize && treeSize <= trees.MaxSize) {
		return nil, fmt.Errorf("invalid tree size: %d", treeSize)
	}

	entryCoords := tlog.Tile{
		L: entryTilesLayer, // entries layer is represented as -1.
		N: treeSize / 256,
		W: int(treeSize % 256),
	}

	entryData, err := getTile(ctx, s3c, entryCoords, prefix)
	if err != nil {
		return nil, err
	}

	br := entry.NewBundleReader(entryData)
	var entriesCount int
	for ; ; entriesCount++ {
		_, _, err = br.ReadEntry()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("parsing entries: %s", err)
		}
	}
	if entriesCount != entryCoords.W {
		return nil, fmt.Errorf("reading entries from %q: got %d entries, want %d",
			tilePath(entryCoords), entriesCount, entryCoords.W)
	}

	entryTile := &entryTile{
		coords: entryCoords,
		data:   entryData,
	}

	pubkeyCoords := tlog.Tile{
		L: pubkeyTilesLayer, // pubkey layer is represented as -2.
		N: treeSize / 256,
		W: int(treeSize % 256),
	}

	pubkeyData, err := getTile(ctx, s3c, pubkeyCoords, prefix)
	if err != nil {
		return nil, err
	}

	pkbr := pubkey.NewBundleReader(pubkeyData)
	var pubkeysCount int
	for ; ; pubkeysCount++ {
		_, _, err = pkbr.ReadPubkey()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("parsing pubkeys: %s", err)
		}
	}
	if pubkeysCount != pubkeyCoords.W {
		return nil, fmt.Errorf("reading pubkeys from %q: got %d pubkeys, want %d",
			tilePath(pubkeyCoords), pubkeysCount, pubkeyCoords.W)
	}

	pubkeyTile := &pubkeyTile{
		coords: pubkeyCoords,
		data:   pubkeyData,
	}

	var hashesTiles []*hashesTile
	// Iterate up the tree. layerSize is the number of hashes (not tiles)
	// in a layer.
	for layerSize := treeSize; layerSize > 0; layerSize /= 256 {
		coords := tlog.Tile{
			L: len(hashesTiles),
			N: layerSize / 256,
			W: int(layerSize % 256),
		}

		body, err := getTile(ctx, s3c, coords, prefix)
		if err != nil {
			return nil, err
		}

		if len(body) != coords.W*tlog.HashSize {
			return nil, fmt.Errorf("%q: got %d bytes, expected %d",
				tilePath(coords), len(body), coords.W*tlog.HashSize)
		}

		var data []tlog.Hash
		for i := 0; i < coords.W; i++ {
			var hash tlog.Hash
			copy(hash[:], body[:tlog.HashSize])
			data = append(data, hash)
			body = body[tlog.HashSize:]
		}

		hashesTiles = append(hashesTiles, &hashesTile{
			coords: coords,
			data:   data,
		})
	}

	f := &Frontier{
		hashesTiles: hashesTiles,
		entryTile:   entryTile,
		pubkeyTile:  pubkeyTile,
		treeSize:    treeSize,
		dirtyLevel:  lowestTilesLayer,
	}

	calculatedRootHash := f.RootHash()
	if calculatedRootHash != tree.Hash {
		return nil, fmt.Errorf("loading frontier tiles: got root hash %s, want %s",
			calculatedRootHash, tree.Hash)
	}

	return f, nil
}

// TreeSize returns the current tree size.
//
// The return value is guaranteed to be non-negative and at most trees.MaxSize.
func (f *Frontier) TreeSize() int64 {
	return f.treeSize
}

// RootHash calculates and returns the current root hash.
func (f *Frontier) RootHash() tlog.Hash {
	if len(f.hashesTiles) == 0 {
		return subtree.MTH(nil)
	}

	// Intuition:
	//  A leaf (L=0) tile's MTH is the MTH of its nodes, whether it's partial or full.
	//
	//  At level L > 0, a tile contains hashes of _complete_ subtrees from level L-1.
	//  Imagine an empty spot at the end where the next hash will go when it's complete.
	//  We temporarily put one more hash there - the MTH of the partial subtree below
	//  (if there is one). Then we calculate MTH of the level L tile including that
	//  temporary hash.
	//
	// Since MTH([x]) == x, appending a hash to an empty tile and then taking its MTH is
	// equivalent to simply skipping the tile.
	//
	// That lets us calculate the root hash like so:
	//
	//  - Climb from level 0, skipping any empty tiles.
	//  - If we don't have a hash yet, calculate MTH of the current tile.
	//  - Otherwise, calculate MTH of the current tile, with the previous tile's MTH appended.
	var currentHash tlog.Hash
	var currentHashInitialized bool
	for level := 0; level < len(f.hashesTiles); level++ {
		if f.hashesTiles[level].coords.W == 0 {
			continue
		}
		hashes := f.hashesTiles[level].data
		if !currentHashInitialized {
			currentHash = subtree.MTH(hashes)
			currentHashInitialized = true
		} else {
			currentHash = subtree.MTH(append(slices.Clone(hashes), currentHash))
		}
	}

	if !currentHashInitialized {
		// This shouldn't happen because the top tile is never empty.
		// When we add a layer we immediately put a hash in it.
		panic("shouldn't happen: all tiles on frontier are empty")
	}

	return currentHash
}

// AppendEntry appends a single MTCLogEntry to the entries tile and a
// corresponding hash to the level-0 hashes tile, updating any higher levels as
// needed. It returns an index in the Frontier tree where the entry will go, or
// an error.
//
// On error, the Frontier is unchanged.
func (f *Frontier) AppendEntry(mtcle *entry.MTCLogEntry, mtcpk *pubkey.MTCPublicKey) (int64, error) {
	if f.treeSize >= trees.MaxSize {
		return 0, fmt.Errorf("tree is full")
	}
	// First time appending to a zero Frontier, initialize it.
	if f.entryTile == nil {
		f.entryTile = &entryTile{
			coords: tlog.Tile{
				L: entryTilesLayer, // entries layer is represented as -1.
			},
		}
		f.pubkeyTile = &pubkeyTile{
			coords: tlog.Tile{
				L: pubkeyTilesLayer, // pubkeys layer is represented as -2.
			},
		}
		f.dirtyLevel = lowestTilesLayer // nothing is dirty on init
	}

	mtcleBytes, err := mtcle.Marshal()
	if err != nil {
		return 0, fmt.Errorf("marshaling MTCLogEntry: %s", err)
	}

	mtcleBuilder := cryptobyte.NewBuilder(nil)
	mtcleBuilder.AddUint16LengthPrefixed(func(child *cryptobyte.Builder) {
		child.AddBytes(mtcleBytes)
	})
	entryBytes, err := mtcleBuilder.Bytes()
	if err != nil {
		return 0, fmt.Errorf("marshaling MTCLogEntry bundle entry: %s", err)
	}

	f.entryTile.append(entryBytes)

	mtcpkBytes, err := mtcpk.Marshal()
	if err != nil {
		return 0, fmt.Errorf("marshaling MTCPublicKey: %s", err)
	}

	mtcpkBuilder := cryptobyte.NewBuilder(nil)
	mtcpkBuilder.AddUint16LengthPrefixed(func(child *cryptobyte.Builder) {
		child.AddBytes(mtcpkBytes)
	})
	pubkeyBytes, err := mtcpkBuilder.Bytes()
	if err != nil {
		return 0, fmt.Errorf("marshaling MTCPublicKey bundle entry: %s", err)
	}

	f.pubkeyTile.append(pubkeyBytes)

	if f.entryTile.coords.W == 256 {
		// Entry tile is full. Queue it for writing.
		f.fullEntryTiles = append(f.fullEntryTiles, f.entryTile)
		// And set up a new, empty entry tile.
		f.entryTile = &entryTile{
			coords: tlog.Tile{
				L: entryTilesLayer, // entries layer is represented as -1.
				N: (f.treeSize + 1) / 256,
				W: 0,
			},
			data: nil,
		}
		// Pubkey tile is full. Queue it for writing.
		f.fullPubkeyTiles = append(f.fullPubkeyTiles, f.pubkeyTile)
		// And set up a new, empty pubkey tile.
		f.pubkeyTile = &pubkeyTile{
			coords: tlog.Tile{
				L: pubkeyTilesLayer, // pubkeys layer is represented as -2.
				N: (f.treeSize + 1) / 256,
				W: 0,
			},
			data: nil,
		}
	}

	// Add the corresponding hash to level 0 (leaf hashes).
	f.appendHash(tlog.RecordHash(mtcleBytes), 0)

	// with all append operations successful, the entry's index is the
	// frontier's tree size *before* increment
	entryIndex := f.treeSize

	f.treeSize++

	return entryIndex, nil
}

// appendHash appends a single hash to the given level, updating any levels
// above as needed.
//
// Panics if asked to append more than one level above the top of the tree
// (in other words, if level > len(hashesTiles)).
func (f *Frontier) appendHash(val tlog.Hash, level int) {
	if level == len(f.hashesTiles) {
		// Add a level to the top of the tree by expanding hashesTiles.
		f.hashesTiles = append(f.hashesTiles, &hashesTile{
			coords: tlog.Tile{L: level},
		})
	} else if level > len(f.hashesTiles) {
		panic(fmt.Sprintf("tried to write a level %d tile to a frontier with %d levels",
			level, len(f.hashesTiles)))
	}

	currentTile := f.hashesTiles[level]
	currentTile.append(val)

	if currentTile.coords.W == 256 {
		// Move the full tile to the holding area and create a new empty one.
		f.fullHashesTiles = append(f.fullHashesTiles, currentTile)

		f.hashesTiles[level] = &hashesTile{
			coords: tlog.Tile{
				L: level,
				N: currentTile.coords.N + 1,
				W: 0,
			},
			data: nil,
		}

		// Append the full tile's hash to the tile above it.
		f.appendHash(subtree.MTH(currentTile.data), level+1)
	}

	f.dirtyLevel = max(f.dirtyLevel, level)
}

// Stage writes all dirty tiles to storage but does not clear their dirty status.
//
// Tiles are written to a prefix determined by the tree size and root hash, so as
// not to conflict with live-published tiles.
//
// It returns the S3 object keys of the tiles that were written.
//
// Errors if the tree is empty.
func (f *Frontier) Stage(ctx context.Context, s3c simpleS3, prefix string) ([]string, error) {
	rootHash := f.RootHash()
	return f.store(ctx, s3c,
		fmt.Sprintf("pending/%s/%d-%s", prefix, f.TreeSize(),
			hex.EncodeToString(rootHash[:])))
}

// Publish writes all dirty tiles to storage and clears their dirty status.
//
// Errors if the tree is empty.
func (f *Frontier) Publish(ctx context.Context, s3c simpleS3, prefix string) error {
	_, err := f.store(ctx, s3c, prefix)
	if err != nil {
		return err
	}

	f.fullHashesTiles = nil
	f.fullEntryTiles = nil
	f.fullPubkeyTiles = nil
	f.dirtyLevel = lowestTilesLayer // nothing is dirty after successful store()

	return nil
}

// store stores all tiles to the given prefix, and returns the S3 object keys
// of the tiles that were stored. Tiles with coords.W == 0 are never stored,
// and contribute no keys.
func (f *Frontier) store(ctx context.Context, s3c simpleS3, prefix string) ([]string, error) {
	if f.treeSize == 0 {
		return nil, fmt.Errorf("an empty tree has nothing to write")
	}

	if f.dirtyLevel == lowestTilesLayer {
		// Nothing's dirty!
		return nil, nil
	}

	// keys collects the S3 object keys of the tiles stored below. writeTile
	// returns "" for tiles with coords.W == 0, which are never stored.
	var keys []string
	storeTile := func(coords tlog.Tile, body []byte, compress bool) error {
		key, err := writeTile(ctx, s3c, prefix, coords, body, compress)
		if err != nil {
			return err
		}
		if key != "" {
			keys = append(keys, key)
		}
		return nil
	}

	for _, t := range f.fullEntryTiles {
		if err := storeTile(t.coords, t.data, true); err != nil {
			return nil, err
		}
	}

	if err := storeTile(f.entryTile.coords, f.entryTile.data, true); err != nil {
		return nil, err
	}

	for _, t := range f.fullPubkeyTiles {
		if err := storeTile(t.coords, t.data, true); err != nil {
			return nil, err
		}
	}

	if err := storeTile(f.pubkeyTile.coords, f.pubkeyTile.data, true); err != nil {
		return nil, err
	}

	dirtyHashTiles := append(f.fullHashesTiles, f.hashesTiles[:f.dirtyLevel+1]...)
	for _, dt := range dirtyHashTiles {
		// Transform our slice of 32-byte arrays into a contiguous byte slice.
		body := make([]byte, 0, len(dt.data)*tlog.HashSize)
		for i := range len(dt.data) {
			body = append(body, dt.data[i][:]...)
		}
		if err := storeTile(dt.coords, body, false); err != nil {
			return nil, err
		}
	}

	return keys, nil
}

// writeTile writes a single tile (hash tile or entry tile) and returns the
// S3 object key that was written.
//
// If coords.W is 0, nothing is written and the returned key is empty.
//
// If compress is true, compresses the data before storing.
func writeTile(
	ctx context.Context,
	s3c simpleS3,
	prefix string,
	coords tlog.Tile,
	body []byte,
	compress bool,
) (string, error) {
	if coords.W == 0 {
		// Neither write nor read an empty tile. They do not exist in storage.
		return "", nil
	}

	key := path.Join(prefix, tilePath(coords))
	bucket := s3c.Bucket()
	url := fmt.Sprintf("s3://%s/%s", bucket, key)

	var contentEncoding *string
	if compress {
		gzipStr := "gzip"
		contentEncoding = &gzipStr
		var buf bytes.Buffer
		gzipWriter := gzip.NewWriter(&buf)
		_, err := gzipWriter.Write(body)
		if err != nil {
			return "", fmt.Errorf("gzipping for %s: %s", url, err)
		}

		err = gzipWriter.Close()
		if err != nil {
			return "", fmt.Errorf("closing gzipper for %s: %s", url, err)
		}

		body = buf.Bytes()
	}

	contentType := "application/octet-stream"
	cacheControl := "public, max-age=604800, immutable"

	_, err := s3c.PutObject(ctx, &s3.PutObjectInput{
		Bucket:          &bucket,
		Key:             &key,
		ContentEncoding: contentEncoding,
		ContentType:     &contentType,
		CacheControl:    &cacheControl,
		Body:            bytes.NewReader(body),
	})
	if err != nil {
		return "", fmt.Errorf("writing %s: %w", url, err)
	}
	return key, nil
}

// tilePath returns a tile path like tile/0/x001/x234/067.p/23.
//
// If coords.L is entriesTileLayer(-1), the path starts with tile/entries/ instead of tile/L.
// If coords.L is pubkeyTileLayer(-2), the path starts with tile/pubkeys/ instead of tile/L.
//
// Note: this is similar to tlog.Tile.Path(), but Path() uses "tile/" and "tile/<H>/data/"
// where we need "tile/" and "tile/entries/" (and don't use <H>).
//
// https://github.com/C2SP/C2SP/blob/main/tlog-tiles.md
func tilePath(coords tlog.Tile) string {
	var out strings.Builder
	switch coords.L {
	case entryTilesLayer:
		out.WriteString("tile/entries/")
	case pubkeyTilesLayer:
		out.WriteString("tile/pubkeys/")
	default:
		fmt.Fprintf(&out, "tile/%d/", coords.L)
	}

	tileIndexString := fmt.Sprintf("%d", coords.N)
	for len(tileIndexString)%3 != 0 {
		tileIndexString = "0" + tileIndexString
	}

	// Construct the 3-digit-chunked form of tileIndex.
	// https://github.com/C2SP/C2SP/blob/main/tlog-tiles.md#merkle-tree
	//
	// Example: N(1234067) = "x001/x234/067"
	for remaining := tileIndexString; len(remaining) != 0; {
		var chunk string
		remaining, chunk = remaining[3:], remaining[:3]
		// "x" for each path component but the last.
		if len(remaining) > 0 {
			out.WriteString("x")
		}
		out.WriteString(chunk)
		if len(remaining) >= 3 {
			out.WriteString("/")
		}
	}

	if coords.W != 256 {
		// We're at the right edge and the last tile is partial.
		fmt.Fprintf(&out, ".p/%d", coords.W)
	}

	return out.String()
}

// getTile fetches a single tile from storage, transparently decompressing if needed.
//
// If coords.W is zero, returns an empty tile without reading from storage.
func getTile(ctx context.Context, s3c simpleS3Reader, coords tlog.Tile, prefix string) ([]byte, error) {
	if coords.W == 0 {
		// Neither write nor read an empty tile. They do not exist in storage.
		return nil, nil
	}

	key := path.Join(prefix, tilePath(coords))
	bucket := s3c.Bucket()
	url := fmt.Sprintf("s3://%s/%s", bucket, key)

	resp, err := s3c.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &bucket,
		Key:    &key,
	})
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading tile storage response body for %s: %s", url, err)
	}

	if resp.ContentEncoding != nil && *resp.ContentEncoding == "gzip" {
		gzipReader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("reading gzip header for %s: %s", url, err)
		}

		decompressed, err := io.ReadAll(gzipReader)
		if err != nil {
			return nil, fmt.Errorf("decompressing tile storage response body for %s: %s", url, err)
		}

		err = gzipReader.Close()
		if err != nil {
			return nil, fmt.Errorf("closing gzip reader for %s: %s", url, err)
		}
		body = decompressed
	}

	if len(body) == 0 {
		return nil, fmt.Errorf("shouldn't happen: read empty tile body for %s", url)
	}

	return body, nil
}

// TileReader reads stored hash tiles as a tlog.TileReader, for use with
// tlog.TileHashReader.
type TileReader struct {
	// ctx is used for storage reads because tlog.TileReader's methods have no
	// context parameters.
	ctx    context.Context
	s3c    simpleS3Reader
	prefix string
}

// NewTileReader returns a TileReader over the tiles stored under prefix.
func NewTileReader(ctx context.Context, s3c simpleS3Reader, prefix string) *TileReader {
	return &TileReader{ctx: ctx, s3c: s3c, prefix: prefix}
}

// Height returns 8, the height of tiles holding 256 hashes.
func (r *TileReader) Height() int {
	return 8
}

// ReadTiles fetches the data for each requested tile from storage.
func (r *TileReader) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	var data [][]byte
	for _, coords := range tiles {
		body, err := getTile(r.ctx, r.s3c, coords, r.prefix)
		if err != nil {
			return nil, err
		}

		if len(body) != coords.W*tlog.HashSize {
			return nil, fmt.Errorf("%q: got %d bytes, expected %d",
				tilePath(coords), len(body), coords.W*tlog.HashSize)
		}

		data = append(data, body)
	}
	return data, nil
}

// SaveTiles is a no-op.
func (r *TileReader) SaveTiles([]tlog.Tile, [][]byte) {}

// bundleCoords returns the coordinates of the bundle on layer holding the entry
// at index in a log of treeSize entries, partial if the bundle is not yet full.
func bundleCoords(layer int, index, treeSize int64) tlog.Tile {
	bundle := index / 256
	return tlog.Tile{
		L: layer,
		N: bundle,
		W: int(min(int64(256), treeSize-bundle*256)),
	}
}

// ReadBundles reads the entry bundle and the pubkey bundle holding the entry at
// index from a log of treeSize entries.
func ReadBundles(ctx context.Context, s3c simpleS3Reader, index, treeSize int64, prefix string) ([]byte, []byte, error) {
	if index < 0 || index >= treeSize {
		return nil, nil, fmt.Errorf("invalid entry index %d for tree size %d", index, treeSize)
	}
	entries, err := getTile(ctx, s3c, bundleCoords(entryTilesLayer, index, treeSize), prefix)
	if err != nil {
		return nil, nil, err
	}
	pubkeys, err := getTile(ctx, s3c, bundleCoords(pubkeyTilesLayer, index, treeSize), prefix)
	if err != nil {
		return nil, nil, err
	}
	return entries, pubkeys, nil
}

// EntriesForPackage reads the entries in [start, end) from their stored entry
// bundle, returning them unparsed in the wire form a tlog-mirror entry package
// requires, each entry with a big-endian uint16 length prefix.
//
// https://c2sp.org/tlog-mirror
func EntriesForPackage(ctx context.Context, s3c simpleS3Reader, start, end, treeSize int64, prefix string) ([]byte, error) {
	if start < 0 || start >= end || end > treeSize {
		return nil, fmt.Errorf("invalid entry interval [%d, %d) for tree size %d", start, end, treeSize)
	}
	bundle := start / 256
	if (end-1)/256 != bundle {
		return nil, fmt.Errorf("entry interval [%d, %d) spans multiple bundles", start, end)
	}
	coords := bundleCoords(entryTilesLayer, start, treeSize)

	body, err := getTile(ctx, s3c, coords, prefix)
	if err != nil {
		return nil, err
	}

	rest := cryptobyte.String(body)
	var entriesBegin int
	var entryData cryptobyte.String
	for i := bundle * 256; i < end; i++ {
		if i == start {
			entriesBegin = len(body) - len(rest)
		}
		if !rest.ReadUint16LengthPrefixed(&entryData) {
			return nil, fmt.Errorf("%q unexpectedly truncated at entry %d", tilePath(coords), i)
		}
	}
	return body[entriesBegin : len(body)-len(rest)], nil
}
