package mtca

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jmhodges/clock"
	"github.com/prometheus/client_golang/prometheus"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/bs3/bs3test"
	"github.com/letsencrypt/boulder/config"
	"github.com/letsencrypt/boulder/core"
	corepb "github.com/letsencrypt/boulder/core/proto"
	"github.com/letsencrypt/boulder/issuance"
	mtcapb "github.com/letsencrypt/boulder/mtca/proto"
	"github.com/letsencrypt/boulder/mtpublisher/mtpublishertest"
	"github.com/letsencrypt/boulder/test"
	"github.com/letsencrypt/boulder/trees"
	"github.com/letsencrypt/boulder/trees/checkpoint"
	"github.com/letsencrypt/boulder/trees/cosignature"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/tiles"
	"github.com/letsencrypt/boulder/trees/treedb"
)

const testCAID = "44947.4.1"

const logNumber = 3

const testTimeUnix = 888888888

// setup returns a working mtca with an initialized log, and its fake tile
// storage, or an error.
func setup(t *testing.T) (*mtca, *bs3test.FakeS3, error) {
	t.Helper()

	fs3 := bs3test.New()
	mtca, err := newTestMTCA(t, nil, nil, fs3)
	if err != nil {
		return nil, nil, err
	}
	fs3.Now = mtca.clk.Now

	err = mtca.InitLog(context.Background())
	if err != nil {
		return nil, nil, fmt.Errorf("initializing log: %w", err)
	}

	return mtca, fs3, nil
}

// newTestIssuer returns an issuer with a new throwaway key and certificate.
func newTestIssuer(t *testing.T, clk clock.Clock) (*issuance.Issuer, error) {
	t.Helper()

	ca, err := test.ThrowAwayMTCA(testCAID)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		return nil, err
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "mtca.privkey.pem")
	err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
	if err != nil {
		return nil, err
	}
	certFile := filepath.Join(dir, "mtca.cert.pem")
	err = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}), 0600)
	if err != nil {
		return nil, err
	}

	return issuance.LoadIssuer(issuance.IssuerConfig{
		Profiles:   []string{"some profile"},
		IssuerURL:  "http://ignored.letsencrypt.org",
		CRLURLBase: "http://ignored.letsencrypt.org/",
		CRLShards:  1,
		Location: issuance.IssuerLoc{
			File:     keyFile,
			CertFile: certFile,
		},
	}, clk)
}

// newTestMTCA returns an mtca over the given issuer, database and tile storage,
// without initializing the log or loading any state from them. Building a
// second mtca with the issuer and stores of an earlier one simulates a process
// restart. If issuer is nil, a new throwaway issuer is used. If db is nil, a
// new empty fakeDB is used.
func newTestMTCA(t *testing.T, issuer *issuance.Issuer, db checkpointDB, s3c simpleS3) (*mtca, error) {
	t.Helper()

	clk := clock.NewFake()
	clk.Set(time.Unix(testTimeUnix, 0))

	if issuer == nil {
		var err error
		issuer, err = newTestIssuer(t, clk)
		if err != nil {
			return nil, err
		}
	}

	logger := blog.NewMock()

	profile, err := issuance.NewProfile(issuance.ProfileConfig{
		OmitCommonName:      true,
		OmitKeyEncipherment: true,
		OmitClientAuth:      true,
		OmitSKID:            true,
		MTC:                 true,
		MaxValidityBackdate: config.Duration{Duration: time.Minute},
		MaxValidityPeriod:   config.Duration{Duration: time.Hour},
		LintConfig:          "",
		IgnoredLints: []string{
			"w_ext_subject_key_identifier_missing_sub_cert",
			"n_ct_sct_policy_count_unsatisfied",
			"e_signature_algorithm_not_supported",
			"e_subscriber_server_certificate_matches_cps_profile", // TODO(#8980): probably don't ignore
		},
	})
	if err != nil {
		return nil, err
	}

	logID, err := issuancelog.Config{CAID: testCAID, LogNumber: logNumber}.Load()
	if err != nil {
		return nil, err
	}

	if db == nil {
		db = newFakeDB(logID.String())
	}

	return New(
		issuer,
		map[string]*issuance.Profile{"mtcExample": profile},
		logID,
		100*time.Millisecond,
		testLandmarkPeriod,
		time.Minute,
		db,
		s3c,
		logger,
		prometheus.NewRegistry(),
		clk)
}

type fakeDB struct {
	mtcLogID         string
	latestCheckpoint int64
	checkpoints      []treedb.CheckpointModel
	subtrees         []treedb.SubtreeModel
	// serials is a map from mtcSerialNumber to metadata.
	serials map[uint64]treedb.SerialMetadataModel
	// addSerialsErr, if non-nil, is returned by AddSerials.
	addSerialsErr error
	// commitErr, if non-nil, is returned by WithTransaction after the
	// transaction has taken effect, like a commit whose response was lost.
	commitErr error
	// addMTCASignatureErr, if non-nil, is returned by AddMTCASignature. The
	// signature is stored anyway if addMTCASignatureLands is set.
	addMTCASignatureErr   error
	addMTCASignatureLands bool
	// insertSubtreeErr, if non-nil, is returned by InsertSubtree.
	insertSubtreeErr error
}

func newFakeDB(mtcLogID string) *fakeDB {
	return &fakeDB{
		mtcLogID: mtcLogID,
		serials:  make(map[uint64]treedb.SerialMetadataModel),
	}
}

func (f *fakeDB) LatestCheckpoint(ctx context.Context, mtcLogID string) (_ *treedb.CheckpointModel, _ error) {
	if mtcLogID != f.mtcLogID {
		return nil, fmt.Errorf("wrong log")
	}
	for _, c := range f.checkpoints {
		if c.ID == f.latestCheckpoint {
			return &c, nil
		}
	}
	return nil, fmt.Errorf("latestCheckpoint %d not found", f.latestCheckpoint)
}

func (f *fakeDB) InsertCheckpoint(ctx context.Context, c *treedb.CheckpointModel) (_ error) {
	if c.MTCLogID != f.mtcLogID {
		return fmt.Errorf("wrong log")
	}
	if len(f.checkpoints) == 0 {
		return fmt.Errorf("InsertCheckpoint called on an uninitialized log")
	}
	c.ID = f.checkpoints[len(f.checkpoints)-1].ID + 1
	f.checkpoints = append(f.checkpoints, *c)
	return nil
}

func (f *fakeDB) InsertSubtree(ctx context.Context, s *treedb.SubtreeModel) (_ int64, _ error) {
	if s.MTCLogID != f.mtcLogID {
		return 0, fmt.Errorf("wrong log")
	}
	if f.insertSubtreeErr != nil {
		return 0, f.insertSubtreeErr
	}
	if len(f.subtrees) == 0 {
		s.ID = 19000 // arbitrary start point for fake autoincrement
	} else {
		s.ID = f.subtrees[len(f.subtrees)-1].ID + 1
	}
	f.subtrees = append(f.subtrees, *s)
	return s.ID, nil
}

func (f *fakeDB) GetUnsignedSubtrees(ctx context.Context, mtcLogID string, limit int) ([]*treedb.SubtreeModel, error) {
	if mtcLogID != f.mtcLogID {
		return nil, fmt.Errorf("wrong log")
	}
	var subtrees []*treedb.SubtreeModel
	for i := len(f.subtrees) - 1; i >= 0 && len(subtrees) < limit; i-- {
		if f.subtrees[i].MirrorID == nil {
			subtrees = append(subtrees, &f.subtrees[i])
		}
	}
	return subtrees, nil
}

func (f *fakeDB) AddSubtreeMirrorSignature(ctx context.Context, id int64, mirrorID string, mirrorSignature []byte, mtcLogID string) error {
	if mtcLogID != f.mtcLogID {
		return fmt.Errorf("wrong log")
	}
	for i, s := range f.subtrees {
		if s.ID == id {
			if s.MirrorID != nil {
				return fmt.Errorf("subtree %d %w", id, treedb.ErrAlreadyCosigned)
			}
			f.subtrees[i].MirrorID = &mirrorID
			f.subtrees[i].MirrorSignature = mirrorSignature
			return nil
		}
	}
	return fmt.Errorf("subtree %d not found", id)
}

func (f *fakeDB) getSubtree(mtcLogID string, id int64) (*treedb.SubtreeModel, error) {
	if mtcLogID != f.mtcLogID {
		return nil, fmt.Errorf("wrong log")
	}
	for _, s := range f.subtrees {
		if s.ID == id {
			return &s, nil
		}
	}
	return nil, fmt.Errorf("subtree ID %d not found", id)
}

// WithTransaction runs txFunc against the fake. If txFunc returns an error, the
// serials table is restored to its state from before the call, as a rollback
// would do. Other tables are not rolled back.
func (f *fakeDB) WithTransaction(ctx context.Context, txFunc treedb.TxFunc) (_ any, _ error) {
	before := maps.Clone(f.serials)
	res, err := txFunc(f)
	if err != nil {
		f.serials = before
		return res, err
	}
	if f.commitErr != nil {
		return nil, f.commitErr
	}
	return res, nil
}

func (f *fakeDB) AlreadyInitialized(ctx context.Context, mtcLogID string) (bool, error) {
	if mtcLogID != f.mtcLogID {
		return false, fmt.Errorf("wrong log")
	}
	return len(f.checkpoints) > 0 && f.latestCheckpoint != 0, nil
}

func (f *fakeDB) InsertFirstCheckpoint(ctx context.Context, firstCheckpoint *treedb.CheckpointModel) error {
	if firstCheckpoint.MTCLogID != f.mtcLogID {
		return fmt.Errorf("wrong log")
	}
	if len(f.checkpoints) > 0 || len(f.subtrees) > 0 || f.latestCheckpoint != 0 {
		return fmt.Errorf("already initialized")
	}
	firstCheckpoint.ID = 17000 // arbitrary start point for fake autoincrement
	f.checkpoints = append(f.checkpoints, *firstCheckpoint)
	f.latestCheckpoint = firstCheckpoint.ID
	return nil
}

func (f *fakeDB) AddMTCASignature(ctx context.Context, id int64, caSig []byte, mtcLogID string) error {
	if mtcLogID != f.mtcLogID {
		return fmt.Errorf("wrong log")
	}
	if f.addMTCASignatureErr != nil && !f.addMTCASignatureLands {
		return f.addMTCASignatureErr
	}
	for i, c := range f.checkpoints {
		if c.ID == id {
			f.checkpoints[i].MTCASignature = caSig
			return f.addMTCASignatureErr
		}
	}
	return fmt.Errorf("id %d not found", id)
}

func (f *fakeDB) AddMirrorSignature(ctx context.Context, id int64, mirrorID string, mirrorCosig []byte, mtcLogID string) error {
	if mtcLogID != f.mtcLogID {
		return fmt.Errorf("wrong log")
	}
	for i, c := range f.checkpoints {
		if c.ID == id {
			if c.MirrorID != nil {
				return fmt.Errorf("checkpoint %d %w", id, treedb.ErrAlreadyCosigned)
			}
			f.checkpoints[i].MirrorID = &mirrorID
			f.checkpoints[i].MirrorSignature = mirrorCosig
			return nil
		}
	}
	return fmt.Errorf("id %d not found", id)
}

// AddSerials stores the given rows. Like the real table's primary key, it
// rejects a serial that is already present.
func (f *fakeDB) AddSerials(ctx context.Context, inputs []*treedb.SerialMetadataModel) error {
	if f.addSerialsErr != nil {
		return f.addSerialsErr
	}
	for _, row := range inputs {
		if row.MTCLogID != f.mtcLogID {
			return fmt.Errorf("wrong log")
		}
		_, ok := f.serials[row.MTCSerialNumber]
		if ok {
			return fmt.Errorf("duplicate serial %016x", row.MTCSerialNumber)
		}
		f.serials[row.MTCSerialNumber] = *row
	}
	return nil
}

func (f *fakeDB) LatestExpiry(ctx context.Context, mtcLogID string, firstSerial, lastSerial uint64) (time.Time, error) {
	if mtcLogID != f.mtcLogID {
		return time.Time{}, fmt.Errorf("wrong log")
	}
	var latest time.Time
	for serial, row := range f.serials {
		if serial >= firstSerial && serial <= lastSerial && row.Expires.After(latest) {
			latest = row.Expires
		}
	}
	return latest, nil
}

func (f *fakeDB) SelectLatestForUpdate(ctx context.Context, mtcLogID string) (int64, error) {
	if mtcLogID != f.mtcLogID {
		return 0, fmt.Errorf("wrong log")
	}
	return f.latestCheckpoint, nil
}

func (f *fakeDB) SetLatestCheckpointID(ctx context.Context, mtcLogID string, oldID int64, newID int64) error {
	if mtcLogID != f.mtcLogID {
		return fmt.Errorf("wrong log")
	}
	if f.latestCheckpoint != oldID {
		return fmt.Errorf("latestCheckpoint = %d, want %d", f.latestCheckpoint, oldID)
	}
	f.latestCheckpoint = newID
	return nil
}

func TestPool(t *testing.T) {
	p := &pool{maxSize: 20}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Go(func() {
			err := p.append(pendingEntry{})
			if err != nil {
				t.Errorf("appending entry: %s", err)
			}
		})
	}
	wg.Wait()

	err := p.append(pendingEntry{})
	if err == nil {
		t.Errorf("append to full pool: got nil, want err")
	}

	length := p.len()
	if length != 20 {
		t.Errorf("p.len(): got %d, want 20", length)
	}

	entries := p.take()
	if len(entries) != 20 {
		t.Errorf("p.take(): got %d entries, want 20", len(entries))
	}

	length = p.len()
	if length != 0 {
		t.Errorf("p.len(): got %d after take, want 0", length)
	}
}

func TestCheckpointValid(t *testing.T) {
	type testCase struct {
		name  string
		value treedb.CheckpointModel
	}

	rootHash := [32]byte{}

	testCases := []testCase{
		{"no MTCLogID", treedb.CheckpointModel{ID: 7, TreeSize: 9, RootHash: rootHash[:]}},
		{"no TreeSize", treedb.CheckpointModel{ID: 7, MTCLogID: "TestLog", RootHash: rootHash[:]}},
		{"TreeSize too big", treedb.CheckpointModel{ID: 7, MTCLogID: "TestLog", TreeSize: trees.MaxSize + 1, RootHash: rootHash[:]}},
		{"short RootHash", treedb.CheckpointModel{ID: 7, MTCLogID: "TestLog", TreeSize: 9, RootHash: rootHash[:4]}},
		{"no RootHash", treedb.CheckpointModel{ID: 7, MTCLogID: "TestLog", TreeSize: 9}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.value.Valid()
			if err == nil {
				t.Errorf("checkpoint.valid(): got nil, want error")
			}
		})
	}

	goodCheckpoint := treedb.CheckpointModel{
		ID:       7,
		MTCLogID: "TestLog",
		TreeSize: 9,
		RootHash: rootHash[:],
	}

	err := goodCheckpoint.Valid()
	if err != nil {
		t.Errorf("goodCheckpoint.valid(): got %q, want no error", err)
	}
}

// issueResult is the outcome of one async Issue call, along with the values
// we expect to find in the entry sequenced for it.
type issueResult struct {
	*mtcapb.IssueResponse
	err              error
	expectedSPKIHash [sha256.Size]byte
	expectedDNSName  string
	expectedRegID    int64
}

// makeIssueRequest returns an IssueRequest with a freshly generated key and
// a random DNS name under example.com.
func makeIssueRequest(t *testing.T) *mtcapb.IssueRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}
	pubkeyBytes, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("marshaling pubkey: %s", err)
	}

	var buf [4]byte
	_, err = rand.Read(buf[:])
	if err != nil {
		t.Fatalf("generating random DNS name: %s", err)
	}
	dnsName := fmt.Sprintf("%x.example.com", buf)

	regID, err := rand.Int(rand.Reader, big.NewInt(99999))
	if err != nil {
		t.Fatalf("rand: %s", err)
	}

	return &mtcapb.IssueRequest{
		Pubkey: pubkeyBytes,
		Identifiers: []*corepb.Identifier{
			{Type: "dns", Value: dnsName},
		},
		Profile:        "mtcExample",
		EventID:        "test-event-id",
		RegistrationID: regID.Int64() + 1, /* make sure it's nonzero*/
	}
}

// issueMany calls Issue() `n` times concurrently and waits for all of the requests
// to be included in the pool. Returns a channel that will supply results once `Issue()`
// returns.
//
// Does not call `sequence()`. The caller is responsible for that.
func issueMany(t *testing.T, m *mtca, n int) <-chan issueResult {
	t.Helper()
	ch := make(chan issueResult, n)
	for i := 0; i < n; i++ {
		req := makeIssueRequest(t)
		go func() {
			resp, err := m.Issue(t.Context(), req)
			ch <- issueResult{
				IssueResponse:    resp,
				err:              err,
				expectedSPKIHash: sha256.Sum256(req.Pubkey),
				expectedDNSName:  req.Identifiers[0].Value,
				expectedRegID:    req.RegistrationID,
			}
		}()
	}

	// Waiting for inclusion in the pool lets us check "pool full" conditions.
	for m.pool.len() < n {
		time.Sleep(time.Millisecond)
	}
	return ch
}

// TestWriteCheckpoint checks that writeCheckpoint creates the checkpoint only
// when given no ETag, replaces only the checkpoint whose ETag is prevETag, and
// otherwise returns ErrCheckpointChanged without writing. ETags come from
// readCheckpoint, as they do in promote().
func TestWriteCheckpoint(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	key := m.logID.CheckpointPath()
	delete(fs3.Objects, key)

	// signedNote returns a checkpoint signed note for a tree of the given size,
	// which readCheckpoint will accept.
	signedNote := func(treeSize int64) []byte {
		t.Helper()
		_, note, err := m.signCheckpoint(&treedb.CheckpointModel{
			MTCLogID: m.logID.String(),
			TreeSize: treeSize,
			RootHash: make([]byte, tlog.HashSize),
		})
		if err != nil {
			t.Fatalf("signing checkpoint of size %d: %s", treeSize, err)
		}
		return note
	}
	// readETag reads the served checkpoint, checks that it has the given tree
	// size, and returns its ETag.
	readETag := func(wantTreeSize int64) string {
		t.Helper()
		cp, etag, err := m.readCheckpoint(t.Context())
		if err != nil {
			t.Fatalf("reading checkpoint: %s", err)
		}
		if cp.Tree.N != wantTreeSize {
			t.Errorf("served checkpoint has tree size %d, want %d", cp.Tree.N, wantTreeSize)
		}
		return etag
	}

	err = m.writeCheckpoint(t.Context(), signedNote(1), "")
	if err != nil {
		t.Fatalf("writing the first checkpoint: %s", err)
	}
	first := readETag(1)

	err = m.writeCheckpoint(t.Context(), signedNote(2), first)
	if err != nil {
		t.Fatalf("replacing the checkpoint: %s", err)
	}
	second := readETag(2)
	if second == first {
		t.Error("ETag did not change with the checkpoint's contents")
	}

	// The ETag from before the last write no longer matches.
	err = m.writeCheckpoint(t.Context(), signedNote(3), first)
	if !errors.Is(err, ErrCheckpointChanged) {
		t.Errorf("writeCheckpoint with a stale ETag = %v, want ErrCheckpointChanged", err)
	}
	readETag(2)

	err = m.writeCheckpoint(t.Context(), signedNote(3), "")
	if !errors.Is(err, ErrCheckpointChanged) {
		t.Errorf("writeCheckpoint creating over an existing checkpoint = %v, want ErrCheckpointChanged", err)
	}
	readETag(2)

	fs3.Objects[key] = bs3test.StoredObject{Data: []byte("foreign note\n"), ETag: "\"foreign\""}
	err = m.writeCheckpoint(t.Context(), signedNote(4), second)
	if !errors.Is(err, ErrCheckpointChanged) {
		t.Errorf("writeCheckpoint over another writer's checkpoint = %v, want ErrCheckpointChanged", err)
	}
	if string(fs3.Objects[key].Data) != "foreign note\n" {
		t.Errorf("stored checkpoint = %q, want the other writer's %q", fs3.Objects[key].Data, "foreign note\n")
	}

	delete(fs3.Objects, key)
	err = m.writeCheckpoint(t.Context(), signedNote(5), second)
	if !errors.Is(err, ErrCheckpointChanged) {
		t.Errorf("writeCheckpoint replacing a deleted checkpoint = %v, want ErrCheckpointChanged", err)
	}
	_, ok := fs3.Objects[key]
	if ok {
		t.Error("writeCheckpoint with an ETag created a checkpoint where none was served")
	}
}

// TestInitLogRefusesServedCheckpoint checks that InitLog fails when a
// checkpoint is already served, leaving it in place.
func TestInitLogRefusesServedCheckpoint(t *testing.T) {
	m, _, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}

	fs3 := bs3test.New()
	m.s3c = fs3
	m.treedb = newFakeDB(m.logID.String())
	key := m.logID.CheckpointPath()
	fs3.Objects[key] = bs3test.StoredObject{Data: []byte("foreign note\n"), ETag: "\"foreign\""}

	err = m.InitLog(t.Context())
	if !errors.Is(err, ErrCheckpointChanged) || !strings.Contains(err.Error(), "already served") {
		t.Errorf("InitLog with a checkpoint already served = %q, want ErrCheckpointChanged naming it", err)
	}
	if string(fs3.Objects[key].Data) != "foreign note\n" {
		t.Errorf("stored checkpoint = %q, want the existing %q", fs3.Objects[key].Data, "foreign note\n")
	}
}

// TestPreflight checks that Preflight succeeds over a served checkpoint, and
// returns an error when no checkpoint is available in tile storage.
func TestPreflight(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}

	err = m.Preflight(t.Context())
	if err != nil {
		t.Fatalf("Preflight over our served checkpoint: %s", err)
	}
	verifyStores(t, m, fs3)

	delete(fs3.Objects, m.logID.CheckpointPath())
	err = m.Preflight(t.Context())
	if err == nil {
		t.Errorf("Preflight with no checkpoint in tile storage: got nil, want error")
	}
}

// TestPreflightRejectsLandmarksFile checks that Preflight fails when the MTCA
// is configured to allocate landmarks and the landmarks file is missing,
// invalid, or ahead of the served checkpoint, and that it ignores the file
// otherwise.
func TestPreflightRejectsLandmarksFile(t *testing.T) {
	testCases := []struct {
		name string
		// file is the landmarks file in tile storage. If empty, there is none.
		file              string
		expectErrContains string
	}{
		{"File is missing", "", "log has no landmarks file"},
		{"File is invalid", "not landmarks\n", "parsing s3://"},
		{"No landmark has expired", "1\n1 9999999999\n", "no landmark has expired"},
		{"Landmark is ahead of the served checkpoint", "1\n100 0\n0 0\n", "served checkpoint has tree size 1"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m, fs3, err := setup(t)
			if err != nil {
				t.Fatalf("setup: %s", err)
			}
			path := m.logID.LandmarksPath()
			delete(fs3.Objects, path)
			if tc.file != "" {
				fs3.Objects[path] = bs3test.StoredObject{
					Data:         []byte(tc.file),
					ETag:         "\"replaced\"",
					LastModified: m.clk.Now().Add(-time.Hour),
				}
			}

			err = m.Preflight(t.Context())
			if err == nil {
				t.Fatalf("Preflight succeeded, want error containing %q", tc.expectErrContains)
			}
			if !strings.Contains(err.Error(), tc.expectErrContains) {
				t.Errorf("Preflight = %q, want error containing %q", err, tc.expectErrContains)
			}

			m.landmarkPeriod = 0
			err = m.Preflight(t.Context())
			if err != nil {
				t.Errorf("Preflight with landmarks disabled: %s", err)
			}
		})
	}
}

// errorS3 wraps a bs3test.FakeS3, failing every PutObject with `err` while
// it is non-nil and passing through to the wrapped fake otherwise.
type errorS3 struct {
	*bs3test.FakeS3
	err error
}

func (e *errorS3) PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if e.err != nil {
		return nil, e.err
	}
	return e.FakeS3.PutObject(ctx, params, optFns...)
}

// mirrorCosign stores a test mirror's cosignature on the latest checkpoint,
// standing in for the mtpublisher, so sequencing can proceed.
func mirrorCosign(t *testing.T, m *mtca) {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, 32))
	if err != nil {
		t.Fatalf("NewPrivateKey: %s", err)
	}
	mirror, err := mtpublishertest.NewTestMirror("32473.9", m.logID.Origin(), key)
	if err != nil {
		t.Fatalf("mtpublishertest.NewTestMirror: %s", err)
	}

	fake := m.treedb.(*fakeDB)
	latest, err := fake.LatestCheckpoint(t.Context(), m.logID.String())
	if err != nil {
		t.Fatalf("LatestCheckpoint: %s", err)
	}
	cp := &checkpoint.Checkpoint{Origin: m.logID.Origin(), Tree: tlog.Tree{N: latest.TreeSize, Hash: tlog.Hash(latest.RootHash)}}
	line, err := mirror.SubmitCheckpoint(t.Context(), cp, nil)
	if err != nil {
		t.Fatalf("SubmitCheckpoint: %s", err)
	}
	err = fake.AddMirrorSignature(t.Context(), latest.ID, mirror.ID(), line, m.logID.String())
	if err != nil {
		t.Fatalf("AddMirrorSignature: %s", err)
	}
}

// verifyStores checks at a given point in time that tree size and root hash
// are the same between:
//
//   - m.frontier
//   - m.latestCheckpoint()
//   - fake tile storage
func verifyStores(t *testing.T, m *mtca, fs3 *bs3test.FakeS3) *treedb.CheckpointModel {
	t.Helper()
	latest, err := m.treedb.LatestCheckpoint(t.Context(), m.logID.String())
	if err != nil {
		t.Fatalf("getting latest: %s", err)
	}

	memTreeSize := m.frontier.TreeSize()
	if memTreeSize != latest.TreeSize {
		t.Errorf("in-memory frontier TreeSize %d != DB TreeSize %d", memTreeSize, latest.TreeSize)
	}
	memHash := m.frontier.RootHash()
	if !bytes.Equal(latest.RootHash, memHash[:]) {
		t.Errorf("in-memory frontier RootHash %s != DB RootHash %s",
			memHash, base64.StdEncoding.EncodeToString(latest.RootHash))
	}

	loaded, err := tiles.LoadFrontier(t.Context(), fs3,
		tlog.Tree{N: latest.TreeSize, Hash: tlog.Hash(latest.RootHash)}, m.logID.TilePrefix())
	if err != nil {
		t.Fatalf("loading frontier from tile storage: %s", err)
	}
	tileHash := loaded.RootHash()
	if !bytes.Equal(latest.RootHash, tileHash[:]) {
		t.Errorf("tile storage RootHash %s != DB RootHash %s",
			tileHash, base64.StdEncoding.EncodeToString(latest.RootHash))
	}

	served, ok := fs3.Objects[m.logID.TilePrefix()+"/checkpoint"]
	if !ok {
		t.Fatal("no checkpoint served in tile storage")
	}
	servedCheckpoint, _, err := checkpoint.Open(served.Data, m.verifier)
	if err != nil {
		t.Fatalf("opening the served checkpoint: %s", err)
	}
	if servedCheckpoint.Tree.N != latest.TreeSize || !bytes.Equal(servedCheckpoint.Tree.Hash[:], latest.RootHash) {
		t.Errorf("served checkpoint is tree size %d hash %s, DB latest is size %d hash %s",
			servedCheckpoint.Tree.N, servedCheckpoint.Tree.Hash, latest.TreeSize, base64.StdEncoding.EncodeToString(latest.RootHash))
	}
	return latest
}

// validateStoredEntries reads and parses the rightmost entries tile from
// storage, then verifies that the entry at each index in `got` contains the
// SPKI hash and DNS name of the request that was assigned that index.
func validateStoredEntries(t *testing.T, fs3 *bs3test.FakeS3, prefix string, treeSize int64, got map[int64]issueResult) {
	if treeSize >= 256 {
		t.Fatalf("only valid for single-tile trees")
	}
	t.Helper()
	entries := readStoredEntries(t, fs3, prefix, treeSize)

	for idx, res := range got {
		tbs := entries[idx].TBS()
		if !bytes.Contains(tbs, res.expectedSPKIHash[:]) {
			t.Errorf("entry at index %d does not contain the SPKI hash of the request that was assigned that index", idx)
		}
		if !bytes.Contains(tbs, []byte(res.expectedDNSName)) {
			t.Errorf("entry at index %d does not contain the DNS name %q of the request that was assigned that index", idx, res.expectedDNSName)
		}
	}
}

// readStoredEntries reads and parses the rightmost entries tile from storage.
// It returns each entry in the tree, in order.
func readStoredEntries(t *testing.T, fs3 *bs3test.FakeS3, prefix string, treeSize int64) []*entry.MTCLogEntry {
	if treeSize >= 256 {
		t.Fatalf("only valid for single-tile trees")
	}
	t.Helper()
	obj, ok := fs3.Objects[fmt.Sprintf("%s/tile/entries/000.p/%d", prefix, treeSize)]
	if !ok {
		t.Fatalf("no entries tile in storage for tree size %d", treeSize)
	}
	data := obj.Data
	if obj.ContentEncoding != nil && *obj.ContentEncoding == "gzip" {
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("decompressing entries tile: %s", err)
		}
		data, err = io.ReadAll(r)
		if err != nil {
			t.Fatalf("decompressing entries tile: %s", err)
		}
	}
	br := entry.NewBundleReader(data)
	var entries []*entry.MTCLogEntry
	for {
		mtcle, _, err := br.ReadEntry()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("parsing entries tile: %s", err)
		}
		entries = append(entries, mtcle)
	}
	if int64(len(entries)) != treeSize {
		t.Fatalf("entries tile at tree size %d: got %d entries", treeSize, len(entries))
	}
	return entries
}

// validateSerialMetadata checks each issueResult against the fake serialMetadata table.
func validateSerialMetadata(t *testing.T, m *mtca, fs3 *bs3test.FakeS3, treeSize int64, got map[int64]issueResult) {
	if treeSize >= 256 {
		t.Fatalf("only valid for single-tile trees")
	}
	t.Helper()
	fake := m.treedb.(*fakeDB)
	if len(fake.serials) != len(got) {
		t.Errorf("serialMetadata: got %d rows, want %d", len(fake.serials), len(got))
	}

	entries := readStoredEntries(t, fs3, m.logID.TilePrefix(), treeSize)
	_, wantExpires := m.profiles["mtcExample"].GenerateValidity(m.clk.Now())

	for idx, res := range got {
		row, ok := fake.serials[res.MtcSerialNumber]
		if !ok {
			t.Errorf("serialMetadata: no row for serial %016x (index %d)", res.MtcSerialNumber, idx)
			continue
		}
		if row.MTCLogID != m.logID.String() {
			t.Errorf("serialMetadata index %d: got MTCLogID %q, want %q", idx, row.MTCLogID, m.logID.String())
		}
		if row.MTCSerialNumber != res.MtcSerialNumber {
			t.Errorf("serialMetadata index %d: got MTCSerialNumber %016x, want %016x", idx, row.MTCSerialNumber, res.MtcSerialNumber)
		}
		if row.RegistrationID != res.expectedRegID {
			t.Errorf("serialMetadata index %d: got RegistrationID %d, want %d", idx, row.RegistrationID, res.expectedRegID)
		}
		if !row.Created.Equal(m.clk.Now()) {
			t.Errorf("serialMetadata index %d: got Created %s, want %s", idx, row.Created, m.clk.Now())
		}
		if !row.Expires.Equal(wantExpires) {
			t.Errorf("serialMetadata index %d: got Expires %s, want %s", idx, row.Expires, wantExpires)
		}
		if !bytes.Equal(row.SPKIHash, res.expectedSPKIHash[:]) {
			t.Errorf("serialMetadata index %d: got SPKIHash %x, want %x", idx, row.SPKIHash, res.expectedSPKIHash)
		}
		mtcleBytes, err := entries[idx].Marshal()
		if err != nil {
			t.Fatalf("marshaling entry at index %d: %s", idx, err)
		}
		wantEntryHash := tlog.RecordHash(mtcleBytes)
		if !bytes.Equal(row.EntryHash, wantEntryHash[:]) {
			t.Errorf("serialMetadata index %d: got EntryHash %s, want %s",
				idx, base64.StdEncoding.EncodeToString(row.EntryHash), wantEntryHash)
		}
	}
}

// collectResults reads n results. The entryIndexes must exactly cover [1, 1+n),
// as they do for the first batch sequenced into a new log.
//
// Returns a map from entry index to the result of the request that received that index.
func collectResults(t *testing.T, results <-chan issueResult, n int) map[int64]issueResult {
	t.Helper()
	return collectResultsFrom(t, results, n, 1)
}

// collectResultsFrom reads n results. The entryIndexes must exactly cover
// [firstIndex, firstIndex+n).
//
// Returns a map from entry index to the result of the request that received that index.
func collectResultsFrom(t *testing.T, results <-chan issueResult, n int, firstIndex int64) map[int64]issueResult {
	t.Helper()
	got := map[int64]issueResult{}
	for i := 0; i < n; i++ {
		res := <-results
		if res.err != nil {
			t.Errorf("Issue: %s", res.err)
			continue
		}
		serialLogNumber, entryIndex, err := core.DecodeMTCSerial(res.MtcSerialNumber)
		if err != nil {
			t.Errorf("DecodeMTCSerial: %s", err)
			continue
		}
		if serialLogNumber != logNumber {
			t.Errorf("MTC serial number of %016x does not have expected logNumber %04x",
				res.MtcSerialNumber, logNumber)
		}
		_, ok := got[entryIndex]
		if ok {
			t.Errorf("entryIndex %d returned twice", entryIndex)
		}
		got[entryIndex] = res
	}
	for i := firstIndex; i < firstIndex+int64(n); i++ {
		_, ok := got[i]
		if !ok {
			t.Errorf("no Issue call got entryIndex %d", i)
		}
	}
	return got
}

func TestSequence(t *testing.T) {
	mtca, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setting up mtca: %s", err)
	}

	// An empty pool is a no-op regardless of checkpoint state.
	err = mtca.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing with empty pool: %s", err)
	}
	// Fill the pool with five concurrent requests.
	mtca.pool.maxSize = 5
	results := issueMany(t, mtca, 5)

	// With the pool full, a sixth request should fail.
	req := makeIssueRequest(t)
	_, err = mtca.Issue(t.Context(), req)
	if err == nil {
		t.Fatal("Issue with a full pool: got nil error, want error")
	}
	if !strings.Contains(err.Error(), "pool is full") {
		t.Errorf("Issue with a full pool: expected 'pool is full', got %q", err)
	}
	// The checkpoint has no mirror signature yet, so sequencing must fail.
	err = mtca.sequence(t.Context())
	if err == nil {
		t.Fatalf("sequencing with an unready checkpoint: got nil error, want error")
	}
	if !errors.Is(err, ErrCheckpointNotReady) {
		t.Errorf("sequencing with an unready checkpoint: want ErrCheckpointNotReady, got %q", err)
	}
	if mtca.pool.len() != 5 {
		t.Errorf("pool after refused sequencing: got len %d, want 5", mtca.pool.len())
	}

	mirrorCosign(t, mtca)

	// Now sequencing should succeed, assigning indexes 1 through 5 (the
	// genesis null entry occupies index 0).
	err = mtca.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing with waiting entries: %s", err)
	}
	got := collectResults(t, results, 5)

	for entryIndex, issuanceResult := range got {
		fake := mtca.treedb.(*fakeDB)
		subtree, err := fake.getSubtree(mtca.logID.String(), issuanceResult.MtcSubtreeID)
		if err != nil {
			t.Fatalf("getting subtree: %s", err)
		}

		if subtree.MTCLogID != mtca.logID.String() {
			t.Errorf("subtree.MTCLogID: got %q, want %q", subtree.MTCLogID, mtca.logID.String())
		}

		if len(subtree.MTCASignature) == 0 {
			t.Error("subtree.MTCASignature: got empty slice, want non-empty slice")
		}
		if !mtca.verifier.VerifySubtreeSignature(mtca.logID.Origin(), subtree.SubtreeStart, subtree.SubtreeEnd, tlog.Hash(subtree.SubtreeHash), subtree.MTCASignature) {
			t.Error("subtree.MTCASignature: does not verify")
		}

		if subtree.MirrorID != nil {
			t.Error("subtree.MirrorID: got non-nil string pointer, want nil")
		}

		if len(subtree.MirrorSignature) != 0 {
			t.Error("subtree.MirrorSignature: got non-empty slice, want empty slice")
		}

		if !(subtree.SubtreeStart <= entryIndex && entryIndex < subtree.SubtreeEnd) {
			t.Errorf("subtree.MTCSerialNumber: got entryIndex %d, want entryIndex in interval [%d,%d)",
				entryIndex, subtree.SubtreeStart, subtree.SubtreeEnd)
		}

		if len(subtree.SubtreeHash) != 32 {
			t.Errorf("subtree.SubtreeHash: got length %d, want length 32", len(subtree.SubtreeHash))
		}
	}

	// The in-memory frontier, DB checkpoint, and stored tiles must agree,
	// and the resulting checkpoint signature must be valid.
	latest := verifyStores(t, mtca, fs3)
	verifyCheckpoint(t, mtca, latest)

	// Each client's returned index must point at its own entry in the
	// published entries tile.
	validateStoredEntries(t, fs3, mtca.logID.TilePrefix(), latest.TreeSize, got)

	// Each sequenced entry must have a serialMetadata row, with no extras.
	validateSerialMetadata(t, mtca, fs3, latest.TreeSize, got)
}

// TestSequenceStorageFailure checks that a failed sequencing pass leaves the
// in-memory frontier consistent with the database, and that sequencing
// recovers cleanly once storage is healthy again.
func TestSequenceStorageFailure(t *testing.T) {
	mtca, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setting up mtca: %s", err)
	}
	mirrorCosign(t, mtca)

	mtca.pool.maxSize = 2
	results := issueMany(t, mtca, 2)

	// Fail writing the tiles.
	es3 := &errorS3{FakeS3: fs3, err: errors.New("the tiles will not tesselate")}
	mtca.s3c = es3
	err = mtca.sequence(t.Context())
	if err == nil {
		t.Fatal("sequencing with failing storage: got nil error, want error")
	}
	if !strings.Contains(err.Error(), "staging candidate tiles") {
		t.Fatalf("sequencing with failing storage: got %q, want a 'staging candidate tiles' error", err)
	}

	// The waiting RPCs should get their responses.
	for i := 0; i < 2; i++ {
		res := <-results
		if res.err == nil {
			t.Errorf("Issue with failing storage: got entryIndex %d, want error", res.MtcSerialNumber)
		}
	}

	// The in-memory frontier must be unchanged, still matching the DB.
	verifyStores(t, mtca, fs3)

	// Nothing was issued, so there must be no serial metadata.
	fake := mtca.treedb.(*fakeDB)
	if len(fake.serials) != 0 {
		t.Errorf("serialMetadata after failed sequencing: got %d rows, want 0", len(fake.serials))
	}

	// Storage is working again!
	es3.err = nil
	results = issueMany(t, mtca, 2)
	err = mtca.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing after storage recovered: %s", err)
	}
	// After storage recovered, we should pick up where we left off
	// and sequence 2 entries starting at entryIndex 1.
	got := collectResults(t, results, 2)

	latest := verifyStores(t, mtca, fs3)
	verifyCheckpoint(t, mtca, latest)

	validateStoredEntries(t, fs3, mtca.logID.TilePrefix(), latest.TreeSize, got)
	validateSerialMetadata(t, mtca, fs3, latest.TreeSize, got)
}

// TestSequenceAddSerialsFailure checks that when the serial metadata can't be
// written, nothing is issued: the checkpoint is not signed, the latest
// checkpoint does not advance, and no metadata is left behind. Sequencing must
// then recover, reusing the same indexes.
func TestSequenceAddSerialsFailure(t *testing.T) {
	mtca, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setting up mtca: %s", err)
	}
	mirrorCosign(t, mtca)
	fake := mtca.treedb.(*fakeDB)

	mtca.pool.maxSize = 2
	results := issueMany(t, mtca, 2)

	fake.addSerialsErr = errors.New("db failure")
	err = mtca.sequence(t.Context())
	if err == nil || !strings.Contains(err.Error(), fake.addSerialsErr.Error()) {
		t.Fatalf("sequencing with failing AddSerials: got %v, want error containing %q", err, fake.addSerialsErr)
	}

	// Check that we got errors from `Issue()`.
	for i := 0; i < 2; i++ {
		res := <-results
		if res.err == nil {
			t.Errorf("Issue with failing AddSerials: got serial %016x, want error", res.MtcSerialNumber)
		}
	}

	// Check that no checkpoint was signed (other than the initial checkpoint).
	for _, c := range fake.checkpoints {
		if c.ID != fake.latestCheckpoint && len(c.MTCASignature) != 0 {
			t.Errorf("checkpoint %d (tree size %d) was signed despite failing AddSerials", c.ID, c.TreeSize)
		}
	}

	// Tiles storage and DB must be consistent and at size 1.
	latest := verifyStores(t, mtca, fs3)
	if latest.TreeSize != 1 {
		t.Errorf("latest checkpoint after failing AddSerials: got TreeSize %d, want 1", latest.TreeSize)
	}
	// There should be no serial metadata since the only entry is the zeroth index null_entry.
	if len(fake.serials) != 0 {
		t.Errorf("serialMetadata after failing AddSerials: got %d rows, want 0", len(fake.serials))
	}

	// Stop returning errors and sequencing should recover.
	fake.addSerialsErr = nil
	results = issueMany(t, mtca, 2)
	err = mtca.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing after AddSerials recovered: %s", err)
	}
	got := collectResults(t, results, 2)

	latest = verifyStores(t, mtca, fs3)
	verifyCheckpoint(t, mtca, latest)
	validateStoredEntries(t, fs3, mtca.logID.TilePrefix(), latest.TreeSize, got)
	validateSerialMetadata(t, mtca, fs3, latest.TreeSize, got)
}

func TestInitLog(t *testing.T) {
	mtca, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setting up mtca: %s", err)
	}

	// InitLog is called once by setup. A second time should fail.
	err = mtca.InitLog(t.Context())
	if err == nil {
		t.Errorf("second InitLog: got nil error, want error")
	}

	latest := verifyStores(t, mtca, fs3)
	if latest.TreeSize != 1 {
		t.Errorf("just-initialized log: got TreeSize %d, want 1", latest.TreeSize)
	}
	expected, _ := hex.DecodeString("8855508aade16ec573d21e6a485dfd0a7624085c1a14b5ecdd6485de0c6839a4")
	if !bytes.Equal(latest.RootHash, expected) {
		t.Errorf("just-initialized log: got RootHash %x, want %x", latest.RootHash, expected)
	}

	verifyCheckpoint(t, mtca, latest)
}

func verifyCheckpoint(t *testing.T, mtca *mtca, dbCheckpoint *treedb.CheckpointModel) {
	t.Helper()
	if len(dbCheckpoint.MTCASignature) == 0 {
		t.Fatalf("no MTCASignature")
	}
	pubkey, ok := mtca.issuer.Signer.Public().(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("issuer pubkey: got %T, want %T", mtca.issuer.Signer.Public(), &mldsa.PublicKey{})
	}

	v, err := cosignature.NewVerifier(mtca.logID.CAID(), pubkey)
	if err != nil {
		t.Fatalf("NewVerifier: %s", err)
	}

	signedNote := fmt.Appendf(nil, "%s\n%d\n%s\n\n%s",
		mtca.logID.Origin(),
		dbCheckpoint.TreeSize,
		base64.StdEncoding.EncodeToString(dbCheckpoint.RootHash),
		dbCheckpoint.MTCASignature)

	_, n, err := checkpoint.Open(signedNote, v)
	if err != nil {
		t.Fatalf("checkpoint.Open(): %s", err)
	}

	checkpointCosignature, err := v.CheckpointCosignature(n)
	if err != nil {
		t.Fatalf("CheckpointCosignature(): %s", err)
	}
	if checkpointCosignature.Timestamp != testTimeUnix {
		t.Errorf("invalid timestamp: %d", checkpointCosignature.Timestamp)
	}
}

func TestSequenceWithMetrics(t *testing.T) {
	mtca, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setting up mtca: %s", err)
	}

	// Fill the pool with nine concurrent requests.
	mtca.pool.maxSize = 9
	results := issueMany(t, mtca, 9)

	// With the pool full, a tenth request should fail and increase the pool full metric
	req := makeIssueRequest(t)
	_, err = mtca.Issue(t.Context(), req)
	if err == nil {
		t.Fatal("Issue with a full pool: got nil error, want error")
	}

	// imitate start time of a Loop() tick with a relaxed sequencing period
	// since we're not actually running the loop
	since := mtca.clk.Now()
	mtca.sequencingPeriod = 30 * time.Second

	// sequence the unready checkpoint
	err = mtca.sequenceWithMetrics(t.Context(), since)
	if err == nil {
		t.Fatalf("sequencing with an unready checkpoint: got nil error, want error")
	}
	// An unready checkpoint is not a timeout.
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceDuration, prometheus.Labels{"result": "timeout"}, 0)

	// now advance the fake clock past 10 sequencingPeriod
	mtca.clk.(clock.FakeClock).Add(10*mtca.sequencingPeriod + time.Second)

	// The checkpoint has no mirror signature yet, so sequencing must fail.
	err = mtca.sequenceWithMetrics(t.Context(), since)
	if err == nil {
		t.Fatalf("sequencing with an unready checkpoint: got nil error, want error")
	}

	// without a cosignature, nothing should be ready, so most of the following
	// assertions will be zero.
	//
	// Every metric has an "issuer" label via MustCurryWith(). These tests
	// target using this label in a handful of assertions to validate it, then
	// saves space by its omission. In tests this should never mean over-select
	// or over-count, for example, because each MTCA instance IS an issuer, so
	// targeting loosely against metrics of a single instance could never access
	// metrics from additional issuer(s). It could mean under-counting if the
	// issuer value no longer matches any metrics.
	//
	// we tried to add to a full pool above
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.issueAttempts, prometheus.Labels{"issuer": mtca.logID.CAID().String(), "result": "failed: pool full"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.issueAttempts, prometheus.Labels{"issuer": mtca.logID.CAID().String(), "result": "success"}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.lastSeqSuccessTimestamp, prometheus.Labels{"issuer": mtca.logID.CAID().String()}, 0)
	test.AssertHistogramBucketCount(t, mtca.metrics.sequenceBatchSize, prometheus.Labels{"issuer": mtca.logID.CAID().String()}, 9, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceDuration, prometheus.Labels{"result": "success"}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceDuration, prometheus.Labels{"result": "failed"}, 0)
	// and we should have incurred a timeout
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceDuration, prometheus.Labels{"result": "timeout"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceTxDuration, prometheus.Labels{}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.signatureErrors, prometheus.Labels{}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.signatureDuration, prometheus.Labels{}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.tileStoreDurations, prometheus.Labels{"operation": "stage_candidate", "result": "success"}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.tileStoreDurations, prometheus.Labels{"operation": "publish_frontier", "result": "success"}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.tileStoreDurations, prometheus.Labels{"operation": "write_checkpoint", "result": "success"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.treeSize, prometheus.Labels{}, 0)

	// reset the clock before cosign to pass verifyCheckpoint
	mtca.clk.(clock.FakeClock).Set(time.Unix(testTimeUnix, 0))

	mirrorCosign(t, mtca)

	// Now sequencing should succeed, assigning indexes 1 through 9 (the genesis
	// null entry occupies index 0).
	err = mtca.sequenceWithMetrics(t.Context(), since)
	if err != nil {
		t.Fatalf("sequencing with waiting entries: %s", err)
	}
	got := collectResults(t, results, 9)

	// and everything should be sequenced, increasing the tree size, with no increase in errors
	// so assert success metric increases, while errors not increase
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.issueAttempts, prometheus.Labels{"issuer": mtca.logID.CAID().String(), "result": "failed: pool full"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.issueAttempts, prometheus.Labels{"issuer": mtca.logID.CAID().String(), "result": "success"}, 9)
	// successful sequencing should advance the timestamp
	test.AssertMetricWithLabelsGreaterThan(t, mtca.metrics.lastSeqSuccessTimestamp, prometheus.Labels{"issuer": mtca.logID.CAID().String()}, 0)
	// sequencing 9 entries should give us a batch size observation in the less-than-or-equal-to 10 bucket
	test.AssertHistogramBucketCount(t, mtca.metrics.sequenceBatchSize, prometheus.Labels{"issuer": mtca.logID.CAID().String()}, 9, 1)
	// total observations should have increased for success labels, or stayed zero for error labels for these histograms
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceDuration, prometheus.Labels{"result": "success"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceDuration, prometheus.Labels{"result": "failed"}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceDuration, prometheus.Labels{"result": "timeout"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.sequenceTxDuration, prometheus.Labels{}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.signatureErrors, prometheus.Labels{}, 0)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.signatureDuration, prometheus.Labels{}, 3)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.tileStoreDurations, prometheus.Labels{"operation": "stage_candidate", "result": "success"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.tileStoreDurations, prometheus.Labels{"operation": "publish_frontier", "result": "success"}, 1)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.tileStoreDurations, prometheus.Labels{"operation": "write_checkpoint", "result": "success"}, 2)
	test.AssertMetricWithLabelsEquals(t, mtca.metrics.treeSize, prometheus.Labels{}, 10)

	// The in-memory frontier, DB checkpoint, and stored tiles must agree, and
	// the resulting checkpoint signature must be valid.
	latest := verifyStores(t, mtca, fs3)
	verifyCheckpoint(t, mtca, latest)

	// Each client's returned index must point at its own entry in the published
	// entries tile.
	validateStoredEntries(t, fs3, mtca.logID.TilePrefix(), latest.TreeSize, got)
}

// errInjected is returned by faults that tests inject into the fake stores.
var errInjected = errors.New("injected fault")

// faultS3 wraps a bs3test.FakeS3. While failPut is non-nil, a PutObject to a
// key for which failPut returns true fails with errInjected. If land is set,
// the object is stored before the error is returned, like a write whose
// response was lost.
type faultS3 struct {
	*bs3test.FakeS3
	failPut func(key string) bool
	land    bool
}

func (f *faultS3) PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if f.failPut == nil || !f.failPut(*params.Key) {
		return f.FakeS3.PutObject(ctx, params, optFns...)
	}
	if f.land {
		_, err := f.FakeS3.PutObject(ctx, params, optFns...)
		if err != nil {
			return nil, err
		}
	}
	return nil, errInjected
}

// expectIssueErrors reads n results and checks that each is an error.
func expectIssueErrors(t *testing.T, results <-chan issueResult, n int) {
	t.Helper()
	for range n {
		res := <-results
		if res.err == nil {
			t.Errorf("Issue: got serial %016x, want error", res.MtcSerialNumber)
		}
	}
}

// checkSubtreesCoverResults checks that each result names a stored subtree
// that contains the result's entry index.
func checkSubtreesCoverResults(t *testing.T, m *mtca, got map[int64]issueResult) {
	t.Helper()
	fake := m.treedb.(*fakeDB)
	for entryIndex, res := range got {
		st, err := fake.getSubtree(m.logID.String(), res.MtcSubtreeID)
		if err != nil {
			t.Errorf("getting subtree for entry index %d: %s", entryIndex, err)
			continue
		}
		if !(st.SubtreeStart <= entryIndex && entryIndex < st.SubtreeEnd) {
			t.Errorf("entry index %d was given subtree [%d, %d), which doesn't contain it",
				entryIndex, st.SubtreeStart, st.SubtreeEnd)
		}
		if !m.verifier.VerifySubtreeSignature(m.logID.Origin(), st.SubtreeStart, st.SubtreeEnd, tlog.Hash(st.SubtreeHash), st.MTCASignature) {
			t.Errorf("signature on subtree [%d, %d) does not verify", st.SubtreeStart, st.SubtreeEnd)
		}
	}
}

// TestPromoteRecovery injects a fault at each step after the database commit,
// and checks that the committed batch is promoted afterwards: either by the
// next tick of the same process, or by a new process over the same stores.
// Then it checks that the next batch sequences normally.
func TestPromoteRecovery(t *testing.T) {
	isLiveTile := func(m *mtca) func(string) bool {
		return func(key string) bool {
			return strings.HasPrefix(key, m.logID.TilePrefix()+"/tile/")
		}
	}
	isCheckpoint := func(m *mtca) func(string) bool {
		return func(key string) bool {
			return key == m.logID.CheckpointPath()
		}
	}

	faults := []struct {
		name   string
		inject func(m *mtca, db *fakeDB, fs *faultS3)
	}{
		{"commit lands but returns an error", func(m *mtca, db *fakeDB, fs *faultS3) {
			db.commitErr = errInjected
		}},
		{"publishing tiles fails", func(m *mtca, db *fakeDB, fs *faultS3) {
			fs.failPut = isLiveTile(m)
		}},
		{"publishing tiles fails partway", func(m *mtca, db *fakeDB, fs *faultS3) {
			liveTile := isLiveTile(m)
			written := 0
			fs.failPut = func(key string) bool {
				if !liveTile(key) {
					return false
				}
				written++
				return written > 1
			}
		}},
		{"storing the signature fails", func(m *mtca, db *fakeDB, fs *faultS3) {
			db.addMTCASignatureErr = errInjected
		}},
		{"storing the signature lands but returns an error", func(m *mtca, db *fakeDB, fs *faultS3) {
			db.addMTCASignatureErr = errInjected
			db.addMTCASignatureLands = true
		}},
		{"writing the checkpoint fails", func(m *mtca, db *fakeDB, fs *faultS3) {
			fs.failPut = isCheckpoint(m)
		}},
		{"writing the checkpoint lands but returns an error", func(m *mtca, db *fakeDB, fs *faultS3) {
			fs.failPut = isCheckpoint(m)
			fs.land = true
		}},
		{"inserting a subtree fails", func(m *mtca, db *fakeDB, fs *faultS3) {
			db.insertSubtreeErr = errInjected
		}},
	}

	for _, fault := range faults {
		for _, recovery := range []string{"next tick", "restart"} {
			t.Run(fault.name+", "+recovery, func(t *testing.T) {
				m, fs3, err := setup(t)
				if err != nil {
					t.Fatalf("setup: %s", err)
				}
				db := m.treedb.(*fakeDB)
				fs := &faultS3{FakeS3: fs3}
				m.s3c = fs
				mirrorCosign(t, m)

				// Sequence a batch of two with the fault in place. The batch
				// is committed, but the tick fails.
				m.pool.maxSize = 2
				results := issueMany(t, m, 2)
				fault.inject(m, db, fs)
				err = m.sequence(t.Context())
				if !errors.Is(err, errInjected) && (err == nil || !strings.Contains(err.Error(), errInjected.Error())) {
					t.Fatalf("sequence with fault: got %v, want the injected fault", err)
				}
				expectIssueErrors(t, results, 2)

				committed, err := db.LatestCheckpoint(t.Context(), m.logID.String())
				if err != nil {
					t.Fatalf("LatestCheckpoint: %s", err)
				}
				if committed.TreeSize != 3 {
					t.Fatalf("latest checkpoint after faulted tick: got tree size %d, want 3", committed.TreeSize)
				}
				if len(db.serials) != 2 {
					t.Errorf("serialMetadata after faulted tick: got %d rows, want 2", len(db.serials))
				}
				subtreesBefore := len(db.subtrees)

				// Clear the fault and recover.
				db.commitErr = nil
				db.addMTCASignatureErr = nil
				db.addMTCASignatureLands = false
				db.insertSubtreeErr = nil
				fs.failPut = nil
				fs.land = false

				switch recovery {
				case "next tick":
					err = m.sequence(t.Context())
					if err != nil {
						t.Fatalf("sequence on the next tick: %s", err)
					}
				case "restart":
					m, err = newTestMTCA(t, m.issuer, db, fs)
					if err != nil {
						t.Fatalf("building a second mtca: %s", err)
					}
					err = m.Preflight(t.Context())
					if err != nil {
						t.Fatalf("Preflight in a second mtca: %s", err)
					}
				}

				// The committed batch is now live: the frontier, the DB, the
				// tiles and the served checkpoint agree at tree size 3.
				latest := verifyStores(t, m, fs3)
				if latest.ID != committed.ID || latest.TreeSize != 3 {
					t.Errorf("latest checkpoint after recovery: got ID %d tree size %d, want ID %d tree size 3",
						latest.ID, latest.TreeSize, committed.ID)
				}
				verifyCheckpoint(t, m, latest)

				// A signature stored before the fault is kept, not replaced.
				if len(committed.MTCASignature) > 0 && !bytes.Equal(committed.MTCASignature, latest.MTCASignature) {
					t.Error("recovery replaced an MTCA signature that was already stored")
				}
				// The served checkpoint carries the signature the DB has.
				served := fs3.Objects[m.logID.CheckpointPath()]
				if !bytes.Contains(served.Data, latest.MTCASignature) {
					t.Error("served checkpoint does not carry the MTCA signature stored in the DB")
				}
				// Recovery does not create subtrees: nobody is waiting for them.
				if len(db.subtrees) != subtreesBefore {
					t.Errorf("subtrees after recovery: got %d, want %d", len(db.subtrees), subtreesBefore)
				}
				if len(db.serials) != 2 {
					t.Errorf("serialMetadata after recovery: got %d rows, want 2", len(db.serials))
				}

				// A second recovery pass has nothing to do.
				err = m.sequence(t.Context())
				if err != nil {
					t.Fatalf("sequence with nothing to recover: %s", err)
				}

				// The next batch gets the next index.
				mirrorCosign(t, m)
				m.pool.maxSize = 1
				results = issueMany(t, m, 1)
				err = m.sequence(t.Context())
				if err != nil {
					t.Fatalf("sequencing the next batch: %s", err)
				}
				got := collectResultsFrom(t, results, 1, 3)
				checkSubtreesCoverResults(t, m, got)
				latest = verifyStores(t, m, fs3)
				if latest.TreeSize != 4 {
					t.Errorf("latest checkpoint after the next batch: got tree size %d, want 4", latest.TreeSize)
				}
				verifyCheckpoint(t, m, latest)
			})
		}
	}
}

// TestPreflightNewProcess checks that an mtca with no in-memory state loads the
// frontier from an existing log, reports its size, and can sequence onto it.
func TestPreflightNewProcess(t *testing.T) {
	first, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	mirrorCosign(t, first)
	first.pool.maxSize = 3
	results := issueMany(t, first, 3)
	err = first.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing in the first mtca: %s", err)
	}
	collectResults(t, results, 3)

	m, err := newTestMTCA(t, first.issuer, first.treedb, fs3)
	if err != nil {
		t.Fatalf("building a second mtca: %s", err)
	}
	if m.frontier != nil {
		t.Fatal("test assumptions failed: new mtca already has a frontier")
	}
	err = m.Preflight(t.Context())
	if err != nil {
		t.Fatalf("Preflight in a second mtca: %s", err)
	}
	latest := verifyStores(t, m, fs3)
	if latest.TreeSize != 4 {
		t.Errorf("latest checkpoint after Preflight: got tree size %d, want 4", latest.TreeSize)
	}
	test.AssertMetricWithLabelsEquals(t, m.metrics.treeSize, prometheus.Labels{}, 4)

	mirrorCosign(t, m)
	m.pool.maxSize = 2
	results = issueMany(t, m, 2)
	err = m.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing in the second mtca: %s", err)
	}
	got := collectResultsFrom(t, results, 2, 4)
	checkSubtreesCoverResults(t, m, got)
	latest = verifyStores(t, m, fs3)
	if latest.TreeSize != 6 {
		t.Errorf("latest checkpoint after sequencing: got tree size %d, want 6", latest.TreeSize)
	}
	test.AssertMetricWithLabelsEquals(t, m.metrics.treeSize, prometheus.Labels{}, 6)
}

// TestSequenceSingleEntry checks a batch of one, which is covered by a single
// subtree.
func TestSequenceSingleEntry(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	db := m.treedb.(*fakeDB)
	mirrorCosign(t, m)

	m.pool.maxSize = 1
	results := issueMany(t, m, 1)
	err = m.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing one entry: %s", err)
	}
	got := collectResults(t, results, 1)
	checkSubtreesCoverResults(t, m, got)
	if len(db.subtrees) != 1 {
		t.Errorf("subtrees after a batch of one: got %d, want 1", len(db.subtrees))
	}

	latest := verifyStores(t, m, fs3)
	verifyCheckpoint(t, m, latest)
	validateStoredEntries(t, fs3, m.logID.TilePrefix(), latest.TreeSize, got)
	validateSerialMetadata(t, m, fs3, latest.TreeSize, got)
}

// TestSequenceAcrossTileBoundary checks batches that start partway through an
// entry tile, cross into the next one, and end exactly on a tile boundary.
func TestSequenceAcrossTileBoundary(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	db := m.treedb.(*fakeDB)

	// The genesis entry is index 0, so the first batch brings the tree to 251,
	// the second to 261 (crossing 256), and the third to exactly 512.
	var firstIndex int64 = 1
	for _, batchSize := range []int{250, 10, 251} {
		mirrorCosign(t, m)
		m.pool.maxSize = batchSize
		results := issueMany(t, m, batchSize)
		err = m.sequence(t.Context())
		if err != nil {
			t.Fatalf("sequencing %d entries from index %d: %s", batchSize, firstIndex, err)
		}
		got := collectResultsFrom(t, results, batchSize, firstIndex)
		checkSubtreesCoverResults(t, m, got)
		firstIndex += int64(batchSize)

		latest := verifyStores(t, m, fs3)
		if latest.TreeSize != firstIndex {
			t.Errorf("latest checkpoint: got tree size %d, want %d", latest.TreeSize, firstIndex)
		}
		verifyCheckpoint(t, m, latest)
	}
	if len(db.serials) != 511 {
		t.Errorf("serialMetadata: got %d rows, want 511", len(db.serials))
	}

	// A new process can load the tree at a tile boundary.
	m2, err := newTestMTCA(t, m.issuer, db, fs3)
	if err != nil {
		t.Fatalf("building a second mtca: %s", err)
	}
	err = m2.Preflight(t.Context())
	if err != nil {
		t.Fatalf("Preflight at tree size 512: %s", err)
	}
	verifyStores(t, m2, fs3)
}

// TestPromoteRefusals checks states that promote must refuse to act on. Each
// is an error on every tick: nothing is signed or served, and no batch is
// taken from the pool.
func TestPromoteRefusals(t *testing.T) {
	// sequenceOne sequences a batch of one entry, which must succeed.
	sequenceOne := func(t *testing.T, m *mtca) {
		t.Helper()
		mirrorCosign(t, m)
		m.pool.maxSize = 1
		results := issueMany(t, m, 1)
		err := m.sequence(t.Context())
		if err != nil {
			t.Fatalf("sequencing one entry: %s", err)
		}
		res := <-results
		if res.err != nil {
			t.Fatalf("Issue: %s", res.err)
		}
	}

	testCases := []struct {
		name string
		// arrange puts m into the state under test.
		arrange func(t *testing.T, m *mtca, db *fakeDB, fs3 *bs3test.FakeS3)
		// wantErr is a substring of the expected error.
		wantErr string
	}{
		{
			name: "staged tiles are missing",
			arrange: func(t *testing.T, m *mtca, db *fakeDB, fs3 *bs3test.FakeS3) {
				// Commit a batch without promoting it, then lose its staged tiles.
				mirrorCosign(t, m)
				m.pool.maxSize = 1
				results := issueMany(t, m, 1)
				db.commitErr = errInjected
				err := m.sequence(t.Context())
				if err == nil {
					t.Fatal("sequence with a failing commit: got nil, want error")
				}
				db.commitErr = nil
				expectIssueErrors(t, results, 1)
				for key := range fs3.Objects {
					if strings.HasPrefix(key, "pending/") {
						delete(fs3.Objects, key)
					}
				}
			},
			wantErr: "404",
		},
		{
			name: "served checkpoint is ahead of the database",
			arrange: func(t *testing.T, m *mtca, db *fakeDB, fs3 *bs3test.FakeS3) {
				first := db.latestCheckpoint
				sequenceOne(t, m)
				db.latestCheckpoint = first
			},
			wantErr: "ahead of tree size from DB checkpoint",
		},
		{
			name: "frontier is ahead of the served checkpoint",
			arrange: func(t *testing.T, m *mtca, db *fakeDB, fs3 *bs3test.FakeS3) {
				ahead := m.frontier.Clone()
				_, err := ahead.AppendEntry(&entry.MTCLogEntry{}, &pubkey.MTCPublicKey{})
				if err != nil {
					t.Fatalf("AppendEntry: %s", err)
				}
				m.frontier = ahead
			},
			wantErr: "m.frontier was ahead of checkpoint signed note",
		},
		{
			name: "frontier has the served size but a different root",
			arrange: func(t *testing.T, m *mtca, db *fakeDB, fs3 *bs3test.FakeS3) {
				sequenceOne(t, m)
				// A second log of the same size with a different entry.
				other, _, err := setup(t)
				if err != nil {
					t.Fatalf("setup: %s", err)
				}
				sequenceOne(t, other)
				if other.frontier.TreeSize() != m.frontier.TreeSize() || other.frontier.RootHash() == m.frontier.RootHash() {
					t.Fatal("test assumptions failed: want two frontiers of equal size and different roots")
				}
				m.frontier = other.frontier
			},
			wantErr: "frontier root hash",
		},
		{
			name: "stored MTCA signature is for a different tree",
			arrange: func(t *testing.T, m *mtca, db *fakeDB, fs3 *bs3test.FakeS3) {
				sequenceOne(t, m)
				wrongSig, _, err := m.signCheckpoint(&treedb.CheckpointModel{
					MTCLogID: m.logID.String(),
					TreeSize: 99,
					RootHash: make([]byte, tlog.HashSize),
				})
				if err != nil {
					t.Fatalf("signCheckpoint: %s", err)
				}
				for i := range db.checkpoints {
					if db.checkpoints[i].ID == db.latestCheckpoint {
						db.checkpoints[i].MTCASignature = wrongSig
					}
				}
			},
			wantErr: "verifying checkpoint",
		},
		{
			name: "served checkpoint is from a different log",
			arrange: func(t *testing.T, m *mtca, db *fakeDB, fs3 *bs3test.FakeS3) {
				// Signed with the same key, but for another origin.
				otherID, err := issuancelog.Config{CAID: "44947.4.1", LogNumber: logNumber + 1}.Load()
				if err != nil {
					t.Fatalf("loading log ID: %s", err)
				}
				cosigner, err := cosignature.NewCosigner(otherID.CAID(), otherID.Origin(), m.issuer.Signer)
				if err != nil {
					t.Fatalf("NewCosigner: %s", err)
				}
				tree := tlog.Tree{N: m.frontier.TreeSize(), Hash: m.frontier.RootHash()}
				line, err := cosigner.CosignCheckpoint(tree, m.clk.Now())
				if err != nil {
					t.Fatalf("CosignCheckpoint: %s", err)
				}
				note, err := (&checkpoint.Checkpoint{Origin: otherID.Origin(), Tree: tree}).SignedNote(line)
				if err != nil {
					t.Fatalf("SignedNote: %s", err)
				}
				fs3.Objects[m.logID.CheckpointPath()] = bs3test.StoredObject{Data: note, ETag: "\"other\""}
			},
			wantErr: "origin",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m, fs3, err := setup(t)
			if err != nil {
				t.Fatalf("setup: %s", err)
			}
			db := m.treedb.(*fakeDB)
			tc.arrange(t, m, db, fs3)

			servedBefore := fs3.Objects[m.logID.CheckpointPath()]
			checkpointsBefore := slices.Clone(db.checkpoints)
			m.pool.maxSize = 1
			results := issueMany(t, m, 1)

			// The refusal is the same on every tick.
			for tick := range 2 {
				err = m.sequence(t.Context())
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("sequence, tick %d: got %v, want error containing %q", tick, err, tc.wantErr)
				}
			}

			if m.pool.len() != 1 {
				t.Errorf("pool after refused ticks: got len %d, want 1", m.pool.len())
			}
			servedAfter := fs3.Objects[m.logID.CheckpointPath()]
			if !bytes.Equal(servedAfter.Data, servedBefore.Data) {
				t.Error("served checkpoint changed during refused ticks")
			}
			if len(db.checkpoints) != len(checkpointsBefore) {
				t.Fatalf("checkpoints after refused ticks: got %d, want %d", len(db.checkpoints), len(checkpointsBefore))
			}
			for i, c := range db.checkpoints {
				if !bytes.Equal(c.MTCASignature, checkpointsBefore[i].MTCASignature) {
					t.Errorf("checkpoint %d: MTCA signature changed during refused ticks", c.ID)
				}
			}

			// Release the waiting Issue call so it doesn't outlive the test.
			for _, e := range m.pool.take() {
				e.ch <- issuanceNotification{errored: true}
			}
			<-results
		})
	}
}

// testLandmarkPeriod is the landmark period setup() configures.
const testLandmarkPeriod = 20 * time.Minute

// sequenceEntries grows the log by n entries and serves the new checkpoint.
func sequenceEntries(t *testing.T, m *mtca, n int) {
	t.Helper()
	results := issueMany(t, m, n)
	mirrorCosign(t, m)
	err := m.sequence(t.Context())
	if err != nil {
		t.Fatalf("sequencing %d entries: %s", n, err)
	}
	for range n {
		res := <-results
		if res.err != nil {
			t.Fatalf("Issue: %s", res.err)
		}
	}
}

// expectLandmarks fails the test if the landmarks file in tile storage isn't
// exactly `expect`.
func expectLandmarks(t *testing.T, m *mtca, fs3 *bs3test.FakeS3, expect string) {
	t.Helper()
	got, ok := fs3.Objects[m.logID.LandmarksPath()]
	if !ok {
		t.Fatalf("no landmarks file in tile storage, want %q", expect)
	}
	if string(got.Data) != expect {
		t.Errorf("landmarks file = %q, want %q", got.Data, expect)
	}
}

// TestUpdateLandmarks checks that updateLandmarks allocates a landmark only
// when landmarkPeriod has passed since the last one and the log has grown, and
// that it drops expired landmarks other than the newest.
func TestUpdateLandmarks(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	clk := m.clk.(clock.FakeClock)
	start := clk.Now()
	expiry := func(allocated time.Duration) int64 {
		_, notAfter := m.profiles["mtcExample"].GenerateValidity(start.Add(allocated))
		return notAfter.Unix()
	}

	noLandmarks := "0\n0 0\n"
	expectLandmarks(t, m, fs3, noLandmarks)

	sequenceEntries(t, m, 5)
	clk.Add(testLandmarkPeriod - time.Second)
	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("updating landmarks before the period is up: %s", err)
	}
	expectLandmarks(t, m, fs3, noLandmarks)

	clk.Add(time.Second)
	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("allocating the first landmark: %s", err)
	}
	first := fmt.Sprintf("1\n6 %d\n0 0\n", expiry(20*time.Minute))
	expectLandmarks(t, m, fs3, first)
	test.AssertMetricWithLabelsEquals(t, m.metrics.landmarkTreeSize, prometheus.Labels{}, 6)
	test.AssertMetricWithLabelsEquals(t, m.metrics.landmarkTimestamp, prometheus.Labels{}, float64(clk.Now().Unix()))

	clk.Add(2 * testLandmarkPeriod)
	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("updating landmarks of a log that hasn't grown: %s", err)
	}
	expectLandmarks(t, m, fs3, first)

	// The period is already up, so the landmark is allocated as soon as the
	// log grows.
	sequenceEntries(t, m, 2)
	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("allocating the second landmark: %s", err)
	}
	second := fmt.Sprintf("2\n8 %d\n6 %d\n0 0\n", expiry(time.Hour), expiry(20*time.Minute))
	expectLandmarks(t, m, fs3, second)

	// The first landmark has expired by now and the second has not, so
	// landmark zero is dropped.
	clk.Add(30 * time.Minute)
	sequenceEntries(t, m, 1)
	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("allocating the third landmark: %s", err)
	}
	third := fmt.Sprintf("3\n9 %d\n8 %d\n6 %d\n",
		expiry(90*time.Minute), expiry(time.Hour), expiry(20*time.Minute))
	expectLandmarks(t, m, fs3, third)
	test.AssertMetricWithLabelsEquals(t, m.metrics.landmarkTreeSize, prometheus.Labels{}, 9)
}

// TestUpdateLandmarksExpiryNeverDecreases checks that a new landmark doesn't
// expire before the previous one, as it otherwise would after a profile's
// validity period is shortened.
func TestUpdateLandmarksExpiryNeverDecreases(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	clk := m.clk.(clock.FakeClock)

	longExpiry := clk.Now().Add(100 * time.Hour).Unix()
	fs3.Objects[m.logID.LandmarksPath()] = bs3test.StoredObject{
		Data:         fmt.Appendf(nil, "1\n1 %d\n0 0\n", longExpiry),
		ETag:         "\"long\"",
		LastModified: clk.Now().Add(-time.Hour),
	}
	sequenceEntries(t, m, 3)

	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("allocating a landmark: %s", err)
	}
	expectLandmarks(t, m, fs3, fmt.Sprintf("2\n4 %d\n1 %d\n0 0\n", longExpiry, longExpiry))
}

// TestUpdateLandmarksExpiryCoversIssued checks that a landmark doesn't expire
// before the certificates it covers, even when no configured profile would
// issue a certificate that lasts as long as they do.
func TestUpdateLandmarksExpiryCoversIssued(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	clk := m.clk.(clock.FakeClock)
	_, issuedNotAfter := m.profiles["mtcExample"].GenerateValidity(clk.Now())
	sequenceEntries(t, m, 3)

	// The profile those certificates were issued under is removed.
	clk.Add(testLandmarkPeriod)
	m.profiles = nil

	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("allocating a landmark: %s", err)
	}
	expectLandmarks(t, m, fs3, fmt.Sprintf("1\n4 %d\n0 0\n", issuedNotAfter.Unix()))
}

// TestUpdateLandmarksWriteFails checks that updateLandmarks returns an error
// and leaves the landmarks file alone when its write fails, and that it
// allocates the landmark once tile storage recovers.
func TestUpdateLandmarksWriteFails(t *testing.T) {
	m, fs3, err := setup(t)
	if err != nil {
		t.Fatalf("setup: %s", err)
	}
	clk := m.clk.(clock.FakeClock)
	sequenceEntries(t, m, 3)
	clk.Add(testLandmarkPeriod)
	failing := &errorS3{FakeS3: fs3, err: errors.New("storage is down")}
	m.s3c = failing

	err = m.updateLandmarks(t.Context())
	if err == nil || !strings.Contains(err.Error(), "storage is down") {
		t.Fatalf("updateLandmarks with failing storage = %s, want its error", err)
	}
	expectLandmarks(t, m, fs3, "0\n0 0\n")

	failing.err = nil
	err = m.updateLandmarks(t.Context())
	if err != nil {
		t.Fatalf("updateLandmarks after storage recovered: %s", err)
	}
	_, notAfter := m.profiles["mtcExample"].GenerateValidity(clk.Now())
	expectLandmarks(t, m, fs3, fmt.Sprintf("1\n4 %d\n0 0\n", notAfter.Unix()))
}
