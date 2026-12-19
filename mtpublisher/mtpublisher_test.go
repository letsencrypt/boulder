package mtpublisher

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/bs3/bs3test"
	"github.com/letsencrypt/boulder/core/reloid"
	"github.com/letsencrypt/boulder/mtpublisher/mtpublishertest"
	"github.com/letsencrypt/boulder/must"
	"github.com/letsencrypt/boulder/test"
	"github.com/letsencrypt/boulder/trees/checkpoint"
	"github.com/letsencrypt/boulder/trees/cosignature"
	"github.com/letsencrypt/boulder/trees/cosigned"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/mirror"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/subtree"
	"github.com/letsencrypt/boulder/trees/tiles"
	"github.com/letsencrypt/boulder/trees/treedb"
)

const (
	mtcLogID = "44947.4.1.0.3"
	mirrorID = "32473.9"
)

var (
	testLogID = must.Do(issuancelog.Config{CAID: "44947.4.1", LogNumber: 3}.Load())
	mirrorOID = must.Do(reloid.FromString(mirrorID))
)

// fakeCheckpointDB holds the latest checkpoint of one log and its subtrees, or
// none for a log that is not initialized, and stores the mirror cosignatures
// on them. The mtca tests truncate the mtcmeta database and run in parallel
// with these, so they cannot share it.
type fakeCheckpointDB struct {
	sync.Mutex
	latest   *treedb.CheckpointModel
	subtrees []*treedb.SubtreeModel
	storeErr error
}

func (f *fakeCheckpointDB) LatestCheckpoint(_ context.Context, mtcLogID string) (*treedb.CheckpointModel, error) {
	f.Lock()
	defer f.Unlock()
	if f.latest == nil || f.latest.MTCLogID != mtcLogID {
		return nil, treedb.ErrIssuanceLogNotInitialized
	}
	return f.latest, nil
}

func (f *fakeCheckpointDB) AddMirrorSignature(_ context.Context, id int64, mirrorID string, mirrorSignature []byte, mtcLogID string) error {
	f.Lock()
	defer f.Unlock()
	if f.storeErr != nil {
		err := f.storeErr
		f.storeErr = nil
		return err
	}
	if f.latest == nil || id != f.latest.ID || mtcLogID != f.latest.MTCLogID {
		return fmt.Errorf("adding mirror signature: checkpoint %d for %s not found", id, mtcLogID)
	}
	if f.latest.MirrorID != nil {
		return fmt.Errorf("checkpoint %d %w", id, treedb.ErrAlreadyCosigned)
	}
	f.latest.MirrorID = &mirrorID
	f.latest.MirrorSignature = mirrorSignature
	return nil
}

func (f *fakeCheckpointDB) GetUnsignedSubtrees(_ context.Context, mtcLogID string, limit int) ([]*treedb.SubtreeModel, error) {
	f.Lock()
	defer f.Unlock()
	var unsigned []*treedb.SubtreeModel
	for _, subtree := range slices.Backward(f.subtrees) {
		if len(unsigned) == limit {
			break
		}
		if subtree.MTCLogID == mtcLogID && subtree.MirrorID == nil {
			unsigned = append(unsigned, subtree)
		}
	}
	return unsigned, nil
}

func (f *fakeCheckpointDB) AddSubtreeMirrorSignature(_ context.Context, id int64, mirrorID string, mirrorSignature []byte, mtcLogID string) error {
	f.Lock()
	defer f.Unlock()
	for _, subtree := range f.subtrees {
		if subtree.ID == id && subtree.MTCLogID == mtcLogID {
			if subtree.MirrorID != nil {
				return fmt.Errorf("subtree %d %w", id, treedb.ErrAlreadyCosigned)
			}
			subtree.MirrorID = &mirrorID
			subtree.MirrorSignature = mirrorSignature
			return nil
		}
	}
	return fmt.Errorf("adding mirror signature: subtree %d for %s not found", id, mtcLogID)
}

// testMetrics returns a fresh *MTPubMetrics on a clean registry
func testMetrics(t *testing.T) *MTPubMetrics {
	t.Helper()
	return NewMTPubMetrics(prometheus.NewRegistry())
}

// testPublisher returns a publisher over checkpoints whose mirror cosigns with
// key.
func testPublisher(t *testing.T, key *mldsa.PrivateKey, checkpoints *fakeCheckpointDB) *mtpublisher {
	t.Helper()
	p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{testMirror(t, key)}, nil, testMetrics(t), blog.NewMock())
	if err != nil {
		t.Fatalf("New: %s", err)
	}
	return p
}

// publishTo runs publishCheckpoint, then submits the checkpoint it sent to
// mirror and discards the ones it sent to the other mirrors, as if only
// mirror's checkpointWorker were running.
func publishTo(t *testing.T, p *mtpublisher, mirror *publisherMirror) error {
	t.Helper()
	err := p.publishCheckpoint(t.Context())
	if err != nil {
		return err
	}
	for _, other := range p.mirrors {
		if other == mirror {
			continue
		}
		select {
		case <-other.nextCheckpoint:
		default:
		}
	}
	if len(mirror.nextCheckpoint) != 1 {
		t.Fatalf("p.publishCheckpoint() sent mirror %s %d checkpoints, want 1", mirror.ID(), len(mirror.nextCheckpoint))
	}
	work := <-mirror.nextCheckpoint
	return p.submitCheckpoint(t.Context(), mirror, work.latest, work.cp, work.signedNote)
}

// waitForSubtrees starts a goroutine that waits for one batch on mirror's
// nextSubtrees, standing in for its subtreeWorker, until ctx is canceled. The
// returned channel holds the batch, if one was received. The caller must call
// synctest.Wait before cosignSubtrees sends.
func waitForSubtrees(ctx context.Context, mirror *publisherMirror) chan []*treedb.SubtreeModel {
	received := make(chan []*treedb.SubtreeModel, 1)
	go func() {
		select {
		case subtrees := <-mirror.nextSubtrees:
			received <- subtrees
		case <-ctx.Done():
		}
	}()
	return received
}

// cosignWith runs cosignSubtrees, then has mirror sign the batch it was sent,
// if any, as if only mirror's subtreeWorker were running. It must be called
// inside synctest.Test.
func cosignWith(t *testing.T, p *mtpublisher, mirror *publisherMirror) error {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	received := waitForSubtrees(ctx, mirror)
	synctest.Wait()
	err := p.cosignSubtrees(t.Context())
	if err != nil {
		return err
	}
	synctest.Wait()
	if len(received) == 0 {
		return nil
	}
	return p.signSubtrees(t.Context(), mirror, <-received)
}

// testCAKey returns a fixed-seed ML-DSA-44 key standing in for the mtca's
// checkpoint signing key.
func testCAKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 101)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %s", err)
	}
	return key
}

// testCAVerifier returns a verifier for testCAKey.
func testCAVerifier(t *testing.T) *cosignature.Verifier {
	t.Helper()
	v, err := cosignature.NewVerifier(testLogID.CAID(), testCAKey(t).PublicKey())
	if err != nil {
		t.Fatalf("NewVerifier: %s", err)
	}
	return v
}

// caSubtreeSignature returns the raw MTCA signature for a subtree [0, treeSize)
// with a zero root hash, as testCheckpoint() returns for its subtree portion.
func caSubtreeSignature(t *testing.T, treeSize int64) []byte {
	t.Helper()
	ca, err := cosignature.NewCosigner(testLogID.CAID(), testLogID.Origin(), testCAKey(t))
	if err != nil {
		t.Fatalf("NewCosigner: %s", err)
	}
	zeroHash := make([]byte, 32)
	rawSig, err := ca.CosignSubtree(0, treeSize, tlog.Hash(zeroHash))
	if err != nil {
		t.Fatalf("CosignSubtree: %s", err)
	}
	return rawSig
}

// caSignatureLine returns the MTCA's signed note signature line for a
// checkpoint of the test log at treeSize with a zero root hash, as stored in
// CheckpointModel.MTCASignature.
func caSignatureLine(t *testing.T, treeSize int64, timestamp time.Time) []byte {
	t.Helper()
	ca, err := cosignature.NewCosigner(testLogID.CAID(), testLogID.Origin(), testCAKey(t))
	if err != nil {
		t.Fatalf("NewCosigner: %s", err)
	}

	mtcaCosignatureLine, err := ca.CosignCheckpoint(tlog.Tree{N: treeSize, Hash: tlog.Hash(make([]byte, 32))}, timestamp)
	if err != nil {
		t.Fatalf("CosignCheckpoint: %s", err)
	}
	return mtcaCosignatureLine
}

// testCheckpoint returns a checkpoint of 512 entries with a zero root hash,
// signed by the MTCA and awaiting the mirror cosignature, and the subtree
// [0, 512) it covers.
func testCheckpoint(t *testing.T) (*treedb.CheckpointModel, *treedb.SubtreeModel) {
	t.Helper()
	timestamp := time.Unix(5555555, 0)
	return testCheckpointAt(t, 1, 512, timestamp), &treedb.SubtreeModel{
		ID:            7,
		MTCLogID:      mtcLogID,
		MTCASignature: caSubtreeSignature(t, 512),
		SubtreeStart:  0,
		SubtreeEnd:    512,
		SubtreeHash:   make([]byte, 32),
	}
}

// testCheckpointAt returns a checkpoint of the test log at treeSize with a
// valid MTCA signature and no mirror cosignature.
func testCheckpointAt(t *testing.T, id, treeSize int64, timestamp time.Time) *treedb.CheckpointModel {
	t.Helper()
	return &treedb.CheckpointModel{
		ID:            id,
		MTCLogID:      mtcLogID,
		MTCASignature: caSignatureLine(t, treeSize, timestamp),
		TreeSize:      treeSize,
		RootHash:      make([]byte, 32),
	}
}

// testKey returns a fixed-seed ML-DSA-44 key so the test can verify the
// cosignatures the publisher stores.
func testKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %s", err)
	}
	return key
}

// testMirror returns a TestMirror that cosigns with key.
func testMirror(t *testing.T, key *mldsa.PrivateKey) *mtpublishertest.TestMirror {
	t.Helper()
	return testMirrorWithID(t, mirrorID, key)
}

func testMirrorWithID(t *testing.T, id string, key *mldsa.PrivateKey) *mtpublishertest.TestMirror {
	t.Helper()
	mirror, err := mtpublishertest.NewTestMirror(id, testLogID.Origin(), key)
	if err != nil {
		t.Fatalf("NewTestMirror: %s", err)
	}
	return mirror
}

// refusingMirror returns a TestMirror that mirrors another log, so it refuses
// every checkpoint and subtree of the test log.
func refusingMirror(t *testing.T, key *mldsa.PrivateKey) *mtpublishertest.TestMirror {
	t.Helper()
	mirror, err := mtpublishertest.NewTestMirror(mirrorID, "oid/1.3.6.1.4.1.44947.4.2.0.99", key)
	if err != nil {
		t.Fatalf("NewTestMirror: %s", err)
	}
	return mirror
}

// TestPublishMultipleMirrors checks that every mirror receives each checkpoint,
// that the first cosignature returned is the one stored, and that one mirror
// refusing the checkpoint does not hold back the others.
func TestPublishMultipleMirrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := testKey(t)
		latest, subtree := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}}
		second := testMirrorWithID(t, "32473.10", key)
		p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{testMirror(t, key), second}, nil, testMetrics(t), blog.NewMock())
		if err != nil {
			t.Fatalf("New: %s", err)
		}

		first := p.mirrors[0]
		for _, m := range p.mirrors {
			err = publishTo(t, p, m)
			if err != nil {
				t.Fatalf("publishTo() to mirror %s: %s", m.ID(), err)
			}
		}
		if latest.MirrorID == nil || *latest.MirrorID != mirrorID {
			t.Errorf("stored mirrorID = %v, want the first mirror %q", latest.MirrorID, mirrorID)
		}
		mirrored, _, err := second.LatestCheckpoint(t.Context(), testLogID.Origin())
		if err != nil {
			t.Fatalf("second mirror did not receive the checkpoint: %s", err)
		}
		if mirrored.Tree.N != 512 {
			t.Errorf("second mirror is at size %d, want 512", mirrored.Tree.N)
		}

		for _, m := range p.mirrors {
			err = cosignWith(t, p, m)
			if err != nil {
				t.Fatalf("cosignWith() with mirror %s: %s", m.ID(), err)
			}
		}
		if subtree.MirrorID == nil || *subtree.MirrorID != mirrorID {
			t.Errorf("subtree mirrorID = %v, want the first mirror %q", subtree.MirrorID, mirrorID)
		}

		// Both mirrors now refuse the checkpoint, so another pass succeeds only
		// if it skips the checkpoint it already completed.
		for _, m := range p.mirrors {
			m.Mirror = refusingMirror(t, key)
		}
		for i, m := range p.mirrors {
			err = publishTo(t, p, m)
			if err != nil {
				t.Fatalf("publishTo() to mirror %d again: %s", i, err)
			}
		}
		p.mirrors[1].Mirror = second

		// The first mirror still refuses the next checkpoint, and the second
		// cosigns it.
		next := testCheckpointAt(t, 2, 1024, time.Unix(123456789, 0))
		checkpoints.latest = next
		err = publishTo(t, p, first)
		if err == nil {
			t.Error("publish to a mirror refusing the checkpoint = nil error, want error")
		}
		err = publishTo(t, p, p.mirrors[1])
		if err != nil {
			t.Fatalf("publishTo() to the second mirror: %s", err)
		}
		if next.MirrorID == nil || *next.MirrorID != "32473.10" {
			t.Errorf("stored mirrorID = %v, want the second mirror %q", next.MirrorID, "32473.10")
		}
	})
}

// TestSendToEveryMirror checks that one tick sends the latest checkpoint to
// every mirror and the unsigned subtrees to the cosigner mirrors only.
func TestSendToEveryMirror(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := testKey(t)
		latest, subtree := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}}
		p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{testMirror(t, key), testMirrorWithID(t, "32473.10", key)}, []Mirror{testMirrorWithID(t, "32473.11", key)}, testMetrics(t), blog.NewMock())
		if err != nil {
			t.Fatalf("New: %s", err)
		}
		// A submit-only mirror has no nextSubtrees channel. Give it one so that a
		// batch wrongly sent to it is counted below.
		p.mirrors[2].nextSubtrees = make(chan []*treedb.SubtreeModel)

		err = p.publishCheckpoint(t.Context())
		if err != nil {
			t.Fatalf("p.publishCheckpoint(): %s", err)
		}
		for _, m := range p.mirrors {
			if len(m.nextCheckpoint) != 1 {
				t.Fatalf("mirror %s was sent %d checkpoints, want 1", m.ID(), len(m.nextCheckpoint))
			}
			work := <-m.nextCheckpoint
			err = p.submitCheckpoint(t.Context(), m, work.latest, work.cp, work.signedNote)
			if err != nil {
				t.Fatalf("p.submitCheckpoint() to mirror %s: %s", m.ID(), err)
			}
			mirrored, _, err := m.LatestCheckpoint(t.Context(), testLogID.Origin())
			if err != nil {
				t.Fatalf("mirror %s did not receive the checkpoint: %s", m.ID(), err)
			}
			if mirrored.Tree.N != 512 {
				t.Errorf("mirror %s is at size %d, want 512", m.ID(), mirrored.Tree.N)
			}
		}
		if !latest.Mirrored() {
			t.Error("latest checkpoint was not cosigned")
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var received []chan []*treedb.SubtreeModel
		for _, m := range p.mirrors {
			received = append(received, waitForSubtrees(ctx, m))
		}
		synctest.Wait()
		err = p.cosignSubtrees(t.Context())
		if err != nil {
			t.Fatalf("p.cosignSubtrees(): %s", err)
		}
		synctest.Wait()
		for i, m := range p.mirrors {
			if !m.cosigner {
				if len(received[i]) != 0 {
					t.Errorf("submit-only mirror %s was sent %d batches of subtrees, want 0", m.ID(), len(received[i]))
				}
				continue
			}
			if len(received[i]) != 1 {
				t.Fatalf("mirror %s was sent %d batches of subtrees, want 1", m.ID(), len(received[i]))
			}
			err = p.signSubtrees(t.Context(), m, <-received[i])
			if err != nil {
				t.Fatalf("p.signSubtrees() with mirror %s: %s", m.ID(), err)
			}
		}
		if !subtree.Mirrored() {
			t.Error("subtree was not cosigned")
		}
	})
}

// blockingMirror counts the checkpoints submitted to a TestMirror and holds
// each one until release is closed.
type blockingMirror struct {
	*mtpublishertest.TestMirror
	submitted atomic.Int64
	release   chan struct{}
}

func (m *blockingMirror) SubmitCheckpoint(ctx context.Context, cp *checkpoint.Checkpoint, signedNote []byte) ([]byte, error) {
	m.submitted.Add(1)
	<-m.release
	return m.TestMirror.SubmitCheckpoint(ctx, cp, signedNote)
}

// blockingSubtreeMirror counts the subtrees a TestMirror is asked to sign and
// holds each request until release is closed.
type blockingSubtreeMirror struct {
	*mtpublishertest.TestMirror
	requested atomic.Int64
	release   chan struct{}
}

func (m *blockingSubtreeMirror) CosignSubtree(ctx context.Context, mirrored *checkpoint.Checkpoint, mirrorLine []byte, start, end int64, subtreeHash tlog.Hash) ([]byte, error) {
	m.requested.Add(1)
	<-m.release
	return m.TestMirror.CosignSubtree(ctx, mirrored, mirrorLine, start, end, subtreeHash)
}

// TestBusyMirrorSignsSubtreeOnce checks that a subtreeWorker does not
// ask its mirror to sign a subtree again when a tick read the subtree a second
// time while the worker was still signing it.
func TestBusyMirrorSignsSubtreeOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		latest, subtree := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}}
		mirror := &blockingSubtreeMirror{TestMirror: testMirror(t, testKey(t)), release: make(chan struct{})}
		p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{mirror}, nil, testMetrics(t), blog.NewMock())
		if err != nil {
			t.Fatalf("New: %s", err)
		}
		err = publishTo(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("publishTo(): %s", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go p.subtreeWorker(ctx, p.mirrors[0])
		synctest.Wait()

		// The worker receives the subtree and blocks having the mirror sign
		// it.
		err = p.cosignSubtrees(ctx)
		if err != nil {
			t.Fatalf("p.cosignSubtrees(): %s", err)
		}
		synctest.Wait()

		err = p.cosignSubtrees(ctx)
		if err != nil {
			t.Fatalf("p.cosignSubtrees() while the worker is busy: %s", err)
		}

		close(mirror.release)
		synctest.Wait()
		if !subtree.Mirrored() {
			t.Error("subtree was not cosigned")
		}
		if mirror.requested.Load() != 1 {
			t.Errorf("mirror was asked to sign %d subtrees, want 1", mirror.requested.Load())
		}
	})
}

// TestBusyMirrorTakesLatestCheckpoint checks that a mirror whose
// checkpointWorker is still submitting a checkpoint is not submitted to again
// until it is done, and that the worker then receives the latest checkpoint
// and not one a later tick replaced.
func TestBusyMirrorTakesLatestCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := testKey(t)
		latest, _ := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest}
		mirror := &blockingMirror{TestMirror: testMirrorWithID(t, "32473.10", key), release: make(chan struct{})}
		p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{testMirror(t, key)}, []Mirror{mirror}, testMetrics(t), blog.NewMock())
		if err != nil {
			t.Fatalf("New: %s", err)
		}

		// Only the submit-only mirror has a worker, so nothing is stored.
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go p.checkpointWorker(ctx, p.mirrors[1])

		// The worker receives the first checkpoint and blocks submitting it.
		err = p.publishCheckpoint(ctx)
		if err != nil {
			t.Fatalf("p.publishCheckpoint(): %s", err)
		}
		synctest.Wait()

		for _, next := range []*treedb.CheckpointModel{
			testCheckpointAt(t, 2, 1024, time.Unix(123456789, 0)),
			testCheckpointAt(t, 3, 2048, time.Unix(123456789, 0)),
		} {
			checkpoints.latest = next
			err = p.publishCheckpoint(ctx)
			if err != nil {
				t.Fatalf("p.publishCheckpoint() of checkpoint %d while the worker is busy: %s", next.ID, err)
			}
		}
		synctest.Wait()
		if mirror.submitted.Load() != 1 {
			t.Errorf("mirror was submitted to %d times while busy, want once", mirror.submitted.Load())
		}

		// Once the worker is done it receives the latest checkpoint without
		// another tick.
		close(mirror.release)
		synctest.Wait()
		if mirror.submitted.Load() != 2 {
			t.Errorf("mirror was submitted to %d times, want 2", mirror.submitted.Load())
		}
		mirrored, _, err := mirror.LatestCheckpoint(ctx, testLogID.Origin())
		if err != nil {
			t.Fatalf("mirror did not receive a checkpoint: %s", err)
		}
		if mirrored.Tree.N != 2048 {
			t.Errorf("mirror is at size %d, want 2048", mirrored.Tree.N)
		}
	})
}

// failOnceMirror fails the first checkpoint submitted to a TestMirror.
type failOnceMirror struct {
	*mtpublishertest.TestMirror
	failed atomic.Bool
}

func (m *failOnceMirror) SubmitCheckpoint(ctx context.Context, cp *checkpoint.Checkpoint, signedNote []byte) ([]byte, error) {
	if m.failed.CompareAndSwap(false, true) {
		return nil, errors.New("mirror is away")
	}
	return m.TestMirror.SubmitCheckpoint(ctx, cp, signedNote)
}

// TestStart checks that Start submits the latest checkpoint to every mirror
// and has the cosigner mirror sign the subtrees, that a mirror whose
// checkpoint or subtrees failed is tried again on a later tick, and that Start
// returns once ctx is canceled.
func TestStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := testKey(t)
		latest, subtree := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}}
		cosigner := &failOnceMirror{TestMirror: testMirror(t, key)}
		submitOnly := testMirrorWithID(t, "32473.11", key)
		log := blog.NewMock()
		p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{cosigner}, []Mirror{submitOnly}, testMetrics(t), log)
		if err != nil {
			t.Fatalf("New: %s", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			p.Start(ctx)
			close(done)
		}()

		// The cosigner mirror fails the first checkpoint, so it has no
		// checkpoint yet and signing the subtree fails too.
		time.Sleep(time.Second)
		synctest.Wait()
		for _, operation := range []string{"Publishing checkpoint", "Cosigning subtrees"} {
			failed := log.GetAllMatching("Publish failed.*" + operation)
			if len(failed) != 1 || !strings.Contains(failed[0], mirrorID) {
				t.Errorf("%q failures logged = %q, want one for mirror %s", operation, failed, mirrorID)
			}
		}
		mirrored, _, err := submitOnly.LatestCheckpoint(ctx, testLogID.Origin())
		if err != nil {
			t.Fatalf("submit-only mirror did not receive the checkpoint: %s", err)
		}
		if mirrored.Tree.N != 512 {
			t.Errorf("submit-only mirror is at size %d, want 512", mirrored.Tree.N)
		}

		// The second pass submits the checkpoint again. The third has the
		// cosigner mirror sign the subtree, if the second did not.
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if latest.MirrorID == nil || *latest.MirrorID != mirrorID {
			t.Errorf("checkpoint mirrorID = %v, want %q", latest.MirrorID, mirrorID)
		}
		if subtree.MirrorID == nil || *subtree.MirrorID != mirrorID {
			t.Errorf("subtree mirrorID = %v, want %q", subtree.MirrorID, mirrorID)
		}

		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Error("Start did not return after ctx was canceled")
		}
	})
}

// racingMirror cosigns like TestMirror, but another mirror's cosignature lands
// in checkpoints while it does, as when two mirrors' goroutines cosign at
// once.
type racingMirror struct {
	*mtpublishertest.TestMirror
	checkpoints *fakeCheckpointDB
}

func (m *racingMirror) SubmitCheckpoint(ctx context.Context, cp *checkpoint.Checkpoint, signedNote []byte) ([]byte, error) {
	other := "32473.10"
	m.checkpoints.latest.MirrorID = &other
	m.checkpoints.latest.MirrorSignature = []byte("other mirror's cosignature")
	return m.TestMirror.SubmitCheckpoint(ctx, cp, signedNote)
}

func (m *racingMirror) CosignSubtree(ctx context.Context, mirrored *checkpoint.Checkpoint, line []byte, start, end int64, subtreeHash tlog.Hash) ([]byte, error) {
	other := "32473.10"
	for _, subtree := range m.checkpoints.subtrees {
		subtree.MirrorID = &other
		subtree.MirrorSignature = []byte("other mirror's signature")
	}
	return m.TestMirror.CosignSubtree(ctx, mirrored, line, start, end, subtreeHash)
}

// TestPublishAlreadyCosigned checks that a cosignature stored by another
// mirror while this one was cosigning is kept, and that losing the race is not
// an error.
func TestPublishAlreadyCosigned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := testKey(t)
		latest, subtree := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}}
		mirror := &racingMirror{testMirror(t, key), checkpoints}
		p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{mirror}, nil, testMetrics(t), blog.NewMock())
		if err != nil {
			t.Fatalf("New: %s", err)
		}

		err = publishTo(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("publishTo(): %s", err)
		}
		if *latest.MirrorID != "32473.10" || string(latest.MirrorSignature) != "other mirror's cosignature" {
			t.Errorf("stored cosignature is by %s, want the other mirror's kept", *latest.MirrorID)
		}
		test.AssertMetricWithLabelsEquals(t, p.metrics.mirrorSubmitTreeSize, prometheus.Labels{"mirror": p.mirrors[0].ID()}, float64(latest.TreeSize))
		_, _, err = mirror.LatestCheckpoint(t.Context(), testLogID.Origin())
		if err != nil {
			t.Errorf("mirror did not receive the checkpoint: %s", err)
		}

		err = cosignWith(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("cosignWith(): %s", err)
		}
		if *subtree.MirrorID != "32473.10" || string(subtree.MirrorSignature) != "other mirror's signature" {
			t.Errorf("stored subtree signature is by %s, want the other mirror's kept", *subtree.MirrorID)
		}
		test.AssertMetricWithLabelsEquals(t, p.metrics.operationsTotal, prometheus.Labels{"mirror": p.mirrors[0].ID(), "operation": "submit_checkpoint", "result": "already_cosigned"}, 1)
		test.AssertMetricWithLabelsEquals(t, p.metrics.operationsTotal, prometheus.Labels{"mirror": p.mirrors[0].ID(), "operation": "sign_subtree", "result": "already_cosigned"}, 1)
	})
}

// TestPublishSubmitOnly checks that a submit-only mirror receives each
// checkpoint but that its cosignature is never stored.
func TestPublishSubmitOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := testKey(t)
		latest, subtree := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}}
		submitOnly := testMirrorWithID(t, "32473.10", key)
		p, err := New(checkpoints, time.Second, testLogID, testCAVerifier(t), []Mirror{refusingMirror(t, key)}, []Mirror{submitOnly}, testMetrics(t), blog.NewMock())
		if err != nil {
			t.Fatalf("New: %s", err)
		}
		// A submit-only mirror has no nextSubtrees channel. Give it one so that a
		// batch wrongly sent to it is signed and stored below.
		p.mirrors[1].nextSubtrees = make(chan []*treedb.SubtreeModel)

		// The cosigning mirror refuses the checkpoint, so only the submit-only
		// mirror cosigns it, and that cosignature is not stored.
		err = publishTo(t, p, p.mirrors[0])
		if err == nil {
			t.Error("publish to the cosigning mirror refusing the checkpoint = nil error, want error")
		}
		err = publishTo(t, p, p.mirrors[1])
		if err != nil {
			t.Fatalf("publishTo() to the submit-only mirror: %s", err)
		}
		mirrored, _, err := submitOnly.LatestCheckpoint(t.Context(), testLogID.Origin())
		if err != nil {
			t.Fatalf("submit-only mirror did not receive the checkpoint: %s", err)
		}
		if mirrored.Tree.N != 512 {
			t.Errorf("submit-only mirror is at size %d, want 512", mirrored.Tree.N)
		}
		if latest.MirrorID != nil || latest.MirrorSignature != nil {
			t.Errorf("submit-only mirror's cosignature %q was stored", latest.MirrorSignature)
		}
		err = cosignWith(t, p, p.mirrors[1])
		if err != nil {
			t.Fatalf("cosignWith() with the submit-only mirror: %s", err)
		}
		if subtree.Mirrored() {
			t.Error("submit-only mirror's subtree signature was stored")
		}

		// The submit-only mirror now refuses the checkpoint, so another pass
		// succeeds only if it skips the checkpoint it already completed.
		p.mirrors[1].Mirror = refusingMirror(t, key)
		err = publishTo(t, p, p.mirrors[1])
		if err != nil {
			t.Fatalf("publishTo() to the submit-only mirror again: %s", err)
		}
	})
}

func TestPublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := testKey(t)
		checkpoints := &fakeCheckpointDB{}
		p := testPublisher(t, key, checkpoints)

		// A pass over a log that is not initialized is a no-op.
		err := p.publishCheckpoint(t.Context())
		if err != nil {
			t.Fatalf("p.publishCheckpoint() on a log that is not initialized: %s", err)
		}

		// The latest checkpoint, which we expect to be cosigned by p.Publish().
		latest, subtree := testCheckpoint(t)
		checkpoints.latest = latest
		checkpoints.subtrees = []*treedb.SubtreeModel{subtree}

		err = publishTo(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("publishTo(): %s", err)
		}
		err = cosignWith(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("cosignWith(): %s", err)
		}

		if latest.MirrorID == nil {
			t.Fatal("latest checkpoint was not cosigned")
		}
		if *latest.MirrorID != mirrorID {
			t.Errorf("mirrorID = %q, want %q", *latest.MirrorID, mirrorID)
		}

		verifier, err := cosignature.NewVerifier(mirrorOID, key.PublicKey())
		if err != nil {
			t.Fatalf("NewVerifier: %s", err)
		}
		text := "oid/1.3.6.1.4.1." + mtcLogID + "\n512\n" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"
		_, _, err = checkpoint.Open([]byte(text+"\n"+string(latest.MirrorSignature)), verifier)
		if err != nil {
			t.Errorf("stored mirror cosignature does not verify against the checkpoint text: %s", err)
		}

		if subtree.MirrorID == nil {
			t.Fatal("subtree was not cosigned")
		}
		if *subtree.MirrorID != mirrorID {
			t.Errorf("subtree mirrorID = %q, want %q", *subtree.MirrorID, mirrorID)
		}
		if !verifier.VerifySubtreeSignature(testLogID.Origin(), 0, 512, tlog.Hash(subtree.SubtreeHash), subtree.MirrorSignature) {
			t.Error("stored subtree signature does not verify")
		}
		test.AssertMetricWithLabelsEquals(t, p.metrics.operationsTotal, prometheus.Labels{"mirror": mirrorID, "operation": "submit_checkpoint", "result": "success"}, 1)
		test.AssertMetricWithLabelsEquals(t, p.metrics.operationsTotal, prometheus.Labels{"mirror": mirrorID, "operation": "fetch_checkpoint", "result": "success"}, 1)
		test.AssertMetricWithLabelsEquals(t, p.metrics.operationsTotal, prometheus.Labels{"mirror": mirrorID, "operation": "sign_subtree", "result": "success"}, 1)
		test.AssertMetricWithLabelsEquals(t, p.metrics.mirrorSubmitTreeSize, prometheus.Labels{"mirror": mirrorID}, 512)
		test.AssertMetricWithLabelsEquals(t, p.metrics.mirrorServedTreeSize, prometheus.Labels{"mirror": mirrorID}, 512)
		test.AssertMetricWithLabelsEquals(t, p.metrics.unsignedSubtrees, prometheus.Labels{}, 1)
		test.AssertMetricWithLabelsGreaterThan(t, p.metrics.lastCheckpointCosigned, prometheus.Labels{"mirror": mirrorID}, 0)
		test.AssertMetricWithLabelsGreaterThan(t, p.metrics.lastSubtreeSigned, prometheus.Labels{"mirror": mirrorID}, 0)
		test.AssertMetricWithLabelsEquals(t, p.metrics.submitDurations, prometheus.Labels{"mirror": mirrorID, "result": "success"}, 1)
	})
}

// TestPublishRejectsBadMTCASignature checks that a checkpoint or subtree whose
// stored MTCA signature does not verify is neither submitted nor cosigned.
func TestPublishRejectsBadMTCASignature(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		latest, subtree := testCheckpoint(t)
		checkpoints := &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}}
		p := testPublisher(t, testKey(t), checkpoints)
		err := publishTo(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("publishTo(): %s", err)
		}

		// The next checkpoint carries a well-formed MTCA signature over the wrong
		// tree size.
		timestamp := time.Unix(123456789, 0)
		next := testCheckpointAt(t, 2, 1024, timestamp)
		next.MTCASignature = caSignatureLine(t, 999, timestamp)
		checkpoints.latest = next
		err = publishTo(t, p, p.mirrors[0])
		if err == nil {
			t.Error("publish with a bad MTCA signature = nil error, want error")
		}
		if next.MirrorID != nil || next.MirrorSignature != nil {
			t.Error("cosignature was stored despite the MTCA signature failing verification")
		}

		// The rejected checkpoint does not hold back the subtrees the mirror's
		// checkpoint includes.
		err = cosignWith(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("cosignWith(): %s", err)
		}
		if !subtree.Mirrored() {
			t.Error("subtree was not cosigned after the checkpoint was rejected")
		}

		latest, subtree = testCheckpoint(t)
		subtree.MTCASignature = caSubtreeSignature(t, 999)
		p = testPublisher(t, testKey(t), &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}})
		err = publishTo(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("publishTo(): %s", err)
		}
		err = cosignWith(t, p, p.mirrors[0])
		if err == nil {
			t.Error("cosigning a subtree with a bad MTCA signature = nil error, want error")
		}
		if subtree.Mirrored() {
			t.Error("subtree signature was stored despite the MTCA signature failing verification")
		}
	})
}

// TestCosignSubtreesWithinMirrorCheckpoint checks that a pass signs every
// subtree the mirror's checkpoint includes and leaves those beyond it for a
// later pass.
func TestCosignSubtreesWithinMirrorCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, subtree := testCheckpoint(t)
		subtrees := []*treedb.SubtreeModel{subtree}
		for i, end := range []int64{256, 1024, 2048} {
			subtrees = append(subtrees, &treedb.SubtreeModel{
				ID:            subtree.ID + int64(i) + 1,
				MTCLogID:      mtcLogID,
				MTCASignature: caSubtreeSignature(t, end),
				SubtreeEnd:    end,
				SubtreeHash:   make([]byte, 32),
			})
		}
		timestamp := time.Unix(123456789, 0)
		checkpoints := &fakeCheckpointDB{latest: testCheckpointAt(t, 2, 1024, timestamp), subtrees: subtrees}
		p := testPublisher(t, testKey(t), checkpoints)
		err := publishTo(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("publishTo(): %s", err)
		}

		// The mirror is at 1024, so the pass signs [0, 1024), [0, 512), and
		// [0, 256), and leaves [0, 2048).
		err = cosignWith(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("cosignWith(): %s", err)
		}
		for _, s := range subtrees[:3] {
			if !s.Mirrored() {
				t.Errorf("subtree [0, %d) within the mirror's checkpoint was not cosigned", s.SubtreeEnd)
			}
		}
		if subtrees[3].Mirrored() {
			t.Error("subtree beyond the mirror's checkpoint was cosigned")
		}

		// Once the mirror is at 2048, the next pass signs [0, 2048).
		checkpoints.latest = testCheckpointAt(t, 3, 2048, timestamp)
		err = publishTo(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("publishTo(): %s", err)
		}
		err = cosignWith(t, p, p.mirrors[0])
		if err != nil {
			t.Fatalf("cosignWith(): %s", err)
		}
		if !subtrees[3].Mirrored() {
			t.Error("subtree within the mirror's new checkpoint was not cosigned")
		}
	})
}

// TestPublishMirrorError checks that a failed cosigning stores nothing.
func TestPublishMirrorError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		latest, subtree := testCheckpoint(t)
		p := testPublisher(t, testKey(t), &fakeCheckpointDB{latest: latest, subtrees: []*treedb.SubtreeModel{subtree}})
		p.mirrors[0].Mirror = refusingMirror(t, testKey(t))

		err := publishTo(t, p, p.mirrors[0])
		if err == nil {
			t.Error("publish with a mirror refusing the checkpoint = nil error, want error")
		}
		if latest.MirrorID != nil || latest.MirrorSignature != nil {
			t.Error("cosignature was stored despite the mirror refusing the checkpoint")
		}

		err = cosignWith(t, p, p.mirrors[0])
		if err == nil {
			t.Error("cosigning subtrees with a mirror refusing them = nil error, want error")
		}
		if subtree.Mirrored() {
			t.Error("subtree signature was stored despite the mirror refusing it")
		}
	})
}

// TestPublishRetriesStore checks that a checkpoint whose cosignature could not
// be stored is submitted again on the next pass.
func TestPublishRetriesStore(t *testing.T) {
	latest, _ := testCheckpoint(t)
	checkpoints := &fakeCheckpointDB{latest: latest, storeErr: errors.New("database is away")}
	p := testPublisher(t, testKey(t), checkpoints)

	err := publishTo(t, p, p.mirrors[0])
	if err == nil {
		t.Fatal("publish with the store failing = nil error, want error")
	}
	if latest.Mirrored() {
		t.Fatal("cosignature was stored despite the store failing")
	}

	err = publishTo(t, p, p.mirrors[0])
	if err != nil {
		t.Fatalf("publishTo() after the store failed once: %s", err)
	}
	if !latest.Mirrored() {
		t.Error("cosignature was not stored on the pass after the store failed")
	}

	test.AssertMetricWithLabelsEquals(t, p.metrics.operationsTotal, prometheus.Labels{"mirror": mirrorID, "operation": "submit_checkpoint", "result": "store_failed"}, 1)
	test.AssertMetricWithLabelsEquals(t, p.metrics.operationsTotal, prometheus.Labels{"mirror": mirrorID, "operation": "submit_checkpoint", "result": "success"}, 1)
}

// TestPublishAfterRestart checks that a new publisher, which does not know what
// it submitted before, submits the latest checkpoint to the mirror even though
// it is already cosigned, and leaves the stored cosignature alone.
func TestPublishAfterRestart(t *testing.T) {
	existingMirrorID := "existing.cosigner"
	latest, _ := testCheckpoint(t)
	latest.MirrorID = &existingMirrorID
	latest.MirrorSignature = []byte("already-signed-bruh")
	p := testPublisher(t, testKey(t), &fakeCheckpointDB{latest: latest})

	err := publishTo(t, p, p.mirrors[0])
	if err != nil {
		t.Fatalf("publishTo(): %s", err)
	}
	mirrored, _, err := p.mirrors[0].LatestCheckpoint(t.Context(), testLogID.Origin())
	if err != nil {
		t.Fatalf("mirror did not receive the checkpoint: %s", err)
	}
	if mirrored.Tree.N != 512 {
		t.Errorf("mirror is at size %d, want 512", mirrored.Tree.N)
	}
	if string(latest.MirrorSignature) != "already-signed-bruh" {
		t.Errorf("existing cosignature was replaced: %q", latest.MirrorSignature)
	}

	// The mirror now refuses the checkpoint, so another pass succeeds only if
	// it skips the checkpoint it already completed.
	p.mirrors[0].Mirror = refusingMirror(t, testKey(t))
	err = publishTo(t, p, p.mirrors[0])
	if err != nil {
		t.Fatalf("publishTo() again: %s", err)
	}
}

// sourceLog is a published source log in fake tile storage, with an earlier
// published tree so tests can exercise consistency proofs between the two.
type sourceLog struct {
	fs3        *bs3test.FakeS3
	older      tlog.Tree
	newer      tlog.Tree
	cp         *checkpoint.Checkpoint
	signedNote []byte
	ca         *cosignature.Cosigner

	// mirror cosigns with mirrorKey. The lines are its checkpoint and subtree
	// cosignatures over the newer tree, the latter carrying subtreeSignature.
	mirrorKey                 *mldsa.PrivateKey
	mirror                    *mtpublishertest.TestMirror
	checkpointCosignatureLine []byte
	subtreeCosignatureLine    []byte
	subtreeSignature          []byte
}

const testTilePrefix = "44947.4.1/3"

// serveMirrorCheckpoint serves the newer tree's checkpoint with the mirror's
// cosignature at the path c2sp.org/tlog-mirror puts it.
func (s *sourceLog) serveMirrorCheckpoint(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	expectPath := fmt.Sprintf("/%x/checkpoint", sha256.Sum256([]byte(s.cp.Origin)))
	if r.URL.Path != expectPath {
		t.Errorf("GET %s, want %s", r.URL.Path, expectPath)
		http.NotFound(w, r)
		return
	}
	w.Write(append(slices.Clone(s.signedNote), s.checkpointCosignatureLine...))
	w.Write(greaseLine)
}

// greaseLine is a signature line by an unknown key, which some logs and mirrors
// add to their checkpoints so that clients ignore unknown keys.
var greaseLine = []byte("— grease.invalid " + base64.StdEncoding.EncodeToString(make([]byte, 4+8+mldsa.MLDSA44SignatureSize)) + "\n")

// newSourceLog publishes a 300 entry tree and grows it to 700 entries,
// returning the storage and the newer tree's checkpoint text.
func newSourceLog(t *testing.T) *sourceLog {
	t.Helper()
	fs3 := bs3test.New()
	f := &tiles.Frontier{}
	grow := func(n int64) tlog.Tree {
		t.Helper()
		for range n {
			_, err := f.AppendEntry(&entry.MTCLogEntry{}, &pubkey.MTCPublicKey{})
			if err != nil {
				t.Fatalf("AppendEntry: %s", err)
			}
		}
		err := f.Publish(t.Context(), fs3, testTilePrefix)
		if err != nil {
			t.Fatalf("Publish: %s", err)
		}
		return tlog.Tree{N: f.TreeSize(), Hash: f.RootHash()}
	}
	older := grow(300)
	newer := grow(400)
	cp := &checkpoint.Checkpoint{Origin: "oid/1.3.6.1.4.1." + mtcLogID, Tree: newer}

	caSeed := make([]byte, 32)
	for i := range caSeed {
		caSeed[i] = byte(i + 101)
	}
	caKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), caSeed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %s", err)
	}
	ca, err := cosignature.NewCosigner(testLogID.CAID(), testLogID.Origin(), caKey)
	if err != nil {
		t.Fatalf("NewCosigner: %s", err)
	}
	caLine, err := ca.CosignCheckpoint(newer, time.Now())
	if err != nil {
		t.Fatalf("CosignCheckpoint: %s", err)
	}
	signedNote, err := cp.SignedNote(caLine)
	if err != nil {
		t.Fatalf("SignedNote: %s", err)
	}

	mirrorSeed := make([]byte, 32)
	for i := range mirrorSeed {
		mirrorSeed[i] = byte(i + 201)
	}
	mirrorKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mirrorSeed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %s", err)
	}
	mirror, err := mtpublishertest.NewTestMirror(mirrorID, cp.Origin, mirrorKey)
	if err != nil {
		t.Fatalf("NewTestMirror: %s", err)
	}
	mirrorVerifier, err := cosignature.NewVerifier(mirrorOID, mirrorKey.PublicKey())
	if err != nil {
		t.Fatalf("NewVerifier: %s", err)
	}
	// A witness cosigns its checkpoint at the current time, which the
	// TestMirror cannot, so the line is signed by hand.
	message, err := (&cosigned.Subtree{
		CosignerName: mirrorVerifier.Name(),
		Timestamp:    1_700_000_000,
		LogOrigin:    cp.Origin,
		Start:        0,
		End:          newer.N,
		SubtreeHash:  newer.Hash,
	}).Marshal()
	if err != nil {
		t.Fatalf("Marshal: %s", err)
	}
	checkpointSignature, err := mirrorKey.Sign(nil, message, nil)
	if err != nil {
		t.Fatalf("Sign: %s", err)
	}

	// Create a duplicate mirror cosigner just for the purposes of calling SignatureLine().
	mirrorCosigner, err := cosignature.NewCosigner(mirrorOID, cp.Origin, mirrorKey)
	if err != nil {
		t.Fatalf("NewCosigner: %s", err)
	}
	checkpointCosignatureLine, err := mirrorCosigner.SignatureLine(1_700_000_000, checkpointSignature)
	if err != nil {
		t.Fatalf("SignatureLine: %s", err)
	}

	_, err = mirror.SubmitCheckpoint(t.Context(), cp, signedNote)
	if err != nil {
		t.Fatalf("SubmitCheckpoint: %s", err)
	}
	subtreeSignature, err := mirror.CosignSubtree(t.Context(), cp, checkpointCosignatureLine, 0, cp.Tree.N, cp.Tree.Hash)
	if err != nil {
		t.Fatalf("CosignSubtree: %s", err)
	}
	subtreeCosignatureLine, err := mirrorCosigner.SignatureLine(0, subtreeSignature)
	if err != nil {
		t.Fatalf("SignatureLine: %s", err)
	}

	return &sourceLog{
		fs3: fs3, older: older, newer: newer, cp: cp, signedNote: signedNote, ca: ca,
		mirrorKey: mirrorKey, mirror: mirror, checkpointCosignatureLine: checkpointCosignatureLine, subtreeCosignatureLine: subtreeCosignatureLine, subtreeSignature: subtreeSignature,
	}
}

// signSubtreeServer serves the newer tree's checkpoint and answers sign-subtree
// for the subtree [start, end) with hash subtreeHash with signature, after checking
// the request's proof against the newer tree.
func (s *sourceLog) signSubtreeServer(t *testing.T, start, end int64, subtreeHash tlog.Hash, signature []byte) *httptest.Server {
	t.Helper()
	referenceCheckpoint, err := s.cp.SignedNote(s.checkpointCosignatureLine)
	if err != nil {
		t.Fatalf("SignedNote: %s", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			s.serveMirrorCheckpoint(t, w, r)
			return
		}
		if r.URL.Path != "/sign-subtree" {
			t.Errorf("unexpected request to %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		header, note, ok := bytes.Cut(requestBody(t, r), []byte("\n\n"))
		if !ok || !bytes.Equal(note, referenceCheckpoint) {
			t.Errorf("sign-subtree note %q, want the mirror's checkpoint with its line alone %q", note, referenceCheckpoint)
		}
		lines := strings.Split(string(header), "\n")
		expectHeader := fmt.Sprintf("subtree %d %d\n%s", start, end, subtreeHash)
		if len(lines) < 2 || strings.Join(lines[:2], "\n") != expectHeader {
			t.Errorf("sign-subtree header %q does not begin with %q", header, expectHeader)
			http.Error(w, "bad subtree", http.StatusBadRequest)
			return
		}
		proof := make([]tlog.Hash, len(lines)-2)
		for i, l := range lines[2:] {
			h, err := tlog.ParseHash(l)
			if err != nil {
				t.Errorf("proof line %q: %s", l, err)
				http.Error(w, "bad proof line", http.StatusBadRequest)
				return
			}
			proof[i] = h
		}
		if !subtree.VerifyConsistency(start, end, s.newer.N, proof, subtreeHash, s.newer.Hash) {
			t.Errorf("client's subtree proof for [%d, %d) does not verify against the tree of size %d", start, end, s.newer.N)
			http.Error(w, "bad proof", http.StatusBadRequest)
			return
		}
		w.Write([]byte(base64.StdEncoding.EncodeToString(signature) + "\n"))
	}))
}

// TestMirrorCosignPartialSubtree checks that a subtree that does not start at
// 0 is proven against the mirror's checkpoint and its signature verified over
// that subtree.
func TestMirrorCosignPartialSubtree(t *testing.T) {
	source := newSourceLog(t)
	indexes := make([]int64, 0, 128)
	for i := range int64(128) {
		indexes = append(indexes, tlog.StoredHashIndex(0, 256+i))
	}
	leaves, err := tlog.TileHashReader(source.newer, tiles.NewTileReader(t.Context(), source.fs3, testTilePrefix)).ReadHashes(indexes)
	if err != nil {
		t.Fatalf("reading leaf hashes: %s", err)
	}
	partialHash := subtree.MTH(leaves)
	partialSignature, err := source.mirror.CosignSubtree(t.Context(), source.cp, source.checkpointCosignatureLine, 256, 384, partialHash)
	if err != nil {
		t.Fatalf("CosignSubtree: %s", err)
	}
	srv := source.signSubtreeServer(t, 256, 384, partialHash, partialSignature)
	defer srv.Close()

	m, err := NewMirrorClient(srv.URL, srv.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	mirrored, mirrorLine, err := m.LatestCheckpoint(t.Context(), source.cp.Origin)
	if err != nil {
		t.Fatalf("LatestCheckpoint: %s", err)
	}
	subtreeSignature, err := m.CosignSubtree(t.Context(), mirrored, mirrorLine, 256, 384, partialHash)
	if err != nil {
		t.Fatalf("CosignSubtree: %s", err)
	}
	if !bytes.Equal(subtreeSignature, partialSignature) {
		t.Errorf("CosignSubtree = %x, want the mirror's %x", subtreeSignature, partialSignature)
	}
}

// TestSourceEntryPackage checks the first package of an upload that does not
// begin on a package boundary: it must carry only the entries from
// EntriesStart, with a subtree consistency proof for the whole package subtree
// from SubtreeStart.
func TestSourceEntryPackage(t *testing.T) {
	source := newSourceLog(t)
	packages, err := mirror.Packages(300, source.newer.N, mirror.MaxPackagesPerRequest)
	if err != nil {
		t.Fatalf("Packages: %s", err)
	}
	p := packages[0]
	if p.EntriesStart == p.SubtreeStart {
		t.Fatalf("Packages(300, %d)[0] = %+v, want a package carrying entries from past its subtree start", source.newer.N, p)
	}

	body, err := NewSource(source.fs3, testTilePrefix).entryPackage(t.Context(), source.newer, p)
	if err != nil {
		t.Fatalf("entryPackage: %s", err)
	}
	rest := cryptobyte.String(body)
	var entries []cryptobyte.String
	for range p.End - p.EntriesStart {
		var e cryptobyte.String
		if !rest.ReadUint16LengthPrefixed(&e) {
			t.Fatalf("entry package holds fewer than %d entries", p.End-p.EntriesStart)
		}
		entries = append(entries, e)
	}
	var numHashes uint8
	if !rest.ReadUint8(&numHashes) {
		t.Fatal("entry package ends before num_hashes")
	}
	proof := make([]tlog.Hash, numHashes)
	for i := range proof {
		if !rest.CopyBytes(proof[i][:]) {
			t.Fatalf("entry package ends inside proof hash %d", i)
		}
	}
	if !rest.Empty() {
		t.Errorf("entry package has %d trailing bytes", len(rest))
	}

	indexes := make([]int64, 0, p.End-p.SubtreeStart)
	for i := p.SubtreeStart; i < p.End; i++ {
		indexes = append(indexes, tlog.StoredHashIndex(0, i))
	}
	reader := tlog.TileHashReader(source.newer, tiles.NewTileReader(t.Context(), source.fs3, testTilePrefix))
	leaves, err := reader.ReadHashes(indexes)
	if err != nil {
		t.Fatalf("reading leaf hashes: %s", err)
	}
	for i, e := range entries {
		if tlog.RecordHash(e) != leaves[p.EntriesStart-p.SubtreeStart+int64(i)] {
			t.Errorf("entry %d of the package does not hash to leaf %d", i, p.EntriesStart+int64(i))
		}
	}
	if !subtree.VerifyConsistency(p.SubtreeStart, p.End, source.newer.N, proof, subtree.MTH(leaves), source.newer.Hash) {
		t.Errorf("subtree consistency proof for [%d, %d) does not verify against the tree of size %d", p.SubtreeStart, p.End, source.newer.N)
	}
}

// requestBody reads a request body, requiring gzip compression on add-entries
// requests.
func requestBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	if r.URL.Path == "/add-entries" && r.Header.Get("Content-Encoding") != "gzip" {
		t.Error("add-entries request is not gzip compressed")
	}
	reader := io.Reader(r.Body)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("opening request body: %s", err)
			return nil
		}
		reader = zr
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Errorf("reading request body: %s", err)
		return nil
	}
	return body
}

// parseUploadHeader pulls upload_start and the ticket out of an add-entries
// request body.
func parseUploadHeader(t *testing.T, body []byte) (int64, []byte) {
	t.Helper()
	originLen := int(body[0])
	rest := body[1+originLen:]
	uploadStart := int64(binary.BigEndian.Uint64(rest[:8])) //nolint:gosec // G115: the client writes upload_start from an int64 entry index.
	ticketLen := int(binary.BigEndian.Uint16(rest[16:18]))
	return uploadStart, rest[18 : 18+ticketLen]
}

// TestMirrorCosign drives the client through a scripted exchange. The mirror
// answers the first add-checkpoint with "409 Conflict" at size 300 so the
// client must prove consistency from there, then answers the first add-entries
// with "202 Accepted" at entry 512 and a ticket the client must echo before the
// "200 Success" carrying the cosignature line, which the client presents at
// sign-subtree for the subtree signature over the whole tree.
func TestMirrorCosign(t *testing.T) {
	source := newSourceLog(t)

	var addCheckpointCalls, addEntriesCalls, signSubtreeCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			source.serveMirrorCheckpoint(t, w, r)
			return
		}
		body := requestBody(t, r)
		switch r.URL.Path {
		case "/add-checkpoint":
			addCheckpointCalls++
			switch addCheckpointCalls {
			case 1:
				if !bytes.HasPrefix(body, []byte("old 0\n\n")) {
					t.Errorf("first add-checkpoint body %q does not claim old size 0 with an empty proof", body)
				}
				w.Header().Set("Content-Type", "text/x.tlog.size")
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, "300\n")
			default:
				header, _, ok := bytes.Cut(body, []byte("\n\n"))
				lines := strings.Split(string(header), "\n")
				if !ok || lines[0] != "old 300" {
					t.Errorf("second add-checkpoint body %q does not claim old size 300", body)
					http.Error(w, "bad old size", http.StatusBadRequest)
					return
				}
				proof := make(tlog.TreeProof, len(lines)-1)
				for i, l := range lines[1:] {
					h, err := tlog.ParseHash(l)
					if err != nil {
						t.Errorf("proof line %q: %s", l, err)
						http.Error(w, "bad proof line", http.StatusBadRequest)
						return
					}
					proof[i] = h
				}
				err := tlog.CheckTree(proof, source.newer.N, source.newer.Hash, source.older.N, source.older.Hash)
				if err != nil {
					t.Errorf("client's consistency proof does not verify: %s", err)
				}
			}
		case "/add-entries":
			addEntriesCalls++
			uploadStart, ticket := parseUploadHeader(t, body)
			switch addEntriesCalls {
			case 1:
				if uploadStart != 0 || len(ticket) != 0 {
					t.Errorf("first add-entries upload_start = %d ticket = %q, want 0 and empty", uploadStart, ticket)
				}
				w.Header().Set("Content-Type", "text/x.tlog.mirror-info")
				w.WriteHeader(http.StatusAccepted)
				fmt.Fprint(w, "700\n512\n"+base64.StdEncoding.EncodeToString([]byte("resume"))+"\n")
			default:
				if uploadStart != 512 || string(ticket) != "resume" {
					t.Errorf("second add-entries upload_start = %d ticket = %q, want 512 and \"resume\"", uploadStart, ticket)
				}
				w.Write(source.checkpointCosignatureLine)
			}
		case "/sign-subtree":
			signSubtreeCalls++
			header, note, ok := bytes.Cut(body, []byte("\n\n"))
			expectHeader := fmt.Sprintf("subtree 0 %d\n%s", source.newer.N, source.newer.Hash)
			if !ok || string(header) != expectHeader {
				t.Errorf("sign-subtree header %q, want %q", header, expectHeader)
			}
			if !bytes.HasSuffix(note, source.checkpointCosignatureLine) {
				t.Errorf("sign-subtree note %q does not end with the add-entries cosignature line", note)
			}
			w.Write([]byte(base64.StdEncoding.EncodeToString(source.subtreeSignature) + "\n"))
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	m, err := NewMirrorClient(srv.URL, srv.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	checkpointCosignatureLine, err := m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err != nil {
		t.Fatalf("SubmitCheckpoint: %s", err)
	}
	mirrored, mirrorLine, err := m.LatestCheckpoint(t.Context(), source.cp.Origin)
	if err != nil {
		t.Fatalf("LatestCheckpoint: %s", err)
	}
	subtreeSignature, err := m.CosignSubtree(t.Context(), mirrored, mirrorLine, 0, source.cp.Tree.N, source.cp.Tree.Hash)
	if err != nil {
		t.Fatalf("CosignSubtree: %s", err)
	}
	if !bytes.Equal(checkpointCosignatureLine, source.checkpointCosignatureLine) {
		t.Errorf("SubmitCheckpoint checkpoint cosignature line = %q, want the add-entries line %q", checkpointCosignatureLine, source.checkpointCosignatureLine)
	}
	if !bytes.Equal(subtreeSignature, source.subtreeSignature) {
		t.Errorf("CosignSubtree = %x, want the mirror's %x", subtreeSignature, source.subtreeSignature)
	}
	if addCheckpointCalls != 2 || addEntriesCalls != 2 || signSubtreeCalls != 1 {
		t.Errorf("mirror saw %d add-checkpoint, %d add-entries, and %d sign-subtree calls, want 2, 2, and 1", addCheckpointCalls, addEntriesCalls, signSubtreeCalls)
	}
	for _, want := range []struct {
		endpoint, code string
	}{
		{"add-checkpoint", "409"},
		{"add-checkpoint", "200"},
		{"add-entries", "202"},
		{"add-entries", "200"},
		{"checkpoint", "200"},
		{"sign-subtree", "200"},
	} {
		test.AssertMetricWithLabelsEquals(t, m.metrics.httpResponses, prometheus.Labels{"mirror": mirrorID, "endpoint": want.endpoint, "code": want.code}, 1)
	}
	test.AssertMetricWithLabelsEquals(t, m.metrics.entriesUploaded, prometheus.Labels{"mirror": mirrorID}, 700)
	test.AssertMetricWithLabelsEquals(t, m.metrics.requestDurations, prometheus.Labels{"mirror": mirrorID, "endpoint": "add-entries"}, 2)
}

// TestMirrorCosignAlreadyMirrored covers a publisher starting over against a
// mirror that already holds every entry: add-checkpoint at the mirror's own
// size with an empty proof, then an empty add-entries upload once the mirror
// advertises a next entry equal to the tree size.
func TestMirrorCosignAlreadyMirrored(t *testing.T) {
	source := newSourceLog(t)
	line := string(source.checkpointCosignatureLine)

	var addEntriesCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := requestBody(t, r)
		switch r.URL.Path {
		case "/add-checkpoint":
			if bytes.HasPrefix(body, []byte("old 0\n\n")) {
				w.Header().Set("Content-Type", "text/x.tlog.size")
				w.WriteHeader(http.StatusConflict)
				fmt.Fprintf(w, "%d\n", source.newer.N)
				return
			}
			expect := fmt.Sprintf("old %d\n\n", source.newer.N)
			if !bytes.HasPrefix(body, []byte(expect)) {
				t.Errorf("add-checkpoint body %q does not claim old size %d with an empty proof", body, source.newer.N)
			}
		case "/add-entries":
			addEntriesCalls++
			uploadStart, _ := parseUploadHeader(t, body)
			if addEntriesCalls == 1 {
				w.Header().Set("Content-Type", "text/x.tlog.mirror-info")
				w.WriteHeader(http.StatusAccepted)
				fmt.Fprintf(w, "%d\n%d\n\n", source.newer.N, source.newer.N)
				return
			}
			if uploadStart != source.newer.N {
				t.Errorf("second add-entries upload_start = %d, want %d", uploadStart, source.newer.N)
			}
			fmt.Fprint(w, line)
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	m, err := NewMirrorClient(srv.URL, srv.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	got, err := m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err != nil {
		t.Fatalf("SubmitCheckpoint: %s", err)
	}
	if !bytes.Equal(got, source.checkpointCosignatureLine) {
		t.Errorf("SubmitCheckpoint = %q, want the add-entries line %q", got, source.checkpointCosignatureLine)
	}
	if addEntriesCalls != 2 {
		t.Errorf("mirror saw %d add-entries calls, want 2", addEntriesCalls)
	}
	test.AssertMetricWithLabelsEquals(t, m.metrics.entriesUploaded, prometheus.Labels{"mirror": mirrorID}, float64(source.newer.N))
}

// TestMirrorCosignErrors covers the client's failure paths, with a mirror that
// refuses the checkpoint, a mirror demanding an upload_end the checkpoint
// cannot satisfy, and an unreachable mirror.
func TestMirrorCosignErrors(t *testing.T) {
	_, err := NewMirrorClient("", "http://mirror.example", NewSource(nil, testTilePrefix), mirrorID, testKey(t).PublicKey(), 10*time.Second, testMetrics(t))
	if err == nil {
		t.Error("NewMirrorClient with an empty base URL = nil error, want error")
	}
	_, err = NewMirrorClient("http://mirror.example", "", NewSource(nil, testTilePrefix), mirrorID, testKey(t).PublicKey(), 10*time.Second, testMetrics(t))
	if err == nil {
		t.Error("NewMirrorClient with an empty monitoring prefix = nil error, want error")
	}

	source := newSourceLog(t)
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "checkpoint refused", http.StatusForbidden)
	}))
	defer refusing.Close()
	m, err := NewMirrorClient(refusing.URL, refusing.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil {
		t.Fatal("SubmitCheckpoint against a refusing mirror = nil error, want error")
	}
	if !strings.Contains(err.Error(), "checkpoint refused") {
		t.Errorf("SubmitCheckpoint error %q does not carry the mirror's response", err)
	}

	overshooting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/add-checkpoint" {
			return
		}
		w.Header().Set("Content-Type", "text/x.tlog.mirror-info")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "%d\n%d\n\n", source.newer.N, source.newer.N+1)
	}))
	defer overshooting.Close()
	m, err = NewMirrorClient(overshooting.URL, overshooting.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil {
		t.Fatal("SubmitCheckpoint against a mirror wanting upload_start past the tree size = nil error, want error")
	}
	if !strings.Contains(err.Error(), "upload_start") {
		t.Errorf("SubmitCheckpoint error %q does not name upload_start", err)
	}

	mismatched := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/add-checkpoint" {
			return
		}
		w.Header().Set("Content-Type", "text/x.tlog.mirror-info")
		w.WriteHeader(http.StatusConflict)
		fmt.Fprint(w, "9000\n0\n\n")
	}))
	defer mismatched.Close()
	m, err = NewMirrorClient(mismatched.URL, mismatched.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil || !strings.Contains(err.Error(), "upload_end") {
		t.Errorf("SubmitCheckpoint against a mismatched mirror = %s, want an upload_end error", err)
	}

	conflicting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/x.tlog.size")
		w.WriteHeader(http.StatusConflict)
		fmt.Fprintf(w, "%d\n", source.older.N)
	}))
	defer conflicting.Close()
	m, err = NewMirrorClient(conflicting.URL, conflicting.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil || !strings.Contains(err.Error(), "after retrying") {
		t.Errorf("SubmitCheckpoint against a mirror that keeps answering 409 = %s, want an error after one retry", err)
	}

	// A mirror that answers 202 without saving any package, which the spec
	// rules out, so the upload must end rather than loop.
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/add-checkpoint" {
			return
		}
		uploadStart, _ := parseUploadHeader(t, requestBody(t, r))
		w.Header().Set("Content-Type", "text/x.tlog.mirror-info")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "%d\n%d\n\n", source.newer.N, uploadStart)
	}))
	defer stalled.Close()
	m, err = NewMirrorClient(stalled.URL, stalled.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil || !strings.Contains(err.Error(), "no progress") {
		t.Errorf("SubmitCheckpoint against a mirror that accepts nothing = %s, want a no progress error", err)
	}

	// A checkpoint smaller than the mirror's last cosigned size is a rolled
	// back log, not something to submit.
	accepting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer accepting.Close()
	m, err = NewMirrorClient(accepting.URL, accepting.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil || !strings.Contains(err.Error(), "no cosignature lines") {
		t.Errorf("SubmitCheckpoint against a mirror answering add-entries with an empty 200 = %s, want an error", err)
	}
	m.oldSize = source.newer.N + 1
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil || !strings.Contains(err.Error(), "already holds") {
		t.Errorf("SubmitCheckpoint for a tree smaller than the mirror's size = %s, want an error", err)
	}

	unreachable, err := NewMirrorClient("http://127.0.0.1:1", "http://127.0.0.1:1", NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = unreachable.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil {
		t.Error("SubmitCheckpoint against an unreachable mirror = nil error, want error")
	}
	test.AssertMetricWithLabelsEquals(t, unreachable.metrics.httpResponses, prometheus.Labels{"mirror": mirrorID, "endpoint": "add-checkpoint", "code": "request_failed"}, 1)

	// A mirror that cosigns the checkpoint with a zero timestamp.
	undated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/add-checkpoint" {
			return
		}
		w.Write(source.subtreeCosignatureLine)
	}))
	defer undated.Close()
	m, err = NewMirrorClient(undated.URL, undated.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	_, err = m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err == nil || !strings.Contains(err.Error(), "zero timestamp") {
		t.Errorf("SubmitCheckpoint with a zero timestamp checkpoint cosignature = %s, want a zero timestamp error", err)
	}

	// A mirror that answers add-entries with a line by another key as well.
	greased := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/add-checkpoint" {
			return
		}
		w.Write(append(slices.Clone(source.checkpointCosignatureLine), greaseLine...))
	}))
	defer greased.Close()
	m, err = NewMirrorClient(greased.URL, greased.URL, NewSource(source.fs3, testTilePrefix), mirrorID, source.mirrorKey.PublicKey(), 10*time.Second, testMetrics(t))
	if err != nil {
		t.Fatalf("NewMirrorClient: %s", err)
	}
	checkpointCosignatureLine, err := m.SubmitCheckpoint(t.Context(), source.cp, source.signedNote)
	if err != nil {
		t.Errorf("SubmitCheckpoint with a line by another key in the add-entries response: %s", err)
	}
	if !bytes.Equal(checkpointCosignatureLine, source.checkpointCosignatureLine) {
		t.Errorf("SubmitCheckpoint with a line by another key in the add-entries response = %q, want the mirror's line %q", checkpointCosignatureLine, source.checkpointCosignatureLine)
	}

	// A mirror whose checkpoint does not include the subtree yet.
	_, err = m.CosignSubtree(t.Context(), &checkpoint.Checkpoint{Origin: source.cp.Origin, Tree: source.older}, nil, 0, source.cp.Tree.N, source.cp.Tree.Hash)
	if err == nil || !strings.Contains(err.Error(), "does not include") {
		t.Errorf("CosignSubtree against a mirror behind the subtree = %s, want an error", err)
	}

	// A mirror whose checkpoint at the subtree's size has a different root.
	_, err = m.CosignSubtree(t.Context(), &checkpoint.Checkpoint{Origin: source.cp.Origin, Tree: tlog.Tree{N: source.newer.N, Hash: source.older.Hash}}, nil, 0, source.cp.Tree.N, source.cp.Tree.Hash)
	if err == nil || !strings.Contains(err.Error(), "root hash") {
		t.Errorf("CosignSubtree against a mirror with a different root = %s, want a root hash error", err)
	}
}
