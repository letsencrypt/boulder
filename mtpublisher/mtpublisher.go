package mtpublisher

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/trees/checkpoint"
	"github.com/letsencrypt/boulder/trees/cosignature"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/treedb"
)

// Mirror cosigns checkpoints, requiring the entries they commit to before
// signing.
//
// https://c2sp.org/tlog-cosignature
type Mirror interface {
	// ID returns the mirror's cosigner ID.
	ID() string
	// SubmitCheckpoint submits the log's signed note for cp and returns the
	// mirror's cosignature line, verified against the mirror's key.
	SubmitCheckpoint(ctx context.Context, cp *checkpoint.Checkpoint, signedNote []byte) ([]byte, error)
	// LatestCheckpoint returns the mirror's checkpoint of the log with origin
	// and the mirror's cosignature line on it, verified against the mirror's
	// key. The mirror signs the subtrees the checkpoint includes.
	LatestCheckpoint(ctx context.Context, origin string) (*checkpoint.Checkpoint, []byte, error)
	// CosignSubtree returns the mirror's signature over the subtree [start,
	// end) of mirrored, the mirror's checkpoint from LatestCheckpoint,
	// verified against the mirror's key. It errors if the mirror's checkpoint
	// does not include the subtree.
	CosignSubtree(ctx context.Context, mirrored *checkpoint.Checkpoint, mirrorLine []byte, start, end int64, subtreeHash tlog.Hash) ([]byte, error)
}

type checkpointWork struct {
	latest     *treedb.CheckpointModel
	cp         *checkpoint.Checkpoint
	signedNote []byte
}

// publisherMirror is a mirror the publisher submits to.
type publisherMirror struct {
	Mirror
	// cosigner mirrors have their cosignatures stored and their subtrees
	// signed.
	cosigner bool
	// completed is the ID of the last checkpoint this mirror cosigned, so
	// that submitCheckpoint can skip it if a later tick reads it again.
	completed      int64
	nextCheckpoint chan checkpointWork
	// nextSubtrees is nil unless this is a cosigner mirror.
	nextSubtrees chan []*treedb.SubtreeModel
}

// mtpublisher obtains and stores its mirrors' cosignatures over the issuance
// log's latest checkpoint and the log's subtrees.
type mtpublisher struct {
	treedb     checkpointDB
	interval   time.Duration
	logID      *issuancelog.ID
	mirrors    []*publisherMirror
	caVerifier *cosignature.Verifier
	metrics    *MTPubMetrics
	log        blog.Logger
}

// New returns a publisher for the issuance log logID. It reconstructs each
// checkpoint's signed note from the stored MTCA signature, verified with
// caVerifier, and submits it to every mirror. It stores cosignatures from the
// cosigner mirrors only. metrics should be shared between Publisher and
// MirrorClient instances.
func New(checkpointDB checkpointDB, interval time.Duration, logID *issuancelog.ID, caVerifier *cosignature.Verifier, cosigners, submitOnly []Mirror, metrics *MTPubMetrics, log blog.Logger) (*mtpublisher, error) {
	if interval <= 0 {
		return nil, fmt.Errorf("interval must be positive, got %s", interval)
	}
	if caVerifier == nil {
		return nil, errors.New("nil MTCA verifier")
	}
	if len(cosigners) == 0 {
		return nil, errors.New("no cosigner mirrors")
	}

	var mirrors []*publisherMirror
	for _, mirror := range cosigners {
		mirrors = append(mirrors, &publisherMirror{
			Mirror:         mirror,
			cosigner:       true,
			nextCheckpoint: make(chan checkpointWork, 1),
			nextSubtrees:   make(chan []*treedb.SubtreeModel),
		})
	}
	for _, mirror := range submitOnly {
		mirrors = append(mirrors, &publisherMirror{
			Mirror:         mirror,
			nextCheckpoint: make(chan checkpointWork, 1),
		})
	}

	return &mtpublisher{
		treedb:     checkpointDB,
		interval:   interval,
		logID:      logID,
		mirrors:    mirrors,
		caVerifier: caVerifier,
		metrics:    metrics,
		log:        log,
	}, nil
}

// checkpointDB is the subset of treedb.Impl the publisher uses, so tests can
// substitute their own.
type checkpointDB interface {
	LatestCheckpoint(ctx context.Context, mtcLogID string) (*treedb.CheckpointModel, error)
	AddMirrorSignature(ctx context.Context, id int64, mirrorID string, mirrorSignature []byte, mtcLogID string) error
	GetUnsignedSubtrees(ctx context.Context, mtcLogID string, limit int) ([]*treedb.SubtreeModel, error)
	AddSubtreeMirrorSignature(ctx context.Context, id int64, mirrorID string, mirrorSignature []byte, mtcLogID string) error
}

// publishCheckpoint reads the latest checkpoint and sends it to each mirror's
// checkpointWorker.
//
// Builds a checkpoint signed note to send the mirror based on the contents of
// the latest checkpoint in the DB.
func (p *mtpublisher) publishCheckpoint(ctx context.Context) error {
	latest, err := p.treedb.LatestCheckpoint(ctx, p.logID.String())
	if errors.Is(err, treedb.ErrIssuanceLogNotInitialized) {
		p.log.Info(ctx, "Waiting for MTC issuance log DB to be initialized", blog.MTCLogID(p.logID.String()))
		return nil
	}
	if err != nil {
		return fmt.Errorf("selecting the latest checkpoint: %w", err)
	}

	if len(latest.MTCASignature) == 0 {
		p.log.Info(ctx, "Waiting for latest checkpoint to have MTCA signature", blog.MTCLogID(p.logID.String()))
		return nil
	}

	err = p.publishCheckpointInner(latest)
	if err != nil {
		return fmt.Errorf("checkpoint ID %d (%s size %d hash %s): %v",
			latest.ID, latest.MTCLogID, latest.TreeSize, base64.StdEncoding.EncodeToString(latest.RootHash), err)
	}
	return nil
}

func (p *mtpublisher) publishCheckpointInner(latest *treedb.CheckpointModel) error {
	if len(latest.RootHash) != tlog.HashSize {
		return fmt.Errorf("root hash is %d bytes, want %d", len(latest.RootHash), tlog.HashSize)
	}

	// Assemble the checkpoint for submission to the mirrors.
	tree := tlog.Tree{N: latest.TreeSize, Hash: tlog.Hash(latest.RootHash)}
	cp := &checkpoint.Checkpoint{Origin: p.logID.Origin(), Tree: tree}

	// Reconstruct the signed note for submission to the mirrors, and verify
	// the MTCA signature before submitting it.
	signedNoteForMirror, err := cp.SignedNote(latest.MTCASignature)
	if err != nil {
		return fmt.Errorf("assembling signed note: %w", err)
	}
	_, _, err = checkpoint.Open(signedNoteForMirror, p.caVerifier)
	if err != nil {
		return fmt.Errorf("verifying signed note built from DB with MTCA signature: %w", err)
	}

	for _, mirror := range p.mirrors {
		// Discard the work waiting in the channel, if there is any, and then
		// send work. The channel has a buffer of one and no other sender, so
		// that the send never blocks and the newest work waits while the
		// receiver is busy. A non-blocking send on an unbuffered channel would
		// drop it unless the receiver was already waiting.
		select {
		case <-mirror.nextCheckpoint:
		default:
		}
		mirror.nextCheckpoint <- checkpointWork{latest: latest, cp: cp, signedNote: signedNoteForMirror}
	}
	return nil
}

// recordMirrorHasLatest wraps metrics updates together with an indicator update
// to mirror declaring latest.ID has been sent to the mirror, so subsequent
// passes skip it.
func (p *mtpublisher) recordMirrorHasLatest(mirror *publisherMirror, latest *treedb.CheckpointModel, result string) {
	mirror.completed = latest.ID
	p.metrics.mirrorSubmitTreeSize.With(prometheus.Labels{"mirror": mirror.ID()}).Set(float64(latest.TreeSize))
	p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirror.ID(), "operation": "submit_checkpoint", "result": result}).Inc()
	p.metrics.lastCheckpointCosigned.With(prometheus.Labels{"mirror": mirror.ID()}).SetToCurrentTime()
}

// submitCheckpoint submits the latest checkpoint to mirror and, if it is a
// cosigner mirror, stores the returned signature line.
func (p *mtpublisher) submitCheckpoint(ctx context.Context, mirror *publisherMirror, latest *treedb.CheckpointModel, cp *checkpoint.Checkpoint, signedNoteForMirror []byte) error {
	mirrorID := mirror.ID()
	if mirror.completed == latest.ID {
		return nil
	}

	observationStart := time.Now()
	// Submit the signed checkpoint to the mirror for cosigning.
	checkpointCosignatureLine, err := mirror.SubmitCheckpoint(ctx, cp, signedNoteForMirror)
	if err != nil {
		p.metrics.submitDurations.With(prometheus.Labels{"mirror": mirrorID, "result": "failed"}).Observe(time.Since(observationStart).Seconds())
		p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirrorID, "operation": "submit_checkpoint", "result": "failed"}).Inc()
		return fmt.Errorf("publishing checkpoint %d (%s size %d): %w", latest.ID, latest.MTCLogID, latest.TreeSize, err)
	}
	p.log.Info(ctx, "Published checkpoint to mirror",
		blog.MTCLogID(latest.MTCLogID),
		slog.Int64("id", latest.ID),
		slog.Int64("treesize", latest.TreeSize),
	)
	p.metrics.submitDurations.With(prometheus.Labels{"mirror": mirrorID, "result": "success"}).Observe(time.Since(observationStart).Seconds())
	if !mirror.cosigner {
		// submitOnly mirrors do not need to report a lastCheckpointCosigned
		// metric, so don't use recordMirrorHasLatest.
		mirror.completed = latest.ID
		p.metrics.mirrorSubmitTreeSize.With(prometheus.Labels{"mirror": mirrorID}).Set(float64(latest.TreeSize))
		p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirrorID, "operation": "submit_checkpoint", "result": "success"}).Inc()
		return nil
	}

	// Store the mirror's cosignature in the database.
	err = p.treedb.AddMirrorSignature(ctx, latest.ID, mirrorID, checkpointCosignatureLine, p.logID.String())
	if errors.Is(err, treedb.ErrAlreadyCosigned) {
		p.log.Info(ctx, "Received checkpoint cosignature from mirror",
			blog.MTCLogID(latest.MTCLogID),
			slog.Int64("id", latest.ID),
			slog.Int64("treesize", latest.TreeSize),
		)
		p.recordMirrorHasLatest(mirror, latest, "already_cosigned")
		return nil
	}
	if err != nil {
		p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirrorID, "operation": "submit_checkpoint", "result": "store_failed"}).Inc()
		return fmt.Errorf("storing checkpoint %d cosignature (%s size %d): %w", latest.ID, latest.MTCLogID, latest.TreeSize, err)
	}
	p.log.Info(ctx, "Received and stored checkpoint cosignature from mirror",
		blog.MTCLogID(latest.MTCLogID),
		slog.Int64("id", latest.ID),
		slog.Int64("treesize", latest.TreeSize),
	)
	p.recordMirrorHasLatest(mirror, latest, "success")
	return nil
}

// checkpointWorker submits each checkpoint it receives to mirror, until ctx is
// canceled. It logs each error with the operation and the mirror's ID.
func (p *mtpublisher) checkpointWorker(ctx context.Context, mirror *publisherMirror) {
	ctx = blog.ContextWith(ctx, slog.String("mirrorID", mirror.ID()))
	for {
		select {
		case <-ctx.Done():
			return
		case work := <-mirror.nextCheckpoint:
			if ctx.Err() != nil {
				return
			}
			err := p.submitCheckpoint(ctx, mirror, work.latest, work.cp, work.signedNote)
			if err != nil {
				p.log.Error(ctx, "Publish failed", err, slog.String("operation", "Publishing checkpoint"))
			}
		}
	}
}

// subtreeBatch is the number of unsigned subtrees cosignSubtrees takes per
// tick.
const subtreeBatch = 100

// cosignSubtrees reads the unsigned subtrees, newest first, up to subtreeBatch
// per tick, and sends them to each cosigner mirror's subtreeWorker that is
// waiting to receive.
func (p *mtpublisher) cosignSubtrees(ctx context.Context) error {
	subtrees, err := p.treedb.GetUnsignedSubtrees(ctx, p.logID.String(), subtreeBatch)
	if err != nil {
		return fmt.Errorf("selecting the unsigned subtrees of %s: %w", p.logID, err)
	}
	p.metrics.unsignedSubtrees.Set(float64(len(subtrees)))
	if len(subtrees) == 0 {
		return nil
	}
	for _, subtree := range subtrees {
		if len(subtree.MTCASignature) == 0 {
			return fmt.Errorf("subtree %d (%s [%d, %d)) has no MTCA signature", subtree.ID, subtree.MTCLogID, subtree.SubtreeStart, subtree.SubtreeEnd)
		}
		err = subtree.Valid()
		if err != nil {
			return fmt.Errorf("compliance problem: the MTCA signed an invalid subtree %d (%s [%d, %d)): %s", subtree.ID, subtree.MTCLogID, subtree.SubtreeStart, subtree.SubtreeEnd, err)
		}
		if !p.caVerifier.VerifySubtreeSignature(p.logID.Origin(), subtree.SubtreeStart, subtree.SubtreeEnd, tlog.Hash(subtree.SubtreeHash), subtree.MTCASignature) {
			return fmt.Errorf("subtree %d (%s [%d, %d)) MTCA signature does not verify", subtree.ID, subtree.MTCLogID, subtree.SubtreeStart, subtree.SubtreeEnd)
		}
	}

	for _, mirror := range p.mirrors {
		if !mirror.cosigner {
			continue
		}
		select {
		case mirror.nextSubtrees <- subtrees:
		default:
		}
	}
	return nil
}

// signSubtrees stores mirror's signature on each of subtrees that its
// checkpoint includes.
func (p *mtpublisher) signSubtrees(ctx context.Context, mirror *publisherMirror, subtrees []*treedb.SubtreeModel) error {
	mirrorID := mirror.ID()
	mirrored, mirrorLine, err := mirror.LatestCheckpoint(ctx, p.logID.Origin())
	if err != nil {
		p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirrorID, "operation": "fetch_checkpoint", "result": "failed"}).Inc()
		return fmt.Errorf("fetching the mirror's checkpoint of %s: %w", p.logID, err)
	}
	p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirrorID, "operation": "fetch_checkpoint", "result": "success"}).Inc()
	p.metrics.mirrorServedTreeSize.With(prometheus.Labels{"mirror": mirrorID}).Set(float64(mirrored.Tree.N))
	for _, subtree := range subtrees {
		if subtree.SubtreeEnd > mirrored.Tree.N {
			continue
		}

		err := p.signSubtree(ctx, mirror, mirrored, mirrorLine, subtree)
		if err != nil && !errors.Is(err, treedb.ErrAlreadyCosigned) {
			return fmt.Errorf("for subtree ID %d (%s [%d, %d)): %w",
				subtree.ID, subtree.MTCLogID, subtree.SubtreeStart, subtree.SubtreeEnd, err)
		}
		if err != nil && errors.Is(err, treedb.ErrAlreadyCosigned) {
			p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirrorID, "operation": "sign_subtree", "result": "already_cosigned"}).Inc()
		}
		storedInDB := !errors.Is(err, treedb.ErrAlreadyCosigned)
		p.log.Info(ctx, "Received mirror signature for subtree",
			blog.MTCLogID(subtree.MTCLogID),
			slog.Group("subtree",
				slog.Int64("id", subtree.ID),
				slog.Int64("start", subtree.SubtreeStart),
				slog.Int64("end", subtree.SubtreeEnd),
				slog.Bool("storedInDB", storedInDB),
			),
		)
		p.metrics.lastSubtreeSigned.With(prometheus.Labels{"mirror": mirrorID}).SetToCurrentTime()
		p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirrorID, "operation": "sign_subtree", "result": "success"}).Inc()
	}
	return nil
}

func (p *mtpublisher) signSubtree(ctx context.Context,
	mirror *publisherMirror,
	mirrorCheckpoint *checkpoint.Checkpoint,
	mirrorCosignatureLine []byte,
	subtree *treedb.SubtreeModel,
) error {
	subtreeSignature, err := mirror.CosignSubtree(ctx, mirrorCheckpoint, mirrorCosignatureLine, subtree.SubtreeStart, subtree.SubtreeEnd, tlog.Hash(subtree.SubtreeHash))
	if err != nil {
		p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirror.ID(), "operation": "sign_subtree", "result": "failed"}).Inc()
		return fmt.Errorf("fetching subtree signature from mirror: %w", err)
	}
	err = p.treedb.AddSubtreeMirrorSignature(ctx, subtree.ID, mirror.ID(), subtreeSignature, p.logID.String())
	if err != nil {
		p.metrics.operationsTotal.With(prometheus.Labels{"mirror": mirror.ID(), "operation": "sign_subtree", "result": "store_failed"}).Inc()
		return fmt.Errorf("storing subtree mirror cosignature in DB: %w", err)
	}
	return nil
}

// subtreeWorker receives batches of unsigned subtrees and has the mirror sign
// the ones its checkpoint includes, until ctx is canceled.
func (p *mtpublisher) subtreeWorker(ctx context.Context, mirror *publisherMirror) {
	ctx = blog.ContextWith(ctx, slog.String("mirrorID", mirror.ID()))
	for {
		select {
		case <-ctx.Done():
			return
		case subtrees := <-mirror.nextSubtrees:
			if ctx.Err() != nil {
				return
			}
			err := p.signSubtrees(ctx, mirror, subtrees)
			if err != nil {
				p.log.Error(ctx, "Publish failed", err, slog.String("operation", "Cosigning subtrees"))
			}
		}
	}
}

// Start runs a checkpointWorker for each mirror and a subtreeWorker for each
// cosigner mirror, and runs publishCheckpoint and cosignSubtrees at each
// interval, all concurrently, until ctx is canceled.
func (p *mtpublisher) Start(ctx context.Context) {
	var wg sync.WaitGroup
	for _, mirror := range p.mirrors {
		wg.Go(func() { p.checkpointWorker(ctx, mirror) })
		if mirror.cosigner {
			wg.Go(func() { p.subtreeWorker(ctx, mirror) })
		}
	}

	// At startup, the workers launched above may not be waiting to receive
	// yet, and a batch sent to a subtreeWorker that is not waiting is
	// dropped. Wait briefly before the first pass so that they are.
	time.Sleep(100 * time.Millisecond)

	wg.Go(func() { p.run(ctx, "Publishing checkpoint", p.publishCheckpoint) })
	wg.Go(func() { p.run(ctx, "Cosigning subtrees", p.cosignSubtrees) })
	wg.Wait()
}

// run calls operationFunc at each interval until ctx is canceled. It logs
// each error with the operation.
func (p *mtpublisher) run(ctx context.Context, operation string, operationFunc func(context.Context) error) {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		// Check for context cancellation before doing any work, in case the
		// last pass overran the tick and both cases were selectable at once.
		if ctx.Err() != nil {
			return
		}
		err := operationFunc(ctx)
		if err != nil {
			p.log.Error(ctx, "Publish failed", err, slog.String("operation", operation))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
