package mtca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jmhodges/clock"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/core"
	"github.com/letsencrypt/boulder/identifier"
	"github.com/letsencrypt/boulder/issuance"
	mtcapb "github.com/letsencrypt/boulder/mtca/proto"
	"github.com/letsencrypt/boulder/trees/checkpoint"
	"github.com/letsencrypt/boulder/trees/cosignature"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/subtree"
	"github.com/letsencrypt/boulder/trees/tiles"
	"github.com/letsencrypt/boulder/trees/treedb"
)

var ErrIssuanceLogAlreadyInitialized = errors.New("issuance log already initialized")
var ErrCheckpointNotReady = errors.New("not ready - no mirror signature")
var ErrCheckpointChanged = errors.New("served checkpoint is not the one this MTCA last wrote")

var _ mtcapb.MTCAServer = &mtca{}

type mtcaMetrics struct {
	issueAttempts           *prometheus.CounterVec
	lastSeqSuccessTimestamp *prometheus.GaugeVec
	pendingEntryPoolSize    *prometheus.GaugeVec
	sequenceBatchSize       prometheus.ObserverVec
	sequenceDuration        prometheus.ObserverVec
	sequenceTxDuration      prometheus.ObserverVec
	signatureDurations      prometheus.ObserverVec
	tileStoreDurations      prometheus.ObserverVec
	treeSize                *prometheus.GaugeVec
}

func newMTCAMetrics(register prometheus.Registerer, CAIDString string) *mtcaMetrics {
	issuerIssueAttempts := promauto.With(register).NewCounterVec(prometheus.CounterOpts{
		Name: "mtca_issue_attempts_total",
		Help: "Total count of Issue attempts, with result as success, or a selection of error reasons",
	}, []string{"issuer", "result"})
	issuerLastSeqSuccessTimestamp := promauto.With(register).NewGaugeVec(prometheus.GaugeOpts{
		Name: "mtca_last_sequence_success_timestamp_seconds",
		Help: "Timestamp of last sequence success",
	}, []string{"issuer"})
	issuerPendingEntryPoolSize := promauto.With(register).NewGaugeVec(prometheus.GaugeOpts{
		Name: "mtca_pending_entry_pool_size",
		Help: "Gauge over entries waiting to be sequenced",
	}, []string{"issuer"})
	issuerSequenceBatchSize := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name:    "mtca_sequence_batch_size",
		Buckets: []float64{1, 3, 5, 10, 20, 50, 75, 100},
		Help:    "Histogram of observations of batch sizes taken during sequence passes",
	}, []string{"issuer"})
	issuerSequenceDuration := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtca_sequence_pass_duration_seconds",
		Help: "Histogram of observations of complete sequence passes including the DB transaction and HSM signing operation",
	}, []string{"issuer", "result"})
	issuerSequenceTxDuration := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtca_sequence_transaction_duration_seconds",
		Help: "Histogram of observations DB transaction duration while sequencing",
	}, []string{"issuer", "result"})
	issuerSignatureDurations := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtca_signature_duration_seconds",
		Help: "Histogram of observations of HSM signing operation while sequencing",
	}, []string{"issuer", "type", "result"})
	issuerTileStoreDurations := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtca_tile_store_duration_seconds",
		Help: "Observations of tile store operation durations",
	}, []string{"issuer", "operation", "result"})
	issuerTreeSize := promauto.With(register).NewGaugeVec(prometheus.GaugeOpts{
		Name: "mtca_tree_size",
		Help: "Current merkle tree size",
	}, []string{"issuer"})

	// A consistent "issuer" label makes every MTCA metric more ergonomic
	// versus, for example, a deployment instance ID.
	issueAttempts := issuerIssueAttempts.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	lastSeqSuccessTimestamp := issuerLastSeqSuccessTimestamp.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	pendingEntryPoolSize := issuerPendingEntryPoolSize.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	sequenceBatchSize := issuerSequenceBatchSize.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	sequenceDuration := issuerSequenceDuration.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	sequenceTxDuration := issuerSequenceTxDuration.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	signatureDurations := issuerSignatureDurations.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	tileStoreDurations := issuerTileStoreDurations.MustCurryWith(prometheus.Labels{"issuer": CAIDString})
	treeSize := issuerTreeSize.MustCurryWith(prometheus.Labels{"issuer": CAIDString})

	return &mtcaMetrics{
		issueAttempts,
		lastSeqSuccessTimestamp,
		pendingEntryPoolSize,
		sequenceBatchSize,
		sequenceDuration,
		sequenceTxDuration,
		signatureDurations,
		tileStoreDurations,
		treeSize,
	}
}

// New creates a new MTCA service.
func New(
	issuer *issuance.Issuer,
	profiles map[string]*issuance.Profile,
	logID *issuancelog.ID,
	sequencingPeriod time.Duration,
	treeDB checkpointDB,
	s3c simpleS3,
	logger blog.Logger,
	registry *prometheus.Registry,
	clk clock.Clock,
) (*mtca, error) {
	if !issuer.Cert.IsMTC() {
		return nil, fmt.Errorf("not an MTC issuer: %s", issuer.Name())
	}
	if issuer.Cert.MTCAID().String() != logID.CAID().String() {
		return nil, fmt.Errorf("configured CA ID %q does not match issuer certificate CA ID %q", logID.CAID(), issuer.Cert.MTCAID())
	}

	if sequencingPeriod == 0 {
		return nil, errors.New("sequencingPeriod must be non-zero")
	}

	m := &mtca{
		issuer:   issuer,
		profiles: profiles,
		logID:    logID,
		pool:     &pool{maxSize: 100},

		sequencingPeriod: sequencingPeriod,

		treedb:  treeDB,
		s3c:     s3c,
		log:     logger,
		metrics: newMTCAMetrics(registry, logID.CAID().String()),
		clk:     clk,
	}

	cosigner, err := cosignature.NewCosigner(logID.CAID(), logID.Origin(), issuer.Signer)
	if err != nil {
		return nil, fmt.Errorf("creating CA cosigner: %s", err)
	}
	m.cosigner = cosigner

	pubKey, ok := issuer.Signer.Public().(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("issuer public key is %T, must be ML-DSA-44", issuer.Signer.Public())
	}
	verifier, err := cosignature.NewVerifier(logID.CAID(), pubKey)
	if err != nil {
		return nil, fmt.Errorf("creating CA verifier: %s", err)
	}
	m.verifier = verifier

	return m, nil
}

type mtca struct {
	mtcapb.UnimplementedMTCAServer

	issuer   *issuance.Issuer
	profiles map[string]*issuance.Profile
	logID    *issuancelog.ID
	cosigner *cosignature.Cosigner
	verifier *cosignature.Verifier

	// servedCheckpointETag guards writes of the checkpoint served from tile
	// storage. It holds the ETag from the last read or write. It is used to
	// ensure that writeCheckpoint replaces only the checkpoint this MTCA last
	// saw. It is empty until the first serve, which adopts the ETag of an
	// earlier checkpoint of ours if one is served.
	servedCheckpointETag string

	pool *pool

	// frontier contains all the tiles on the right edge of the tree.
	// It will be used to accumulate entries for writing to storage.
	// Not safe for concurrent reading and writing.
	frontier *tiles.Frontier

	sequencingPeriod time.Duration

	// TODO: decide whether we want to route this through the SA or an SA-like object,
	// or keep a direct DB connection from the MTCA.
	treedb  checkpointDB
	s3c     simpleS3
	log     blog.Logger
	metrics *mtcaMetrics
	clk     clock.Clock
}

// checkpointDB is the subset of treedb.Impl the MTCA uses, so tests can
// substitute their own.
type checkpointDB interface {
	LatestCheckpoint(ctx context.Context, mtcLogID string) (*treedb.CheckpointModel, error)
	InsertCheckpoint(ctx context.Context, c *treedb.CheckpointModel) error
	InsertSubtree(ctx context.Context, s *treedb.SubtreeModel) (int64, error)
	WithTransaction(ctx context.Context, f treedb.TxFunc) (any, error)
}

// simpleS3 matches the subset of the s3.Client interface which we use, to allow
// simpler mocking in tests.
type simpleS3 interface {
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	Bucket() string
}

// InitLog creates the database metadata for a new, empty log: one checkpoint and the row
// in `latestCheckpoint` that refers to it. Should only be run once in a log's lifetime.
func (m *mtca) InitLog(ctx context.Context) error {
	candidate := &tiles.Frontier{}

	_, err := candidate.AppendEntry(&entry.MTCLogEntry{}, &pubkey.MTCPublicKey{})
	if err != nil {
		return err
	}

	rootHash := candidate.RootHash()

	var caSig []byte
	var signedNote []byte
	_, err = m.treedb.WithTransaction(ctx, func(tx treedb.Tx) (any, error) {
		initialized, err := tx.AlreadyInitialized(ctx, m.logID.String())
		if err != nil {
			return nil, fmt.Errorf("checking log initialization state: %s", err)
		}
		if initialized {
			return nil, ErrIssuanceLogAlreadyInitialized
		}

		firstCheckpoint := &treedb.CheckpointModel{
			MTCLogID: m.logID.String(),
			TreeSize: candidate.TreeSize(),
			RootHash: rootHash[:],
		}

		caSig, signedNote, err = m.signCheckpoint(firstCheckpoint)
		if err != nil {
			return nil, err
		}

		firstCheckpoint.MTCASignature = caSig

		err = tx.InsertFirstCheckpoint(ctx, firstCheckpoint)
		if err != nil {
			return nil, err
		}

		return nil, nil
	})
	if err != nil {
		if errors.Is(err, ErrIssuanceLogAlreadyInitialized) {
			// The DB thinks the log is initialized; make sure the tiles are there.
			err2 := m.Preflight(ctx)
			if err2 != nil {
				return fmt.Errorf("DB is initialized but Preflight returns: %s", err2)
			}
			return err
		}
		return err
	}

	err = candidate.Publish(ctx, m.s3c, m.logID.TilePrefix())
	if err != nil {
		return err
	}

	m.frontier = candidate

	_, err = m.treedb.LatestCheckpoint(ctx, m.logID.String())
	if err != nil {
		return fmt.Errorf("fetching first checkpoint: %s", err)
	}

	err = m.serveCheckpoint(ctx, tlog.Tree{N: candidate.TreeSize(), Hash: rootHash}, signedNote)
	if errors.Is(err, ErrCheckpointChanged) {
		return fmt.Errorf("initializing issuance log for %s: a checkpoint is already served at s3://%s/%s, refusing to replace it: %w",
			m.logID.String(), m.s3c.Bucket(), m.logID.CheckpointPath(), err)
	}
	return err
}

// Preflight gets the latest checkpoint from the database, reads the
// corresponding frontier tiles from storage, and serves the checkpoint, in case
// a previous process stopped between publishing tiles and serving. It must be
// called on startup, before Loop().
func (m *mtca) Preflight(ctx context.Context) error {
	latest, err := m.treedb.LatestCheckpoint(ctx, m.logID.String())
	if err != nil {
		return err
	}
	frontier, err := tiles.LoadFrontier(ctx, m.s3c, latest.TreeSize, m.logID.TilePrefix())
	if err != nil {
		return err
	}

	tileBasedHash := frontier.RootHash()
	if !bytes.Equal(latest.RootHash, tileBasedHash[:]) {
		return fmt.Errorf("state mismatch: at tree size %d, DB contains RootHash %s, but frontier tiles calculate %s",
			latest.TreeSize,
			base64.StdEncoding.EncodeToString(latest.RootHash[:]),
			tileBasedHash)
	}

	// Preflight observation of tree size
	m.metrics.treeSize.With(prometheus.Labels{}).Set(float64(latest.TreeSize))

	m.frontier = frontier

	tree := tlog.Tree{N: latest.TreeSize, Hash: tlog.Hash(latest.RootHash)}
	signedNote, err := m.checkpointNote(tree, latest.MTCASignature)
	if err != nil {
		return err
	}
	return m.serveCheckpoint(ctx, tree, signedNote)
}

type pool struct {
	sync.RWMutex
	entries []pendingEntry
	maxSize int
}

// pendingEntry represents a pending entry in the pool, along with a channel to
// notify a pending RPC. Each pendingEntry carries an RA-generated eventID
type pendingEntry struct {
	eventID        string
	mtcle          *entry.MTCLogEntry
	mtcpk          *pubkey.MTCPublicKey
	expires        time.Time
	registrationID int64
	ch             chan<- issuanceNotification
}

func (p *pool) take() []pendingEntry {
	p.Lock()
	defer p.Unlock()
	ret := p.entries
	p.entries = nil
	return ret
}

func (p *pool) len() int {
	p.RLock()
	defer p.RUnlock()
	return len(p.entries)
}

func (p *pool) append(e pendingEntry) error {
	p.Lock()
	defer p.Unlock()
	if len(p.entries) >= p.maxSize {
		return fmt.Errorf("pool is full")
	}
	p.entries = append(p.entries, e)
	return nil
}

type issuanceNotification struct {
	serialNumber uint64
	// A reference to a row in the mtcmeta subtrees table.
	subtreeID int64
	// An issuance event identifier token originating in the RA
	eventID string
	errored bool
}

// Issue requests a TBSCertificateLogEntry be issued and returns after it's been sequenced into the log
// and a new checkpoint signed by the CA. It does not wait for a mirror cosignature.
//
// Safe for concurrent calls. Implements a gRPC method.
func (m *mtca) Issue(ctx context.Context, req *mtcapb.IssueRequest) (*mtcapb.IssueResponse, error) {
	if core.IsAnyNilOrZero(req.Pubkey, req.Identifiers, req.Profile, req.EventID, req.RegistrationID) {
		return nil, fmt.Errorf("invalid request")
	}
	key, err := x509.ParsePKIXPublicKey(req.Pubkey)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %s", err)
	}

	profile, ok := m.profiles[req.Profile]
	if !ok {
		return nil, fmt.Errorf("unrecognized profile name: %q", req.Profile)
	}

	notBefore, notAfter := profile.GenerateValidity(m.clk.Now())

	dnsNames, ipAddresses, err := identifier.FromProtoSlice(req.Identifiers).ToValues()
	if err != nil {
		return nil, err
	}

	// Placeholder serial; will be omitted from the TBSCertificateLogEntry.
	serial := [18]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18}

	lintCertBytes, _, err := m.issuer.Prepare(profile, &issuance.IssuanceRequest{
		PublicKey:   issuance.MarshalablePublicKey{PublicKey: key},
		Serial:      issuance.HexMarshalableBytes(serial[:]),
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
	})
	if err != nil {
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "prepare failure"}).Inc()
		return nil, fmt.Errorf("preparing x509 certificate: %s", err)
	}

	mtcle, err := entry.FromX509(lintCertBytes, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("generating MTCLogEntry: %s", err)
	}

	mtcpk, err := pubkey.FromCryptoPubkey(key)
	if err != nil {
		return nil, fmt.Errorf("generating MTCPubkey: %s", err)
	}

	// We'll get notification of sequencing on this channel. Buffer it so `sequence()` doesn't
	// block if this method has already returned (e.g. due to timeout).
	ch := make(chan issuanceNotification, 1)
	err = m.pool.append(pendingEntry{
		eventID:        req.EventID,
		mtcle:          mtcle,
		mtcpk:          mtcpk,
		expires:        notAfter,
		registrationID: req.RegistrationID,
		ch:             ch,
	})
	if err != nil {
		// pool.append has just one error case, a full pool
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "pool_full failure"}).Inc()
		return nil, err
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.errored {
			m.metrics.issueAttempts.With(prometheus.Labels{"result": "sequencing failure"}).Inc()
			return nil, fmt.Errorf("error during sequencing")
		}
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "success"}).Inc()
		return &mtcapb.IssueResponse{
			MtcLogID:        m.logID.String(),
			MtcSerialNumber: res.serialNumber,
			MtcSubtreeID:    res.subtreeID,
		}, nil
	}
}

// Loop periodically sequences all entries in the pool and sends notifications to the waiting RPCs.
//
// Must be called after Preflight() returns success.
//
// At process shutdown, this context should be canceled _after_ GracefulStop returns. That ensures
// there are no inflight RPCs from clients, which in turn ensures that we have sequenced everything
// had in the pool.
func (m *mtca) Loop(ctx context.Context) {
	since := m.clk.Now()
	ticker := time.NewTicker(m.sequencingPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			err := m.sequenceWithMetrics(ctx, since)
			if err != nil {
				continue
			}
			since = m.clk.Now()
		case <-ctx.Done():
			// Given the structure of main(), this context will only be cancelled once
			// GracefulStop has finished. That means all in-flight RPCs have returned,
			// which in turn means that their certificate requests were sequenced (or
			// they timed out, in which case emitting this error is appropriate).
			poolSize := m.pool.len()
			if poolSize != 0 {
				m.log.Error(ctx, "Unclean shutdown",
					fmt.Errorf("Sequence pool not empty after context canceled"),
					slog.Int("poolsize", poolSize))
			}
			return
		}
	}
}

// sequenceWithMetrics is a wrapper around the primary sequence() call to
// facilitate collection and testability of metrics.
func (m *mtca) sequenceWithMetrics(ctx context.Context, since time.Time) error {
	// sequence pass duration measurement (via `start``) is distinct from total
	// sequencing period timeout measurement (via parameter `since`)
	start := m.clk.Now()
	err := m.sequence(ctx)
	if err != nil {
		if errors.Is(err, ErrCheckpointNotReady) {
			if m.clk.Since(since) > 10*m.sequencingPeriod {
				m.log.Error(ctx, "can't sequence, latest checkpoint lacks mirror cosignature", err,
					slog.Duration("wait", m.clk.Since(since).Round(time.Millisecond)))
				m.metrics.sequenceDuration.With(prometheus.Labels{"result": "timeout"}).Observe(m.clk.Since(start).Seconds())
			}
		} else {
			m.log.Error(ctx, "Sequence failed", err)
			m.metrics.sequenceDuration.With(prometheus.Labels{"result": "failed"}).Observe(m.clk.Since(start).Seconds())
		}
		// ErrCheckpointNotReady will happen often, and would dominate metrics
		// with short duration observations. So we don't observe the duration
		// metric here, just observe pool size and return from the wrapper.
		m.metrics.pendingEntryPoolSize.With(prometheus.Labels{}).Set(float64(m.pool.len()))
		return err
	}
	// observe current pool size
	m.metrics.pendingEntryPoolSize.With(prometheus.Labels{}).Set(float64(m.pool.len()))
	m.metrics.lastSeqSuccessTimestamp.With(prometheus.Labels{}).Set(float64(m.clk.Now().Unix()))
	m.metrics.sequenceDuration.With(prometheus.Labels{"result": "success"}).Observe(m.clk.Since(start).Seconds())
	return nil
}

// sequence takes all entries from the pool, writes them to tile storage, signs
// a new checkpoint, stores the checkpoint signature, serves the checkpoint, and
// notifies waiting RPCs.
//
// If the pool is empty, no sequencing happens.
// If the pool is non-empty, but the previous checkpoint doesn't have a mirror signature,
// returns an error that wraps ErrCheckpointNotReady (without taking entries from the pool).
// This is expected to be a common occurrence.
//
// Each entry in the pool will get a notification on its channel: either the index at which
// it was sequenced, or -1 if there was an error during sequencing.
//
// Must only be called after Preflight() returns success.
func (m *mtca) sequence(ctx context.Context) error {
	if m.frontier == nil {
		return fmt.Errorf("call mtca.Preflight() before sequencing")
	}

	if m.pool.len() == 0 {
		return nil
	}

	latest, err := m.treedb.LatestCheckpoint(ctx, m.logID.String())
	if err != nil {
		return err
	}
	err = latest.Valid()
	if err != nil {
		return fmt.Errorf("validating latest checkpoint: %s", err)
	}

	if !latest.Mirrored() {
		return fmt.Errorf("temporary: checkpoint ID %d (tree size %d): %w",
			latest.ID, latest.TreeSize, ErrCheckpointNotReady)
	}

	// Pull the contents of the pool.
	entries := m.pool.take()
	entriesCount := len(entries)
	if entriesCount == 0 {
		return nil
	}

	// add an observation of the size of the batch taken
	m.metrics.sequenceBatchSize.With(prometheus.Labels{}).Observe(float64(entriesCount))

	// Since we've taken ownership of the previously-pooled entries, make sure we notify
	// the waiting RPCs of either a success or a failure.
	defer func() {
		for _, e := range entries {
			e.ch <- issuanceNotification{
				// We don't send the specific error to clients because that will be in the MTCA logs.
				errored: true,
			}
		}
	}()

	candidate := m.frontier.Clone()

	// appendedEntry embeds a `pendingEntry` that has been appended to the tree,
	// and associates with it both the `entryIndex` returned by `AppendEntry()`,
	// and the MTCSerial calculated from the `entryIndex`.
	type appendedEntry struct {
		pendingEntry
		index  int64
		serial uint64
	}

	var appendedEntries []appendedEntry

	// Add leaves to the candidate, then store the returned entry index and the
	// serial calculated from that index in an appendedEntry
	now := m.clk.Now()
	var serialMetadata []*treedb.SerialMetadataModel
	for _, e := range entries {
		entryIndex, err := candidate.AppendEntry(e.mtcle, e.mtcpk)
		if err != nil {
			return err
		}
		serial, err := core.EncodeMTCSerial(m.logID.LogNumber(), entryIndex)
		if err != nil {
			return err
		}
		mtcleBytes, err := e.mtcle.Marshal()
		if err != nil {
			return err
		}
		entryHash := tlog.RecordHash(mtcleBytes)
		// e.mtcpk.Pubkey() is nil when the entry is `null_entry` (for instance, the zeroth entry in a tree).
		// Since the zeroth entry doesn't go through sequence() and we don't otherwise produce `null_entry`,
		// treat it as an error just in case.
		if e.mtcpk.Pubkey() == nil {
			return fmt.Errorf("shouldn't happen: nil pubkey")
		}
		spkiHash := sha256.Sum256(e.mtcpk.Pubkey())
		serialMetadata = append(serialMetadata, &treedb.SerialMetadataModel{
			MTCLogID:        m.logID.String(),
			MTCSerialNumber: serial,
			RegistrationID:  e.registrationID,
			Expires:         e.expires,
			Created:         now,
			EntryHash:       entryHash[:],
			SPKIHash:        spkiHash[:],
		})
		appendedEntries = append(appendedEntries, appendedEntry{pendingEntry: e, index: entryIndex, serial: serial})
	}

	newRootHash := candidate.RootHash()

	// Log each leaf along with the root hash it will be included in.
	for _, ae := range appendedEntries {
		m.log.AuditInfo(ctx, "Issuing",
			slog.String("eventID", ae.eventID),
			blog.MTCLogID(m.logID.String()),
			blog.MTCSerial(ae.serial),
			slog.String("TBSCertificateLogEntry", hex.EncodeToString(ae.mtcle.TBS())),
			slog.String("newRootHash", newRootHash.String()),
		)
	}

	observationStart := m.clk.Now()
	// First stage to a pending area. After signing and storing to the DB
	// (but before publishing a new checkpoint signed note), we will flush
	// to the live location. This ensures we've persisted the tiles before
	// committing to a tree hash by signing it.
	err = candidate.Stage(ctx, m.s3c, m.logID.TilePrefix())
	if err != nil {
		m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "stage_candidate", "result": "failed"}).Observe(m.clk.Since(observationStart).Seconds())
		return fmt.Errorf("staging candidate tiles: %s", err)
	}
	m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "stage_candidate", "result": "success"}).Observe(m.clk.Since(observationStart).Seconds())

	newCheckpoint := &treedb.CheckpointModel{
		ID:              0,
		MTCLogID:        m.logID.String(),
		MTCASignature:   nil,
		MirrorID:        nil,
		MirrorSignature: nil,
		TreeSize:        candidate.TreeSize(),
		RootHash:        newRootHash[:],
	}

	err = newCheckpoint.Valid()
	if err != nil {
		return fmt.Errorf("validating checkpoint: %s", err)
	}

	// Precommit to the new checkpoint. This will allow us to do recovery if we crash between signing
	// the new checkpoint and writing it to the database.
	//
	// TODO: crash recovery. When MTCA starts up, if there is a checkpoint with no MTCA signature, MTCA
	// should check for staged tiles. Assuming the staged tiles and the checkpoint are consistent with
	// the previous, signed, checkpoint, MTCA should try to re-sign the checkpoint and proceed from there.
	//
	// Note: InsertCheckpoint() updates the ID field of its parameter.
	err = m.treedb.InsertCheckpoint(ctx, newCheckpoint)
	if err != nil {
		return err
	}

	var caSig []byte
	var signedNote []byte
	txStart := m.clk.Now()
	_, err = m.treedb.WithTransaction(ctx, func(tx treedb.Tx) (any, error) {
		// Lock the latestCheckpoint row for this mtcLogID.
		latestID, err := tx.SelectLatestForUpdate(ctx, m.logID.String())
		if err != nil {
			return nil, err
		}
		if latestID != latest.ID {
			return nil, fmt.Errorf("latestCheckpoint changed during sequencing from %d to %d. multiple writers?",
				latest.ID, latestID)
		}

		err = tx.AddSerials(ctx, serialMetadata)
		if err != nil {
			return nil, err
		}

		observationStart := m.clk.Now()
		// Note that we're doing HSM work while holding a database lock. That's intentional; the database lock
		// is to prevent the possibility of a concurrent signer on the same tree.
		caSig, signedNote, err = m.signCheckpoint(newCheckpoint)
		if err != nil {
			m.metrics.signatureDurations.With(prometheus.Labels{"type": "checkpoint", "result": "failed"}).Observe(m.clk.Since(observationStart).Seconds())
			return nil, err
		}
		m.metrics.signatureDurations.With(prometheus.Labels{"type": "checkpoint", "result": "success"}).Observe(m.clk.Since(observationStart).Seconds())

		err = tx.AddMTCASignature(ctx, newCheckpoint.ID, caSig, m.logID.String())
		if err != nil {
			return nil, err
		}

		err = tx.SetLatestCheckpointID(ctx, m.logID.String(), latestID, newCheckpoint.ID)
		if err != nil {
			return nil, err
		}

		return nil, nil
	})
	if err != nil {
		m.metrics.sequenceTxDuration.With(prometheus.Labels{"result": "failed"}).Observe(m.clk.Since(txStart).Seconds())
		return err
	}
	m.metrics.sequenceTxDuration.With(prometheus.Labels{"result": "success"}).Observe(m.clk.Since(txStart).Seconds())

	m.frontier = candidate
	// make an observation of tree size
	m.metrics.treeSize.With(prometheus.Labels{}).Set(float64(m.frontier.TreeSize()))

	observationStart = m.clk.Now()
	// Write the tiles to a live serving location.
	//
	// TODO(#8902): This should include indefinite retries on error. We've committed to the
	// tree hash by signing it, so nothing can make progress until we've published the tiles.
	// The same applies to serving the checkpoint below, which otherwise stays stale until
	// the next sequencing pass serves a newer one.
	err = m.frontier.Publish(ctx, m.s3c, m.logID.TilePrefix())
	if err != nil {
		m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "publish_frontier", "result": "failed"}).Observe(m.clk.Since(observationStart).Seconds())
		return fmt.Errorf("publishing tiles: %s", err)
	}
	m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "publish_frontier", "result": "success"}).Observe(m.clk.Since(observationStart).Seconds())

	coveringSubtrees, err := subtree.FindCoveringSubtrees(latest.TreeSize, m.frontier.TreeSize())
	if err != nil {
		return fmt.Errorf("finding subtrees: %s", err)
	}
	if len(coveringSubtrees) != 2 {
		return fmt.Errorf("got unexpected number of covering subtrees: %d", len(coveringSubtrees))
	}

	tr := tiles.NewTileReader(ctx, m.s3c, m.logID.TilePrefix())
	hr := tlog.TileHashReader(tlog.Tree{N: m.frontier.TreeSize(), Hash: newRootHash}, tr)

	// dbStoredSubtree embeds a covering `subtree.Subtree`, and associates with
	// it the database Row ID returned by the database write operation.
	type dbStoredSubtree struct {
		subtree.Subtree
		rowID int64
	}

	var dbStoredSubtrees []dbStoredSubtree

	// Here we range over the covering subtrees and re-read necessary
	// information from S3 in order to get a subtree hash. As a possible future
	// optimization, we may be able to get the hash from the Frontier, which
	// should typically have all the information required. This would avoid the
	// potential for the S3 read to impact sequence().
	for _, s := range coveringSubtrees {
		// thank you for the subtree, we don't need to sign this one
		if s.Start == s.End {
			continue
		}
		subtreeHash, err := subtree.HashSubtree(s.Start, s.End, hr)
		if err != nil {
			return fmt.Errorf("hashing subtree: %s", err)
		}
		observationStart := m.clk.Now()
		subtreeSig, err := m.cosigner.CosignSubtree(s.Start, s.End, subtreeHash)
		if err != nil {
			m.metrics.signatureDurations.With(prometheus.Labels{"type": "subtree", "result": "failed"}).Observe(m.clk.Since(observationStart).Seconds())
			return fmt.Errorf("signing subtree: %s", err)
		}
		m.metrics.signatureDurations.With(prometheus.Labels{"type": "subtree", "result": "success"}).Observe(m.clk.Since(observationStart).Seconds())
		subtreeID, err := m.treedb.InsertSubtree(ctx, &treedb.SubtreeModel{
			MTCLogID:        m.logID.String(),
			MTCASignature:   subtreeSig,
			MirrorID:        nil,
			MirrorSignature: nil,
			SubtreeStart:    s.Start,
			SubtreeEnd:      s.End,
			SubtreeHash:     subtreeHash[:],
		})
		if err != nil {
			return fmt.Errorf("inserting subtree: %w", err)
		}
		dbStoredSubtrees = append(dbStoredSubtrees, dbStoredSubtree{Subtree: s, rowID: subtreeID})
	}

	// Notify waiting RPCs.
	for _, ae := range appendedEntries {
		var subtreeID int64
		if ae.index < dbStoredSubtrees[0].End {
			subtreeID = dbStoredSubtrees[0].rowID
		} else {
			subtreeID = dbStoredSubtrees[1].rowID
		}
		ae.ch <- issuanceNotification{
			serialNumber: ae.serial,
			subtreeID:    subtreeID,
			eventID:      ae.eventID,
		}
	}

	// Empty out the entries list so the deferred error path doesn't try to notify them.
	entries = nil

	// Serve the new checkpoint.
	return m.serveCheckpoint(ctx, tlog.Tree{N: m.frontier.TreeSize(), Hash: newRootHash}, signedNote)
}

// signCheckpoint signs c and returns:
//   - The CA's signature line
//   - The full checkpoint signed note
//
// The signed note is guaranteed to verify with the CA's pubkey.
func (m *mtca) signCheckpoint(c *treedb.CheckpointModel) ([]byte, []byte, error) {
	err := c.Valid()
	if err != nil {
		return nil, nil, fmt.Errorf("validating checkpoint: %s", err)
	}

	if len(c.MTCASignature) > 0 {
		return nil, nil, errors.New("already MTCA-signed")
	}
	if len(c.MirrorSignature) > 0 {
		return nil, nil, errors.New("already mirror-signed")
	}

	tree := tlog.Tree{N: c.TreeSize, Hash: tlog.Hash(c.RootHash)}
	mtcaCosignatureLine, err := m.cosigner.CosignCheckpoint(tree, m.clk.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("signing checkpoint: %s", err)
	}

	signedNote, err := m.checkpointNote(tree, mtcaCosignatureLine)
	if err != nil {
		return nil, nil, err
	}
	return mtcaCosignatureLine, signedNote, nil
}

// checkpointNote builds a checkpoint signed note for a checkpoint of the given tree,
// using the signed note line in `mtcaCosignatureLine`.
//
// Performs a self-verification before returning.
func (m *mtca) checkpointNote(tree tlog.Tree, mtcaCosignatureLine []byte) ([]byte, error) {
	// Assemble the signed checkpoint note.
	signedNote, err := (&checkpoint.Checkpoint{Origin: m.logID.Origin(), Tree: tree}).SignedNote(mtcaCosignatureLine)
	if err != nil {
		return nil, err
	}

	// Verify the checkpoint note.
	_, _, err = checkpoint.Open(signedNote, m.verifier)
	if err != nil {
		return nil, fmt.Errorf("verifying checkpoint of tree size %d: %s", tree.N, err)
	}
	return signedNote, nil
}

// serveCheckpoint writes signedNote, the verified checkpoint of tree, to tile
// storage. It must be called only after the tiles the tree covers are
// published.
func (m *mtca) serveCheckpoint(ctx context.Context, tree tlog.Tree, signedNote []byte) (err error) {
	start := m.clk.Now()
	defer func() {
		// This func closes over the named value `err`, so can reference it
		result := "success"
		if err != nil {
			result = "failed"
		}
		m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "serve_checkpoint", "result": result}).Observe(m.clk.Since(start).Seconds())
	}()
	etag, err := m.writeCheckpoint(ctx, signedNote, m.servedCheckpointETag)
	if errors.Is(err, ErrCheckpointChanged) {
		// The served checkpoint may be a valid earlier one of ours, from before a
		// restart or from a failed pass whose write succeeded but never
		// responded.
		served, servedETag, readErr := m.readCheckpoint(ctx)
		if readErr != nil {
			return fmt.Errorf("serving checkpoint of tree size %d: %w", tree.N, readErr)
		}
		cp, _, openErr := checkpoint.Open(served, m.verifier)
		if openErr != nil || cp.Tree.N > tree.N || cp.Origin != m.logID.Origin() {
			// It is not, so another process is writing checkpoints for this
			// log, or the checkpoint was deleted.
			return fmt.Errorf("serving checkpoint of tree size %d: %w", tree.N, err)
		}

		etag, err = m.writeCheckpoint(ctx, signedNote, servedETag)
	}
	if err != nil {
		return fmt.Errorf("serving checkpoint of tree size %d: %w", tree.N, err)
	}
	m.servedCheckpointETag = etag
	return nil
}

// readCheckpoint returns the served checkpoint and its ETag, or nil and an
// empty string when none is served yet.
func (m *mtca) readCheckpoint(ctx context.Context) ([]byte, string, error) {
	bucket := m.s3c.Bucket()
	path := m.logID.CheckpointPath()
	out, err := m.s3c.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &path})
	if err != nil {
		respErr, ok := errors.AsType[*awshttp.ResponseError](err)
		if ok && respErr.HTTPStatusCode() == http.StatusNotFound {
			// Nothing is served yet. A new log has no checkpoint until InitLog
			// writes one.
			return nil, "", nil
		}
		return nil, "", fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}
	defer out.Body.Close()

	served, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, "", fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}
	if out.ETag == nil {
		// This should never happen. Every read returns the ETag.
		return nil, "", fmt.Errorf("reading s3://%s/%s: no ETag", bucket, path)
	}
	return served, *out.ETag, nil
}

// writeCheckpoint stores signedNote as the served checkpoint and returns its
// new ETag. When prevETag is empty it creates the checkpoint, otherwise it
// replaces the checkpoint whose ETag is prevETag. It returns
// ErrCheckpointChanged when a checkpoint is already served but prevETag is
// empty, or when the served checkpoint's ETag is not prevETag, including when
// none is served.
func (m *mtca) writeCheckpoint(ctx context.Context, signedNote []byte, prevETag string) (string, error) {
	bucket := m.s3c.Bucket()
	contentType := "text/plain; charset=utf-8"
	cacheControl := "no-store"
	path := m.logID.CheckpointPath()
	input := &s3.PutObjectInput{
		Bucket:       &bucket,
		Key:          &path,
		ContentType:  &contentType,
		CacheControl: &cacheControl,
		Body:         bytes.NewReader(signedNote),
	}
	if prevETag == "" {
		star := "*"
		input.IfNoneMatch = &star
	} else {
		input.IfMatch = &prevETag
	}

	out, err := m.s3c.PutObject(ctx, input)
	if err != nil {
		respErr, ok := errors.AsType[*awshttp.ResponseError](err)
		if ok && (respErr.HTTPStatusCode() == http.StatusPreconditionFailed || respErr.HTTPStatusCode() == http.StatusNotFound) {
			// The served checkpoint is not the one prevETag describes, or none
			// is served.
			return "", fmt.Errorf("writing s3://%s/%s: %w", bucket, path, ErrCheckpointChanged)
		}
		return "", fmt.Errorf("writing s3://%s/%s: %w", bucket, path, err)
	}

	if out.ETag == nil {
		// This should never happen. Every write returns the new ETag.
		return "", fmt.Errorf("writing s3://%s/%s: no ETag in response", bucket, path)
	}
	return *out.ETag, nil
}
