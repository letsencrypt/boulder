package mtca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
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
	"github.com/letsencrypt/boulder/trees/landmark"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/subtree"
	"github.com/letsencrypt/boulder/trees/tiles"
	"github.com/letsencrypt/boulder/trees/treedb"
)

// maximum pool size, and upper bound for associated metric buckets
const maxPoolSize int = 100

var ErrIssuanceLogAlreadyInitialized = errors.New("issuance log already initialized")
var ErrCheckpointNotReady = errors.New("not ready - no mirror signature")
var ErrCheckpointChanged = errors.New("served checkpoint is not the one this MTCA last wrote")

var _ mtcapb.MTCAServer = &mtca{}

type mtcaMetrics struct {
	issueAttempts           *prometheus.CounterVec
	landmarkTimestamp       prometheus.Gauge
	landmarkTreeSize        prometheus.Gauge
	lastSeqSuccessTimestamp prometheus.Gauge
	sequenceBatchSize       prometheus.Histogram
	sequenceDuration        *prometheus.HistogramVec
	sequenceTxDuration      *prometheus.HistogramVec
	signatureDuration       prometheus.Histogram
	signatureErrors         prometheus.Counter
	tileStoreDurations      *prometheus.HistogramVec
	treeSize                prometheus.Gauge
}

func roundedExponentialBucketsRange(min, max float64, count, decimals int) []float64 {
	buckets := prometheus.ExponentialBucketsRange(min, max, count)
	scale := math.Pow(10, float64(decimals))

	rounded := make([]float64, 0, len(buckets))
	for _, b := range buckets {
		val := math.Round(b*scale) / scale
		if len(rounded) == 0 || val > rounded[len(rounded)-1] {
			rounded = append(rounded, val)
		}
	}
	return rounded
}

func newMTCAMetrics(register prometheus.Registerer) *mtcaMetrics {
	issueAttempts := promauto.With(register).NewCounterVec(prometheus.CounterOpts{
		Name: "mtca_issue_attempts_total",
		Help: "Total count of Issue attempts, with result as success, or a selection of error reasons",
	}, []string{"result"})
	landmarkTimestamp := promauto.With(register).NewGauge(prometheus.GaugeOpts{
		Name: "mtca_landmark_timestamp_seconds",
		Help: "Timestamp of the allocation of the latest landmark",
	})
	landmarkTreeSize := promauto.With(register).NewGauge(prometheus.GaugeOpts{
		Name: "mtca_landmark_tree_size",
		Help: "Tree size of the latest landmark",
	})
	lastSeqSuccessTimestamp := promauto.With(register).NewGauge(prometheus.GaugeOpts{
		Name: "mtca_last_sequence_success_timestamp_seconds",
		Help: "Timestamp of last sequence success",
	})
	sequenceBatchBuckets := roundedExponentialBucketsRange(1, float64(maxPoolSize), 8, 0)
	sequenceBatchSize := promauto.With(register).NewHistogram(prometheus.HistogramOpts{
		Name:    "mtca_sequence_batch_size",
		Buckets: sequenceBatchBuckets,
		Help:    "Histogram of observations of batch sizes taken during sequence passes",
	})
	sequenceDuration := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtca_sequence_pass_duration_seconds",
		Help: "Histogram of observations of complete sequence passes including the DB transaction and HSM signing operation",
	}, []string{"result"})
	sequenceTxDuration := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtca_sequence_transaction_duration_seconds",
		Help: "Histogram of observations DB transaction duration while sequencing",
	}, []string{"result"})
	signatureDuration := promauto.With(register).NewHistogram(prometheus.HistogramOpts{
		Name: "mtca_signature_duration_seconds",
		Help: "Histogram of observations of HSM signing operation while sequencing",
	})
	signatureErrors := promauto.With(register).NewCounter(prometheus.CounterOpts{
		Name: "mtca_signature_errors",
		Help: "Counter of signature errors by issuer",
	})
	tileStoreDurations := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtca_tile_store_duration_seconds",
		Help: "Observations of tile store operation durations",
	}, []string{"operation", "result"})
	treeSize := promauto.With(register).NewGauge(prometheus.GaugeOpts{
		Name: "mtca_tree_size",
		Help: "Current merkle tree size",
	})

	return &mtcaMetrics{
		issueAttempts,
		landmarkTimestamp,
		landmarkTreeSize,
		lastSeqSuccessTimestamp,
		sequenceBatchSize,
		sequenceDuration,
		sequenceTxDuration,
		signatureDuration,
		signatureErrors,
		tileStoreDurations,
		treeSize,
	}
}

// New creates a new MTCA service.
//
// If landmarkPeriod is zero, the MTCA does not allocate landmarks.
func New(
	issuer *issuance.Issuer,
	profiles map[string]*issuance.Profile,
	logID *issuancelog.ID,
	sequencingPeriod time.Duration,
	landmarkPeriod time.Duration,
	landmarkCheckPeriod time.Duration,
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
	if landmarkPeriod < 0 {
		return nil, errors.New("landmarkPeriod must not be negative")
	}
	if landmarkPeriod > 0 && landmarkCheckPeriod <= 0 {
		return nil, errors.New("landmarkCheckPeriod must be positive when landmarkPeriod is set")
	}
	if landmarkPeriod > 0 && landmarkCheckPeriod > landmarkPeriod {
		return nil, errors.New("landmarkCheckPeriod must not be greater than landmarkPeriod")
	}

	m := &mtca{
		issuer:   issuer,
		profiles: profiles,
		logID:    logID,
		pool:     &pool{maxSize: maxPoolSize},

		sequencingPeriod:    sequencingPeriod,
		landmarkPeriod:      landmarkPeriod,
		landmarkCheckPeriod: landmarkCheckPeriod,

		treedb: treeDB,
		s3c:    s3c,
		log:    logger,
		// A consistent "issuer" label (as the string of the CA relative OID)
		// makes every MTCA metric more ergonomic versus, for example, a
		// deployment instance ID.
		metrics: newMTCAMetrics(prometheus.WrapRegistererWith(prometheus.Labels{"issuer": logID.CAID().String()}, registry)),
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

	pool *pool

	// frontier is a cache of all the tiles on the right edge of the tree.
	// It will be used to accumulate entries for writing to storage.
	// Not safe for concurrent reading and writing.
	frontier *tiles.Frontier

	sequencingPeriod time.Duration

	landmarkPeriod      time.Duration
	landmarkCheckPeriod time.Duration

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
	InsertSubtree(ctx context.Context, s *treedb.SubtreeModel) (int64, error)
	WithTransaction(ctx context.Context, f treedb.TxFunc) (any, error)
	AddMTCASignature(ctx context.Context, id int64, caSig []byte, mtcLogID string) error
	LatestExpiry(ctx context.Context, mtcLogID string, firstSerial, lastSerial uint64) (time.Time, error)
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
//
// It also writes the log's landmarks file, with no landmarks allocated. A log
// without a landmarks file can never allocate landmarks.
func (m *mtca) InitLog(ctx context.Context) error {
	candidate := &tiles.Frontier{}

	_, err := candidate.AppendEntry(&entry.MTCLogEntry{}, &pubkey.MTCPublicKey{})
	if err != nil {
		return err
	}

	// Check that we can write to the pending area.
	err = candidate.Stage(ctx, m.s3c, m.logID.TilePrefix())
	if err != nil {
		return fmt.Errorf("staging candidate tiles: %s", err)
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
			return nil, fmt.Errorf("signing first checkpoint: %s", err)
		}

		firstCheckpoint.MTCASignature = caSig

		err = tx.InsertFirstCheckpoint(ctx, firstCheckpoint)
		if err != nil {
			return nil, fmt.Errorf("inserting first checkpoint into DB: %s", err)
		}

		return nil, nil
	})
	if err != nil {
		return err
	}

	err = candidate.Publish(ctx, m.s3c, m.logID.TilePrefix())
	if err != nil {
		return fmt.Errorf("publishing tiles: %s", err)
	}

	m.frontier = candidate

	_, err = m.treedb.LatestCheckpoint(ctx, m.logID.String())
	if err != nil {
		return fmt.Errorf("fetching first checkpoint: %s", err)
	}

	err = m.writeCheckpoint(ctx, signedNote, "")
	if errors.Is(err, ErrCheckpointChanged) {
		return fmt.Errorf("initializing issuance log for %s: a checkpoint is already served at s3://%s/%s, refusing to replace it: %w",
			m.logID.String(), m.s3c.Bucket(), m.logID.CheckpointPath(), err)
	}
	if err != nil {
		return err
	}

	file, err := landmark.NewSequence().Marshal(m.clk.Now())
	if err != nil {
		return err
	}
	return m.writeLandmarks(ctx, file, "")
}

// Preflight loads the frontier into memory and verifies it against the
// checkpoint signed note. If there is a pending update, it promotes the tiles
// to the live area and signs a fresh checkpoint if necessary.
//
// If the MTCA is configured to allocate landmarks, it also reads the landmarks
// file and checks that its latest landmark is not ahead of the served
// checkpoint.
func (m *mtca) Preflight(ctx context.Context) error {
	err := m.promote(ctx)
	if err != nil {
		return err
	}

	if m.landmarkPeriod > 0 {
		landmarks, _, modified, err := m.readLandmarks(ctx)
		if err != nil {
			return err
		}
		latest := landmarks.Latest()
		if latest.TreeSize > m.frontier.TreeSize() {
			return fmt.Errorf("landmark %d has tree size %d, but the served checkpoint has tree size %d",
				latest.Number, latest.TreeSize, m.frontier.TreeSize())
		}
		m.metrics.landmarkTreeSize.Set(float64(latest.TreeSize))
		m.metrics.landmarkTimestamp.Set(float64(modified.Unix()))
	}
	return nil
}

type pool struct {
	sync.RWMutex
	entries []pendingEntry
	maxSize int
}

// pendingEntry represents a pending entry in the pool, along with a channel to
// notify a pending RPC. Each pendingEntry carries an RA-generated eventID.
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
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: invalid request"}).Inc()
		return nil, fmt.Errorf("invalid request")
	}
	key, err := x509.ParsePKIXPublicKey(req.Pubkey)
	if err != nil {
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: pubkey parsing"}).Inc()
		return nil, fmt.Errorf("parsing public key: %s", err)
	}

	profile, ok := m.profiles[req.Profile]
	if !ok {
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: unrecognized profile"}).Inc()
		return nil, fmt.Errorf("unrecognized profile name: %q", req.Profile)
	}

	notBefore, notAfter := profile.GenerateValidity(m.clk.Now())

	dnsNames, ipAddresses, err := identifier.FromProtoSlice(req.Identifiers).ToValues()
	if err != nil {
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: identifier values"}).Inc()
		return nil, fmt.Errorf("converting identifiers: %s", err)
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
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: prepare"}).Inc()
		return nil, fmt.Errorf("preparing x509 certificate: %s", err)
	}

	mtcle, err := entry.FromX509(lintCertBytes, crypto.SHA256)
	if err != nil {
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: generating MTCLogEntry"}).Inc()
		return nil, fmt.Errorf("generating MTCLogEntry: %s", err)
	}

	mtcpk, err := pubkey.FromCryptoPubkey(key)
	if err != nil {
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: generating MTCPubkey"}).Inc()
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
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: pool full"}).Inc()
		return nil, err
	}

	select {
	case <-ctx.Done():
		m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: timed out"}).Inc()
		return nil, ctx.Err()
	case res := <-ch:
		if res.errored {
			m.metrics.issueAttempts.With(prometheus.Labels{"result": "failed: sequencing"}).Inc()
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
// If the MTCA is configured to allocate landmarks, it also periodically checks whether a new
// landmark is due.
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

	// A nil channel is never ready, so when landmarks are disabled the select
	// below never updates them.
	var landmarkTimer *time.Timer
	var landmarkCheck <-chan time.Time
	if m.landmarkPeriod > 0 {
		landmarkTimer = time.NewTimer(m.landmarkCheckDelay())
		defer landmarkTimer.Stop()
		landmarkCheck = landmarkTimer.C
	}
	for {
		select {
		case <-landmarkCheck:
			err := m.updateLandmarks(ctx)
			if err != nil {
				m.log.Error(ctx, "Updating landmarks failed", err)
			}
			landmarkTimer.Reset(m.landmarkCheckDelay())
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
		return err
	}
	m.metrics.lastSeqSuccessTimestamp.Set(float64(m.clk.Now().Unix()))
	m.metrics.sequenceDuration.With(prometheus.Labels{"result": "success"}).Observe(m.clk.Since(start).Seconds())
	return nil
}

// sequence takes all entries from the pool, writes them to tile storage, and
// writes a new unsigned checkpoint to the database, along with serial metadata.
// Once that unsigned checkpoint is written, we consider ourselves committed to
// that checkpoint.  Calls promote() to finish the process, then signs and stores
// the covering subtrees.
//
// Also, before doing any work, attempts to promote() any previously unfinished work.
//
// If the pool is empty, no sequencing happens.
// If the pool is non-empty, but the previous checkpoint doesn't have a mirror signature,
// returns an error that wraps ErrCheckpointNotReady (without taking entries from the pool).
// This is expected to be a common occurrence.
//
// Each entry in the pool will get a notification on its channel: either the index at which
// it was sequenced, or an indication of error during sequencing.
func (m *mtca) sequence(ctx context.Context) error {
	// Try recovering from a failed promote() from a previous tick or crashed process.
	// No-op if there is nothing staged.
	err := m.promote(ctx)
	if err != nil {
		return fmt.Errorf("promoting previously staged tree state: %s", err)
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
	m.metrics.sequenceBatchSize.Observe(float64(entriesCount))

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
			return fmt.Errorf("adding entry to frontier: %s", err)
		}
		serial, err := core.EncodeMTCSerial(m.logID.LogNumber(), entryIndex)
		if err != nil {
			return err
		}
		mtcleBytes, err := e.mtcle.Marshal()
		if err != nil {
			return fmt.Errorf("marshaling MTCLogEntry: %s", err)
		}
		entryHash := tlog.RecordHash(mtcleBytes)
		// e.mtcpk.Pubkey() is nil when the entry is `null_entry` (for instance, the zeroth entry in a tree).
		// Since the zeroth entry doesn't go through sequence() and we don't otherwise produce `null_entry`,
		// treat it as an error just in case.
		if e.mtcpk.Pubkey() == nil {
			return fmt.Errorf("shouldn't happen: nil pubkey during sequence()")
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
	// Store tiles in the pending area.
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

	txStart := m.clk.Now()
	_, err = m.treedb.WithTransaction(ctx, func(tx treedb.Tx) (any, error) {
		// Lock the latestCheckpoint row for this mtcLogID.
		latestID, err := tx.SelectLatestForUpdate(ctx, m.logID.String())
		if err != nil {
			return nil, fmt.Errorf("SELECT ... FOR UPDATE of latestCheckpoint: %s", err)
		}
		if latestID != latest.ID {
			return nil, fmt.Errorf("latestCheckpoint changed from %d to %d. multiple writers?",
				latest.ID, latestID)
		}

		// Precommit to the new checkpoint. This will allow us to do recovery if
		// we crash anytime after committing this transaction.
		//
		// Note: InsertCheckpoint() updates the ID field of its parameter.
		err = tx.InsertCheckpoint(ctx, newCheckpoint)
		if err != nil {
			return nil, fmt.Errorf("inserting new DB checkpoint: %s", err)
		}

		err = tx.AddSerials(ctx, serialMetadata)
		if err != nil {
			return nil, fmt.Errorf("adding metadata for serial numbers: %s", err)
		}

		err = tx.SetLatestCheckpointID(ctx, m.logID.String(), latestID, newCheckpoint.ID)
		if err != nil {
			return nil, fmt.Errorf("updating latestCheckpoint row: %s", err)
		}

		return nil, nil
	})
	if err != nil {
		m.metrics.sequenceTxDuration.With(prometheus.Labels{"result": "failed"}).Observe(m.clk.Since(txStart).Seconds())
		return fmt.Errorf("in sequence precommit transaction: %s", err)
	}
	m.metrics.sequenceTxDuration.With(prometheus.Labels{"result": "success"}).Observe(m.clk.Since(txStart).Seconds())

	err = m.promote(ctx)
	if err != nil {
		// Note: we don't retry here since we'll retry at the beginning of the
		// next tick before doing any other work.
		return fmt.Errorf("promoting staged tree state: %s", err)
	}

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
			m.metrics.signatureErrors.Inc()
			return fmt.Errorf("signing subtree: %s", err)
		}
		m.metrics.signatureDuration.Observe(m.clk.Since(observationStart).Seconds())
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
	return nil
}

// promote copies staged tree state to a live one, signs it, and writes the
// signature to both the database and the tile storage, in that order.
//
// If the latest checkpoint is already live, signed, and valid, this is a no-op.
func (m *mtca) promote(ctx context.Context) error {
	latestFromTiles, checkpointETag, err := m.readCheckpoint(ctx)
	if err != nil {
		return err
	}

	// m.frontier is nil when Preflight() is called, so we read it fresh in that case.
	//
	// We also read it fresh if it's at a smaller tree size than the checkpoint
	// signed note, which can happen if we errored out in a previous promote()
	// before updating m.frontier. That could happen if writeCheckpoint() got
	// an error but the storage call succeeded behind the scenes.
	//
	// If either of those situations happen, we just load the frontier from tile
	// storage based on the checkpoint signed note we just read.
	if m.frontier == nil || m.frontier.TreeSize() < latestFromTiles.Tree.N {
		frontier, err := tiles.LoadFrontier(ctx, m.s3c, latestFromTiles.Tree, m.logID.TilePrefix())
		if err != nil {
			return fmt.Errorf("loading fresh frontier: %s", err)
		}
		m.frontier = frontier
		m.metrics.treeSize.Set(float64(m.frontier.TreeSize()))
	} else if m.frontier.TreeSize() > latestFromTiles.Tree.N {
		return fmt.Errorf("shouldn't happen: during promote(), m.frontier was ahead of checkpoint signed note")
	}

	if m.frontier.RootHash() != latestFromTiles.Tree.Hash {
		return fmt.Errorf("shouldn't happen: during promote(), got frontier root hash of %s, but checkpoint signed note has %s",
			m.frontier.RootHash(), latestFromTiles.Tree.Hash)
	}

	latestFromDB, err := m.treedb.LatestCheckpoint(ctx, m.logID.String())
	if err != nil {
		return err
	}

	err = latestFromDB.Valid()
	if err != nil {
		return fmt.Errorf("validating latest DB checkpoint data format: %s", err)
	}

	latestTreeFromDB := tlog.Tree{
		N: latestFromDB.TreeSize,
		// This cast to an array is panic-safe because Valid() verified it.
		Hash: tlog.Hash(latestFromDB.RootHash),
	}

	var signedNote []byte
	if len(latestFromDB.MTCASignature) > 0 {
		// If we have a signature from the DB, verify it.
		signedNote, err = m.checkpointNote(latestTreeFromDB, latestFromDB.MTCASignature)
		if err != nil {
			return fmt.Errorf("verifying DB checkpoint signature: %s", err)
		}
		// If we have a signature from the DB, _and_ the DB checkpoint agrees
		// with the signed checkpoint note, no work is needed.
		if latestFromTiles.Tree == latestTreeFromDB {
			return nil
		}

		if latestFromTiles.Tree.N > latestTreeFromDB.N {
			return fmt.Errorf("shouldn't happen: during promote(), tree size from "+
				"checkpoint signed note was ahead of tree size from DB checkpoint (%d vs %d)",
				latestFromTiles.Tree.N, latestTreeFromDB.N)
		}
	}

	// Re-generate the candidate frontier based on pending entries.
	candidate, err := m.frontier.WithPendingEntries(ctx,
		m.s3c, m.logID.TilePrefix(),
		latestTreeFromDB)
	if err != nil {
		return fmt.Errorf("appending pending entries to frontier: %s", err)
	}

	// Write the tiles to a live serving location.
	publishStart := m.clk.Now()
	err = candidate.Publish(ctx, m.s3c, m.logID.TilePrefix())
	if err != nil {
		m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "publish_frontier", "result": "failed"}).Observe(m.clk.Since(publishStart).Seconds())
		return fmt.Errorf("publishing tiles: %s", err)
	}
	m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "publish_frontier", "result": "success"}).Observe(m.clk.Since(publishStart).Seconds())

	if len(signedNote) == 0 {
		// No signature in the DB, so we are in the happy path and will sign now.
		var caSig []byte
		signingStart := m.clk.Now()
		caSig, signedNote, err = m.signCheckpoint(latestFromDB)
		if err != nil {
			m.metrics.signatureErrors.Inc()
			return fmt.Errorf("signing checkpoint: %s", err)
		}
		m.metrics.signatureDuration.Observe(m.clk.Since(signingStart).Seconds())

		err = m.treedb.AddMTCASignature(ctx, latestFromDB.ID, caSig, m.logID.String())
		if err != nil {
			return err
		}
	}

	// Write the checkpoint signed note to tile storage. At this point the
	// promotion is substantively done and subtree creation is optional. If we
	// fail after this point, waiting Issue() RPCs get notified of an error and
	// we don't retry creating subtrees.
	err = m.writeCheckpoint(ctx, signedNote, checkpointETag)
	if err != nil {
		return err
	}

	m.frontier = candidate
	m.metrics.treeSize.Set(float64(m.frontier.TreeSize()))
	return nil
}

// signCheckpoint signs c and returns:
//   - The CA's signature line
//   - The full checkpoint signed note
//
// The signed note is guaranteed to verify with the CA's pubkey.
func (m *mtca) signCheckpoint(c *treedb.CheckpointModel) ([]byte, []byte, error) {
	err := c.Valid()
	if err != nil {
		return nil, nil, fmt.Errorf("validating DB checkpoint data format: %s", err)
	}

	if len(c.MTCASignature) > 0 {
		return nil, nil, errors.New("DB checkpoint is already MTCA-signed")
	}
	if len(c.MirrorSignature) > 0 {
		return nil, nil, errors.New("DB checkpoint is already mirror-signed")
	}

	tree := tlog.Tree{N: c.TreeSize, Hash: tlog.Hash(c.RootHash)}
	mtcaCosignatureLine, err := m.cosigner.CosignCheckpoint(tree, m.clk.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("signing checkpoint: %s", err)
	}

	signedNote, err := m.checkpointNote(tree, mtcaCosignatureLine)
	if err != nil {
		return nil, nil, fmt.Errorf("self-verifying checkpoint after signing: %s", err)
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

// readCheckpoint returns the checkpoint signed note from tile storage and its ETag.
func (m *mtca) readCheckpoint(ctx context.Context) (*checkpoint.Checkpoint, string, error) {
	bucket := m.s3c.Bucket()
	path := m.logID.CheckpointPath()
	out, err := m.s3c.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &path})
	if err != nil {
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
	cp, _, err := checkpoint.Open(served, m.verifier)
	if err != nil {
		return nil, "", fmt.Errorf("validating checkpoint from s3://%s/%s: %s", bucket, path, err)
	}
	if cp.Origin != m.logID.Origin() {
		return nil, "", fmt.Errorf("validating checkpoint from s3://%s/%s: got origin %q, want %q",
			bucket, path, cp.Origin, m.logID.Origin())
	}
	return cp, *out.ETag, nil
}

// writeCheckpoint stores signedNote as the served checkpoint.
//
// When prevETag is empty it creates the checkpoint, otherwise it
// replaces the checkpoint whose ETag is prevETag. It returns
// ErrCheckpointChanged when a checkpoint is already served but prevETag is
// empty, or when the served checkpoint's ETag is not prevETag, including when
// none is served.
func (m *mtca) writeCheckpoint(ctx context.Context, signedNote []byte, prevETag string) (err error) {
	start := m.clk.Now()
	defer func() {
		// This func closes over the named value `err`, so can reference it
		result := "success"
		if err != nil {
			result = "failed"
		}
		m.metrics.tileStoreDurations.With(prometheus.Labels{"operation": "write_checkpoint", "result": result}).Observe(m.clk.Since(start).Seconds())
	}()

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
			return fmt.Errorf("writing s3://%s/%s: %w", bucket, path, ErrCheckpointChanged)
		}
		return fmt.Errorf("writing s3://%s/%s: %w", bucket, path, err)
	}

	if out.ETag == nil {
		// This should never happen. Every write returns the new ETag.
		return fmt.Errorf("writing s3://%s/%s: no ETag in response", bucket, path)
	}
	return nil
}

// landmarkCheckDelay returns how long Loop waits before it next checks whether
// a landmark is due, which is landmarkCheckPeriod with 20% jitter.
func (m *mtca) landmarkCheckDelay() time.Duration {
	jitter := 0.8 + 0.4*rand.Float64()
	return time.Duration(float64(m.landmarkCheckPeriod) * jitter)
}

// readLandmarks returns the landmark sequence in the landmarks file, the file's
// ETag, and the time it was last modified. It returns an error when there is no
// landmarks file, because only InitLog creates one.
func (m *mtca) readLandmarks(ctx context.Context) (*landmark.Sequence, string, time.Time, error) {
	bucket := m.s3c.Bucket()
	path := m.logID.LandmarksPath()
	out, err := m.s3c.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &path})
	if err != nil {
		respErr, ok := errors.AsType[*awshttp.ResponseError](err)
		if ok && respErr.HTTPStatusCode() == http.StatusNotFound {
			return nil, "", time.Time{}, fmt.Errorf("reading s3://%s/%s: log has no landmarks file", bucket, path)
		}
		return nil, "", time.Time{}, fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}
	defer out.Body.Close()

	file, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}
	if out.ETag == nil {
		// This should never happen. Every read returns the ETag.
		return nil, "", time.Time{}, fmt.Errorf("reading s3://%s/%s: no ETag", bucket, path)
	}
	if out.LastModified == nil {
		// This should never happen. Every read returns the modification time.
		return nil, "", time.Time{}, fmt.Errorf("reading s3://%s/%s: no modification time", bucket, path)
	}
	landmarks, err := landmark.Unmarshal(file, m.clk.Now())
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("parsing s3://%s/%s: %w", bucket, path, err)
	}
	return landmarks, *out.ETag, *out.LastModified, nil
}

// writeLandmarks stores file as the landmarks file. When prevETag is empty it
// creates the file, otherwise it replaces the one whose ETag is prevETag.
func (m *mtca) writeLandmarks(ctx context.Context, file []byte, prevETag string) error {
	bucket := m.s3c.Bucket()
	contentType := "text/plain; charset=utf-8"
	cacheControl := "no-store"
	path := m.logID.LandmarksPath()
	input := &s3.PutObjectInput{
		Bucket:       &bucket,
		Key:          &path,
		ContentType:  &contentType,
		CacheControl: &cacheControl,
		Body:         bytes.NewReader(file),
	}
	if prevETag == "" {
		star := "*"
		input.IfNoneMatch = &star
	} else {
		input.IfMatch = &prevETag
	}

	_, err := m.s3c.PutObject(ctx, input)
	if err != nil {
		return fmt.Errorf("writing s3://%s/%s: %w", bucket, path, err)
	}
	return nil
}

// updateLandmarks allocates a new landmark at the tree size of the served
// checkpoint and adds it to the top of the landmarks file, if a landmark is
// due.
//
// A landmark is due when the log has grown since the latest landmark, and at
// least landmarkPeriod has passed since the landmarks file was last modified.
//
// It must be called from the same goroutine as sequence(), and only after
// Preflight() returns success.
//
// https://ietf-plants-wg.github.io/merkle-tree-certs/draft-ietf-plants-merkle-tree-certs.html#name-allocating-landmarks
func (m *mtca) updateLandmarks(ctx context.Context) error {
	landmarks, etag, modified, err := m.readLandmarks(ctx)
	if err != nil {
		return err
	}
	latest := landmarks.Latest()
	m.metrics.landmarkTreeSize.Set(float64(latest.TreeSize))
	m.metrics.landmarkTimestamp.Set(float64(modified.Unix()))

	now := m.clk.Now()
	if m.frontier.TreeSize() <= latest.TreeSize || now.Sub(modified) < m.landmarkPeriod {
		return nil
	}

	// A landmark must not expire before any certificate it covers. Under the
	// configured profiles, no certificate issued before now expires later than
	// one issued now.
	var expiry time.Time
	for _, profile := range m.profiles {
		_, notAfter := profile.GenerateValidity(now)
		if notAfter.After(expiry) {
			expiry = notAfter
		}
	}

	nextNumber := latest.Number + 1

	// The certificates this landmark adds may have been issued under a profile
	// that has since been shortened or removed.
	firstSerial, err := core.EncodeMTCSerial(m.logID.LogNumber(), latest.TreeSize)
	if err != nil {
		return fmt.Errorf("allocating landmark %d: %s", nextNumber, err)
	}
	lastSerial, err := core.EncodeMTCSerial(m.logID.LogNumber(), m.frontier.TreeSize()-1)
	if err != nil {
		return fmt.Errorf("allocating landmark %d: %s", nextNumber, err)
	}
	issuedExpiry, err := m.treedb.LatestExpiry(ctx, m.logID.String(), firstSerial, lastSerial)
	if err != nil {
		return fmt.Errorf("allocating landmark %d: %s", nextNumber, err)
	}
	if issuedExpiry.After(expiry) {
		expiry = issuedExpiry
	}

	// A landmark must not expire before the landmark before it.
	if latest.Expiry.After(expiry) {
		expiry = latest.Expiry
	}

	err = landmarks.Append(m.frontier.TreeSize(), expiry)
	if err != nil {
		return fmt.Errorf("allocating landmark %d: %s", nextNumber, err)
	}
	file, err := landmarks.Marshal(now)
	if err != nil {
		return fmt.Errorf("allocating landmark %d: %s", nextNumber, err)
	}

	next := landmarks.Latest()

	// Expired landmarks are dropped from the landmarks file, so this is the
	// only lasting record of the landmark's tree size.
	m.log.AuditInfo(ctx, "Allocating landmark",
		blog.MTCLogID(m.logID.String()),
		slog.Int64("landmark", next.Number),
		slog.Int64("treesize", next.TreeSize),
		slog.Time("expires", next.Expiry.UTC()),
	)

	err = m.writeLandmarks(ctx, file, etag)
	if err != nil {
		return fmt.Errorf("publishing landmark %d: %s", nextNumber, err)
	}
	m.metrics.landmarkTreeSize.Set(float64(next.TreeSize))
	m.metrics.landmarkTimestamp.Set(float64(now.Unix()))
	return nil
}
