package mtcb

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jmhodges/clock"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/mod/sumdb/tlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/core"
	"github.com/letsencrypt/boulder/core/reloid"
	berrors "github.com/letsencrypt/boulder/errors"
	"github.com/letsencrypt/boulder/issuance"
	mtcbpb "github.com/letsencrypt/boulder/mtcb/proto"
	"github.com/letsencrypt/boulder/trees/checkpoint"
	"github.com/letsencrypt/boulder/trees/cosignature"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/mtx509"
	"github.com/letsencrypt/boulder/trees/proof"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/subtree"
	"github.com/letsencrypt/boulder/trees/tiles"
	"github.com/letsencrypt/boulder/trees/treedb"
)

// checkpointDB is the subset of treedb.Impl the mtcb uses, so tests can supply
// checkpoints without a database.
type checkpointDB interface {
	GetSubtree(ctx context.Context, mtcLogID string, id int64) (*treedb.SubtreeModel, error)
	GetSerialMetadata(ctx context.Context, mtcLogID string, mtcSerialNumber uint64) (*treedb.SerialMetadataModel, error)
}

type mtcb struct {
	mtcbpb.UnimplementedMTCBServer

	issuers map[string]mtcIssuer

	tileStoreDurations *prometheus.HistogramVec
	certsAssembled     *prometheus.CounterVec

	log blog.Logger
	clk clock.Clock
}

var _ mtcbpb.MTCBServer = &mtcb{}

// IssuerData contains issuer-specific connections to data sources.
type IssuerData struct {
	Cert        *issuance.Certificate
	DBConn      checkpointDB
	TileStorage simpleS3
}

// New creates a new MTCB service.
func New(
	issuers []IssuerData,
	logger blog.Logger,
	registry *prometheus.Registry,
	clk clock.Clock,
) (*mtcb, error) {
	issuersMap := make(map[string]mtcIssuer)
	for _, issuer := range issuers {
		if !issuer.Cert.IsMTC() {
			return nil, fmt.Errorf("not an MTC issuer: %s", issuer.Cert.Name())
		}
		caID := issuer.Cert.MTCAID()

		pubKey, ok := issuer.Cert.PublicKey.(*mldsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("issuer %q not an ML-DSA pubkey (%T)", caID, issuer.Cert.PublicKey)
		}

		checkpointVerifier, err := cosignature.NewVerifier(caID, pubKey)
		if err != nil {
			return nil, fmt.Errorf("creating CA verifier: %s", err)
		}

		_, ok = issuersMap[caID.String()]
		if ok {
			return nil, fmt.Errorf("duplicate MTCA ID %q", caID.String())
		}

		issuersMap[caID.String()] = mtcIssuer{
			certificate:        issuer.Cert.Certificate,
			checkpointVerifier: checkpointVerifier,
			db:                 issuer.DBConn,
			s3c:                issuer.TileStorage,
		}
	}

	certsAssembled := promauto.With(registry).NewCounterVec(prometheus.CounterOpts{
		Name: "mtcb_certs_assembled_total",
		Help: "Total count of certificates assembled by issuer and type",
	}, []string{"issuer", "type"})
	tileStoreDurations := promauto.With(registry).NewHistogramVec(prometheus.HistogramOpts{
		Name: "mtcb_tile_data_duration_seconds",
		Help: "Observations of tile store operation durations",
	}, []string{"issuer", "operation", "result"})

	m := &mtcb{
		issuers:            issuersMap,
		certsAssembled:     certsAssembled,
		tileStoreDurations: tileStoreDurations,
		log:                logger,
		clk:                clk,
	}

	return m, nil
}

type mtcIssuer struct {
	certificate        *x509.Certificate
	checkpointVerifier *cosignature.Verifier
	db                 checkpointDB
	s3c                simpleS3
}

// simpleS3 matches the subset of the s3.Client interface which we use, to allow
// simpler mocking in tests.
type simpleS3 interface {
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	Bucket() string
}

// StandaloneReady checks if the requested TBSCertificateLogEntry is ready to be built into a standalone certificate.
//
// Note that this only checks the contents of the `subtrees` table and not the latest checkpoint signed note
// from tile storage.
func (m *mtcb) StandaloneReady(ctx context.Context, req *mtcbpb.StandaloneReadyRequest) (*mtcbpb.StandaloneReadyResponse, error) {
	if core.IsAnyNilOrZero(req.MtcLogID, req.MtcSerialNumber, req.MtcSubtreeID) {
		return nil, errors.New("incomplete gRPC request")
	}

	requestedLogID, err := issuancelog.ParseID(req.MtcLogID)
	if err != nil {
		return nil, fmt.Errorf("parsing MTCLogID: %s", err)
	}

	issuer, ok := m.issuers[requestedLogID.CAID().String()]
	if !ok {
		return nil, fmt.Errorf("no issuer configured for requested MTC log ID %q", requestedLogID.String())
	}

	requestedLogNumber, entryIndex, err := core.DecodeMTCSerial(req.MtcSerialNumber)
	if err != nil {
		return nil, err
	}

	if requestedLogNumber != requestedLogID.LogNumber() {
		return nil, fmt.Errorf("serial %016x encodes log number %d, but requested MTC log ID is %q", req.MtcSerialNumber, requestedLogNumber, req.MtcLogID)
	}

	subtree, err := issuer.db.GetSubtree(ctx, requestedLogID.String(), req.MtcSubtreeID)
	if err != nil {
		return nil, err
	}

	isReady, err := ready(subtree, entryIndex)
	if err != nil {
		return nil, err
	}

	return &mtcbpb.StandaloneReadyResponse{Ready: isReady}, nil
}

func (m *mtcb) GetStandalone(ctx context.Context, req *mtcbpb.StandaloneRequest) (*mtcbpb.StandaloneResponse, error) {
	if core.IsAnyNilOrZero(req.MtcLogID, req.MtcSerialNumber, req.MtcSubtreeID) {
		return nil, errors.New("incomplete gRPC request")
	}

	requestedLogID, err := issuancelog.ParseID(req.MtcLogID)
	if err != nil {
		return nil, err
	}

	requestedMTCAID := requestedLogID.CAID()
	reqMTCAIDString := requestedMTCAID.String()
	issuer, ok := m.issuers[reqMTCAIDString]
	if !ok {
		return nil, fmt.Errorf("no issuer configured for requested MTC log ID %q", requestedLogID.String())
	}

	requestedLogNumber, entryIndex, err := core.DecodeMTCSerial(req.MtcSerialNumber)
	if err != nil {
		return nil, err
	}
	if requestedLogNumber != requestedLogID.LogNumber() {
		return nil, fmt.Errorf("serial %016x encodes log number %d, but requested MTC log ID is %q", req.MtcSerialNumber, requestedLogNumber, req.MtcLogID)
	}

	// Fetch the relevant subtree from the database.
	dbSubtree, err := issuer.db.GetSubtree(ctx, requestedLogID.String(), req.MtcSubtreeID)
	if err != nil {
		return nil, err
	}

	isReady, err := ready(dbSubtree, entryIndex)
	if err != nil {
		return nil, err
	}
	if !isReady {
		return nil, berrors.OrderNotReadyError("Certificate with serial %016x is not yet available because its log entry has not been cosigned by a mirror", req.MtcSerialNumber)
	}

	observationStart := m.clk.Now()
	// Fetch the latest checkpoint. We'll need the latest treesize to fetch tiles.
	latestCheckpoint, err := m.readCheckpoint(ctx, requestedLogID)
	if err != nil {
		m.tileStoreDurations.With(prometheus.Labels{"issuer": reqMTCAIDString, "operation": "read_checkpoint", "result": "failed"}).Observe(m.clk.Since(observationStart).Seconds())
		return nil, fmt.Errorf("getting latest checkpoint: %s", err)
	}
	m.tileStoreDurations.With(prometheus.Labels{"issuer": reqMTCAIDString, "operation": "read_checkpoint", "result": "success"}).Observe(m.clk.Since(observationStart).Seconds())

	if dbSubtree.SubtreeEnd > latestCheckpoint.Tree.N {
		return nil, fmt.Errorf("subtreeEnd is greater than treeSize (%d > %d)",
			dbSubtree.SubtreeEnd, latestCheckpoint.Tree.N)
	}

	observationStart = m.clk.Now()
	// Fetch the tbsCertificateLogEntry and pubkey from the log.
	entryBundle, pubkeyBundle, err := tiles.ReadBundles(
		ctx,
		issuer.s3c,
		entryIndex,
		latestCheckpoint.Tree.N,
		requestedLogID.TilePrefix())
	if err != nil {
		m.tileStoreDurations.With(prometheus.Labels{"issuer": reqMTCAIDString, "operation": "read_bundles", "result": "failed"}).Observe(m.clk.Since(observationStart).Seconds())
		return nil, fmt.Errorf("reading bundles: %w", err)
	}
	m.tileStoreDurations.With(prometheus.Labels{"issuer": reqMTCAIDString, "operation": "read_bundles", "result": "success"}).Observe(m.clk.Since(observationStart).Seconds())

	ebr := entry.NewBundleReader(entryBundle)
	pbr := pubkey.NewBundleReader(pubkeyBundle)

	for i := entryIndex - (entryIndex % 256); i < entryIndex; i++ {
		// TODO: using ReadEntry for these is very inefficient, because it parses
		// each entry instead of just skipping past the bytes.
		_, _, err := ebr.ReadEntry()
		if err != nil {
			return nil, fmt.Errorf("while scanning entry tile: %w", err)
		}

		_, _, err = pbr.ReadPubkey()
		if err != nil {
			return nil, fmt.Errorf("while scanning pubkey tile: %w", err)
		}
	}

	mtcle, _, err := ebr.ReadEntry()
	if err != nil {
		return nil, fmt.Errorf("while reading entry: %w", err)
	}

	pubkey, _, err := pbr.ReadPubkey()
	if err != nil {
		return nil, fmt.Errorf("while reading pubkey: %w", err)
	}

	observationStart = m.clk.Now()
	// Build the inclusion proof from the log.
	tr := tiles.NewTileReader(ctx, issuer.s3c, requestedLogID.TilePrefix())
	// The tile reader has to know the latest tree size (for partial tiles).
	hr := tlog.TileHashReader(latestCheckpoint.Tree, tr)
	inclusionProof, err := subtree.InclusionProof(
		entryIndex,
		dbSubtree.SubtreeStart,
		dbSubtree.SubtreeEnd,
		hr)
	if err != nil {
		m.tileStoreDurations.With(prometheus.Labels{"issuer": reqMTCAIDString, "operation": "inclusion_proof", "result": "failed"}).Observe(m.clk.Since(observationStart).Seconds())
		return nil, fmt.Errorf("computing inclusion proof: %w", err)
	}
	m.tileStoreDurations.With(prometheus.Labels{"issuer": reqMTCAIDString, "operation": "inclusion_proof", "result": "success"}).Observe(m.clk.Since(observationStart).Seconds())

	// Build the cert from all of the above.
	tbs, err := mtcle.ToTBSCertificate(req.MtcSerialNumber, pubkey.Pubkey(), crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("building tbsCertificate: %w", err)
	}

	mirrorID, err := reloid.FromString(*dbSubtree.MirrorID)
	if err != nil {
		return nil, fmt.Errorf("parsing Mirror ID: %w", err)
	}

	sig := proof.MTCProof{
		Start:          dbSubtree.SubtreeStart,
		End:            dbSubtree.SubtreeEnd,
		InclusionProof: inclusionProof,
		Signatures: []*proof.Cosignature{
			{CosignerID: requestedMTCAID.Bytes(), Signature: dbSubtree.MTCASignature},
			{CosignerID: mirrorID.Bytes(), Signature: dbSubtree.MirrorSignature},
		},
	}
	certBytes, err := buildCertificate(tbs, &sig)
	if err != nil {
		return nil, err
	}

	err = mtx509.VerifyStandalone(certBytes, issuer.certificate)
	if err != nil {
		return nil, fmt.Errorf("during self-verify of standalone certificate: %s", err)
	}

	m.log.Info(ctx, "Built standalone",
		blog.MTCLogID(req.MtcLogID),
		blog.MTCSerial(req.MtcSerialNumber),
		slog.Int("prooflen", len(inclusionProof)),
		slog.String("mirrorID", mirrorID.String()),
		slog.Int64("subtreeStart", dbSubtree.SubtreeStart),
		slog.Int64("subtreeEnd", dbSubtree.SubtreeEnd),
		slog.String("subtreeHash", hex.EncodeToString(dbSubtree.SubtreeHash)),
	)
	m.log.Debug(ctx, "Full certificate",
		blog.MTCLogID(req.MtcLogID),
		blog.MTCSerial(req.MtcSerialNumber),
		slog.String("certhex", hex.EncodeToString(certBytes)),
	)

	// a counter for assembled certificates because gRPC metrics for
	// GetStandalone would not have an issuer dimension
	m.certsAssembled.With(prometheus.Labels{"issuer": reqMTCAIDString, "type": "standalone"}).Inc()

	return &mtcbpb.StandaloneResponse{CertDER: certBytes}, nil
}

func ready(dbSubtree *treedb.SubtreeModel, entryIndex int64) (bool, error) {
	err := dbSubtree.Valid()
	if err != nil {
		return false, fmt.Errorf("validating subtree %d: %w", dbSubtree.ID, err)
	}

	if entryIndex < dbSubtree.SubtreeStart || entryIndex >= dbSubtree.SubtreeEnd {
		return false, fmt.Errorf("entryIndex is not in subtree ID %d [%d, %d)",
			dbSubtree.ID, dbSubtree.SubtreeStart, dbSubtree.SubtreeEnd)
	}

	return dbSubtree.Mirrored(), nil
}

// buildCertificate wraps a DER-encoded tbsCertificate and an MTCProof into a
// DER-encoded RFC 5280 Certificate.
func buildCertificate(tbs []byte, sig *proof.MTCProof) ([]byte, error) {
	sigBytes, err := sig.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshaling MTCProof: %w", err)
	}

	b := cryptobyte.NewBuilder(nil)
	// The Certificate SEQUENCE
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		// The tbsCertificate SEQUENCE
		b.AddBytes(tbs)
		// The signatureAlgorithm SEQUENCE
		b.AddBytes(proof.SigAlgEncoded())
		// The signature BIT STRING
		b.AddASN1BitString(sigBytes)
	})

	certBytes, err := b.Bytes()
	if err != nil {
		return nil, fmt.Errorf("serializing certificate: %w", err)
	}

	return certBytes, nil
}

// readCheckpoint returns the current checkpoint for a given logID.
func (m *mtcb) readCheckpoint(ctx context.Context, logID *issuancelog.ID) (*checkpoint.Checkpoint, error) {
	issuer, ok := m.issuers[logID.CAID().String()]
	if !ok {
		return nil, fmt.Errorf("no issuer configured for MTCAID %q", logID.CAID())
	}

	bucket := issuer.s3c.Bucket()
	path := logID.CheckpointPath()
	out, err := issuer.s3c.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &path})
	if err != nil {
		return nil, fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}
	defer out.Body.Close()

	body, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}

	cp, _, err := checkpoint.Open(body, issuer.checkpointVerifier)
	if err != nil {
		return nil, fmt.Errorf("checkpoint at s3://%s/%s: %s", bucket, path, err)
	}

	if cp.Origin != logID.Origin() {
		return nil, fmt.Errorf("checkpoint at s3://%s/%s: origin %q doesn't match expected %q",
			bucket, path, cp.Origin, logID.Origin())
	}

	return cp, nil
}

func (m *mtcb) GetLandmarkRelative(ctx context.Context, req *mtcbpb.LandmarkRelativeRequest) (*mtcbpb.LandmarkRelativeResponse, error) {
	return nil, status.Errorf(codes.Unimplemented, "method GetLandmarkRelative not implemented")
}

func (m *mtcb) GetMetadata(ctx context.Context, req *mtcbpb.MetadataRequest) (*mtcbpb.Metadata, error) {
	if core.IsAnyNilOrZero(req.MtcLogID, req.MtcSerialNumber) {
		return nil, errors.New("incomplete gRPC request")
	}

	requestedLogID, err := issuancelog.ParseID(req.MtcLogID)
	if err != nil {
		return nil, fmt.Errorf("parsing MTCLogID: %s", err)
	}

	issuer, ok := m.issuers[requestedLogID.CAID().String()]
	if !ok {
		return nil, fmt.Errorf("no issuer configured for requested MTC log ID %q", requestedLogID.String())
	}

	meta, err := issuer.db.GetSerialMetadata(ctx, req.MtcLogID, req.MtcSerialNumber)
	if err != nil {
		return nil, err
	}
	return &mtcbpb.Metadata{
		RegistrationID: meta.RegistrationID,
	}, nil
}
