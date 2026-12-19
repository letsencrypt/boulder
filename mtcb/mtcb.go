package mtcb

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jmhodges/clock"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/mod/sumdb/tlog"
	"google.golang.org/protobuf/types/known/durationpb"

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
	"github.com/letsencrypt/boulder/trees/landmark"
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

	landmarksCache map[string]landmarksFile
	landmarksMu    sync.Mutex

	log blog.Logger
	clk clock.Clock
}

var _ mtcbpb.MTCBServer = &mtcb{}

// landmarksMaxAge is how long the MTCB uses its copy of a landmarks file before
// reading it again. An MTCA changes the file only at one of its checks, so the
// copy is at most one check behind.
const landmarksMaxAge = landmark.CheckPeriod

// landmarksFile is one read of a log's landmarks file.
type landmarksFile struct {
	sequence *landmark.Sequence
	// modified is when the file was last written.
	modified time.Time
	// readAt is when the MTCB read the file.
	readAt time.Time
}

// IssuerData contains issuer-specific connections to data sources.
type IssuerData struct {
	Cert        *issuance.Certificate
	MaxValidity time.Duration
	DBConn      checkpointDB
	TileStorage simpleS3
}

// New creates a new MTCB service.
func New(
	issuers []IssuerData,
	logger blog.Logger,
	clk clock.Clock,
) (*mtcb, error) {
	issuersMap := make(map[string]mtcIssuer)
	for _, issuer := range issuers {
		if !issuer.Cert.IsMTC() {
			return nil, fmt.Errorf("not an MTC issuer: %s", issuer.Cert.Name())
		}
		caID := issuer.Cert.MTCAID()

		if issuer.MaxValidity < 0 {
			return nil, fmt.Errorf("issuer %q has negative max validity %s", caID, issuer.MaxValidity)
		}
		var landmarkPeriod time.Duration
		if issuer.MaxValidity > 0 {
			landmarkPeriod = landmark.Period(issuer.MaxValidity)
		}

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
			landmarkPeriod:     landmarkPeriod,
			checkpointVerifier: checkpointVerifier,
			db:                 issuer.DBConn,
			s3c:                issuer.TileStorage,
		}
	}

	m := &mtcb{
		issuers:        issuersMap,
		landmarksCache: make(map[string]landmarksFile),
		log:            logger,
		clk:            clk,
	}

	return m, nil
}

type mtcIssuer struct {
	certificate        *x509.Certificate
	landmarkPeriod     time.Duration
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

	issuer, requestedLogID, entryIndex, err := m.resolve(req.MtcLogID, req.MtcSerialNumber)
	if err != nil {
		return nil, err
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

	issuer, requestedLogID, entryIndex, err := m.resolve(req.MtcLogID, req.MtcSerialNumber)
	if err != nil {
		return nil, err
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

	// Fetch the latest checkpoint. We'll need the latest treesize to fetch tiles.
	latestCheckpoint, err := m.readCheckpoint(ctx, requestedLogID)
	if err != nil {
		return nil, fmt.Errorf("getting latest checkpoint: %s", err)
	}

	if dbSubtree.SubtreeEnd > latestCheckpoint.Tree.N {
		return nil, fmt.Errorf("subtreeEnd is greater than treeSize (%d > %d)",
			dbSubtree.SubtreeEnd, latestCheckpoint.Tree.N)
	}

	tbs, err := readTBSCertificate(ctx, issuer.s3c, requestedLogID, req.MtcSerialNumber, entryIndex, latestCheckpoint.Tree.N)
	if err != nil {
		return nil, err
	}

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
		return nil, fmt.Errorf("computing inclusion proof: %w", err)
	}

	// Build the cert from all of the above.
	mirrorID, err := reloid.FromString(*dbSubtree.MirrorID)
	if err != nil {
		return nil, fmt.Errorf("parsing Mirror ID: %w", err)
	}

	sig := proof.MTCProof{
		Start:          dbSubtree.SubtreeStart,
		End:            dbSubtree.SubtreeEnd,
		InclusionProof: inclusionProof,
		Signatures: []*proof.Cosignature{
			{CosignerID: requestedLogID.CAID().Bytes(), Signature: dbSubtree.MTCASignature},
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

	props, err := StandaloneCertProps(requestedLogID.CAID())
	if err != nil {
		return nil, fmt.Errorf("building certificate properties: %s", err)
	}

	m.log.Info(ctx, "Built standalone",
		blog.MTCLogID(req.MtcLogID),
		blog.MTCSerial(req.MtcSerialNumber),
		slog.Int("prooflen", len(inclusionProof)),
	)

	return &mtcbpb.StandaloneResponse{CertDER: certBytes, CertPropList: props}, nil
}

// LandmarkReady checks if a landmark includes the requested
// TBSCertificateLogEntry, so that it can be built into a landmark-relative
// certificate. If not, it estimates how long it will be until one does.
func (m *mtcb) LandmarkReady(ctx context.Context, req *mtcbpb.LandmarkReadyRequest) (*mtcbpb.LandmarkReadyResponse, error) {
	if core.IsAnyNilOrZero(req.MtcLogID, req.MtcSerialNumber) {
		return nil, errors.New("incomplete gRPC request")
	}

	issuer, logID, entryIndex, err := m.resolve(req.MtcLogID, req.MtcSerialNumber)
	if err != nil {
		return nil, err
	}

	landmarks, modified, err := m.readLandmarks(ctx, issuer, logID)
	if err != nil {
		return nil, err
	}

	_, _, err = landmarks.SubtreeFor(entryIndex)
	if errors.Is(err, landmark.ErrNotAllocated) {
		// Spread requests out across the first 20% of the time between the next
		// landmark and the one after that.
		untilDue := max(modified.Add(issuer.landmarkPeriod).Sub(m.clk.Now()), landmark.CheckPeriod)
		jitter := time.Duration(0.2 * rand.Float64() * float64(issuer.landmarkPeriod))
		return &mtcbpb.LandmarkReadyResponse{
			RetryAfter: durationpb.New(untilDue + jitter),
		}, nil
	}
	if errors.Is(err, landmark.ErrExpired) {
		return nil, berrors.NotFoundError("Certificate with serial %016x has expired", req.MtcSerialNumber)
	}
	if err != nil {
		return nil, err
	}

	return &mtcbpb.LandmarkReadyResponse{Ready: true}, nil
}

// GetLandmarkRelative builds the landmark-relative certificate for the requested
// TBSCertificateLogEntry.
//
// https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-07.html#name-constructing-landmark-relat
func (m *mtcb) GetLandmarkRelative(ctx context.Context, req *mtcbpb.LandmarkRelativeRequest) (*mtcbpb.LandmarkRelativeResponse, error) {
	if core.IsAnyNilOrZero(req.MtcLogID, req.MtcSerialNumber) {
		return nil, errors.New("incomplete gRPC request")
	}

	issuer, logID, entryIndex, err := m.resolve(req.MtcLogID, req.MtcSerialNumber)
	if err != nil {
		return nil, err
	}

	landmarks, _, err := m.readLandmarks(ctx, issuer, logID)
	if err != nil {
		return nil, err
	}

	lm, landmarkSubtree, err := landmarks.SubtreeFor(entryIndex)
	if errors.Is(err, landmark.ErrNotAllocated) {
		return nil, berrors.OrderNotReadyError("Landmark-relative certificate with serial %016x is not yet available because no landmark includes its log entry", req.MtcSerialNumber)
	}
	if errors.Is(err, landmark.ErrExpired) {
		return nil, berrors.NotFoundError("Certificate with serial %016x has expired", req.MtcSerialNumber)
	}
	if err != nil {
		return nil, err
	}

	// Fetch the latest checkpoint. We'll need the latest treesize to fetch tiles.
	latestCheckpoint, err := m.readCheckpoint(ctx, logID)
	if err != nil {
		return nil, fmt.Errorf("getting latest checkpoint: %s", err)
	}

	if lm.TreeSize > latestCheckpoint.Tree.N {
		return nil, fmt.Errorf("landmark %d's tree size is greater than treeSize (%d > %d)",
			lm.Number, lm.TreeSize, latestCheckpoint.Tree.N)
	}

	tbs, err := readTBSCertificate(ctx, issuer.s3c, logID, req.MtcSerialNumber, entryIndex, latestCheckpoint.Tree.N)
	if err != nil {
		return nil, err
	}

	// Build the inclusion proof from the log.
	tr := tiles.NewTileReader(ctx, issuer.s3c, logID.TilePrefix())
	hr := tlog.TileHashReader(latestCheckpoint.Tree, tr)
	inclusionProof, err := subtree.InclusionProof(
		entryIndex,
		landmarkSubtree.Start,
		landmarkSubtree.End,
		hr)
	if err != nil {
		return nil, fmt.Errorf("computing inclusion proof: %w", err)
	}

	certBytes, err := buildCertificate(tbs, &proof.MTCProof{
		Start:          landmarkSubtree.Start,
		End:            landmarkSubtree.End,
		InclusionProof: inclusionProof,
	})
	if err != nil {
		return nil, err
	}

	landmarkSubtreeHash, err := subtree.HashSubtree(landmarkSubtree.Start, landmarkSubtree.End, hr)
	if err != nil {
		return nil, fmt.Errorf("computing landmark subtree hash: %w", err)
	}

	err = mtx509.VerifyLandmarkRelative(certBytes, issuer.certificate, landmarkSubtree, landmarkSubtreeHash)
	if err != nil {
		return nil, fmt.Errorf("during self-verify of landmark-relative certificate: %s", err)
	}

	propList, err := LandmarkRelativeCertProps(logID, lm.Number)
	if err != nil {
		return nil, fmt.Errorf("building certificate properties: %s", err)
	}

	m.log.Info(ctx, "Built landmark-relative",
		blog.MTCLogID(req.MtcLogID),
		blog.MTCSerial(req.MtcSerialNumber),
		slog.Int64("landmark", lm.Number),
		slog.Int("prooflen", len(inclusionProof)),
	)

	return &mtcbpb.LandmarkRelativeResponse{
		CertDER:      certBytes,
		CertPropList: propList,
	}, nil
}

// resolve converts a serialized log ID and serial number into an issuer, an
// in-memory log ID, and an entry index. It returns an error if either input
// cannot be parsed, if their encoded log IDs disagree, or if the issuer is
// unrecognized.
func (m *mtcb) resolve(mtcLogID string, mtcSerialNumber uint64) (mtcIssuer, *issuancelog.ID, int64, error) {
	logID, err := issuancelog.ParseID(mtcLogID)
	if err != nil {
		return mtcIssuer{}, nil, 0, fmt.Errorf("parsing MTCLogID: %s", err)
	}

	issuer, ok := m.issuers[logID.CAID().String()]
	if !ok {
		return mtcIssuer{}, nil, 0, fmt.Errorf("no issuer configured for requested MTC log ID %q", logID.String())
	}

	logNumber, entryIndex, err := core.DecodeMTCSerial(mtcSerialNumber)
	if err != nil {
		return mtcIssuer{}, nil, 0, err
	}

	if logNumber != logID.LogNumber() {
		return mtcIssuer{}, nil, 0, fmt.Errorf("serial %016x encodes log number %d, but requested MTC log ID is %q", mtcSerialNumber, logNumber, mtcLogID)
	}

	return issuer, logID, entryIndex, nil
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

// readTBSCertificate reads an entry's TBSCertificateLogEntry and public key
// from a log of the given tree size, and builds its DER-encoded TBSCertificate.
func readTBSCertificate(ctx context.Context, s3c simpleS3, logID *issuancelog.ID, serial uint64, entryIndex, treeSize int64) ([]byte, error) {
	entryBundle, pubkeyBundle, err := tiles.ReadBundles(ctx, s3c, entryIndex, treeSize, logID.TilePrefix())
	if err != nil {
		return nil, fmt.Errorf("reading bundles: %w", err)
	}

	ebr := entry.NewBundleReader(entryBundle)
	pbr := pubkey.NewBundleReader(pubkeyBundle)

	ebr.Skip(int(entryIndex % 256))
	pbr.Skip(int(entryIndex % 256))

	mtcle, _, err := ebr.ReadEntry()
	if err != nil {
		return nil, fmt.Errorf("while reading entry: %w", err)
	}

	pubkey, _, err := pbr.ReadPubkey()
	if err != nil {
		return nil, fmt.Errorf("while reading pubkey: %w", err)
	}

	tbs, err := mtcle.ToTBSCertificate(serial, pubkey.Pubkey(), crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("building tbsCertificate: %w", err)
	}
	return tbs, nil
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

// readLandmarks returns the landmark sequence in a log's landmarks file, and the
// time the file was last modified. It reads the file only if its copy from the
// last successful read is at least landmarksMaxAge old. It returns a NotFound
// error if the log's issuer is not configured to have landmarks.
func (m *mtcb) readLandmarks(ctx context.Context, issuer mtcIssuer, logID *issuancelog.ID) (*landmark.Sequence, time.Time, error) {
	if issuer.landmarkPeriod == 0 {
		return nil, time.Time{}, berrors.NotFoundError("No landmark-relative certificates are available from issuance log %s", logID)
	}

	now := m.clk.Now()
	m.landmarksMu.Lock()
	cached, ok := m.landmarksCache[logID.String()]
	m.landmarksMu.Unlock()
	if ok && now.Sub(cached.readAt) < landmarksMaxAge {
		return cached.sequence, cached.modified, nil
	}

	bucket := issuer.s3c.Bucket()
	path := logID.LandmarksPath()
	out, err := issuer.s3c.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &path})
	if err != nil {
		respErr, ok := errors.AsType[*awshttp.ResponseError](err)
		if ok && respErr.HTTPStatusCode() == http.StatusNotFound {
			return nil, time.Time{}, fmt.Errorf("reading s3://%s/%s: log has no landmarks file", bucket, path)
		}
		return nil, time.Time{}, fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}
	defer out.Body.Close()

	file, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("reading s3://%s/%s: %w", bucket, path, err)
	}
	if out.LastModified == nil {
		// This should never happen. Every read returns the modification time.
		return nil, time.Time{}, fmt.Errorf("reading s3://%s/%s: no modification time", bucket, path)
	}
	landmarks, err := landmark.Unmarshal(file, now)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parsing s3://%s/%s: %w", bucket, path, err)
	}

	m.landmarksMu.Lock()
	defer m.landmarksMu.Unlock()
	// A concurrent call may have stored a later read while we were reading.
	cached, ok = m.landmarksCache[logID.String()]
	if !ok || cached.readAt.Before(now) {
		m.landmarksCache[logID.String()] = landmarksFile{sequence: landmarks, modified: *out.LastModified, readAt: now}
	}
	return landmarks, *out.LastModified, nil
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
