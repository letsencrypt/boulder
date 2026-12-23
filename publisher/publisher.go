package publisher

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/letsencrypt/boulder/core"
	"github.com/letsencrypt/boulder/ct"
	"github.com/letsencrypt/boulder/issuance"
	blog "github.com/letsencrypt/boulder/log"
	"github.com/letsencrypt/boulder/metrics"
	pubpb "github.com/letsencrypt/boulder/publisher/proto"
)

// Log contains everything needed to submit to a particular CT log
type Log struct {
	// logID is the base64 encoding of the log's DER-encoded public key.
	logID string
	// uri is the log's base URL, with no trailing slash.
	uri string
	// verifier checks that SCTs really were issued by this log.
	verifier   *ct.Verifier
	userAgent  string
	httpClient *http.Client
}

// cacheKey is a comparable type for use as a key within a logCache. It holds
// both the log URI and its log_id (base64 encoding of its pubkey), so that
// the cache won't interfere if the RA decides that a log's URI or pubkey has
// changed.
type cacheKey struct {
	uri    string
	pubkey string
}

// logCache contains a cache of *Log's that are constructed as required by
// `SubmitToSingleCT`
type logCache struct {
	sync.RWMutex
	logs map[cacheKey]*Log
}

// AddLog adds a *Log to the cache by constructing the client and verifier for
// the given uri & base64 public key.
func (c *logCache) AddLog(uri, b64PK, userAgent string) (*Log, error) {
	// Lock the mutex for reading to check the cache
	c.RLock()
	log, present := c.logs[cacheKey{uri, b64PK}]
	c.RUnlock()

	// If we have already added this log, give it back
	if present {
		return log, nil
	}

	// Lock the mutex for writing to add to the cache
	c.Lock()
	defer c.Unlock()

	// Construct a Log, add it to the cache, and return it to the caller
	log, err := NewLog(uri, b64PK, userAgent)
	if err != nil {
		return nil, err
	}
	c.logs[cacheKey{uri, b64PK}] = log
	return log, nil
}

// Len returns the number of logs in the logCache
func (c *logCache) Len() int {
	c.RLock()
	defer c.RUnlock()
	return len(c.logs)
}

// NewLog returns an initialized Log struct
func NewLog(uri, b64PK, userAgent string) (*Log, error) {
	url, err := url.Parse(uri)
	if err != nil {
		return nil, err
	}
	url.Path = strings.TrimRight(url.Path, "/")

	derPK, err := base64.StdEncoding.DecodeString(b64PK)
	if err != nil {
		return nil, err
	}

	verifier, err := ct.NewVerifier(derPK)
	if err != nil {
		return nil, fmt.Errorf("making CT log signature verifier: %w", err)
	}

	httpClient := &http.Client{
		// We set the HTTP client timeout to about half of what we expect
		// the gRPC timeout to be set to. This allows us to retry the
		// request at least twice in the case where the server we are
		// talking to is simply hanging indefinitely.
		Timeout:       time.Minute*2 + time.Second*30,
		CheckRedirect: checkRedirect,
		// We provide a new Transport for each Client so that different logs don't
		// share a connection pool. This shouldn't matter, but we occasionally see a
		// strange bug where submission to all logs hangs for about fifteen minutes.
		// One possibility is that there is a strange bug in the locking on
		// connection pools (possibly triggered by timed-out TCP connections). If
		// that's the case, separate connection pools should prevent cross-log impact.
		// We set some fields like TLSHandshakeTimeout to the values from
		// DefaultTransport because the zero value for these fields means
		// "unlimited," which would be bad.
		Transport: &http.Transport{
			MaxIdleConns:        http.DefaultTransport.(*http.Transport).MaxIdleConns,
			MaxIdleConnsPerHost: http.DefaultTransport.(*http.Transport).MaxIdleConns,
			IdleConnTimeout:     http.DefaultTransport.(*http.Transport).IdleConnTimeout,
			TLSHandshakeTimeout: http.DefaultTransport.(*http.Transport).TLSHandshakeTimeout,
			// In Boulder Issue 3821[0] we found that HTTP/2 support was causing hard
			// to diagnose intermittent freezes in CT submission. Disabling HTTP/2 with
			// an environment variable resolved the freezes but is not a stable fix.
			//
			// Per the Go `http` package docs we can make this change persistent by
			// changing the `http.Transport` config:
			//   "Programs that must disable HTTP/2 can do so by setting
			//   Transport.TLSNextProto (for clients) or Server.TLSNextProto (for
			//   servers) to a non-nil, empty map"
			//
			// [0]: https://github.com/letsencrypt/boulder/issues/3821
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
	}

	return &Log{
		logID:      b64PK,
		uri:        url.String(),
		verifier:   verifier,
		userAgent:  userAgent,
		httpClient: httpClient,
	}, nil
}

type pubMetrics struct {
	submissionLatency *prometheus.HistogramVec
	probeLatency      *prometheus.HistogramVec
	errorCount        *prometheus.CounterVec
}

func initMetrics(stats prometheus.Registerer) *pubMetrics {
	submissionLatency := promauto.With(stats).NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ct_submission_time_seconds",
		Help:    "Time taken to submit a certificate to a CT log",
		Buckets: metrics.InternetFacingBuckets,
	}, []string{"log", "type", "status", "http_status"})

	probeLatency := promauto.With(stats).NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ct_probe_time_seconds",
		Help:    "Time taken to probe a CT log",
		Buckets: metrics.InternetFacingBuckets,
	}, []string{"log", "status"})

	errorCount := promauto.With(stats).NewCounterVec(prometheus.CounterOpts{
		Name: "ct_errors_count",
		Help: "Count of errors by type",
	}, []string{"log", "type"})

	return &pubMetrics{submissionLatency, probeLatency, errorCount}
}

// Impl defines a Publisher
type Impl struct {
	pubpb.UnsafePublisherServer
	log       blog.Logger
	userAgent string
	// issuerBundles maps each issuer to the DER encodings of the certificates
	// which should be submitted to logs alongside anything it issues: the
	// issuer itself, followed by the rest of its chain.
	issuerBundles map[issuance.NameID][][]byte
	ctLogsCache   logCache
	metrics       *pubMetrics
}

var _ pubpb.PublisherServer = (*Impl)(nil)

// New creates a Publisher that will submit certificates
// to requested CT logs
func New(
	bundles map[issuance.NameID][][]byte,
	userAgent string,
	logger blog.Logger,
	stats prometheus.Registerer,
) *Impl {
	return &Impl{
		issuerBundles: bundles,
		userAgent:     userAgent,
		ctLogsCache: logCache{
			logs: make(map[cacheKey]*Log),
		},
		log:     logger,
		metrics: initMetrics(stats),
	}
}

// SubmitToSingleCTWithResult will submit the certificate represented by certDER
// to the CT log specified by log URL and public key (base64) and return the SCT
// to the caller.
func (pub *Impl) SubmitToSingleCTWithResult(ctx context.Context, req *pubpb.Request) (*pubpb.Result, error) {
	if core.IsAnyNilOrZero(req.Der, req.LogURL, req.LogPublicKey, req.Kind) {
		return nil, errors.New("incomplete gRPC request message")
	}

	cert, err := x509.ParseCertificate(req.Der)
	if err != nil {
		return nil, err
	}

	chain := [][]byte{req.Der}
	id := issuance.IssuerNameID(cert)
	issuerBundle, ok := pub.issuerBundles[id]
	if !ok {
		return nil, fmt.Errorf("No issuerBundle matching issuerNameID: %d", int64(id))
	}
	chain = append(chain, issuerBundle...)

	// Add a log URL/pubkey to the cache, if already present the
	// existing *Log will be returned, otherwise one will be constructed, added
	// and returned.
	ctLog, err := pub.ctLogsCache.AddLog(req.LogURL, req.LogPublicKey, pub.userAgent)
	if err != nil {
		return nil, fmt.Errorf("adding CT log to internal cache: %s", err)
	}

	sct, err := pub.singleLogSubmit(ctx, chain, req.Kind, ctLog)
	if err != nil {
		if core.IsCanceled(err) {
			return nil, err
		}
		var body string
		rspErr, ok := errors.AsType[responseError](err)
		if ok && rspErr.statusCode < 500 {
			body = string(rspErr.body)
		}
		pub.log.InfoObject("Failed to submit certificate to CT log", struct {
			LogURL string
			Error  string
			Body   string
		}{
			LogURL: ctLog.uri,
			Error:  err.Error(),
			Body:   body,
		})
		return nil, err
	}

	sctBytes, err := sct.Marshal()
	if err != nil {
		return nil, err
	}
	return &pubpb.Result{Sct: sctBytes}, nil
}

func (pub *Impl) singleLogSubmit(
	ctx context.Context,
	chain [][]byte,
	kind pubpb.SubmissionType,
	ctLog *Log,
) (*ct.SignedCertificateTimestamp, error) {
	precert := kind == pubpb.SubmissionType_sct || kind == pubpb.SubmissionType_info

	start := time.Now()
	sct, err := ctLog.submit(ctx, chain, precert)
	took := time.Since(start).Seconds()
	if err != nil {
		status := "error"
		if core.IsCanceled(err) {
			status = "canceled"
		}
		httpStatus := ""
		rspError, ok := errors.AsType[responseError](err)
		if ok && rspError.statusCode != 0 {
			httpStatus = fmt.Sprintf("%d", rspError.statusCode)
		}
		pub.metrics.submissionLatency.With(prometheus.Labels{
			"log":         ctLog.uri,
			"type":        kind.String(),
			"status":      status,
			"http_status": httpStatus,
		}).Observe(took)
		pub.metrics.errorCount.With(prometheus.Labels{
			"log":  ctLog.uri,
			"type": kind.String(),
		}).Inc()
		return nil, err
	}
	pub.metrics.submissionLatency.With(prometheus.Labels{
		"log":         ctLog.uri,
		"type":        kind.String(),
		"status":      "success",
		"http_status": "",
	}).Observe(took)

	threshold := uint64(time.Now().Add(time.Minute).UnixMilli())
	if sct.Timestamp > threshold {
		return nil, fmt.Errorf("SCT Timestamp was too far in the future (%d > %d)", sct.Timestamp, threshold)
	}

	// For regular certificates, we could get an old SCT, but that shouldn't
	// happen for precertificates.
	threshold = uint64(time.Now().Add(-10 * time.Minute).UnixMilli())
	if kind != pubpb.SubmissionType_final && sct.Timestamp < threshold {
		return nil, fmt.Errorf("SCT Timestamp was too far in the past (%d < %d)", sct.Timestamp, threshold)
	}

	return sct, nil
}

// CreateTestingSignedSCT is used by both the publisher tests and ct-test-serv, which is
// why it is exported. It creates a signed SCT based on the provided chain.
func CreateTestingSignedSCT(req []string, k *ecdsa.PrivateKey, precert bool, timestamp time.Time) []byte {
	chain := make([][]byte, len(req))
	for i, str := range req {
		b, err := base64.StdEncoding.DecodeString(str)
		if err != nil {
			panic("cannot decode chain")
		}
		chain[i] = b
	}
	if len(chain) == 0 {
		panic("chain is empty")
	}

	rawKey, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	logID := sha256.Sum256(rawKey)
	timestampMillis := uint64(timestamp.UnixMilli())
	sct := ct.SignedCertificateTimestamp{
		LogID:     logID,
		Timestamp: timestampMillis,
	}

	// Compute the data which the SCT's signature covers.
	var serialized []byte
	var err error
	if precert {
		if len(chain) < 2 {
			panic("no issuer cert available for precert")
		}
		serialized, err = sct.SignatureInputForPrecertificate(chain[0], chain[1])
	} else {
		serialized, err = sct.SignatureInputForCertificate(chain[0])
	}
	if err != nil {
		panic(fmt.Sprintf("failed to create signature input: %s", err))
	}

	// Sign the SCT
	hashed := sha256.Sum256(serialized)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, hashed[:])

	// Build the JSON form of the SCT, as returned by a log's add-chain and
	// add-pre-chain endpoints.
	var jsonSCTObj struct {
		SCTVersion uint8  `json:"sct_version"`
		ID         string `json:"id"`
		Timestamp  uint64 `json:"timestamp"`
		Extensions string `json:"extensions"`
		Signature  string `json:"signature"`
	}
	jsonSCTObj.SCTVersion = 0
	jsonSCTObj.ID = base64.StdEncoding.EncodeToString(logID[:])
	jsonSCTObj.Timestamp = timestampMillis
	ds, _ := ct.DigitallySigned{
		HashAlgorithm:      ct.SHA256,
		SignatureAlgorithm: ct.ECDSA,
		Signature:          sig,
	}.Marshal()
	jsonSCTObj.Signature = base64.StdEncoding.EncodeToString(ds)

	jsonSCT, _ := json.Marshal(jsonSCTObj)
	return jsonSCT
}

// GetCTBundleForChain takes a slice of *issuance.Certificate(s) representing a
// certificate chain and returns the DER encoding of each, in the same order.
func GetCTBundleForChain(chain []*issuance.Certificate) [][]byte {
	var ctBundle [][]byte
	for _, cert := range chain {
		ctBundle = append(ctBundle, cert.Raw)
	}
	return ctBundle
}
