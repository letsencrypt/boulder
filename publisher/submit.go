package publisher

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	ct "github.com/google/certificate-transparency-go"
	cttls "github.com/google/certificate-transparency-go/tls"
)

const (
	// RFC 6962, Section 4.1 and 4.3.
	addChainPath    = "/ct/v1/add-chain"
	addPreChainPath = "/ct/v1/add-pre-chain"

	// maxResponseBytes bounds how much of a log's response we are willing to
	// read. A real add-chain response is a few hundred bytes.
	maxResponseBytes = 1 << 20

	// Retryable failures back off exponentially between these bounds, plus up
	// to maxJitter.
	minBackoff = time.Second
	maxBackoff = 128 * time.Second
	maxJitter  = 250 * time.Millisecond
)

// ctSubmissionRequest is the body of an add-chain or add-pre-chain request, as
// described in RFC 6962, Section 4.1.
type ctSubmissionRequest struct {
	Chain []string `json:"chain"`
}

// ctSubmissionResponse is the body of a successful add-chain or add-pre-chain
// response, as described in RFC 6962, Section 4.1.
type ctSubmissionResponse struct {
	SCTVersion ct.Version `json:"sct_version"`
	ID         []byte     `json:"id"`
	Timestamp  uint64     `json:"timestamp"`
	Extensions []byte     `json:"extensions"`
	Signature  []byte     `json:"signature"`
}

// responseError is returned when a log gave us an HTTP response which we could
// not turn into a valid SCT. It carries the response's status code and body so
// that callers can log and count them.
type responseError struct {
	err        error
	statusCode int
	body       []byte
}

func (e responseError) Error() string {
	return e.err.Error()
}

func (e responseError) Unwrap() error {
	return e.err
}

// submit sends the given chain to the log's add-chain endpoint, or to its
// add-pre-chain endpoint if precert is true, and returns the resulting SCT
// after verifying that it was signed by the log's key.
//
// Network errors and responses which indicate that the log is temporarily
// unable to help us (408, 429, and 503) are retried, with backoff, until the
// context expires. Callers must therefore provide a context with a deadline.
// Any other non-200 response is returned immediately as a responseError.
func (l *Log) submit(ctx context.Context, chain []ct.ASN1Cert, precert bool) (*ct.SignedCertificateTimestamp, error) {
	path, entryType := addChainPath, ct.X509LogEntryType
	if precert {
		path, entryType = addPreChainPath, ct.PrecertLogEntryType
	}

	var req ctSubmissionRequest
	for _, cert := range chain {
		req.Chain = append(req.Chain, base64.StdEncoding.EncodeToString(cert.Data))
	}
	reqBody, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshaling request: %w", err)
	}

	backoff := minBackoff
	for {
		statusCode, retryAfter, respBody, err := l.post(ctx, path, reqBody)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return nil, err
			}
		case statusCode == http.StatusOK:
			sct, err := l.parseAndVerify(respBody, entryType, chain)
			if err != nil {
				return nil, responseError{err: err, statusCode: statusCode, body: respBody}
			}
			return sct, nil
		case statusCode == http.StatusRequestTimeout ||
			statusCode == http.StatusTooManyRequests ||
			statusCode == http.StatusServiceUnavailable:
			err = fmt.Errorf("got HTTP status %d", statusCode)
		default:
			return nil, responseError{
				err:        fmt.Errorf("got HTTP status %d", statusCode),
				statusCode: statusCode,
				body:       respBody,
			}
		}

		wait := backoff
		backoff = min(backoff*2, maxBackoff)
		if retryAfter > 0 {
			wait = retryAfter
		}
		wait += rand.N(maxJitter)

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w while retrying after: %s", ctx.Err(), err)
		case <-time.After(wait):
		}
	}
}

// post makes a single POST request to the log. It returns an error only if no
// complete HTTP response was received.
func (l *Log) post(ctx context.Context, path string, body []byte) (int, time.Duration, []byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, l.uri+path, bytes.NewReader(body))
	if err != nil {
		return 0, 0, nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if l.userAgent != "" {
		httpReq.Header.Set("User-Agent", l.userAgent)
	}

	resp, err := l.httpClient.Do(httpReq)
	if err != nil {
		return 0, 0, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, 0, nil, fmt.Errorf("reading response body: %w", err)
	}

	return resp.StatusCode, parseRetryAfter(resp.Header.Get("Retry-After")), respBody, nil
}

// parseRetryAfter interprets the value of a Retry-After header, which may be
// either a number of seconds or an HTTP date (RFC 9110, Section 10.2.3). It
// returns zero if the header is absent, unparseable, or not in the future.
func parseRetryAfter(val string) time.Duration {
	if val == "" {
		return 0
	}
	seconds, err := strconv.Atoi(val)
	if err == nil {
		// Clamp before multiplying, so that an absurd value can't overflow.
		return time.Duration(min(max(0, seconds), 24*60*60)) * time.Second
	}
	date, err := http.ParseTime(val)
	if err == nil {
		return max(0, time.Until(date))
	}
	return 0
}

// parseAndVerify turns the body of a successful add-chain or add-pre-chain
// response into an SCT, and checks that it is a valid SCT from this log for
// the given chain.
func (l *Log) parseAndVerify(body []byte, entryType ct.LogEntryType, chain []ct.ASN1Cert) (*ct.SignedCertificateTimestamp, error) {
	var resp ctSubmissionResponse
	err := json.Unmarshal(body, &resp)
	if err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	if !bytes.Equal(resp.ID, l.keyID[:]) {
		return nil, fmt.Errorf("SCT log ID %x does not match expected log ID %x", resp.ID, l.keyID)
	}

	var sig ct.DigitallySigned
	rest, err := cttls.Unmarshal(resp.Signature, &sig)
	if err != nil {
		return nil, fmt.Errorf("parsing SCT signature: %w", err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("trailing data (%d bytes) after SCT signature", len(rest))
	}

	sct := &ct.SignedCertificateTimestamp{
		SCTVersion: resp.SCTVersion,
		LogID:      ct.LogID{KeyID: l.keyID},
		Timestamp:  resp.Timestamp,
		Extensions: ct.CTExtensions(resp.Extensions),
		Signature:  sig,
	}

	leaf, err := ct.MerkleTreeLeafFromRawChain(chain, entryType, sct.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("building merkle tree leaf: %w", err)
	}
	leaf.TimestampedEntry.Extensions = sct.Extensions
	err = l.verifier.VerifySCTSignature(*sct, ct.LogEntry{Leaf: *leaf})
	if err != nil {
		return nil, fmt.Errorf("verifying SCT signature: %w", err)
	}

	return sct, nil
}

// checkRedirect allows the HTTP client to follow only those redirects which
// preserve our POST and its body (307 and 308). For any other redirect, which
// would turn our submission into a GET, it stops and hands back the redirect
// response itself, which is then reported as an error.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if req.Method != http.MethodPost {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}
