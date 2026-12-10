package publisher

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/letsencrypt/boulder/ct"
	pubpb "github.com/letsencrypt/boulder/publisher/proto"
)

// sctHandler returns a handler which responds to submissions with an SCT
// signed by k, as a well-behaved log would.
func sctHandler(k *ecdsa.PrivateKey) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req ctSubmissionRequest
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		precert := r.URL.Path == addPreChainPath
		_, _ = w.Write(CreateTestingSignedSCT(req.Chain, k, precert, time.Now()))
	}
}

// submitPrecert submits a fresh precertificate to the log at the given URL,
// telling the publisher that the log's key is logKey.
func submitPrecert(t *testing.T, ctx context.Context, url string, logKey *ecdsa.PrivateKey) (*pubpb.Result, error) {
	t.Helper()
	pub, _, _ := setup(t)
	bundles, precert, err := makePrecert(logKey)
	if err != nil {
		t.Fatalf("making precert: %s", err)
	}
	pub.issuerBundles = bundles

	port, err := getPort(url)
	if err != nil {
		t.Fatalf("getting port: %s", err)
	}
	testLog := addLog(t, port, &logKey.PublicKey)

	return pub.SubmitToSingleCTWithResult(ctx, &pubpb.Request{
		LogURL:       testLog.uri,
		LogPublicKey: testLog.logID,
		Der:          precert,
		Kind:         pubpb.SubmissionType_sct,
	})
}

func TestSubmitRequest(t *testing.T) {
	t.Parallel()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}

	var gotMethod, gotPath, gotUA, gotContentType atomic.Value
	good := sctHandler(k)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod.Store(r.Method)
		gotPath.Store(r.URL.Path)
		gotUA.Store(r.Header.Get("User-Agent"))
		gotContentType.Store(r.Header.Get("Content-Type"))
		good(w, r)
	}))
	defer srv.Close()

	res, err := submitPrecert(t, t.Context(), srv.URL, k)
	if err != nil {
		t.Fatalf("submitting: %s", err)
	}
	sct, err := ct.ParseSCT(res.Sct)
	if err != nil {
		t.Fatalf("parsing returned SCT: %s", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatalf("marshaling key: %s", err)
	}
	if sct.LogID != sha256.Sum256(der) {
		t.Errorf("SCT log ID = %x, want the hash of the log's key", sct.LogID)
	}
	if sct.Signature.HashAlgorithm != ct.SHA256 || sct.Signature.SignatureAlgorithm != ct.ECDSA {
		t.Errorf("SCT signature algorithms = (%d, %d), want SHA-256 with ECDSA",
			sct.Signature.HashAlgorithm, sct.Signature.SignatureAlgorithm)
	}
	now := uint64(time.Now().UnixMilli())
	if sct.Timestamp < now-60_000 || sct.Timestamp > now+60_000 {
		t.Errorf("SCT timestamp = %d, want about now", sct.Timestamp)
	}
	if gotMethod.Load() != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod.Load())
	}
	if gotPath.Load() != "/ct/v1/add-pre-chain" {
		t.Errorf("path = %q, want /ct/v1/add-pre-chain", gotPath.Load())
	}
	if gotUA.Load() != "test-user-agent/1.0" {
		t.Errorf("User-Agent = %q, want test-user-agent/1.0", gotUA.Load())
	}
	if gotContentType.Load() != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotContentType.Load())
	}
}

func TestSubmitRetries(t *testing.T) {
	t.Parallel()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}

	for _, status := range []int{
		http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusServiceUnavailable,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int64
			good := sctHandler(k)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					w.WriteHeader(status)
					return
				}
				good(w, r)
			}))
			defer srv.Close()

			_, err := submitPrecert(t, t.Context(), srv.URL, k)
			if err != nil {
				t.Fatalf("submitting: %s", err)
			}
			if requests.Load() != 2 {
				t.Errorf("log received %d requests, want 2", requests.Load())
			}
		})
	}
}

func TestSubmitRetriesUntilDeadline(t *testing.T) {
	t.Parallel()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}

	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		// Ask for a delay much longer than the client is willing to wait.
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	_, err = submitPrecert(t, ctx, srv.URL, k)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got error %v, want context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("error %q does not mention the log's last response", err)
	}
	if requests.Load() != 1 {
		t.Errorf("log received %d requests, want 1", requests.Load())
	}
}

func TestSubmitRedirects(t *testing.T) {
	t.Parallel()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}

	for _, tc := range []struct {
		status     int
		wantFollow bool
	}{
		// These redirects would turn our POST into a GET.
		{http.StatusMovedPermanently, false},
		{http.StatusFound, false},
		{http.StatusSeeOther, false},
		// These redirects preserve the method and body.
		{http.StatusTemporaryRedirect, true},
		{http.StatusPermanentRedirect, true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()
			var followed atomic.Bool
			good := sctHandler(k)
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				followed.Store(true)
				good(w, r)
			}))
			defer target.Close()
			srv := httptest.NewServer(http.RedirectHandler(target.URL+addPreChainPath, tc.status))
			defer srv.Close()

			_, err := submitPrecert(t, t.Context(), srv.URL, k)
			if followed.Load() != tc.wantFollow {
				t.Errorf("followed redirect = %t, want %t", followed.Load(), tc.wantFollow)
			}
			if tc.wantFollow {
				if err != nil {
					t.Fatalf("submitting: %s", err)
				}
				return
			}
			rspErr, ok := errors.AsType[responseError](err)
			if !ok {
				t.Fatalf("got error %v, want a responseError", err)
			}
			if rspErr.statusCode != tc.status {
				t.Errorf("status code = %d, want %d", rspErr.statusCode, tc.status)
			}
		})
	}
}

func TestNewLogTrimsTrailingSlashes(t *testing.T) {
	t.Parallel()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatalf("marshaling key: %s", err)
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	for _, uri := range []string{
		"https://log.example/2026h1",
		"https://log.example/2026h1/",
		"https://log.example/2026h1//",
	} {
		l, err := NewLog(uri, b64, "")
		if err != nil {
			t.Fatalf("NewLog(%q): %s", uri, err)
		}
		if l.uri != "https://log.example/2026h1" {
			t.Errorf("NewLog(%q).uri = %q, want no trailing slash", uri, l.uri)
		}
	}
}

func TestSubmitRejectsBadSCTs(t *testing.T) {
	t.Parallel()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}

	// mangle returns a handler which produces a valid SCT from k, and then
	// lets f tamper with its JSON fields before sending it.
	mangle := func(f func(sct map[string]any, req ctSubmissionRequest)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var req ctSubmissionRequest
			err := json.NewDecoder(r.Body).Decode(&req)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var sct map[string]any
			err = json.Unmarshal(CreateTestingSignedSCT(req.Chain, k, true, time.Now()), &sct)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			f(sct, req)
			_ = json.NewEncoder(w).Encode(sct)
		}
	}

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{
			name:    "not JSON",
			handler: func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) },
			wantErr: "parsing response",
		},
		{
			name:    "empty body",
			handler: func(w http.ResponseWriter, r *http.Request) {},
			wantErr: "parsing response",
		},
		{
			// The SCT is internally consistent, but comes from some other log.
			name:    "signed by another log",
			handler: sctHandler(otherKey),
			wantErr: "does not match expected log ID",
		},
		{
			// The SCT claims to be from our log, but isn't signed by its key.
			name: "wrong key with right log ID",
			handler: mangle(func(sct map[string]any, req ctSubmissionRequest) {
				var other map[string]any
				_ = json.Unmarshal(CreateTestingSignedSCT(req.Chain, otherKey, true, time.Now()), &other)
				sct["signature"] = other["signature"]
				sct["timestamp"] = other["timestamp"]
			}),
			wantErr: "verifying SCT signature",
		},
		{
			name: "timestamp not covered by signature",
			handler: mangle(func(sct map[string]any, _ ctSubmissionRequest) {
				sct["timestamp"] = time.Now().Add(time.Second).UnixMilli()
			}),
			wantErr: "verifying SCT signature",
		},
		{
			name: "extensions not covered by signature",
			handler: mangle(func(sct map[string]any, _ ctSubmissionRequest) {
				sct["extensions"] = "AAAA"
			}),
			wantErr: "verifying SCT signature",
		},
		{
			name: "short log ID",
			handler: mangle(func(sct map[string]any, _ ctSubmissionRequest) {
				sct["id"] = "AAAA"
			}),
			wantErr: "SCT log ID is 3 bytes long",
		},
		{
			name: "unknown SCT version",
			handler: mangle(func(sct map[string]any, _ ctSubmissionRequest) {
				sct["sct_version"] = 1
			}),
			wantErr: "unsupported SCT version 1",
		},
		{
			name: "garbage signature",
			handler: mangle(func(sct map[string]any, _ ctSubmissionRequest) {
				sct["signature"] = "AAAA"
			}),
			wantErr: "parsing SCT signature",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			_, err := submitPrecert(t, t.Context(), srv.URL, k)
			if err == nil {
				t.Fatal("submission succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("got error %q, want it to contain %q", err, tc.wantErr)
			}
			_, ok := errors.AsType[responseError](err)
			if !ok {
				t.Errorf("got error of type %T, want a responseError", err)
			}
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		val     string
		wantMin time.Duration
		wantMax time.Duration
	}{
		{"", 0, 0},
		{"garbage", 0, 0},
		{"0", 0, 0},
		{"-5", 0, 0},
		{"7", 7 * time.Second, 7 * time.Second},
		{"10000000000", 24 * time.Hour, 24 * time.Hour},
		{time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat), 0, 0},
		{time.Now().Add(time.Hour).UTC().Format(http.TimeFormat), 59 * time.Minute, time.Hour},
	} {
		got := parseRetryAfter(tc.val)
		if got < tc.wantMin || got > tc.wantMax {
			t.Errorf("parseRetryAfter(%q) = %s, want between %s and %s", tc.val, got, tc.wantMin, tc.wantMax)
		}
	}
}
