package mtcb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jmhodges/clock"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/bs3/bs3test"
	berrors "github.com/letsencrypt/boulder/errors"
	"github.com/letsencrypt/boulder/issuance"
	mtcbpb "github.com/letsencrypt/boulder/mtcb/proto"
	"github.com/letsencrypt/boulder/must"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/landmark"
	"github.com/letsencrypt/boulder/trees/mtx509"
	"github.com/letsencrypt/boulder/trees/subtree"
)

// serveLandmarks serves a landmarks file, last modified at modified, with a
// landmark at each of the given tree sizes. They all expire an hour after now.
func (l *testLog) serveLandmarks(t *testing.T, now, modified time.Time, treeSizes ...int64) {
	t.Helper()
	landmarks := landmark.NewSequence()
	for _, treeSize := range treeSizes {
		err := landmarks.Append(treeSize, now.Add(time.Hour))
		if err != nil {
			t.Fatalf("Append: %s", err)
		}
	}
	file, err := landmarks.Marshal(now)
	if err != nil {
		t.Fatalf("Marshal: %s", err)
	}
	l.fs3.Objects[testLogID.LandmarksPath()] = bs3test.StoredObject{Data: file, LastModified: modified}
}

// subtreeHash returns the hash of the subtree [start, end) of the log,
// computed from its entries' leaf hashes.
func (l *testLog) subtreeHash(t *testing.T, start, end int64) tlog.Hash {
	t.Helper()
	var leaves []tlog.Hash
	for i, e := range l.entries[start:end] {
		leafHash := e.leafHash
		if start+int64(i) == 0 {
			// The log's first entry is a null entry.
			nullEntry, err := (&entry.MTCLogEntry{}).Marshal()
			if err != nil {
				t.Fatalf("Marshal: %s", err)
			}
			leafHash = tlog.RecordHash(nullEntry)
		}
		leaves = append(leaves, leafHash)
	}
	return subtree.MTH(leaves)
}

// checkRetryAfter checks that a LandmarkReady response is not ready, and that
// its Retry-After is untilDue plus jitter of at most 20% of the landmark period.
func checkRetryAfter(t *testing.T, resp *mtcbpb.LandmarkReadyResponse, untilDue, period time.Duration) {
	t.Helper()
	if resp.Ready {
		t.Error("LandmarkReady: ready = true, want false")
	}
	got := resp.RetryAfter.AsDuration()
	limit := untilDue + period/5
	if got < untilDue || got > limit {
		t.Errorf("LandmarkReady: retryAfter = %s, want between %s and %s", got, untilDue, limit)
	}
}

// TestGetLandmarkRelative checks that every certificate in the log is built
// from its own entry, and proves inclusion in the landmark subtree that the MTC
// draft assigns it to.
func TestGetLandmarkRelative(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)

	type expectation struct {
		entries  []issued
		landmark int64
		subtree  subtree.Subtree
	}
	for _, tc := range []struct {
		name string
		// latest is the signed note served at the checkpoint path for this case.
		latest []byte
		// landmarks are the tree sizes of the landmarks served for this case.
		landmarks []int64
		expect    []expectation
	}{
		{
			name:      "Landmarks up to a partial first bundle",
			latest:    l.signedNotes[1],
			landmarks: []int64{4, 6},
			expect: []expectation{
				// Landmark 1 covers [0, 4) with [0, 2) and [2, 4).
				{entries: l.entries[1:2], landmark: 1, subtree: subtree.Subtree{Start: 0, End: 2}},
				{entries: l.entries[2:4], landmark: 1, subtree: subtree.Subtree{Start: 2, End: 4}},
				// Landmark 2 covers [4, 6) with [4, 5) and [5, 6).
				{entries: l.entries[4:5], landmark: 2, subtree: subtree.Subtree{Start: 4, End: 5}},
				{entries: l.entries[5:6], landmark: 2, subtree: subtree.Subtree{Start: 5, End: 6}},
			},
		},
		{
			name:      "Landmarks across the bundle boundary",
			latest:    l.signedNotes[2],
			landmarks: []int64{4, 6, 200, 258},
			expect: []expectation{
				{entries: l.entries[1:2], landmark: 1, subtree: subtree.Subtree{Start: 0, End: 2}},
				{entries: l.entries[2:4], landmark: 1, subtree: subtree.Subtree{Start: 2, End: 4}},
				{entries: l.entries[4:5], landmark: 2, subtree: subtree.Subtree{Start: 4, End: 5}},
				{entries: l.entries[5:6], landmark: 2, subtree: subtree.Subtree{Start: 5, End: 6}},
				// Landmark 3 covers [6, 200) with [0, 128) and [128, 200). Its
				// left subtree starts before the previous landmark's tree size.
				{entries: l.entries[6:128], landmark: 3, subtree: subtree.Subtree{Start: 0, End: 128}},
				{entries: l.entries[128:200], landmark: 3, subtree: subtree.Subtree{Start: 128, End: 200}},
				// Landmark 4 covers [200, 258) with [192, 256) and [256, 258).
				{entries: l.entries[200:256], landmark: 4, subtree: subtree.Subtree{Start: 192, End: 256}},
				{entries: l.entries[256:], landmark: 4, subtree: subtree.Subtree{Start: 256, End: 258}},
			},
		},
		{
			name:      "One landmark behind the checkpoint",
			latest:    l.signedNotes[2],
			landmarks: []int64{6},
			expect: []expectation{
				// Landmark 1 covers [0, 6) with [0, 4) and [4, 6).
				{entries: l.entries[1:4], landmark: 1, subtree: subtree.Subtree{Start: 0, End: 4}},
				{entries: l.entries[4:6], landmark: 1, subtree: subtree.Subtree{Start: 4, End: 6}},
			},
		},
	} {
		// Serve this case's checkpoint and landmarks. The cases share one fs3,
		// so the subtests below must not run in parallel. Each case has its own
		// mtcb, which has not read an earlier case's landmarks.
		m := testMTCB(t, l.fs3, nil)
		now := m.clk.Now()
		l.fs3.Objects[testLogID.CheckpointPath()] = bs3test.StoredObject{Data: tc.latest}
		l.serveLandmarks(t, now, now, tc.landmarks...)
		for _, expect := range tc.expect {
			trustedHash := l.subtreeHash(t, expect.subtree.Start, expect.subtree.End)
			expectProps, err := LandmarkRelativeCertProps(testLogID, expect.landmark)
			if err != nil {
				t.Fatalf("LandmarkRelativeCertProps: %s", err)
			}
			for _, expected := range expect.entries {
				t.Run(fmt.Sprintf("%s/%016x", tc.name, expected.serial), func(t *testing.T) {
					ready, err := m.LandmarkReady(t.Context(), &mtcbpb.LandmarkReadyRequest{
						MtcLogID:        testLogID.String(),
						MtcSerialNumber: expected.serial,
					})
					if err != nil {
						t.Fatalf("LandmarkReady for serial %016x: %s", expected.serial, err)
					}
					if !ready.Ready {
						t.Fatalf("LandmarkReady for serial %016x: ready = false, want true", expected.serial)
					}

					resp, err := m.GetLandmarkRelative(t.Context(), &mtcbpb.LandmarkRelativeRequest{
						MtcLogID:        testLogID.String(),
						MtcSerialNumber: expected.serial,
					})
					if err != nil {
						t.Fatalf("GetLandmarkRelative for serial %016x: %s", expected.serial, err)
					}

					mtcProof := checkIssued(t, resp.CertDER, expected)
					if len(mtcProof.Signatures) != 0 {
						t.Errorf("got %d cosignatures, want none", len(mtcProof.Signatures))
					}
					err = mtx509.VerifyLandmarkRelative(resp.CertDER, l.issuer, expect.subtree, trustedHash)
					if err != nil {
						t.Errorf("VerifyLandmarkRelative: %s", err)
					}
					if !bytes.Equal(resp.CertPropList, expectProps) {
						t.Errorf("CertPropList = %x, want %x", resp.CertPropList, expectProps)
					}
				})
			}
		}
	}
}

// TestLandmarkNotAvailable checks how LandmarkReady and GetLandmarkRelative
// respond when no landmark-relative certificate can be built.
func TestLandmarkNotAvailable(t *testing.T) {
	t.Parallel()
	otherLog := must.Do(issuancelog.Config{CAID: testLogID.CAID().String(), LogNumber: testLogID.LogNumber() + 1}.Load())

	for _, tc := range []struct {
		name string
		// mtcLogID defaults to testLogID.
		mtcLogID string
		// noLogID requests an empty log ID.
		noLogID bool
		// index of the requested entry, or zero to request a zero serial.
		index int64
		// maxValidity of the issuer's certificates.
		maxValidity time.Duration
		// setup changes what is served for the log, which otherwise has a
		// checkpoint at tree size 258 and no landmarks file.
		setup func(t *testing.T, l *testLog, now time.Time)
		// expectErr is the type of berror expected. The zero value,
		// berrors.InternalServer, expects an error that is not a berror.
		expectErr         berrors.ErrorType
		expectErrContains string
		// onlyGet is true if LandmarkReady is expected to succeed.
		onlyGet bool
	}{
		{
			name:              "Empty log ID",
			noLogID:           true,
			index:             1,
			maxValidity:       time.Hour,
			expectErrContains: "incomplete",
		},
		{
			name:              "Zero serial",
			maxValidity:       time.Hour,
			expectErrContains: "incomplete",
		},
		{
			name:              "Malformed log ID",
			mtcLogID:          testLogID.CAID().String(),
			index:             1,
			maxValidity:       time.Hour,
			expectErrContains: "before its log number",
		},
		{
			name:              "Unknown CA",
			mtcLogID:          "32473.9.0.5",
			index:             1,
			maxValidity:       time.Hour,
			expectErrContains: "no issuer configured",
		},
		{
			name:              "Log number mismatch",
			mtcLogID:          otherLog.String(),
			index:             1,
			maxValidity:       time.Hour,
			expectErrContains: "encodes log number",
		},
		{
			name:  "Issuer has no landmarks",
			index: 1,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				l.serveLandmarks(t, now, now, 258)
			},
			expectErr:         berrors.NotFound,
			expectErrContains: "No landmark-relative certificates are available",
		},
		{
			name:              "No landmarks file",
			index:             1,
			maxValidity:       time.Hour,
			expectErrContains: "log has no landmarks file",
		},
		{
			name:        "Malformed landmarks file",
			index:       1,
			maxValidity: time.Hour,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				l.fs3.Objects[testLogID.LandmarksPath()] = bs3test.StoredObject{Data: []byte("1\n258\n0 0\n"), LastModified: now}
			},
			expectErrContains: "parsing s3://fakebucket/" + testLogID.LandmarksPath(),
		},
		{
			name:        "Landmarks file with no modification time",
			index:       1,
			maxValidity: time.Hour,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				l.serveLandmarks(t, now, time.Time{}, 258)
			},
			expectErrContains: "no modification time",
		},
		{
			name:        "No landmark includes the entry yet",
			index:       6,
			maxValidity: time.Hour,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				l.serveLandmarks(t, now, now, 4, 6)
			},
			expectErr:         berrors.OrderNotReady,
			expectErrContains: "not yet available",
			onlyGet:           true,
		},
		{
			name:        "Landmark has expired",
			index:       5,
			maxValidity: time.Hour,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				// Landmark 2, at tree size 6, is the newest expired landmark,
				// so the file leaves out the one before it.
				file := fmt.Sprintf("3\n258 %d\n6 %d\n", now.Add(time.Hour).Unix(), now.Add(-time.Hour).Unix())
				l.fs3.Objects[testLogID.LandmarksPath()] = bs3test.StoredObject{Data: []byte(file), LastModified: now}
			},
			expectErr:         berrors.NotFound,
			expectErrContains: "has expired",
		},
		{
			name:        "Landmark is past the latest checkpoint",
			index:       5,
			maxValidity: time.Hour,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				l.fs3.Objects[testLogID.CheckpointPath()] = bs3test.StoredObject{Data: l.signedNotes[0]}
				l.serveLandmarks(t, now, now, 6)
			},
			expectErrContains: "tree size is greater than treeSize (6 > 4)",
			onlyGet:           true,
		},
		{
			name:        "No checkpoint",
			index:       5,
			maxValidity: time.Hour,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				delete(l.fs3.Objects, testLogID.CheckpointPath())
				l.serveLandmarks(t, now, now, 6)
			},
			expectErrContains: "getting latest checkpoint",
			onlyGet:           true,
		},
		{
			name:        "Entry does not match the tree",
			index:       5,
			maxValidity: time.Hour,
			setup: func(t *testing.T, l *testLog, now time.Time) {
				l.serveLandmarks(t, now, now, 258)
				// Another log's entries and public keys are different
				// certificates, stored at the same paths.
				other := newTestLog(t)
				for key, object := range other.fs3.Objects {
					if strings.Contains(key, "/tile/entries/") || strings.Contains(key, "/tile/pubkeys/") {
						l.fs3.Objects[key] = object
					}
				}
			},
			expectErrContains: "during self-verify of landmark-relative certificate",
			onlyGet:           true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newTestLog(t)
			m := testMTCBWithMaxValidity(t, l.fs3, nil, tc.maxValidity)
			if tc.setup != nil {
				tc.setup(t, l, m.clk.Now())
			}

			mtcLogID := tc.mtcLogID
			if mtcLogID == "" && !tc.noLogID {
				mtcLogID = testLogID.String()
			}
			var serial uint64
			if tc.index != 0 {
				serial = testSerial(t, tc.index)
			}

			_, readyErr := m.LandmarkReady(t.Context(), &mtcbpb.LandmarkReadyRequest{
				MtcLogID:        mtcLogID,
				MtcSerialNumber: serial,
			})
			_, getErr := m.GetLandmarkRelative(t.Context(), &mtcbpb.LandmarkRelativeRequest{
				MtcLogID:        mtcLogID,
				MtcSerialNumber: serial,
			})

			for method, err := range map[string]error{"LandmarkReady": readyErr, "GetLandmarkRelative": getErr} {
				if method == "LandmarkReady" && tc.onlyGet {
					if err != nil {
						t.Errorf("LandmarkReady: %s", err)
					}
					continue
				}
				if err == nil {
					t.Errorf("%s: got nil error, want error containing %q", method, tc.expectErrContains)
					continue
				}
				if !strings.Contains(err.Error(), tc.expectErrContains) {
					t.Errorf("%s: got %q, want it to contain %q", method, err, tc.expectErrContains)
				}
				bErr, isBErr := errors.AsType[*berrors.BoulderError](err)
				if tc.expectErr == berrors.InternalServer && isBErr {
					t.Errorf("%s: got berror of type %d, want an error that is not a berror", method, bErr.Type)
				}
				if tc.expectErr != berrors.InternalServer && !errors.Is(err, tc.expectErr) {
					t.Errorf("%s: got %q, want berror of type %d", method, err, tc.expectErr)
				}
			}
		})
	}
}

// TestLandmarkReadyRetryAfter checks the estimate of when the next landmark
// will be allocated, for an entry that no landmark includes yet.
func TestLandmarkReadyRetryAfter(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		maxValidity time.Duration
		// age of the landmarks file.
		age time.Duration
		// untilDue is the expected Retry-After before jitter.
		untilDue time.Duration
	}{
		{
			name:        "Hourly landmarks, file just written",
			maxValidity: 7 * 24 * time.Hour,
			age:         0,
			untilDue:    time.Hour,
		},
		{
			name:        "Hourly landmarks, file written ten minutes ago",
			maxValidity: 7 * 24 * time.Hour,
			age:         10 * time.Minute,
			untilDue:    50 * time.Minute,
		},
		{
			name:        "Hourly landmarks, next landmark is due now",
			maxValidity: 7 * 24 * time.Hour,
			age:         time.Hour,
			untilDue:    landmark.CheckPeriod,
		},
		{
			name:        "Hourly landmarks, next landmark is overdue",
			maxValidity: 7 * 24 * time.Hour,
			age:         3 * time.Hour,
			untilDue:    landmark.CheckPeriod,
		},
		{
			name:        "Four-hourly landmarks, file written an hour ago",
			maxValidity: 47 * 24 * time.Hour,
			age:         time.Hour,
			untilDue:    3 * time.Hour,
		},
		{
			name:        "Four-hourly landmarks, next landmark is overdue",
			maxValidity: 47 * 24 * time.Hour,
			age:         5 * time.Hour,
			untilDue:    landmark.CheckPeriod,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := &testLog{fs3: bs3test.New()}
			m := testMTCBWithMaxValidity(t, l.fs3, nil, tc.maxValidity)
			now := m.clk.Now()
			l.serveLandmarks(t, now, now.Add(-tc.age), 4, 6)

			resp, err := m.LandmarkReady(t.Context(), &mtcbpb.LandmarkReadyRequest{
				MtcLogID:        testLogID.String(),
				MtcSerialNumber: testSerial(t, 6),
			})
			if err != nil {
				t.Fatalf("LandmarkReady: %s", err)
			}
			checkRetryAfter(t, resp, tc.untilDue, landmark.Period(tc.maxValidity))
		})
	}
}

// countingS3 counts the reads of each object in a FakeS3.
type countingS3 struct {
	*bs3test.FakeS3

	mu    sync.Mutex
	reads map[string]int
}

func (c *countingS3) GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	c.mu.Lock()
	c.reads[*params.Key]++
	c.mu.Unlock()
	return c.FakeS3.GetObject(ctx, params, optFns...)
}

// TestLandmarksFileCached checks that the landmarks file is read again only
// once the copy from the last successful read is landmarksMaxAge old.
func TestLandmarksFileCached(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)
	counting := &countingS3{FakeS3: l.fs3, reads: make(map[string]int)}
	m := testMTCBWithMaxValidity(t, counting, nil, 7*24*time.Hour)
	fc, ok := m.clk.(clock.FakeClock)
	if !ok {
		t.Fatalf("mtcb clock is a %T, want a clock.FakeClock", m.clk)
	}
	start := fc.Now()
	serial := testSerial(t, 6)

	// ready calls LandmarkReady for an entry that only the second landmarks
	// file below includes.
	ready := func() (*mtcbpb.LandmarkReadyResponse, error) {
		return m.LandmarkReady(t.Context(), &mtcbpb.LandmarkReadyRequest{
			MtcLogID:        testLogID.String(),
			MtcSerialNumber: serial,
		})
	}
	checkReads := func(want int) {
		t.Helper()
		counting.mu.Lock()
		defer counting.mu.Unlock()
		got := counting.reads[testLogID.LandmarksPath()]
		if got != want {
			t.Errorf("landmarks file has been read %d times, want %d", got, want)
		}
	}

	// A failed read is not kept, so the next call reads again.
	_, err := ready()
	if err == nil || !strings.Contains(err.Error(), "log has no landmarks file") {
		t.Fatalf("LandmarkReady = %v, want error containing %q", err, "log has no landmarks file")
	}
	checkReads(1)

	l.serveLandmarks(t, start, start, 4, 6)
	resp, err := ready()
	if err != nil {
		t.Fatalf("LandmarkReady: %s", err)
	}
	checkRetryAfter(t, resp, time.Hour, time.Hour)
	checkReads(2)

	// A new landmarks file is not read while the copy is younger than
	// landmarksMaxAge, by either method. The estimate still counts down.
	l.serveLandmarks(t, start, start.Add(time.Second), 4, 6, 258)
	fc.Add(landmarksMaxAge - time.Second)
	resp, err = ready()
	if err != nil {
		t.Fatalf("LandmarkReady: %s", err)
	}
	checkRetryAfter(t, resp, time.Hour-landmarksMaxAge+time.Second, time.Hour)
	_, err = m.GetLandmarkRelative(t.Context(), &mtcbpb.LandmarkRelativeRequest{
		MtcLogID:        testLogID.String(),
		MtcSerialNumber: serial,
	})
	if !errors.Is(err, berrors.OrderNotReady) {
		t.Errorf("GetLandmarkRelative = %v, want an OrderNotReady error", err)
	}
	checkReads(2)

	// Once the copy is landmarksMaxAge old, the next call reads the new file.
	fc.Add(time.Second)
	resp, err = ready()
	if err != nil {
		t.Fatalf("LandmarkReady: %s", err)
	}
	if !resp.Ready {
		t.Error("LandmarkReady: ready = false, want true")
	}
	checkReads(3)

	// That read starts a new landmarksMaxAge, for both methods.
	fc.Add(landmarksMaxAge - time.Second)
	_, err = m.GetLandmarkRelative(t.Context(), &mtcbpb.LandmarkRelativeRequest{
		MtcLogID:        testLogID.String(),
		MtcSerialNumber: serial,
	})
	if err != nil {
		t.Errorf("GetLandmarkRelative: %s", err)
	}
	checkReads(3)
	fc.Add(time.Second)
	_, err = ready()
	if err != nil {
		t.Errorf("LandmarkReady: %s", err)
	}
	checkReads(4)
}

// TestNewRejectsNegativeMaxValidity checks that New returns an error for an
// issuer with a negative max validity.
func TestNewRejectsNegativeMaxValidity(t *testing.T) {
	t.Parallel()
	issuer, err := issuance.NewCertificate(testCA.Cert)
	if err != nil {
		t.Fatalf("NewCertificate: %s", err)
	}
	_, err = New([]IssuerData{{
		Cert:        issuer,
		DBConn:      &fakeCheckpointDB{},
		TileStorage: bs3test.New(),
		MaxValidity: -time.Hour,
	}}, blog.NewMock(), clock.NewFake())
	if err == nil || !strings.Contains(err.Error(), "negative max validity") {
		t.Errorf("New = %v, want error containing %q", err, "negative max validity")
	}
}
