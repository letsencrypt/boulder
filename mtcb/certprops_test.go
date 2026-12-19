package mtcb

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/letsencrypt/boulder/core/reloid"
	"github.com/letsencrypt/boulder/trees/issuancelog"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("decoding %q: %s", s, err)
	}
	return b
}

// TestStandaloneCertProps uses the example CA from draft-ietf-plants-merkle-tree-certs-07,
// Section 8.2.1: the standalone certificate has a trust anchor ID of 32473.100
// and is contained in groups 32473.100.2.{0-}.{0-}.
func TestStandaloneCertProps(t *testing.T) {
	caID, err := reloid.FromString("32473.100")
	if err != nil {
		t.Fatalf("FromString: %s", err)
	}
	got, err := StandaloneCertProps(caID)
	if err != nil {
		t.Fatalf("StandaloneCertProps: %s", err)
	}
	expect := unhex(t, "001d"+
		"0000 0004 81fd5964"+
		"0001 0011 000f 0e 81fd59 81fd59 64 64 02 02 00 80 00 80")
	if !bytes.Equal(got, expect) {
		t.Errorf("StandaloneCertProps = %x, want %x", got, expect)
	}

	// A CA ID of 130 bytes makes a pattern too long for its one-byte length.
	caID, err = reloid.FromString(strings.Repeat("1.", 129) + "1")
	if err != nil {
		t.Fatalf("FromString: %s", err)
	}
	_, err = StandaloneCertProps(caID)
	if err == nil {
		t.Error("StandaloneCertProps with a 130-byte CA ID = nil error, want an error")
	}
}

// TestLandmarkRelativeCertProps uses the example from draft-ietf-plants-merkle-tree-certs-07,
// Section 8.2.1: the landmark-relative certificate for landmark 42 of log 8 has
// a trust anchor ID of 32473.100.1.8.42 and is contained in groups
// 32473.100.2.8.{42-}.
func TestLandmarkRelativeCertProps(t *testing.T) {
	logID, err := issuancelog.Config{CAID: "32473.100", LogNumber: 8}.Load()
	if err != nil {
		t.Fatalf("loading the log ID: %s", err)
	}
	got, err := LandmarkRelativeCertProps(logID, 42)
	if err != nil {
		t.Fatalf("LandmarkRelativeCertProps: %s", err)
	}
	expect := unhex(t, "0024"+
		"0000 0007 81fd5964 01 08 2a"+
		"0001 0011 000f 0e 81fd59 81fd59 64 64 02 02 08 08 2a 80"+
		"0002 0000")
	if !bytes.Equal(got, expect) {
		t.Errorf("LandmarkRelativeCertProps = %x, want %x", got, expect)
	}

	// Landmark numbers need more than one byte once they pass 127.
	got, err = LandmarkRelativeCertProps(logID, 200)
	if err != nil {
		t.Fatalf("LandmarkRelativeCertProps: %s", err)
	}
	expect = unhex(t, "0026"+
		"0000 0008 81fd5964 01 08 8148"+
		"0001 0012 0010 0f 81fd59 81fd59 64 64 02 02 08 08 8148 80"+
		"0002 0000")
	if !bytes.Equal(got, expect) {
		t.Errorf("LandmarkRelativeCertProps = %x, want %x", got, expect)
	}

	// Log numbers need more than one byte once they pass 127, too.
	logID, err = issuancelog.Config{CAID: "32473.100", LogNumber: 300}.Load()
	if err != nil {
		t.Fatalf("loading the log ID: %s", err)
	}
	got, err = LandmarkRelativeCertProps(logID, 0)
	if err != nil {
		t.Fatalf("LandmarkRelativeCertProps: %s", err)
	}
	expect = unhex(t, "0027"+
		"0000 0008 81fd5964 01 822c 00"+
		"0001 0013 0011 10 81fd59 81fd59 64 64 02 02 822c 822c 00 80"+
		"0002 0000")
	if !bytes.Equal(got, expect) {
		t.Errorf("LandmarkRelativeCertProps = %x, want %x", got, expect)
	}

	// Landmark numbers can be larger than 32 bits.
	got, err = LandmarkRelativeCertProps(logID, 1<<32)
	if err != nil {
		t.Fatalf("LandmarkRelativeCertProps: %s", err)
	}
	expect = unhex(t, "002f"+
		"0000 000c 81fd5964 01 822c 9080808000"+
		"0001 0017 0015 14 81fd59 81fd59 64 64 02 02 822c 822c 9080808000 80"+
		"0002 0000")
	if !bytes.Equal(got, expect) {
		t.Errorf("LandmarkRelativeCertProps = %x, want %x", got, expect)
	}

	_, err = LandmarkRelativeCertProps(logID, -1)
	if err == nil || !strings.Contains(err.Error(), "negative") {
		t.Errorf("LandmarkRelativeCertProps(-1) = %v, want error containing %q", err, "negative")
	}

	// A CA ID of 130 bytes makes a pattern too long for its one-byte length.
	logID, err = issuancelog.Config{CAID: strings.Repeat("1.", 129) + "1", LogNumber: 8}.Load()
	if err != nil {
		t.Fatalf("loading the log ID: %s", err)
	}
	_, err = LandmarkRelativeCertProps(logID, 42)
	if err == nil {
		t.Error("LandmarkRelativeCertProps with a 130-byte CA ID = nil error, want an error")
	}
}
