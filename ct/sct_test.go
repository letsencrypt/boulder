package ct

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

// The golden encodings in this file were produced by the TLS encoder in
// github.com/google/certificate-transparency-go, which Boulder used before
// this package existed.

func testSCTs() (SignedCertificateTimestamp, SignedCertificateTimestamp) {
	var logID [32]byte
	for i := range logID {
		logID[i] = byte(i)
	}
	ecdsaSCT := SignedCertificateTimestamp{
		LogID:      logID,
		Timestamp:  1700000000123,
		Extensions: []byte{},
		Signature: DigitallySigned{
			HashAlgorithm:      SHA256,
			SignatureAlgorithm: ECDSA,
			Signature:          []byte{0xde, 0xad, 0xbe, 0xef},
		},
	}
	rsaSCT := ecdsaSCT
	rsaSCT.Extensions = []byte{1, 2, 3}
	rsaSCT.Signature.SignatureAlgorithm = RSA
	return ecdsaSCT, rsaSCT
}

const (
	goldenECDSASCT = "00" + // version
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" + // log ID
		"0000018bcfe5687b" + // timestamp
		"0000" + // extensions
		"0403" + // SHA-256, ECDSA
		"0004deadbeef" // signature
	goldenRSASCT = "00" +
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
		"0000018bcfe5687b" +
		"0003010203" +
		"0401" + // SHA-256, RSA
		"0004deadbeef"
	goldenList = "006d" + "0033" + goldenECDSASCT + "0036" + goldenRSASCT
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding hex: %s", err)
	}
	return b
}

func TestSCTRoundTrip(t *testing.T) {
	t.Parallel()
	ecdsaSCT, rsaSCT := testSCTs()

	for _, tc := range []struct {
		name   string
		sct    SignedCertificateTimestamp
		golden string
	}{
		{"ECDSA, no extensions", ecdsaSCT, goldenECDSASCT},
		{"RSA, with extensions", rsaSCT, goldenRSASCT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := mustDecodeHex(t, tc.golden)

			got, err := tc.sct.Marshal()
			if err != nil {
				t.Fatalf("Marshal: %s", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("Marshal = %x, want %x", got, want)
			}

			parsed, err := ParseSCT(want)
			if err != nil {
				t.Fatalf("ParseSCT: %s", err)
			}
			if !reflect.DeepEqual(parsed, tc.sct) {
				t.Errorf("ParseSCT = %+v, want %+v", parsed, tc.sct)
			}
		})
	}
}

func TestParseSCTDoesNotAliasInput(t *testing.T) {
	t.Parallel()
	_, want := testSCTs()
	input := mustDecodeHex(t, goldenRSASCT)

	parsed, err := ParseSCT(input)
	if err != nil {
		t.Fatalf("ParseSCT: %s", err)
	}
	for i := range input {
		input[i] = 0xff
	}
	if !reflect.DeepEqual(parsed, want) {
		t.Errorf("parsed SCT changed when its input buffer was overwritten: %+v", parsed)
	}
}

func TestParseSCTErrors(t *testing.T) {
	t.Parallel()
	valid := mustDecodeHex(t, goldenRSASCT)

	// Every strict prefix of a valid SCT is invalid.
	for i := range valid {
		_, err := ParseSCT(valid[:i])
		if err == nil {
			t.Errorf("ParseSCT of first %d bytes of a %d byte SCT succeeded, want error", i, len(valid))
		}
	}

	for _, tc := range []struct {
		name    string
		input   []byte
		wantErr string
	}{
		{"empty", nil, "truncated SCT"},
		{"trailing data", append(bytes.Clone(valid), 0x00), "trailing data (1 bytes) after SCT"},
		{"v2", append([]byte{0x01}, valid[1:]...), "unsupported SCT version 1"},
		{"truncated signature", valid[:len(valid)-1], "truncated signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseSCT(tc.input)
			if err == nil {
				t.Fatal("ParseSCT succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ParseSCT error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestMarshalSCTTooLarge(t *testing.T) {
	t.Parallel()
	sct, _ := testSCTs()

	sct.Extensions = make([]byte, 65535)
	_, err := sct.Marshal()
	if err != nil {
		t.Errorf("Marshal with maximum size extensions: %s", err)
	}
	sct.Extensions = make([]byte, 65536)
	_, err = sct.Marshal()
	if err == nil {
		t.Error("Marshal with oversize extensions succeeded, want error")
	}

	sct, _ = testSCTs()
	sct.Signature.Signature = make([]byte, 65536)
	_, err = sct.Marshal()
	if err == nil {
		t.Error("Marshal with oversize signature succeeded, want error")
	}
}

func TestDigitallySignedRoundTrip(t *testing.T) {
	t.Parallel()
	ds := DigitallySigned{
		HashAlgorithm:      SHA256,
		SignatureAlgorithm: ECDSA,
		Signature:          []byte{0xde, 0xad, 0xbe, 0xef},
	}
	want := mustDecodeHex(t, "04030004deadbeef")

	got, err := ds.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %s", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal = %x, want %x", got, want)
	}

	parsed, err := ParseDigitallySigned(want)
	if err != nil {
		t.Fatalf("ParseDigitallySigned: %s", err)
	}
	if !reflect.DeepEqual(parsed, ds) {
		t.Errorf("ParseDigitallySigned = %+v, want %+v", parsed, ds)
	}

	for i := range want {
		_, err := ParseDigitallySigned(want[:i])
		if err == nil {
			t.Errorf("ParseDigitallySigned of first %d bytes succeeded, want error", i)
		}
	}
	_, err = ParseDigitallySigned(append(bytes.Clone(want), 0x00))
	if err == nil {
		t.Error("ParseDigitallySigned with trailing data succeeded, want error")
	}
}

func TestSCTListRoundTrip(t *testing.T) {
	t.Parallel()
	ecdsaSCT, rsaSCT := testSCTs()
	scts := []SignedCertificateTimestamp{ecdsaSCT, rsaSCT}
	want := mustDecodeHex(t, goldenList)

	got, err := MarshalSCTList(scts)
	if err != nil {
		t.Fatalf("MarshalSCTList: %s", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("MarshalSCTList = %x, want %x", got, want)
	}

	parsed, err := ParseSCTList(want)
	if err != nil {
		t.Fatalf("ParseSCTList: %s", err)
	}
	if !reflect.DeepEqual(parsed, scts) {
		t.Errorf("ParseSCTList = %+v, want %+v", parsed, scts)
	}
}

func TestSCTListErrors(t *testing.T) {
	t.Parallel()
	valid := mustDecodeHex(t, goldenList)

	_, err := MarshalSCTList(nil)
	if err == nil {
		t.Error("MarshalSCTList of empty list succeeded, want error")
	}

	// A list whose encoding doesn't fit in a 16-bit length can't be marshaled.
	big, _ := testSCTs()
	big.Signature.Signature = make([]byte, 40000)
	_, err = MarshalSCTList([]SignedCertificateTimestamp{big})
	if err != nil {
		t.Errorf("MarshalSCTList of one large SCT: %s", err)
	}
	_, err = MarshalSCTList([]SignedCertificateTimestamp{big, big})
	if err == nil {
		t.Error("MarshalSCTList of oversize list succeeded, want error")
	}

	for i := range valid {
		_, err := ParseSCTList(valid[:i])
		if err == nil {
			t.Errorf("ParseSCTList of first %d bytes of a %d byte list succeeded, want error", i, len(valid))
		}
	}

	for _, tc := range []struct {
		name    string
		input   []byte
		wantErr string
	}{
		{"empty input", nil, "truncated SCT list"},
		{"empty list", []byte{0x00, 0x00}, "at least one SCT"},
		{"trailing data", append(bytes.Clone(valid), 0x00), "trailing data (1 bytes) after SCT list"},
		{"zero-length SCT", []byte{0x00, 0x02, 0x00, 0x00}, "parsing SCT 0 in list"},
		{
			// The second SCT's length prefix claims one byte fewer than it has.
			"bad inner SCT",
			func() []byte {
				b := bytes.Clone(valid)
				b[2+2+0x33+1]--
				return b
			}(),
			"parsing SCT 1 in list",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseSCTList(tc.input)
			if err == nil {
				t.Fatal("ParseSCTList succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ParseSCTList error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
