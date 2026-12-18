package ct

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// The files in testdata were generated once, and are not expected to change:
//
//   - issuer.pem is a CA certificate.
//   - precert.pem and cert.pem are a precertificate and a similar final
//     certificate issued by that CA.
//   - *.sig-input.hex are the bytes a log would sign to produce an SCT for each
//     of those, with timestamp testTimestamp and no extensions, as computed by
//     github.com/google/certificate-transparency-go, which Boulder used before
//     this package existed.
//   - log-*.pub.pem are the public keys of two logs, and *.log-*.sig.hex are
//     signatures by those logs' keys over the corresponding signature input.

const testTimestamp = 1767225600000

func readPEM(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("reading test data: %s", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("no PEM block in %s", name)
	}
	return block.Bytes
}

func readHex(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("reading test data: %s", err)
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("decoding %s: %s", name, err)
	}
	return decoded
}

func TestSignatureInput(t *testing.T) {
	t.Parallel()
	sct := SignedCertificateTimestamp{Timestamp: testTimestamp}

	got, err := sct.SignatureInputForCertificate(readPEM(t, "cert.pem"))
	if err != nil {
		t.Fatalf("SignatureInputForCertificate: %s", err)
	}
	want := readHex(t, "cert.sig-input.hex")
	if !bytes.Equal(got, want) {
		t.Errorf("SignatureInputForCertificate = %x, want %x", got, want)
	}

	got, err = sct.SignatureInputForPrecertificate(readPEM(t, "precert.pem"), readPEM(t, "issuer.pem"))
	if err != nil {
		t.Fatalf("SignatureInputForPrecertificate: %s", err)
	}
	want = readHex(t, "precert.sig-input.hex")
	if !bytes.Equal(got, want) {
		t.Errorf("SignatureInputForPrecertificate = %x, want %x", got, want)
	}

	// The timestamp and extensions are covered by the signature; the log ID
	// and the signature itself are not.
	base, err := sct.SignatureInputForCertificate(readPEM(t, "cert.pem"))
	if err != nil {
		t.Fatalf("SignatureInputForCertificate: %s", err)
	}
	for _, tc := range []struct {
		name       string
		sct        SignedCertificateTimestamp
		wantChange bool
	}{
		{"timestamp", SignedCertificateTimestamp{Timestamp: testTimestamp + 1}, true},
		{"extensions", SignedCertificateTimestamp{Timestamp: testTimestamp, Extensions: []byte{1}}, true},
		{"log ID", SignedCertificateTimestamp{Timestamp: testTimestamp, LogID: [32]byte{1}}, false},
		{"signature", SignedCertificateTimestamp{Timestamp: testTimestamp, Signature: DigitallySigned{Signature: []byte{1}}}, false},
	} {
		got, err := tc.sct.SignatureInputForCertificate(readPEM(t, "cert.pem"))
		if err != nil {
			t.Fatalf("SignatureInputForCertificate: %s", err)
		}
		if bytes.Equal(got, base) == tc.wantChange {
			t.Errorf("changing the SCT's %s: signature input changed = %t, want %t", tc.name, !tc.wantChange, tc.wantChange)
		}
	}
}

// makeCert issues a certificate with the given extra extensions and, if isCA
// is true, makes it a CA with the given extended key usages. It returns the
// certificate's DER and its key.
func makeCert(t *testing.T, parentDER []byte, parentKey *ecdsa.PrivateKey, isCA bool, ekus []asn1.ObjectIdentifier, extra ...pkix.Extension) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"example.com"},
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		UnknownExtKeyUsage:    ekus,
		ExtraExtensions:       extra,
	}
	parent := tmpl
	signer := key
	if parentDER != nil {
		parent, err = x509.ParseCertificate(parentDER)
		if err != nil {
			t.Fatalf("parsing parent: %s", err)
		}
		signer = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatalf("creating certificate: %s", err)
	}
	return der, key
}

func TestSignatureInputForPrecertificateErrors(t *testing.T) {
	t.Parallel()
	poison := pkix.Extension{Id: oidCTPoison, Critical: true, Value: []byte{0x05, 0x00}}
	sct := SignedCertificateTimestamp{Timestamp: testTimestamp}

	issuerDER, issuerKey := makeCert(t, nil, nil, true, nil)
	precertDER, _ := makeCert(t, issuerDER, issuerKey, false, nil, poison)
	_, err := sct.SignatureInputForPrecertificate(precertDER, issuerDER)
	if err != nil {
		t.Fatalf("SignatureInputForPrecertificate of valid precert: %s", err)
	}

	finalDER, _ := makeCert(t, issuerDER, issuerKey, false, nil)
	preIssuerDER, preIssuerKey := makeCert(t, issuerDER, issuerKey, true, []asn1.ObjectIdentifier{oidPrecertSigning})
	preIssuedDER, _ := makeCert(t, preIssuerDER, preIssuerKey, false, nil, poison)

	for _, tc := range []struct {
		name    string
		precert []byte
		issuer  []byte
		wantErr string
	}{
		{"garbage precert", []byte("hello"), issuerDER, "parsing precertificate:"},
		{"garbage issuer", precertDER, []byte("hello"), "parsing precertificate issuer:"},
		{"empty issuer", precertDER, nil, "parsing precertificate issuer:"},
		{"not a precert", finalDER, issuerDER, "has 0 CT poison extensions"},
		{"precert signing certificate", preIssuedDER, preIssuerDER, "Precertificate Signing Certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := sct.SignatureInputForPrecertificate(tc.precert, tc.issuer)
			if err == nil {
				t.Fatal("SignatureInputForPrecertificate succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}

	_, err = sct.SignatureInputForCertificate(nil)
	if err == nil {
		t.Error("SignatureInputForCertificate of empty certificate succeeded, want error")
	}
}

// buildTBS returns the DER encoding of a structure shaped like a
// TBSCertificate: some leading fields, followed by the given extensions (each
// of which must already be DER-encoded) wrapped in an explicit [3] tag. If
// extensions is nil, the extensions field is omitted entirely.
func buildTBS(t *testing.T, extensions [][]byte) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		// A version, a serial, and a stand-in for everything else. Use a field
		// long enough to need a multi-byte DER length.
		b.AddASN1(cryptobyte_asn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1Int64(2)
		})
		b.AddASN1Int64(0x1234)
		b.AddASN1OctetString(make([]byte, 300))
		if extensions == nil {
			return
		}
		b.AddASN1(cryptobyte_asn1.Tag(3).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				for _, ext := range extensions {
					b.AddBytes(ext)
				}
			})
		})
	})
	der, err := b.Bytes()
	if err != nil {
		t.Fatalf("building TBSCertificate: %s", err)
	}
	return der
}

// buildExtension returns the DER encoding of an extension.
func buildExtension(t *testing.T, oid asn1.ObjectIdentifier, critical bool, value []byte) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oid)
		if critical {
			b.AddASN1Boolean(true)
		}
		b.AddASN1OctetString(value)
	})
	der, err := b.Bytes()
	if err != nil {
		t.Fatalf("building extension: %s", err)
	}
	return der
}

func TestRemovePoison(t *testing.T) {
	t.Parallel()
	poison := buildExtension(t, oidCTPoison, true, []byte{0x05, 0x00})
	small := buildExtension(t, asn1.ObjectIdentifier{2, 5, 29, 15}, true, []byte{0x03, 0x02, 0x07, 0x80})
	large := buildExtension(t, asn1.ObjectIdentifier{2, 5, 29, 17}, false, make([]byte, 1000))

	// Wherever the poison extension appears, removing it must give exactly the
	// TBSCertificate that would have resulted from never adding it.
	want := buildTBS(t, [][]byte{small, large})
	for name, extensions := range map[string][][]byte{
		"first":  {poison, small, large},
		"middle": {small, poison, large},
		"last":   {small, large, poison},
	} {
		got, err := removePoison(buildTBS(t, extensions))
		if err != nil {
			t.Errorf("removePoison with poison %s: %s", name, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("removePoison with poison %s = %x, want %x", name, got, want)
		}
	}

	// Removing the poison can shrink the enclosing lengths enough to change
	// how many bytes they take to encode.
	tiny := buildExtension(t, asn1.ObjectIdentifier{2, 5, 29, 19}, false, make([]byte, 100))
	got, err := removePoison(buildTBS(t, [][]byte{tiny, poison}))
	if err != nil {
		t.Errorf("removePoison across a length-encoding boundary: %s", err)
	}
	if !bytes.Equal(got, buildTBS(t, [][]byte{tiny})) {
		t.Errorf("removePoison across a length-encoding boundary = %x", got)
	}

	valid := buildTBS(t, [][]byte{small, poison})
	for _, tc := range []struct {
		name    string
		input   []byte
		wantErr string
	}{
		{"empty", nil, "malformed TBSCertificate"},
		{"not a sequence", []byte{0x04, 0x00}, "malformed TBSCertificate"},
		{"trailing data", append(bytes.Clone(valid), 0x00), "trailing data (1 bytes)"},
		{"truncated", valid[:len(valid)-1], "malformed TBSCertificate"},
		{"no extensions field", buildTBS(t, nil), "has no extensions"},
		{"empty extensions", buildTBS(t, [][]byte{}), "has 0 CT poison extensions"},
		{"no poison", buildTBS(t, [][]byte{small, large}), "has 0 CT poison extensions"},
		{"two poisons", buildTBS(t, [][]byte{poison, small, poison}), "has 2 CT poison extensions"},
		{"only poison", buildTBS(t, [][]byte{poison}), "no extensions other than CT poison"},
		{"extension is not a sequence", buildTBS(t, [][]byte{{0x04, 0x00}, poison}), "malformed extension"},
		{"extension has no OID", buildTBS(t, [][]byte{{0x30, 0x02, 0x05, 0x00}, poison}), "malformed extension"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := removePoison(tc.input)
			if err == nil {
				t.Fatal("removePoison succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestVerifier(t *testing.T) {
	t.Parallel()
	certDER := readPEM(t, "cert.pem")
	precertDER := readPEM(t, "precert.pem")
	issuerDER := readPEM(t, "issuer.pem")

	for _, tc := range []struct {
		name string
		alg  SignatureAlgorithm
	}{
		{"ecdsa", ECDSA},
		{"rsa", RSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spki := readPEM(t, "log-"+tc.name+".pub.pem")
			verifier, err := NewVerifier(spki)
			if err != nil {
				t.Fatalf("NewVerifier: %s", err)
			}
			if verifier.LogID() != sha256.Sum256(spki) {
				t.Errorf("LogID = %x, want the hash of the log's key", verifier.LogID())
			}

			newSCT := func(sigFile string) SignedCertificateTimestamp {
				return SignedCertificateTimestamp{
					LogID:     verifier.LogID(),
					Timestamp: testTimestamp,
					Signature: DigitallySigned{
						HashAlgorithm:      SHA256,
						SignatureAlgorithm: tc.alg,
						Signature:          readHex(t, sigFile),
					},
				}
			}
			certSCT := newSCT("cert.log-" + tc.name + ".sig.hex")
			precertSCT := newSCT("precert.log-" + tc.name + ".sig.hex")

			err = verifier.VerifyCertificate(certSCT, certDER)
			if err != nil {
				t.Errorf("VerifyCertificate of valid SCT: %s", err)
			}
			err = verifier.VerifyPrecertificate(precertSCT, precertDER, issuerDER)
			if err != nil {
				t.Errorf("VerifyPrecertificate of valid SCT: %s", err)
			}

			// An SCT is only good for the exact entry it was issued for.
			err = verifier.VerifyCertificate(precertSCT, certDER)
			if err == nil {
				t.Error("VerifyCertificate accepted an SCT for a different certificate")
			}
			err = verifier.VerifyCertificate(precertSCT, precertDER)
			if err == nil {
				t.Error("VerifyCertificate accepted a precertificate SCT for the precertificate as a final certificate")
			}
			err = verifier.VerifyPrecertificate(certSCT, precertDER, issuerDER)
			if err == nil {
				t.Error("VerifyPrecertificate accepted an SCT for a different certificate")
			}
			err = verifier.VerifyPrecertificate(precertSCT, precertDER, certDER)
			if err == nil {
				t.Error("VerifyPrecertificate accepted an SCT with the wrong issuer")
			}

			otherAlg := RSA
			if tc.alg == RSA {
				otherAlg = ECDSA
			}
			for _, bad := range []struct {
				name    string
				mutate  func(*SignedCertificateTimestamp)
				wantErr string
			}{
				{"timestamp", func(s *SignedCertificateTimestamp) { s.Timestamp++ }, "invalid"},
				{"extensions", func(s *SignedCertificateTimestamp) { s.Extensions = []byte{1} }, "invalid"},
				{"log ID", func(s *SignedCertificateTimestamp) { s.LogID[0] ^= 1 }, "does not match expected log ID"},
				{"hash algorithm", func(s *SignedCertificateTimestamp) { s.Signature.HashAlgorithm = 2 }, "unsupported hash algorithm 2"},
				{"signature algorithm", func(s *SignedCertificateTimestamp) { s.Signature.SignatureAlgorithm = otherAlg }, "does not match the log's"},
				{"signature", func(s *SignedCertificateTimestamp) {
					s.Signature.Signature = bytes.Clone(s.Signature.Signature)
					s.Signature.Signature[len(s.Signature.Signature)-1] ^= 1
				}, "invalid"},
				{"trailing signature byte", func(s *SignedCertificateTimestamp) {
					s.Signature.Signature = append(bytes.Clone(s.Signature.Signature), 0)
				}, "invalid"},
				{"empty signature", func(s *SignedCertificateTimestamp) { s.Signature.Signature = nil }, "invalid"},
			} {
				sct := certSCT
				bad.mutate(&sct)
				err := verifier.VerifyCertificate(sct, certDER)
				if err == nil {
					t.Errorf("VerifyCertificate accepted an SCT with a modified %s", bad.name)
				} else if !strings.Contains(err.Error(), bad.wantErr) {
					t.Errorf("VerifyCertificate with modified %s: error = %q, want it to contain %q", bad.name, err, bad.wantErr)
				}
			}

			// A different log's key must not verify this log's SCTs, even if
			// the SCT claims to be from that log.
			otherName := "rsa"
			if tc.name == "rsa" {
				otherName = "ecdsa"
			}
			other, err := NewVerifier(readPEM(t, "log-"+otherName+".pub.pem"))
			if err != nil {
				t.Fatalf("NewVerifier: %s", err)
			}
			err = other.VerifyCertificate(certSCT, certDER)
			if err == nil {
				t.Error("a different log's Verifier accepted the SCT")
			}
			stolen := certSCT
			stolen.LogID = other.LogID()
			err = other.VerifyCertificate(stolen, certDER)
			if err == nil {
				t.Error("a different log's Verifier accepted the SCT with its log ID substituted")
			}
		})
	}
}

func TestNewVerifierErrors(t *testing.T) {
	t.Parallel()

	marshal := func(pub any) []byte {
		t.Helper()
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("marshaling key: %s", err)
		}
		return der
	}

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}
	smallRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %s", err)
	}

	for _, tc := range []struct {
		name    string
		spki    []byte
		wantErr string
	}{
		{"empty", nil, "parsing log public key"},
		{"garbage", []byte("hello"), "parsing log public key"},
		{"P-384", marshal(&p384.PublicKey), "want P-256"},
		{"small RSA", marshal(&smallRSA.PublicKey), "want at least 2048 bits"},
		{"Ed25519", marshal(edPub), "unsupported type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewVerifier(tc.spki)
			if err == nil {
				t.Fatal("NewVerifier succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
