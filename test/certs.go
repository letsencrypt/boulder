package test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/jmhodges/clock"

	"github.com/letsencrypt/boulder/core/reloid"
	"github.com/letsencrypt/boulder/unsigned"
)

// ThrowAwayCert is a small test helper function that creates a self-signed
// certificate with one SAN. It returns the parsed certificate and its serial
// in string form for convenience.
// The certificate returned from this function is the bare minimum needed for
// most tests and isn't a robust example of a complete end entity certificate.
func ThrowAwayCert(t *testing.T, clk clock.Clock) (string, *x509.Certificate) {
	var nameBytes [3]byte
	_, _ = rand.Read(nameBytes[:])
	name := fmt.Sprintf("%s.example.com", hex.EncodeToString(nameBytes[:]))

	// Generate a random IPv6 address under the RFC 3849 space.
	// https://www.rfc-editor.org/rfc/rfc3849.txt
	var ipBytes [12]byte
	_, _ = rand.Read(ipBytes[:])
	ipPrefix, _ := hex.DecodeString("20010db8")
	ip := net.IP(bytes.Join([][]byte{ipPrefix, ipBytes[:]}, nil))

	var serialBytes [16]byte
	_, _ = rand.Read(serialBytes[:])
	serial := big.NewInt(0).SetBytes(serialBytes[:])

	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	AssertNotError(t, err, "rsa.GenerateKey failed")

	template := &x509.Certificate{
		SerialNumber:          serial,
		DNSNames:              []string{name},
		IPAddresses:           []net.IP{ip},
		NotBefore:             clk.Now(),
		NotAfter:              clk.Now().Add(6 * 24 * time.Hour),
		IssuingCertificateURL: []string{"http://localhost:4001/issuer/1234/cert"},
		CRLDistributionPoints: []string{"http://localhost:4002/issuer/1234/crl/1"},
	}

	testCertDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	AssertNotError(t, err, "x509.CreateCertificate failed")
	testCert, err := x509.ParseCertificate(testCertDER)
	AssertNotError(t, err, "failed to parse self-signed cert DER")

	return fmt.Sprintf("%036x", serial), testCert
}

// MTCA is the key and certificate of a throwaway Merkle Tree CA.
type MTCA struct {
	Key  *mldsa.PrivateKey
	Cert *x509.Certificate
}

// ThrowAwayMTCA creates an ML-DSA-44 key and an unsigned certificate for the
// MTCA with the given ID, so that tests don't need an MTCA whose key is in an
// HSM. The certificate follows the ceremony tool's MTCA profile, except that
// it has no tlog prefix extension.
func ThrowAwayMTCA(mtcaID string) (*MTCA, error) {
	id, err := reloid.FromString(mtcaID)
	if err != nil {
		return nil, err
	}

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}

	var serialBytes [16]byte
	_, _ = rand.Read(serialBytes[:])

	// The value of id-pe-mtcCertificationAuthority-SHA256, which allows
	// ML-DSA-44 signatures and the serials of logs 1 through 5.
	mtcaExtn, err := asn1.Marshal(struct {
		SigAlg    pkix.AlgorithmIdentifier
		MinSerial int64
		MaxSerial int64
	}{
		SigAlg:    pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}},
		MinSerial: 1 << 48,
		MaxSerial: 6<<48 - 1,
	})
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(0).SetBytes(serialBytes[:]),
		Subject: pkix.Name{
			ExtraNames: []pkix.AttributeTypeAndValue{{
				// id-rdna-trustAnchorID, whose value is a RELATIVE-OID.
				Type:  asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3},
				Value: asn1.RawValue{Tag: 13, Bytes: id.Bytes()},
			}},
		},
		SubjectKeyId:          id.Bytes(),
		NotBefore:             time.Date(2025, 7, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2035, 7, 1, 23, 59, 59, 0, time.UTC),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38},
			Critical: true,
			Value:    mtcaExtn,
		}},
	}

	signedDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	unsignedDER, err := unsigned.Design(signedDER, true)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(unsignedDER)
	if err != nil {
		return nil, err
	}

	return &MTCA{Key: key, Cert: cert}, nil
}
