package ct

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// These are the values of the enums used in the signed portion of an SCT, as
// defined by RFC 6962, Section 3.2.
const (
	// signatureTypeCertificateTimestamp is "certificate_timestamp(0)".
	signatureTypeCertificateTimestamp uint8 = 0
	// entryTypeX509 is "x509_entry(0)".
	entryTypeX509 uint16 = 0
	// entryTypePrecert is "precert_entry(1)".
	entryTypePrecert uint16 = 1
)

var (
	// oidCTPoison is the extension which marks a certificate as being a
	// precertificate, as defined by RFC 6962, Section 3.1.
	oidCTPoison = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
	// oidPrecertSigning is the extended key usage which marks a certificate as
	// being a Precertificate Signing Certificate, as defined by RFC 6962,
	// Section 3.1.
	oidPrecertSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4}
)

// SignatureInputForCertificate returns the bytes which a log signs to produce
// this SCT's signature, if the SCT is for the given final (i.e. not pre-)
// certificate. Of the SCT's fields, only the Timestamp and Extensions
// contribute to the result.
func (sct SignedCertificateTimestamp) SignatureInputForCertificate(certDER []byte) ([]byte, error) {
	if len(certDER) == 0 {
		return nil, errors.New("certificate is empty")
	}
	return sct.signatureInput(entryTypeX509, func(b *cryptobyte.Builder) {
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(certDER)
		})
	})
}

// SignatureInputForPrecertificate returns the bytes which a log signs to
// produce this SCT's signature, if the SCT is for the given precertificate
// issued by the given issuer. Of the SCT's fields, only the Timestamp and
// Extensions contribute to the result.
//
// The issuer must be the CA certificate which will issue the corresponding
// final certificate. Precertificates issued by a dedicated Precertificate
// Signing Certificate are not supported, and result in an error.
func (sct SignedCertificateTimestamp) SignatureInputForPrecertificate(precertDER []byte, issuerDER []byte) ([]byte, error) {
	precert, err := x509.ParseCertificate(precertDER)
	if err != nil {
		return nil, fmt.Errorf("parsing precertificate: %w", err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, fmt.Errorf("parsing precertificate issuer: %w", err)
	}

	// If the issuer were a Precertificate Signing Certificate, we would have to
	// use its own issuer's key hash, and rewrite the precertificate's issuer
	// and authority key ID to match. Boulder never issues precertificates that
	// way, so we don't implement it; but we must not silently compute the wrong
	// answer either.
	for _, eku := range issuer.UnknownExtKeyUsage {
		if eku.Equal(oidPrecertSigning) {
			return nil, errors.New("precertificates issued by a Precertificate Signing Certificate are not supported")
		}
	}

	tbs, err := removePoison(precert.RawTBSCertificate)
	if err != nil {
		return nil, fmt.Errorf("removing poison extension from precertificate: %w", err)
	}
	issuerKeyHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)

	return sct.signatureInput(entryTypePrecert, func(b *cryptobyte.Builder) {
		b.AddBytes(issuerKeyHash[:])
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(tbs)
		})
	})
}

// signatureInput builds the structure which RFC 6962, Section 3.2 describes as
// being "digitally-signed" within an SCT. The addSignedEntry function must
// append the "signed_entry" appropriate to the given entry type.
func (sct SignedCertificateTimestamp) signatureInput(entryType uint16, addSignedEntry func(*cryptobyte.Builder)) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(sctV1)
	b.AddUint8(signatureTypeCertificateTimestamp)
	b.AddUint64(sct.Timestamp)
	b.AddUint16(entryType)
	addSignedEntry(&b)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(sct.Extensions)
	})
	return b.Bytes()
}

// removePoison takes a DER-encoded TBSCertificate which contains exactly one
// CT poison extension, and returns the DER encoding of the same TBSCertificate
// with that extension removed. Everything else, including the order of the
// other extensions, is preserved byte-for-byte.
func removePoison(tbsDER []byte) ([]byte, error) {
	input := cryptobyte.String(tbsDER)
	var tbs cryptobyte.String
	if !input.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) {
		return nil, errors.New("malformed TBSCertificate")
	}
	if !input.Empty() {
		return nil, fmt.Errorf("trailing data (%d bytes) after TBSCertificate", len(input))
	}

	// The extensions are the last field of the TBSCertificate, wrapped in an
	// explicit context-specific tag. Collect every field which comes before
	// them, so that we can copy those fields into the output unmodified.
	extensionsTag := cryptobyte_asn1.Tag(3).Constructed().ContextSpecific()
	var before []byte
	var wrappedExtensions cryptobyte.String
	found := false
	for !tbs.Empty() {
		var field cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !tbs.ReadAnyASN1Element(&field, &tag) {
			return nil, errors.New("malformed TBSCertificate field")
		}
		if tag != extensionsTag {
			before = append(before, field...)
			continue
		}
		// Re-read the field to strip its tag and length.
		if !field.ReadASN1(&wrappedExtensions, extensionsTag) {
			return nil, errors.New("malformed TBSCertificate extensions")
		}
		found = true
		break
	}
	if !found {
		return nil, errors.New("TBSCertificate has no extensions")
	}
	if !tbs.Empty() {
		return nil, errors.New("TBSCertificate has fields after its extensions")
	}

	var extensions cryptobyte.String
	if !wrappedExtensions.ReadASN1(&extensions, cryptobyte_asn1.SEQUENCE) || !wrappedExtensions.Empty() {
		return nil, errors.New("malformed TBSCertificate extensions")
	}

	var kept []byte
	poisons := 0
	for !extensions.Empty() {
		var extension cryptobyte.String
		if !extensions.ReadASN1Element(&extension, cryptobyte_asn1.SEQUENCE) {
			return nil, errors.New("malformed extension")
		}
		// Look inside a copy of the extension, so that the original remains
		// intact for us to keep.
		contents := extension
		var inner cryptobyte.String
		var oid asn1.ObjectIdentifier
		if !contents.ReadASN1(&inner, cryptobyte_asn1.SEQUENCE) || !inner.ReadASN1ObjectIdentifier(&oid) {
			return nil, errors.New("malformed extension")
		}
		if oid.Equal(oidCTPoison) {
			poisons++
			continue
		}
		kept = append(kept, extension...)
	}
	if poisons != 1 {
		return nil, fmt.Errorf("TBSCertificate has %d CT poison extensions, want exactly 1", poisons)
	}

	if len(kept) == 0 {
		// A TBSCertificate with no extensions is supposed to omit the field
		// entirely, but some log implementations instead sign over an empty
		// list. Rather than guess, refuse: every certificate we care about has
		// plenty of other extensions.
		return nil, errors.New("TBSCertificate has no extensions other than CT poison")
	}

	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(before)
		b.AddASN1(extensionsTag, func(b *cryptobyte.Builder) {
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddBytes(kept)
			})
		})
	})
	return b.Bytes()
}

// Verifier checks that SCTs were issued by one particular log.
type Verifier struct {
	key   crypto.PublicKey
	logID [sha256.Size]byte
}

// NewVerifier returns a Verifier for the log with the given public key, which
// must be a DER-encoded SubjectPublicKeyInfo: the form in which log keys are
// published in log lists. It returns an error if the key is not one of the
// kinds which RFC 6962, Section 2.1.4 allows logs to use: ECDSA on the P-256
// curve, or RSA of at least 2048 bits.
func NewVerifier(spkiDER []byte) (*Verifier, error) {
	key, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return nil, fmt.Errorf("parsing log public key: %w", err)
	}

	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("log public key is ECDSA on curve %s, want P-256", k.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, fmt.Errorf("log public key is %d bit RSA, want at least 2048 bits", k.N.BitLen())
		}
	default:
		return nil, fmt.Errorf("log public key has unsupported type %T", key)
	}

	return &Verifier{key: key, logID: sha256.Sum256(spkiDER)}, nil
}

// LogID returns the ID of the log whose SCTs this Verifier checks: the SHA-256
// hash of the log's public key.
func (v *Verifier) LogID() [sha256.Size]byte {
	return v.logID
}

// VerifyCertificate returns nil if the SCT was issued by this Verifier's log
// for the given final (i.e. not pre-) certificate, and an error otherwise.
func (v *Verifier) VerifyCertificate(sct SignedCertificateTimestamp, certDER []byte) error {
	input, err := sct.SignatureInputForCertificate(certDER)
	if err != nil {
		return err
	}
	return v.verify(sct, input)
}

// VerifyPrecertificate returns nil if the SCT was issued by this Verifier's
// log for the given precertificate, issued by the given issuer, and an error
// otherwise. See SignatureInputForPrecertificate for the requirements on the
// issuer.
func (v *Verifier) VerifyPrecertificate(sct SignedCertificateTimestamp, precertDER []byte, issuerDER []byte) error {
	input, err := sct.SignatureInputForPrecertificate(precertDER, issuerDER)
	if err != nil {
		return err
	}
	return v.verify(sct, input)
}

func (v *Verifier) verify(sct SignedCertificateTimestamp, input []byte) error {
	// The log ID is not covered by the signature, so it has to be checked
	// separately.
	if !bytes.Equal(sct.LogID[:], v.logID[:]) {
		return fmt.Errorf("SCT log ID %x does not match expected log ID %x", sct.LogID, v.logID)
	}

	if sct.Signature.HashAlgorithm != SHA256 {
		return fmt.Errorf("SCT signature uses unsupported hash algorithm %d", sct.Signature.HashAlgorithm)
	}
	digest := sha256.Sum256(input)

	switch key := v.key.(type) {
	case *ecdsa.PublicKey:
		if sct.Signature.SignatureAlgorithm != ECDSA {
			return fmt.Errorf("SCT signature algorithm %d does not match the log's ECDSA key", sct.Signature.SignatureAlgorithm)
		}
		if !ecdsa.VerifyASN1(key, digest[:], sct.Signature.Signature) {
			return errors.New("invalid ECDSA signature")
		}
	case *rsa.PublicKey:
		if sct.Signature.SignatureAlgorithm != RSA {
			return fmt.Errorf("SCT signature algorithm %d does not match the log's RSA key", sct.Signature.SignatureAlgorithm)
		}
		err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sct.Signature.Signature)
		if err != nil {
			return fmt.Errorf("invalid RSA signature: %w", err)
		}
	default:
		// NewVerifier doesn't allow any other kind of key.
		return fmt.Errorf("log public key has unsupported type %T", v.key)
	}
	return nil
}
