// Package ct contains the Certificate Transparency data structures which
// Boulder needs to handle, and their encodings, as defined by RFC 6962.
package ct

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

// sctV1 is the only SCT version which has ever been defined: "v1(0)" in RFC
// 6962, Section 3.2. The version is therefore not a field of the SCT type; it
// is written when marshaling and required when parsing.
const sctV1 uint8 = 0

// HashAlgorithm identifies the hash used in a signature, using the values
// assigned by RFC 5246, Section 7.4.1.4.1.
type HashAlgorithm uint8

// SignatureAlgorithm identifies the kind of key which made a signature, using
// the values assigned by RFC 5246, Section 7.4.1.4.1.
type SignatureAlgorithm uint8

// These are the only algorithms which RFC 6962, Section 2.1.4 allows logs to
// use: either ECDSA or RSA, in both cases with SHA-256.
const (
	SHA256 HashAlgorithm = 4

	RSA   SignatureAlgorithm = 1
	ECDSA SignatureAlgorithm = 3
)

// DigitallySigned is a signature and the algorithms used to produce it, as
// defined by RFC 5246, Section 4.7.
type DigitallySigned struct {
	HashAlgorithm      HashAlgorithm
	SignatureAlgorithm SignatureAlgorithm
	Signature          []byte
}

// SignedCertificateTimestamp is a log's promise to incorporate a certificate
// or precertificate, as defined by RFC 6962, Section 3.2.
type SignedCertificateTimestamp struct {
	// LogID is the SHA-256 hash of the log's public key.
	LogID [sha256.Size]byte
	// Timestamp is when the log issued the SCT, in milliseconds since the Unix
	// epoch.
	Timestamp uint64
	// Extensions is opaque; RFC 6962 does not define any extensions.
	Extensions []byte
	// Signature is the log's signature over the timestamp, the extensions, and
	// the certificate or precertificate.
	Signature DigitallySigned
}

// Marshal returns the TLS encoding of the signature. It returns an error if
// the signature is too large to be encoded.
func (ds DigitallySigned) Marshal() ([]byte, error) {
	var b cryptobyte.Builder
	ds.marshalInto(&b)
	return b.Bytes()
}

func (ds DigitallySigned) marshalInto(b *cryptobyte.Builder) {
	b.AddUint8(uint8(ds.HashAlgorithm))
	b.AddUint8(uint8(ds.SignatureAlgorithm))
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(ds.Signature)
	})
}

// ParseDigitallySigned parses a TLS-encoded signature. It returns an error if
// the input is malformed or is followed by any trailing data.
func ParseDigitallySigned(der []byte) (DigitallySigned, error) {
	s := cryptobyte.String(der)
	ds, err := readDigitallySigned(&s)
	if err != nil {
		return DigitallySigned{}, err
	}
	if !s.Empty() {
		return DigitallySigned{}, fmt.Errorf("trailing data (%d bytes) after signature", len(s))
	}
	return ds, nil
}

func readDigitallySigned(s *cryptobyte.String) (DigitallySigned, error) {
	var hashAlg, sigAlg uint8
	var sig cryptobyte.String
	if !s.ReadUint8(&hashAlg) ||
		!s.ReadUint8(&sigAlg) ||
		!s.ReadUint16LengthPrefixed(&sig) {
		return DigitallySigned{}, errors.New("truncated signature")
	}
	return DigitallySigned{
		HashAlgorithm:      HashAlgorithm(hashAlg),
		SignatureAlgorithm: SignatureAlgorithm(sigAlg),
		// Copy, so that the result doesn't alias the caller's buffer.
		Signature: append([]byte{}, sig...),
	}, nil
}

// Marshal returns the TLS encoding of the SCT. It returns an error if the
// SCT's extensions or signature are too large to be encoded.
func (sct SignedCertificateTimestamp) Marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(sctV1)
	b.AddBytes(sct.LogID[:])
	b.AddUint64(sct.Timestamp)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(sct.Extensions)
	})
	sct.Signature.marshalInto(&b)
	return b.Bytes()
}

// ParseSCT parses a single TLS-encoded SCT. It returns an error if the input
// is malformed, is not a v1 SCT, or is followed by any trailing data.
func ParseSCT(der []byte) (SignedCertificateTimestamp, error) {
	s := cryptobyte.String(der)

	var version uint8
	if !s.ReadUint8(&version) {
		return SignedCertificateTimestamp{}, errors.New("truncated SCT")
	}
	if version != sctV1 {
		// We can't know how to parse the rest of the structure.
		return SignedCertificateTimestamp{}, fmt.Errorf("unsupported SCT version %d", version)
	}

	var sct SignedCertificateTimestamp
	var exts cryptobyte.String
	if !s.CopyBytes(sct.LogID[:]) ||
		!s.ReadUint64(&sct.Timestamp) ||
		!s.ReadUint16LengthPrefixed(&exts) {
		return SignedCertificateTimestamp{}, errors.New("truncated SCT")
	}
	sct.Extensions = append([]byte{}, exts...)

	var err error
	sct.Signature, err = readDigitallySigned(&s)
	if err != nil {
		return SignedCertificateTimestamp{}, fmt.Errorf("parsing SCT: %w", err)
	}
	if !s.Empty() {
		return SignedCertificateTimestamp{}, fmt.Errorf("trailing data (%d bytes) after SCT", len(s))
	}
	return sct, nil
}

// MarshalSCTList returns the TLS encoding of a SignedCertificateTimestampList,
// as defined by RFC 6962, Section 3.3. This is the value which is wrapped in an
// OCTET STRING to form the contents of a certificate's SCT list extension. It
// returns an error if the list is empty, or is too large to be encoded.
func MarshalSCTList(scts []SignedCertificateTimestamp) ([]byte, error) {
	if len(scts) == 0 {
		return nil, errors.New("SCT list must contain at least one SCT")
	}

	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, sct := range scts {
			sctBytes, err := sct.Marshal()
			if err != nil {
				b.SetError(err)
				return
			}
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes(sctBytes)
			})
		}
	})
	return b.Bytes()
}

// ParseSCTList parses a TLS-encoded SignedCertificateTimestampList, as defined
// by RFC 6962, Section 3.3. It returns an error if the list or any of the SCTs
// in it are malformed, if the list is empty, or if it is followed by any
// trailing data.
func ParseSCTList(der []byte) ([]SignedCertificateTimestamp, error) {
	s := cryptobyte.String(der)

	var list cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&list) {
		return nil, errors.New("truncated SCT list")
	}
	if !s.Empty() {
		return nil, fmt.Errorf("trailing data (%d bytes) after SCT list", len(s))
	}
	if list.Empty() {
		return nil, errors.New("SCT list must contain at least one SCT")
	}

	var scts []SignedCertificateTimestamp
	for !list.Empty() {
		var sctBytes cryptobyte.String
		if !list.ReadUint16LengthPrefixed(&sctBytes) {
			return nil, errors.New("truncated SCT list")
		}
		sct, err := ParseSCT(sctBytes)
		if err != nil {
			return nil, fmt.Errorf("parsing SCT %d in list: %w", len(scts), err)
		}
		scts = append(scts, sct)
	}
	return scts, nil
}
