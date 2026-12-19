package mtcb

import (
	"fmt"

	"golang.org/x/crypto/cryptobyte"

	"github.com/letsencrypt/boulder/core/reloid"
	"github.com/letsencrypt/boulder/trees/issuancelog"
)

// This file builds the CertificatePropertyLists served alongside Merkle Tree
// Certificates.
//
//   - https://www.ietf.org/archive/id/draft-ietf-tls-trust-anchor-ids-07.html#name-certificate-properties
//   - https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-07.html#name-use-in-tls

// CertificatePropertyType values.
const (
	trustAnchorID          = 0
	trustAnchorGroups      = 1
	trustAnchorNegotiation = 2
)

// The arcs below a CA ID, per the MTC draft, Section 5.1.
const (
	landmarksArc      = 1
	landmarkGroupsArc = 2
)

// infinity is the encoding of an unbounded max in a trust anchor ID pattern.
const infinity = 0x80

// StandaloneCertProps returns the CertificatePropertyList of a standalone certificate
// from the CA with the given ID. Its trust anchor ID is the CA ID, and it is in
// every landmark group of every one of the CA's logs: caID.2.{0-}.{0-}.
//
// https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-07.html#name-standalone-certificates-2
func StandaloneCertProps(caID *reloid.RelativeOID) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
		// First encode the Trust Anchor ID, which is just the CA ID.
		list.AddUint16(trustAnchorID)
		list.AddUint16LengthPrefixed(func(id *cryptobyte.Builder) {
			id.AddBytes(caID.Bytes())
		})

		// Then encode the Trust Anchor Groups, which consist of one single group
		// formatted like CAID.2.{0-}.{0-}, meaning all logs and all landmarks.
		list.AddUint16(trustAnchorGroups)
		list.AddUint16LengthPrefixed(func(groups *cryptobyte.Builder) {
			groups.AddUint16LengthPrefixed(func(patterns *cryptobyte.Builder) {
				patterns.AddUint8LengthPrefixed(func(pattern *cryptobyte.Builder) {
					// Each element of a pattern is an OID component, twice: once for the
					// minimum allowed value, and once for the maximum allowed value.
					for _, c := range caID.Components() {
						pattern.AddBytes(c)
						pattern.AddBytes(c)
					}
					addOIDComponent(pattern, landmarkGroupsArc)
					addOIDComponent(pattern, landmarkGroupsArc)
					addOIDComponent(pattern, 0)
					pattern.AddUint8(infinity)
					addOIDComponent(pattern, 0)
					pattern.AddUint8(infinity)
				})
			})
		})

		// Omit the Trust Anchor Negotiation flag, as the standalone is the default.
	})
	return b.Bytes()
}

// LandmarkRelativeCertProps returns the CertificatePropertyList of a landmark-relative
// certificate built from the given landmark of the given log. Its trust anchor
// ID is caID.1.N.L, and it is in the landmark groups of log N from landmark L
// onwards: caID.2.N.{L-}.
//
// https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-07.html#name-landmark-relative-certificate-2
func LandmarkRelativeCertProps(logID *issuancelog.ID, landmark int64) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
		// First encode the Trust Anchor ID, which is the full OID of the landmark.
		list.AddUint16(trustAnchorID)
		list.AddUint16LengthPrefixed(func(id *cryptobyte.Builder) {
			id.AddBytes(logID.CAID().Bytes())
			addOIDComponent(id, landmarksArc)
			addOIDComponent(id, int64(logID.LogNumber()))
			addOIDComponent(id, landmark)
		})

		// Then encode the Trust Anchor Groups, which indicate all future landmarks
		// for this specific log number.
		list.AddUint16(trustAnchorGroups)
		list.AddUint16LengthPrefixed(func(groups *cryptobyte.Builder) {
			groups.AddUint16LengthPrefixed(func(patterns *cryptobyte.Builder) {
				patterns.AddUint8LengthPrefixed(func(pattern *cryptobyte.Builder) {
					// Each element of a pattern is an OID component, twice: once for the
					// minimum allowed value, and once for the maximum allowed value.
					for _, c := range logID.CAID().Components() {
						pattern.AddBytes(c)
						pattern.AddBytes(c)
					}
					addOIDComponent(pattern, landmarkGroupsArc)
					addOIDComponent(pattern, landmarkGroupsArc)
					addOIDComponent(pattern, int64(logID.LogNumber()))
					addOIDComponent(pattern, int64(logID.LogNumber()))
					addOIDComponent(pattern, landmark)
					pattern.AddUint8(infinity)
				})
			})
		})

		// Include the Trust Anchor Negotiation flag, since a landmark relative cert
		// should not be used as a fallback.
		list.AddUint16(trustAnchorNegotiation)
		list.AddUint16LengthPrefixed(func(*cryptobyte.Builder) {})
	})
	return b.Bytes()
}

// addOIDComponent appends the given integer to the builder, using the base-128
// encoding used for OID components. It sets the builder's error if the integer
// is negative.
//
// Code borrowed from cryptobyte/asn1.go:
// https://cs.opensource.google/go/x/crypto/+/master:cryptobyte/asn1.go;l=142;drc=d0a798f774735c176ed0d3500ac986957a02660f
func addOIDComponent(b *cryptobyte.Builder, n int64) {
	if n < 0 {
		b.SetError(fmt.Errorf("OID component %d is negative", n))
		return
	}

	var length int
	if n == 0 {
		length = 1
	} else {
		for i := n; i > 0; i >>= 7 {
			length++
		}
	}

	for i := length - 1; i >= 0; i-- {
		o := byte((n >> uint(i*7)) & 0x7f)
		if i != 0 {
			o |= 0x80
		}

		b.AddBytes([]byte{o})
	}
}
