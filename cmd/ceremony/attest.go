package main

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>

typedef unsigned long (*getTokenCertificates)(unsigned long, unsigned long, unsigned char *, unsigned long *);

// lunaTokenCertificate calls the Luna extension function
// CA_GetTokenCertificates, which miekg/pkcs11 doesn't expose. The module is
// already loaded by the time this is called, so dlopen just returns a handle
// to it.
static unsigned long lunaTokenCertificate(const char *module, unsigned long slot, unsigned long certType, unsigned char *cert, unsigned long *certLen) {
	void *handle = dlopen(module, RTLD_NOW);
	if (handle == NULL) {
		return (unsigned long)-1;
	}
	getTokenCertificates fn = (getTokenCertificates)dlsym(handle, "CA_GetTokenCertificates");
	if (fn == NULL) {
		return (unsigned long)-1;
	}
	return fn(slot, certType, cert, certLen);
}
*/
import "C"

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/asn1"
	"fmt"
	"log"
	"unsafe"

	"github.com/miekg/pkcs11"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/letsencrypt/boulder/pkcs11helpers"
)

// lunaAttestation describes where a Thales Luna HSM keeps the parts of the
// attestation, which Thales calls a Public Key Confirmation, for one type of
// key. These values aren't documented: they're what the Luna client's own
// `cmu getpkc` command asks the HSM for.
type lunaAttestation struct {
	// attr is the vendor-defined attribute of the private key which holds
	// the certificate that the HSM issued for the key.
	attr uint
	// chain is the CA_GetTokenCertificates types of the HSM's own
	// certificates, ordered from the issuer of the key's certificate to the
	// root.
	chain []uint
}

var (
	// CKA_PKC_CITS, then the DAC, the MAC, and the root.
	lunaRSAAttestation = lunaAttestation{attr: pkcs11.CKA_VENDOR_DEFINED | 0x4, chain: []uint{5, 4, 3}}
	// CKA_PKC_ECC, then the HOC and the MIC.
	lunaECAttestation = lunaAttestation{attr: pkcs11.CKA_VENDOR_DEFINED | 0x7, chain: []uint{7, 6}}
)

// lunaAttestationBundle retrieves the attestation of the private key with the
// given ID from a Luna HSM. It returns the same DER encoded PKCS#7 bundle of
// certificates that `cmu getpkc` produces, with the key's certificate first.
// It doesn't verify the bundle.
func lunaAttestationBundle(session *pkcs11helpers.Session, module string, slot uint, key crypto.PublicKey, keyID []byte) ([]byte, error) {
	var att lunaAttestation
	switch key.(type) {
	case *rsa.PublicKey:
		att = lunaRSAAttestation
	case *ecdsa.PublicKey:
		att = lunaECAttestation
	default:
		return nil, fmt.Errorf("attestation of %T keys is not supported", key)
	}

	privateKey, err := session.FindObject([]*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_ID, keyID),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to find private key: %w", err)
	}
	attrs, err := session.GetAttributeValue(privateKey, []*pkcs11.Attribute{
		pkcs11.NewAttribute(att.attr, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve the key's certificate: %w", err)
	}
	if len(attrs) != 1 || len(attrs[0].Value) == 0 {
		return nil, fmt.Errorf("HSM returned no certificate for the key")
	}

	certs := [][]byte{attrs[0].Value}
	for _, certType := range att.chain {
		cert, err := lunaTokenCertificate(module, slot, certType)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certsOnlyPKCS7(certs)
}

// lunaTokenCertificate retrieves one of the HSM's own certificates.
func lunaTokenCertificate(module string, slot uint, certType uint) ([]byte, error) {
	cModule := C.CString(module)
	defer C.free(unsafe.Pointer(cModule))

	// The first call asks how long the certificate is.
	var certLen C.ulong
	rv := C.lunaTokenCertificate(cModule, C.ulong(slot), C.ulong(certType), nil, &certLen)
	if rv != 0 || certLen == 0 {
		return nil, fmt.Errorf("CA_GetTokenCertificates failed for certificate type %d: 0x%X", certType, uint(rv))
	}
	cert := make([]byte, certLen)
	rv = C.lunaTokenCertificate(cModule, C.ulong(slot), C.ulong(certType), (*C.uchar)(&cert[0]), &certLen)
	if rv != 0 {
		return nil, fmt.Errorf("CA_GetTokenCertificates failed for certificate type %d: 0x%X", certType, uint(rv))
	}
	log.Printf("\tRetrieved HSM certificate type %d (%d bytes)\n", certType, certLen)
	return cert[:certLen], nil
}

var (
	oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidPKCS7Data       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
)

// certsOnlyPKCS7 wraps DER encoded certificates in a PKCS#7 SignedData which
// has no signers, also known as a .p7b file.
func certsOnlyPKCS7(certs [][]byte) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidPKCS7SignedData)
		b.AddASN1(cryptobyte_asn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(1)
				// No digest algorithms
				b.AddASN1(cryptobyte_asn1.SET, func(b *cryptobyte.Builder) {})
				b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidPKCS7Data)
				})
				b.AddASN1(cryptobyte_asn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
					for _, cert := range certs {
						b.AddBytes(cert)
					}
				})
				// No signers
				b.AddASN1(cryptobyte_asn1.SET, func(b *cryptobyte.Builder) {})
			})
		})
	})
	return b.Bytes()
}
