package privatekey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/letsencrypt/boulder/test"
)

func TestVerifyRSAKeyPair(t *testing.T) {
	privKey1, err := rsa.GenerateKey(rand.Reader, 2048)
	test.AssertNotError(t, err, "Failed while generating test key 1")

	_, _, err = verify(privKey1)
	test.AssertNotError(t, err, "Failed to verify valid key")

	privKey2, err := rsa.GenerateKey(rand.Reader, 2048)
	test.AssertNotError(t, err, "Failed while generating test key 2")

	verifyHash, err := makeVerifyHash()
	test.AssertNotError(t, err, "Failed to make verify hash: %s")

	_, _, err = verifyRSA(privKey1, &privKey2.PublicKey, verifyHash)
	test.AssertError(t, err, "Failed to detect invalid key pair")
}

func TestVerifyECDSAKeyPair(t *testing.T) {
	privKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "Failed while generating test key 1")

	_, _, err = verify(privKey1)
	test.AssertNotError(t, err, "Failed to verify valid key")

	privKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "Failed while generating test key 2")

	verifyHash, err := makeVerifyHash()
	test.AssertNotError(t, err, "Failed to make verify hash: %s")

	_, _, err = verifyECDSA(privKey1, &privKey2.PublicKey, verifyHash)
	test.AssertError(t, err, "Failed to detect invalid key pair")
}

func TestVerifyMLDSAKeyPair(t *testing.T) {
	privKey1, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating test key 1: %s", err)
	}
	_, _, err = verify(privKey1)
	if err != nil {
		t.Errorf("verifying a valid key: %s", err)
	}

	privKey2, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating test key 2: %s", err)
	}
	verifyHash, err := makeVerifyHash()
	if err != nil {
		t.Fatalf("making verify hash: %s", err)
	}
	_, _, err = verifyMLDSA(privKey1, privKey2.PublicKey(), verifyHash)
	if err == nil {
		t.Error("verifying a mismatched key pair succeeded, want error")
	}
}

func TestLoad(t *testing.T) {
	signer, public, err := Load("../test/hierarchy/ee-e1.key.pem")
	test.AssertNotError(t, err, "Failed to load a valid ECDSA key file")
	test.AssertNotNil(t, signer, "Signer should not be Nil")
	test.AssertNotNil(t, public, "Public should not be Nil")

	signer, public, err = Load("../test/hierarchy/ee-r3.key.pem")
	test.AssertNotError(t, err, "Failed to load a valid RSA key file")
	test.AssertNotNil(t, signer, "Signer should not be Nil")
	test.AssertNotNil(t, public, "Public should not be Nil")

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	test.AssertNotError(t, err, "Generating test key")
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	test.AssertNotError(t, err, "Marshaling test key")
	keyPath := filepath.Join(t.TempDir(), "mldsa.key.pem")
	err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
	test.AssertNotError(t, err, "Writing test key")
	signer, public, err = Load(keyPath)
	test.AssertNotError(t, err, "Failed to load a valid ML-DSA key file")
	test.AssertNotNil(t, signer, "Signer should not be Nil")
	test.AssertNotNil(t, public, "Public should not be Nil")

	signer, public, err = Load("../test/hierarchy/ee-e1.cert.pem")
	test.AssertError(t, err, "Should have failed, file is a certificate")
	test.AssertNil(t, signer, "Signer should be nil")
	test.AssertNil(t, public, "Public should be nil")
}
