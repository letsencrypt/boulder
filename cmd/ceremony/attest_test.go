package main

import (
	"bytes"
	"os"
	"os/exec"
	"path"
	"testing"

	"github.com/letsencrypt/boulder/test"
)

func TestCertsOnlyPKCS7(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}

	var certs [][]byte
	var want []byte
	for _, name := range []string{"int-e1.cert.pem", "int-r3.cert.pem"} {
		certPath := path.Join("../../test/hierarchy", name)
		cert, err := loadCert(certPath)
		test.AssertNotError(t, err, "Failed to load certificate")
		certs = append(certs, cert.Raw)
		out, err := exec.Command(openssl, "x509", "-in", certPath, "-noout", "-subject").Output()
		test.AssertNotError(t, err, "Failed to read certificate with openssl")
		want = append(want, out...)
	}

	bundle, err := certsOnlyPKCS7(certs)
	test.AssertNotError(t, err, "Failed to build bundle")
	bundlePath := path.Join(t.TempDir(), "bundle.p7b")
	err = os.WriteFile(bundlePath, bundle, 0644)
	test.AssertNotError(t, err, "Failed to write bundle")

	// Go has no PKCS#7 parser, so check that OpenSSL reads the same
	// certificates back, in the same order.
	got, err := exec.Command(openssl, "pkcs7", "-inform", "DER", "-in", bundlePath, "-print_certs", "-noout").Output()
	test.AssertNotError(t, err, "OpenSSL failed to parse bundle")
	var gotSubjects []byte
	for _, line := range bytes.SplitAfter(got, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("subject=")) {
			gotSubjects = append(gotSubjects, line...)
		}
	}
	if !bytes.Equal(gotSubjects, want) {
		t.Errorf("certsOnlyPKCS7() bundle holds subjects:\n%s\nwant:\n%s", gotSubjects, want)
	}
}
