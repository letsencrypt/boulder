//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/eggsampler/acme/v3"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/letsencrypt/boulder/core"
	"github.com/letsencrypt/boulder/mtcb"
	"github.com/letsencrypt/boulder/test"
	"github.com/letsencrypt/boulder/trees/checkpoint"
	"github.com/letsencrypt/boulder/trees/cosignature"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/landmark"
	"github.com/letsencrypt/boulder/trees/mtx509"
	"github.com/letsencrypt/boulder/trees/proof"
	"github.com/letsencrypt/boulder/trees/subtree"
	"github.com/letsencrypt/boulder/trees/tiles"
)

// TestCommonNameInCSR ensures that CSRs which have a CN set result in certs
// with the same CN set.
func TestCommonNameInCSR(t *testing.T) {
	t.Parallel()

	// Create an account.
	client, err := makeClient("mailto:example@letsencrypt.org")
	test.AssertNotError(t, err, "creating acme client")

	// Create a private key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "creating random cert key")

	// Put together some names.
	cn := random_domain()
	san1 := random_domain()
	san2 := random_domain()
	idents := []acme.Identifier{
		{Type: "dns", Value: cn},
		{Type: "dns", Value: san1},
		{Type: "dns", Value: san2},
	}

	// Issue a cert. authAndIssue includes the 0th name as the CN by default.
	ir, err := authAndIssue(client, key, idents, true, "")
	test.AssertNotError(t, err, "failed to issue test cert")
	cert := ir.certs[0]

	// Ensure that the CN is incorporated into the SANs.
	test.AssertSliceContains(t, cert.DNSNames, cn)
	test.AssertSliceContains(t, cert.DNSNames, san1)
	test.AssertSliceContains(t, cert.DNSNames, san2)

	// Ensure that the CN is preserved as the CN.
	test.AssertEquals(t, cert.Subject.CommonName, cn)
}

// TestFirstCSRSANHoistedToCN ensures that CSRs which have no CN set result in
// certs with the first CSR SAN hoisted into the CN field.
func TestFirstCSRSANHoistedToCN(t *testing.T) {
	t.Parallel()

	// Create an account.
	client, err := makeClient("mailto:example@letsencrypt.org")
	test.AssertNotError(t, err, "creating acme client")

	// Create a private key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "creating random cert key")

	// Create some names that we can sort.
	san1 := "a" + random_domain()
	san2 := "b" + random_domain()
	idents := []acme.Identifier{
		{Type: "dns", Value: san2},
		{Type: "dns", Value: san1},
	}

	// Issue a cert using a CSR with no CN set, and the SANs in *non*-alpha order.
	ir, err := authAndIssue(client, key, idents, false, "")
	test.AssertNotError(t, err, "failed to issue test cert")
	cert := ir.certs[0]

	// Ensure that the SANs are correct, and sorted alphabetically.
	test.AssertEquals(t, cert.DNSNames[0], san1)
	test.AssertEquals(t, cert.DNSNames[1], san2)

	// Ensure that the first SAN from the CSR is the CN.
	test.Assert(t, cert.Subject.CommonName == san2, "first SAN should have been hoisted")
}

// TestCommonNameSANsTooLong tests that, when the names in an order and CSR are
// too long to be hoisted into the CN, the correct behavior results.
func TestCommonNameSANsTooLong(t *testing.T) {
	t.Parallel()

	// Create an account.
	client, err := makeClient("mailto:example@letsencrypt.org")
	test.AssertNotError(t, err, "creating acme client")

	// Create a private key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "creating random cert key")

	// Put together some names.
	san1 := fmt.Sprintf("thisdomainnameis.morethan64characterslong.forthesakeoftesting.%s", random_domain())
	san2 := fmt.Sprintf("thisdomainnameis.morethan64characterslong.forthesakeoftesting.%s", random_domain())
	idents := []acme.Identifier{
		{Type: "dns", Value: san1},
		{Type: "dns", Value: san2},
	}

	// Issue a cert using a CSR with no CN set.
	ir, err := authAndIssue(client, key, idents, false, "")
	test.AssertNotError(t, err, "failed to issue test cert")
	cert := ir.certs[0]

	// Ensure that the SANs are correct.
	test.AssertSliceContains(t, cert.DNSNames, san1)
	test.AssertSliceContains(t, cert.DNSNames, san2)

	// Ensure that the CN is empty.
	test.AssertEquals(t, cert.Subject.CommonName, "")
}

// TestIssuanceProfiles verifies that profile selection works, and results in
// measurable differences between certificates issued under different profiles.
// It does not test the omission of the keyEncipherment KU, because all of our
// integration test framework assumes ECDSA pubkeys for the sake of speed,
// and ECDSA certs don't get the keyEncipherment KU in either profile.
func TestIssuanceProfiles(t *testing.T) {
	t.Parallel()

	// Create an account.
	client, err := makeClient("mailto:example@letsencrypt.org")
	test.AssertNotError(t, err, "creating acme client")

	profiles := client.Directory().Meta.Profiles
	if len(profiles) < 2 {
		t.Fatal("ACME server not advertising multiple profiles")
	}

	// Create a private key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "creating random cert key")

	// Get one cert for each profile that we know the test server advertises.
	res, err := authAndIssue(client, key, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "legacy")
	test.AssertNotError(t, err, "failed to issue under legacy profile")
	test.AssertEquals(t, res.Order.Profile, "legacy")
	legacy := res.certs[0]

	res, err = authAndIssue(client, key, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "modern")
	test.AssertNotError(t, err, "failed to issue under modern profile")
	test.AssertEquals(t, res.Order.Profile, "modern")
	modern := res.certs[0]

	res, err = authAndIssue(client, key, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "shortlived")
	test.AssertNotError(t, err, "failed to issue under shortlived profile")
	test.AssertEquals(t, res.Order.Profile, "shortlived")
	shortlived := res.certs[0]

	// Check that each profile worked as expected.
	test.Assert(t, len(legacy.Subject.CommonName) > 0, "legacy profile should have CN")
	test.AssertEquals(t, modern.Subject.CommonName, "")
	test.AssertEquals(t, shortlived.Subject.CommonName, "")

	test.AssertDeepEquals(t, legacy.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	test.AssertDeepEquals(t, modern.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	test.AssertDeepEquals(t, shortlived.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	test.AssertEquals(t, len(legacy.SubjectKeyId), 20)
	test.AssertEquals(t, len(modern.SubjectKeyId), 0)
	test.AssertEquals(t, len(shortlived.SubjectKeyId), 0)

	test.AssertEquals(t, legacy.NotAfter.Add(time.Second).Sub(legacy.NotBefore), 90*24*time.Hour)
	test.AssertEquals(t, modern.NotAfter.Add(time.Second).Sub(modern.NotBefore), 45*24*time.Hour)
	test.AssertEquals(t, shortlived.NotAfter.Add(time.Second).Sub(shortlived.NotBefore), 160*time.Hour)
}

// TestIssuanceMTC issues from an MTC profile, and checks how the resulting
// standalone and landmark-relative certificates are served.
func TestIssuanceMTC(t *testing.T) {
	t.Parallel()
	if os.Getenv("BOULDER_CONFIG_DIR") != "test/config-next" {
		t.Skip("MTC issuance only available in config-next (due to orders table migrations in boulder_sa_next)")
	}

	acmeClient, err := acme.NewClient("http://boulder.service.consul:4001/directory")
	if err != nil {
		t.Fatalf("connecting to acme directory: %v", err)
	}
	privKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("creating private key: %v", err)
	}
	account, err := acmeClient.NewAccount(privKey, false, true)
	if err != nil {
		t.Fatalf("creating account: %v", err)
	}
	client := &client{account, acmeClient}

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating keypair: %s", err)
	}

	idents := []acme.Identifier{{Type: "dns", Value: random_domain()}}

	ir, err := authAndIssue(client, key, idents, true, "mtcshortlived")
	test.AssertNotError(t, err, "failed to issue test MTC")
	test.AssertSliceContains(t, ir.certs[0].DNSNames, idents[0].Value)

	ir, err = authAndIssue(client, key, idents, true, "mtc")
	test.AssertNotError(t, err, "failed to issue test MTC")
	test.AssertSliceContains(t, ir.certs[0].DNSNames, idents[0].Value)

	// The order's certificate URL serves the standalone certificate. Fetch it
	// with the Accept header that draft-ietf-plants-merkle-tree-certs-07
	// Section 9.2 says MTC-aware clients send, and expect a response of that
	// type: a CertificatePropertyList block followed by the certificate.
	resp, body, err := fetchWithAccept(client, ir.Certificate, "application/pem-certificate-chain-with-properties")
	if err != nil {
		t.Fatalf("fetching standalone certificate: %s", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetching standalone certificate: got status %d, want 200; body %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/pem-certificate-chain-with-properties" {
		t.Errorf("standalone certificate Content-Type = %q, want application/pem-certificate-chain-with-properties", ct)
	}
	props, rest := pem.Decode(body)
	if props == nil || props.Type != "CERTIFICATE PROPERTIES" {
		t.Errorf("standalone certificate response does not start with a CERTIFICATE PROPERTIES block: %q", body)
	}
	cert, _ := pem.Decode(rest)
	if cert == nil || cert.Type != "CERTIFICATE" || !bytes.Equal(cert.Bytes, ir.certs[0].Raw) {
		t.Errorf("standalone certificate response does not contain the issued certificate after the properties: %q", body)
	}

	// The mtc profile issues from mtca-2, whose log is served from btiles2.
	serial := ir.certs[0].SerialNumber
	if !serial.IsUint64() {
		t.Fatalf("certificate serial number %s is not an unsigned 64-bit integer", serial)
	}
	logNumber, entryIndex, err := core.DecodeMTCSerial(serial.Uint64())
	if err != nil {
		t.Fatalf("decoding certificate serial number %s: %s", serial, err)
	}
	logID, err := issuancelog.Config{CAID: "44947.4.2", LogNumber: logNumber}.Load()
	if err != nil {
		t.Fatalf("loading the issuance log ID: %s", err)
	}
	caCert, err := core.LoadCert("test/certs/webpki/mtca-2.cert.pem")
	if err != nil {
		t.Fatalf("loading the MTCA certificate: %s", err)
	}
	bucketURL := "http://boulder-seaweedfs:8333/btiles2"

	expectProps, err := mtcb.StandaloneCertProps(logID.CAID())
	if err != nil {
		t.Fatalf("building the expected standalone certificate properties: %s", err)
	}
	if props != nil && !bytes.Equal(props.Bytes, expectProps) {
		t.Errorf("standalone certificate properties = %x, want %x", props.Bytes, expectProps)
	}

	// The standalone certificate links to the landmark-relative certificate as
	// an optional alternate. Until a landmark includes the certificate, per
	// Section 9.1 the server responds with 202 Accepted and a Retry-After. The
	// mtca allocates a landmark at most once per landmark period, which
	// test/startservers.py sets to 5 seconds. The mtcb doesn't know that, so
	// its Retry-After is much longer, and we poll sooner. The mtcb reads the
	// landmarks file at most once per landmark.CheckPeriod, so it can take that
	// long to see the new landmark.
	lrURL := linkWithRel(resp.Header, "acme-optional-alternate")
	if lrURL == "" {
		t.Fatalf("no acme-optional-alternate Link header on standalone certificate response: %v", resp.Header)
	}
	deadline := time.Now().Add(landmark.CheckPeriod + 30*time.Second)
	for {
		resp, body, err = fetchWithAccept(client, lrURL, "application/pem-certificate-chain-with-properties")
		if err != nil {
			t.Fatalf("fetching landmark-relative certificate: %s", err)
		}
		if resp.StatusCode == http.StatusOK {
			break
		}
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("fetching landmark-relative certificate: got status %d, want 200 or 202; body %q", resp.StatusCode, body)
		}
		retryAfter, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		if err != nil || retryAfter <= 0 {
			t.Fatalf("landmark-relative certificate Retry-After = %q, want a positive number of seconds", resp.Header.Get("Retry-After"))
		}
		if time.Now().After(deadline) {
			t.Fatalf("landmark-relative certificate at %s is still not available", lrURL)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if ct := resp.Header.Get("Content-Type"); ct != "application/pem-certificate-chain-with-properties" {
		t.Errorf("landmark-relative certificate Content-Type = %q, want application/pem-certificate-chain-with-properties", ct)
	}
	if alternate := linkWithRel(resp.Header, "alternate"); alternate != ir.Certificate {
		t.Errorf("landmark-relative certificate alternate link = %q, want the standalone certificate URL %q", alternate, ir.Certificate)
	}
	props, rest = pem.Decode(body)
	if props == nil || props.Type != "CERTIFICATE PROPERTIES" {
		t.Fatalf("landmark-relative certificate response does not start with a CERTIFICATE PROPERTIES block: %q", body)
	}
	cert, _ = pem.Decode(rest)
	if cert == nil || cert.Type != "CERTIFICATE" {
		t.Fatalf("landmark-relative certificate response does not contain a certificate after the properties: %q", body)
	}

	// The landmark-relative certificate asserts the same information as the
	// standalone certificate, with no cosignatures.
	lrCert, err := x509.ParseCertificate(cert.Bytes)
	if err != nil {
		t.Fatalf("parsing landmark-relative certificate: %s", err)
	}
	if !bytes.Equal(lrCert.RawTBSCertificate, ir.certs[0].RawTBSCertificate) {
		t.Errorf("landmark-relative tbsCertificate = %x, want the standalone certificate's %x", lrCert.RawTBSCertificate, ir.certs[0].RawTBSCertificate)
	}
	mtcProof, err := proof.UnmarshalMTCProof(lrCert.Signature)
	if err != nil {
		t.Fatalf("parsing landmark-relative certificate's MTCProof: %s", err)
	}
	if len(mtcProof.Signatures) != 0 {
		t.Errorf("landmark-relative certificate has %d cosignatures, want none", len(mtcProof.Signatures))
	}

	// Work out which landmark subtree the certificate should be in, as a
	// relying party's landmark service would, from the landmarks file.
	landmarksURL := bucketURL + "/" + logID.LandmarksPath()
	landmarksResp, err := http.Get(landmarksURL)
	if err != nil {
		t.Fatalf("fetching %s: %s", landmarksURL, err)
	}
	landmarksFile, err := io.ReadAll(landmarksResp.Body)
	landmarksResp.Body.Close()
	if err != nil {
		t.Fatalf("reading %s: %s", landmarksURL, err)
	}
	if landmarksResp.StatusCode != http.StatusOK {
		t.Fatalf("fetching %s: status %d", landmarksURL, landmarksResp.StatusCode)
	}
	landmarks, err := landmark.Unmarshal(landmarksFile, time.Now())
	if err != nil {
		t.Fatalf("parsing the landmarks file at %s: %s", landmarksURL, err)
	}
	lm, landmarkSubtree, err := landmarks.SubtreeFor(entryIndex)
	if err != nil {
		t.Fatalf("finding the landmark subtree for entry %d: %s", entryIndex, err)
	}

	expectProps, err = mtcb.LandmarkRelativeCertProps(logID, lm.Number)
	if err != nil {
		t.Fatalf("building the expected landmark-relative certificate properties: %s", err)
	}
	if !bytes.Equal(props.Bytes, expectProps) {
		t.Errorf("landmark-relative certificate properties = %x, want %x", props.Bytes, expectProps)
	}

	// Compute the landmark subtree's hash from the log's tiles, checked
	// against the served checkpoint, and verify the certificate against it.
	caPubKey, ok := caCert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("MTCA certificate public key is %T, want *mldsa.PublicKey", caCert.PublicKey)
	}
	caVerifier, err := cosignature.NewVerifier(logID.CAID(), caPubKey)
	if err != nil {
		t.Fatalf("creating the MTCA verifier: %s", err)
	}
	servedURL := bucketURL + "/" + logID.CheckpointPath()
	served, _, err := checkpoint.Open(fetchCheckpoint(t, servedURL), caVerifier)
	if err != nil {
		t.Fatalf("opening the served checkpoint at %s: %s", servedURL, err)
	}
	if served.Tree.N < lm.TreeSize {
		t.Fatalf("served checkpoint tree size = %d, want at least landmark %d's tree size %d", served.Tree.N, lm.Number, lm.TreeSize)
	}
	hashReader := tlog.TileHashReader(served.Tree, tiles.NewTileReader(t.Context(), httpBucket(bucketURL), logID.TilePrefix()))
	trustedHash, err := subtree.HashSubtree(landmarkSubtree.Start, landmarkSubtree.End, hashReader)
	if err != nil {
		t.Fatalf("computing the hash of landmark subtree [%d, %d): %s", landmarkSubtree.Start, landmarkSubtree.End, err)
	}
	err = mtx509.VerifyLandmarkRelative(cert.Bytes, caCert, landmarkSubtree, trustedHash)
	if err != nil {
		t.Errorf("verifying landmark-relative certificate against landmark %d: %s", lm.Number, err)
	}
}

// httpBucket is the URL of a tile storage bucket. It reads the bucket's
// objects over plain HTTP, for use with tiles.NewTileReader.
type httpBucket string

func (b httpBucket) Bucket() string {
	return string(b)
}

func (b httpBucket) GetObject(ctx context.Context, params *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	url := string(b) + "/" + *params.Key
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("fetching %s: status %d", url, resp.StatusCode)
	}
	return &s3.GetObjectOutput{Body: resp.Body}, nil
}

// TestMTCCheckpointMirrored issues a standalone certificate, then checks that
// the mtca's served checkpoint includes the certificate's log entry and that
// the mtpublisher publishes that checkpoint to both sunlight mirrors.
func TestMTCCheckpointMirrored(t *testing.T) {
	t.Parallel()
	if os.Getenv("BOULDER_CONFIG_DIR") != "test/config-next" {
		t.Skip("MTC issuance only available in config-next (due to orders table migrations in boulder_sa_next)")
	}

	client, err := makeClient()
	if err != nil {
		t.Fatalf("creating acme client: %s", err)
	}

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating keypair: %s", err)
	}

	ir, err := authAndIssue(client, key, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "mtcshortlived")
	if err != nil {
		t.Fatalf("issuing test MTC: %s", err)
	}

	// The certificate's serial number holds the log number and the index of its
	// log entry.
	serial := ir.certs[0].SerialNumber
	if !serial.IsUint64() {
		t.Fatalf("certificate serial number %s is not an unsigned 64-bit integer", serial)
	}
	logNumber, entryIndex, err := core.DecodeMTCSerial(serial.Uint64())
	if err != nil {
		t.Fatalf("decoding certificate serial number %s: %s", serial, err)
	}
	logID, err := issuancelog.Config{CAID: "44947.4.1", LogNumber: logNumber}.Load()
	if err != nil {
		t.Fatalf("loading the issuance log ID: %s", err)
	}

	caCert, err := core.LoadCert("test/certs/webpki/mtca-1.cert.pem")
	if err != nil {
		t.Fatalf("loading the MTCA certificate: %s", err)
	}
	caPubKey, ok := caCert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("MTCA certificate public key is %T, want *mldsa.PublicKey", caCert.PublicKey)
	}
	caVerifier, err := cosignature.NewVerifier(logID.CAID(), caPubKey)
	if err != nil {
		t.Fatalf("creating the MTCA verifier: %s", err)
	}

	// The mtcb builds a standalone certificate only once the served checkpoint
	// includes the certificate's subtree, so the served checkpoint is read once,
	// without polling.
	servedURL := "http://boulder-seaweedfs:8333/btiles1/" + logID.CheckpointPath()
	served, servedNote, err := checkpoint.Open(fetchCheckpoint(t, servedURL), caVerifier)
	if err != nil {
		t.Fatalf("opening the served checkpoint at %s: %s", servedURL, err)
	}
	if len(servedNote.UnverifiedSigs) != 0 {
		t.Errorf("served checkpoint at %s has %d signature lines by other keys, want only the MTCA's", servedURL, len(servedNote.UnverifiedSigs))
	}
	if served.Origin != logID.Origin() {
		t.Fatalf("served checkpoint origin = %q, want %q", served.Origin, logID.Origin())
	}
	if served.Tree.N <= entryIndex {
		t.Fatalf("served checkpoint tree size = %d, want more than the certificate's entry index %d", served.Tree.N, entryIndex)
	}

	monitoringPrefixes := []string{
		"http://boulder-seaweedfs:8333/boulder-sunlight/mirror",
		"http://boulder-seaweedfs:8333/boulder-sunlight2/mirror",
	}
	originHash := sha256.Sum256([]byte(logID.Origin()))
	deadline := time.Now().Add(5 * time.Second)
	for _, monitoringPrefix := range monitoringPrefixes {
		mirrorURL := monitoringPrefix + "/" + hex.EncodeToString(originHash[:]) + "/checkpoint"
		for {
			var mirrorTreeSize int64
			signedNote := fetchCheckpoint(t, mirrorURL)
			if signedNote != nil {
				// Only the note text is read. The signature lines on the
				// mirror checkpoint are sunlight's to get right.
				noteText, _, found := strings.Cut(string(signedNote), "\n\n")
				if !found {
					t.Fatalf("mirror checkpoint at %s has no signature lines: %q", mirrorURL, signedNote)
				}
				var mirrored *checkpoint.Checkpoint
				mirrored, err = checkpoint.Unmarshal([]byte(noteText + "\n"))
				if err != nil {
					t.Fatalf("parsing the mirror checkpoint at %s: %s", mirrorURL, err)
				}
				mirrorTreeSize = mirrored.Tree.N
			}
			// Other tests issue MTCs concurrently, so the mirror checkpoint may
			// already be past the served checkpoint read above.
			if mirrorTreeSize >= served.Tree.N {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("mirror checkpoint at %s has tree size %d, want at least %d", mirrorURL, mirrorTreeSize, served.Tree.N)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// TestMTCLandmarkAllocated issues a certificate, then checks that the mtca
// allocates a landmark which includes the certificate's log entry and doesn't
// expire before the certificate does.
func TestMTCLandmarkAllocated(t *testing.T) {
	t.Parallel()
	if os.Getenv("BOULDER_CONFIG_DIR") != "test/config-next" {
		t.Skip("MTC issuance only available in config-next (due to orders table migrations in boulder_sa_next)")
	}

	client, err := makeClient()
	if err != nil {
		t.Fatalf("creating acme client: %s", err)
	}

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating keypair: %s", err)
	}

	ir, err := authAndIssue(client, key, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "mtcshortlived")
	if err != nil {
		t.Fatalf("issuing test MTC: %s", err)
	}

	serial := ir.certs[0].SerialNumber
	if !serial.IsUint64() {
		t.Fatalf("certificate serial number %s is not an unsigned 64-bit integer", serial)
	}
	logNumber, entryIndex, err := core.DecodeMTCSerial(serial.Uint64())
	if err != nil {
		t.Fatalf("decoding certificate serial number %s: %s", serial, err)
	}
	logID, err := issuancelog.Config{CAID: "44947.4.1", LogNumber: logNumber}.Load()
	if err != nil {
		t.Fatalf("loading the issuance log ID: %s", err)
	}

	// The mtca allocates a landmark at most once per landmark period, which
	// test/startservers.py sets to 5 seconds.
	landmarksURL := "http://boulder-seaweedfs:8333/btiles1/" + logID.LandmarksPath()
	deadline := time.Now().Add(30 * time.Second)
	var latest landmark.Landmark
	for {
		resp, err := http.Get(landmarksURL)
		if err != nil {
			t.Fatalf("fetching %s: %s", landmarksURL, err)
		}
		file, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("reading %s: %s", landmarksURL, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("fetching %s: status %d", landmarksURL, resp.StatusCode)
		}
		if resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("landmarks file at %s has content type %q, want %q", landmarksURL, resp.Header.Get("Content-Type"), "text/plain; charset=utf-8")
		}
		landmarks, err := landmark.Unmarshal(file, time.Now())
		if err != nil {
			t.Fatalf("parsing the landmarks file at %s: %s", landmarksURL, err)
		}
		latest = landmarks.Latest()
		if latest.TreeSize > entryIndex {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("latest landmark at %s has tree size %d, want more than the certificate's entry index %d", landmarksURL, latest.TreeSize, entryIndex)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if latest.Expiry.Before(ir.certs[0].NotAfter) {
		t.Errorf("landmark %d expires at %s, before the certificate's notAfter of %s", latest.Number, latest.Expiry.UTC(), ir.certs[0].NotAfter)
	}

	// A landmark is only usable once a checkpoint of at least its tree size is
	// served.
	servedURL := "http://boulder-seaweedfs:8333/btiles1/" + logID.CheckpointPath()
	noteText, _, found := strings.Cut(string(fetchCheckpoint(t, servedURL)), "\n\n")
	if !found {
		t.Fatalf("served checkpoint at %s has no signature lines", servedURL)
	}
	served, err := checkpoint.Unmarshal([]byte(noteText + "\n"))
	if err != nil {
		t.Fatalf("parsing the served checkpoint at %s: %s", servedURL, err)
	}
	if served.Tree.N < latest.TreeSize {
		t.Errorf("landmark %d has tree size %d, but the served checkpoint at %s has tree size %d", latest.Number, latest.TreeSize, servedURL, served.Tree.N)
	}
}

// fetchCheckpoint fetches the checkpoint at url, a signed note. It returns nil
// while the checkpoint does not exist yet.
func fetchCheckpoint(t *testing.T, url string) []byte {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("fetching %s: %s", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading %s: %s", url, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetching %s: status %d", url, resp.StatusCode)
	}
	return body
}

// TestIPShortLived verifies that we will allow IP address identifiers only in
// orders that use the shortlived profile.
func TestIPShortLived(t *testing.T) {
	t.Parallel()

	// Create an account.
	client, err := makeClient("mailto:example@letsencrypt.org")
	if err != nil {
		t.Fatalf("creating acme client: %s", err)
	}

	// Create a private key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("creating random cert key: %s", err)
	}

	// Create an IP address identifier to request.
	ip := "64.112.117.122"
	idents := []acme.Identifier{
		{Type: "ip", Value: ip},
	}

	// Ensure we fail under each other profile that we know the test server advertises.
	_, err = authAndIssue(client, key, idents, false, "legacy")
	if err == nil {
		t.Error("issued for IP address identifier under legacy profile")
	}
	if !strings.Contains(err.Error(), "Profile \"legacy\" does not permit IP address identifiers") {
		t.Fatalf("issuing under legacy profile failed for the wrong reason: %s", err)
	}

	_, err = authAndIssue(client, key, idents, false, "modern")
	if err == nil {
		t.Error("issued for IP address identifier under modern profile")
	}
	if !strings.Contains(err.Error(), "Profile \"modern\" does not permit IP address identifiers") {
		t.Fatalf("issuing under legacy profile failed for the wrong reason: %s", err)
	}

	// Get one cert for the shortlived profile.
	res, err := authAndIssue(client, key, idents, false, "shortlived")
	if err != nil {
		t.Errorf("issuing under shortlived profile: %s", err)
	}
	if res.Order.Profile != "shortlived" {
		t.Errorf("got '%s' profile, wanted 'shortlived'", res.Order.Profile)
	}
	cert := res.certs[0]

	// Check that the shortlived profile worked as expected.
	if cert.IPAddresses[0].String() != ip {
		t.Errorf("got cert with first IP SAN '%s', wanted '%s'", cert.IPAddresses[0], ip)
	}
}

// TestIPCNRejected verifies that we will reject IP address identifiers when
// they occur in the Subject CommonName.
func TestIPCNRejected(t *testing.T) {
	t.Parallel()

	// Create an account.
	client, err := makeClient("mailto:example@letsencrypt.org")
	if err != nil {
		t.Fatalf("creating acme client: %s", err)
	}

	// Create an IP address identifier to request.
	ip := "64.112.117.122"
	ipParsed := net.ParseIP(ip)
	idents := []acme.Identifier{
		{Type: "ip", Value: ip},
	}

	order, err := client.Client.NewOrderExtension(client.Account, idents, acme.OrderExtension{Profile: "shortlived"})
	if err != nil {
		t.Fatalf("creating order: %s", err)
	}

	if len(order.Authorizations) != 1 {
		t.Fatalf("Got %d authorizations, expected 1", len(order.Authorizations))
	}
	auth, err := client.Client.FetchAuthorization(client.Account, order.Authorizations[0])
	chal, ok := auth.ChallengeMap[acme.ChallengeTypeHTTP01]
	if !ok {
		t.Fatalf("no HTTP challenge at %s", order.Authorizations[0])
	}

	_, err = testSrvClient.AddHTTP01Response(chal.Token, chal.KeyAuthorization)
	if err != nil {
		t.Fatalf("adding HTTP challenge response: %s", err)
	}
	defer testSrvClient.RemoveHTTP01Response(chal.Token)

	chal, err = client.Client.UpdateChallenge(client.Account, chal)
	if err != nil {
		t.Fatalf("updating challenge: %s", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("creating random cert key: %s", err)
	}
	csrTemplate := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: ip},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		PublicKeyAlgorithm: x509.ECDSA,
		PublicKey:          key.Public(),
		IPAddresses:        []net.IP{ipParsed},
	}
	csrDer, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, key)
	if err != nil {
		t.Fatalf("making csr: %s", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDer)
	if err != nil {
		t.Fatalf("parsing csr: %s", err)
	}

	_, err = client.Client.FinalizeOrder(client.Account, order, csr)
	if err == nil {
		t.Errorf("Finalizing order with IP in CN: got nil error, want badCSR error")
	}
	if !strings.Contains(err.Error(), "CSR contains IP address in Common Name") {
		t.Errorf("issuing with IP in CN failed for the wrong reason: %s", err)
	}

}
