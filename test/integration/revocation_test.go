//go:build integration

package integration

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eggsampler/acme/v3"

	"github.com/letsencrypt/boulder/core"
	"github.com/letsencrypt/boulder/crl/idp"
	"github.com/letsencrypt/boulder/revocation"
	"github.com/letsencrypt/boulder/test"
)

// isPrecert returns true if the provided cert has an extension with the OID
// equal to OIDExtensionCTPoison.
func isPrecert(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(OIDExtensionCTPoison) {
			return true
		}
	}
	return false
}

// getALLCRLs fetches and parses each certificate for each configured CA.
// Returns a map from issuer SKID (hex) to a list of that issuer's CRLs.
func getAllCRLs(t *testing.T) map[string][]*x509.RevocationList {
	t.Helper()
	ret := make(map[string][]*x509.RevocationList)

	issuerTypes := []string{"ca"}
	// TODO(#9200): add "mtca" to issuerTypes
	for _, issuerType := range issuerTypes {
		b, err := os.ReadFile(path.Join(os.Getenv("BOULDER_CONFIG_DIR"), issuerType+".json"))
		if err != nil {
			t.Fatalf("reading CA config: %s", err)
		}

		var conf struct {
			CA struct {
				Issuance struct {
					Issuers []struct {
						CRLURLBase string
						Location   struct {
							CertFile string
						}
					}
				}
			}
			MTCA struct {
				Issuance struct {
					Issuers []struct {
						CRLURLBase string
						Location   struct {
							CertFile string
						}
					}
				}
			}
		}

		err = json.Unmarshal(b, &conf)
		if err != nil {
			t.Fatalf("unmarshaling CA config: %s", err)
		}

		for _, issuer := range slices.Concat(conf.CA.Issuance.Issuers, conf.MTCA.Issuance.Issuers) {
			issuerPEMBytes, err := os.ReadFile(issuer.Location.CertFile)
			if err != nil {
				t.Fatalf("reading CRL issuer: %s", err)
			}

			block, _ := pem.Decode(issuerPEMBytes)
			issuerCert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatalf("parsing CRL issuer: %s", err)
			}

			issuerSKID := hex.EncodeToString(issuerCert.SubjectKeyId)

			// 2 is the number of shards configured in test/config*/crl-updater.json
			for i := range 2 {
				crlURL := fmt.Sprintf("%s%d.crl", issuer.CRLURLBase, i+1)
				list := getCRL(t, crlURL, issuerCert)

				ret[issuerSKID] = append(ret[issuerSKID], list)
			}
		}
	}
	return ret
}

// getCRL fetches a CRL, parses it, verifies that it has the correct IDP,
// and checks the signature (if an issuer was provided).
func getCRL(t *testing.T, crlURL string, issuerCert *x509.Certificate) *x509.RevocationList {
	t.Helper()
	resp, err := http.Get(crlURL)
	if err != nil {
		t.Fatalf("getting CRL from %s: %s", crlURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetching %s: status code %d", crlURL, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading CRL from %s: %s", crlURL, err)
	}

	list, err := x509.ParseRevocationList(body)
	if err != nil {
		t.Fatalf("parsing CRL from %s: %s (bytes: %x)", crlURL, err, body)
	}

	if issuerCert != nil {
		err = list.CheckSignatureFrom(issuerCert)
		if err != nil {
			t.Errorf("checking CRL signature on %s from %s: %s",
				crlURL, issuerCert.Subject, err)
		}
	}

	idpURIs, err := idp.GetIDPURIs(list.Extensions)
	if err != nil {
		t.Fatalf("getting IDP URIs: %s", err)
	}
	if len(idpURIs) != 1 {
		t.Errorf("CRL at %s: expected 1 IDP URI, got %s", crlURL, idpURIs)
	}
	if idpURIs[0] != crlURL {
		t.Errorf("fetched CRL from %s, got IDP of %s (should be same)", crlURL, idpURIs[0])
	}
	return list
}

// waitAndCheckRevoked ensures that the given certificate appears on the correct
// CRL with the desired reason. It is willing to repeatedly regenerate CRLs up
// to four times, and wait up to 5 seconds, before reporting failure.
//
// The issuer argument is optional: it is used to verify the signature on the
// fetched CRL, but is not always available in our tests (e.g. if the finalize
// call purposefully failed so no chain file was provided).
func waitAndCheckRevoked(t *testing.T, cert *x509.Certificate, issuer *x509.Certificate, wantReason revocation.Reason) {
	t.Helper()

	if len(cert.CRLDistributionPoints) != 1 {
		t.Errorf("expected certificate to have one CRLDistributionPoints field")
	}
	crlURL := cert.CRLDistributionPoints[0]

	for try := range 4 {
		time.Sleep(core.RetryBackoff(try, time.Second, 2*time.Second, 1.5))

		// These steps can terminate the loop early, but that's okay, because
		// failing to generate or fetch CRLs is a more fundamental error than
		// whatever behavior the test is actually looking for.
		runUpdater(t, path.Join(os.Getenv("BOULDER_CONFIG_DIR"), "crl-updater.json"))

		list := getCRL(t, crlURL, issuer)
		var reasons []revocation.Reason
		for _, entry := range list.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				reasons = append(reasons, revocation.Reason(entry.ReasonCode))
			}
		}

		if len(reasons) == 1 && reasons[0] == wantReason {
			// Success, the cert was revoked for the correct reason.
			return
		} else if len(reasons) == 1 && reasons[0] != wantReason {
			// We're okay terminating the loop early because an incorrect revocation
			// reason should never happen.
			t.Fatalf("found %x revoked with reason %d, but want reason %d", cert.SerialNumber, reasons[0], wantReason)
		} else if len(reasons) > 1 {
			// We're okay terminating the loop early because multiple entries for the
			// same cert should never happen.
			t.Fatalf("found multiple CRL entries for %x", cert.SerialNumber)
		}
	}

	t.Fatalf("no CRL entry found for %x", cert.SerialNumber)
}

func checkUnrevoked(t *testing.T, revocations map[string][]*x509.RevocationList, cert *x509.Certificate) {
	t.Helper()
	for _, singleIssuerCRLs := range revocations {
		for _, crl := range singleIssuerCRLs {
			for _, entry := range crl.RevokedCertificateEntries {
				if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
					t.Errorf("expected %x to be unrevoked, but found it on a CRL", cert.SerialNumber)
				}
			}
		}
	}
}

func checkRevoked(t *testing.T, revocations map[string][]*x509.RevocationList, cert *x509.Certificate, expectedReason revocation.Reason, caseName string) {
	t.Helper()
	akid := hex.EncodeToString(cert.AuthorityKeyId)
	if len(revocations[akid]) == 0 {
		t.Errorf("no CRLs found for authorityKeyID %s", akid)
	}
	var matchingCRLs []string
	var count int
	for _, list := range revocations[akid] {
		for _, entry := range list.RevokedCertificateEntries {
			count++
			if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				idpURIs, err := idp.GetIDPURIs(list.Extensions)
				if err != nil {
					t.Errorf("getting IDP URIs: %s", err)
				}
				idpURI := idpURIs[0]
				if revocation.Reason(entry.ReasonCode) != expectedReason {
					t.Errorf("%s: revoked certificate %x in CRL %s: revocation reason %d, want %d", caseName, cert.SerialNumber, idpURI, entry.ReasonCode, expectedReason)
				}
				matchingCRLs = append(matchingCRLs, idpURI)
			}
		}
	}
	if len(matchingCRLs) == 0 {
		t.Errorf("%s: searching for %x in CRLs: no entry on combined CRLs of length %d", caseName, cert.SerialNumber, count)
	}

	// If the cert has a CRLDP, it must be listed on the CRL served at that URL.
	if len(cert.CRLDistributionPoints) > 0 {
		expectedCRLDP := cert.CRLDistributionPoints[0]
		found := false
		for _, crl := range matchingCRLs {
			if crl == expectedCRLDP {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: revoked certificate %x: seen on CRLs %s, want to see on CRL %s", caseName, cert.SerialNumber, matchingCRLs, expectedCRLDP)
		}
	}
}

// TestRevocation tests that a certificate can be revoked using all of the
// RFC 8555 revocation authentication mechanisms. It does so for both certs and
// precerts (with no corresponding final cert), and for both the Unspecified and
// keyCompromise revocation reasons.
func TestRevocation(t *testing.T) {
	type authMethod string
	var (
		byAccount authMethod = "byAccount"
		byAuth    authMethod = "byAuth"
		byKey     authMethod = "byKey"
		byAdmin   authMethod = "byAdmin"
	)

	type certKind string
	var (
		mtc       certKind = "mtc"
		finalcert certKind = "cert"
		precert   certKind = "precert"
	)

	type testCase struct {
		method authMethod
		reason revocation.Reason
		kind   certKind
	}

	issueAndRevoke := func(tc testCase) (*x509.Certificate, error) {
		issueClient, err := makeClient()
		test.AssertNotError(t, err, "creating acme client")

		domain := random_domain()

		var certKey crypto.Signer

		// Try to issue a certificate for the name.
		var cert *x509.Certificate
		switch tc.kind {
		case mtc:
			certKey, err = mldsa.GenerateKey(mldsa.MLDSA44())
			if err != nil {
				return nil, err
			}

			res, err := authAndIssue(issueClient, certKey, []acme.Identifier{{Type: "dns", Value: domain}}, true, "mtcshortlived")
			if err != nil {
				return nil, fmt.Errorf("authAndIssue mtc: %s", err)
			}
			cert = res.certs[0]

		case finalcert:
			certKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}

			res, err := authAndIssue(issueClient, certKey, []acme.Identifier{{Type: "dns", Value: domain}}, true, "")
			if err != nil {
				return nil, fmt.Errorf("authAndIssue finalcert: %s", err)
			}
			cert = res.certs[0]

		case precert:
			certKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}

			// Make sure the ct-test-srv will reject generating SCTs for the domain,
			// so we only get a precert and no final cert.
			err = ctAddRejectHost(domain)
			if err != nil {
				return nil, fmt.Errorf("adding ct-test-srv reject host: %s", err)
			}

			_, err = authAndIssue(issueClient, certKey, []acme.Identifier{{Type: "dns", Value: domain}}, true, "")
			if err == nil {
				return nil, fmt.Errorf("expected error from authAndIssue, got nil error")
			}
			if !strings.Contains(err.Error(), "urn:ietf:params:acme:error:serverInternal") ||
				!strings.Contains(err.Error(), "SCT embedding") {
				return nil, fmt.Errorf("authAndIssue for precert with failed SCTs: got %#v, want serverInternal or SCT embedding error", err)
			}

			// Instead recover the precertificate from CT.
			cert, err = ctFindRejection([]string{domain})
			if err != nil || cert == nil {
				return nil, fmt.Errorf("couldn't find rejected precert for %q", domain)
			}
			// And make sure the cert we found is in fact a precert.
			if !isPrecert(cert) {
				return nil, fmt.Errorf("precert was missing poison extension")
			}

		default:
			t.Fatalf("unrecognized cert kind %q", tc.kind)
		}

		// Set up the account and key that we'll use to revoke the cert.
		switch tc.method {
		case byAccount:
			// When revoking by account, use the same client and key as were used
			// for the original issuance.
			err = issueClient.RevokeCertificate(
				issueClient.Account,
				cert,
				issueClient.PrivateKey,
				int(tc.reason),
			)
			if err != nil {
				return nil, fmt.Errorf("revoking: %s", err)
			}

		case byAuth:
			// When revoking by auth, create a brand new client, authorize it for
			// the same domain, and use that account and key for revocation. Ignore
			// errors from authAndIssue because all we need is the auth, not the
			// issuance.
			newClient, err := makeClient()
			if err != nil {
				return nil, err
			}

			// This authAndIssue is just to get authorizations for the domain,
			// so we don't care about the CSR key. Leave it nil to be generated
			// automatically in makeCSR.
			_, err = authAndIssue(newClient, nil, []acme.Identifier{{Type: "dns", Value: domain}}, true, "")
			if tc.kind != precert && err != nil {
				return nil, fmt.Errorf("authAndIssue to prove auth: %s", err)
			}

			err = newClient.RevokeCertificate(
				newClient.Account,
				cert,
				newClient.PrivateKey,
				int(tc.reason),
			)
			if err != nil {
				return nil, fmt.Errorf("revoking: %s", err)
			}

		case byKey:
			// When revoking by key, create a brand new client and use it with
			// the cert's key for revocation.
			newClient, err := makeClient()
			if err != nil {
				return nil, err
			}
			err = newClient.RevokeCertificate(
				newClient.Account,
				cert,
				certKey,
				int(tc.reason),
			)
			if err != nil {
				return nil, fmt.Errorf("revoking: %s", err)
			}

		case byAdmin:
			// Invoke the admin tool to perform the revocation via gRPC, rather than
			// using the external-facing ACME API.
			config := fmt.Sprintf("%s/%s", os.Getenv("BOULDER_CONFIG_DIR"), "admin.json")
			cmd := exec.Command(
				"./bin/admin",
				"-config", config,
				"-dry-run=false",
				"revoke-cert",
				"-serial", core.SerialToString(cert.SerialNumber),
				"-reason", tc.reason.String())
			output, err := cmd.CombinedOutput()
			if err != nil {
				return nil, fmt.Errorf("admin revoke-cert failed (%s) with output: %s\n",
					err, string(output))

			}

		default:
			return nil, fmt.Errorf("unrecognized revocation method %q", tc.method)
		}

		return cert, nil
	}

	// revocationCheck represents a deferred that a specific certificate is revoked.
	//
	// We defer these checks for performance reasons: we want to run crl-updater once,
	// after all certificates have been revoked.
	type revocationCheck func(t *testing.T, allCRLs map[string][]*x509.RevocationList)
	var revocationChecks []revocationCheck
	var rcMu sync.Mutex

	kinds := []certKind{finalcert, precert}
	// TODO(#9200): Add certKind mtc.

	for _, kind := range kinds {
		for _, reason := range []revocation.Reason{revocation.Unspecified, revocation.KeyCompromise, revocation.Superseded} {
			// We only schedule four work items at a time because vttestserver only supports 4 concurrent transactions.
			// If there are more than that, they will hang, timeout, and error.
			// Specifically, vttestserver runs vtcomboserver with --queryserver-config-transaction-cap 4 and has no
			// way (as of v23.0) to override it.
			var wg sync.WaitGroup
			for _, method := range []authMethod{byAccount, byAuth, byKey, byAdmin} {
				wg.Go(func() {
					caseName := fmt.Sprintf("%s/%s/%s", method, reason, kind)
					t.Run(caseName, func(t *testing.T) {
						if method == byAdmin && kind == mtc {
							t.Skip("admin revocation of MTCs not yet supported #9206")
						}
						cert, err := issueAndRevoke(testCase{
							method: method,
							reason: reason,
							kind:   kind,
							// We do not expect any of these revocation requests to error.
							// The ones done byAccount will succeed as requested, but will not
							// result in the key being blocked for future issuance.
							// The ones done byAuth will succeed, but will be overwritten to have
							// reason code 5 (cessationOfOperation).
							// The ones done byKey will succeed, but will be overwritten to have
							// reason code 1 (keyCompromise), and will block the key.
						})
						if err != nil {
							// Error, not Fatal, because we are in a goroutine.
							t.Error(err)
							return
						}

						// If the request was made by demonstrating control over the
						// names, the reason should be overwritten to CessationOfOperation (5),
						// and if the request was made by key, then the reason should be set to
						// KeyCompromise (1).
						expectedReason := reason
						switch method {
						case byAuth:
							expectedReason = revocation.CessationOfOperation
						case byKey:
							expectedReason = revocation.KeyCompromise
						default:
						}

						check := func(t *testing.T, allCRLs map[string][]*x509.RevocationList) {
							checkRevoked(t, allCRLs, cert, expectedReason, caseName)
						}

						rcMu.Lock()
						revocationChecks = append(revocationChecks, check)
						rcMu.Unlock()
					})
				})
			}
			wg.Wait()
		}
	}

	runUpdater(t, path.Join(os.Getenv("BOULDER_CONFIG_DIR"), "crl-updater.json"))
	allCRLs := getAllCRLs(t)

	for _, check := range revocationChecks {
		check(t, allCRLs)
	}
}

// TestReRevocation verifies that a certificate can have its revocation
// information updated only when both of the following are true:
// a) The certificate was not initially revoked for reason keyCompromise; and
// b) The second request is authenticated using the cert's keypair.
// In which case the revocation reason (but not revocation date) will be
// updated to be keyCompromise.
func TestReRevocation(t *testing.T) {
	type authMethod string
	var (
		byAccount authMethod = "byAccount"
		byKey     authMethod = "byKey"
	)

	type testCase struct {
		method1     authMethod
		reason1     revocation.Reason
		method2     authMethod
		reason2     revocation.Reason
		expectError bool
	}

	testCases := []testCase{
		{method1: byAccount, reason1: revocation.Unspecified, method2: byAccount, reason2: revocation.Unspecified, expectError: true},
		{method1: byAccount, reason1: revocation.KeyCompromise, method2: byAccount, reason2: revocation.KeyCompromise, expectError: true},
		{method1: byAccount, reason1: revocation.Unspecified, method2: byKey, reason2: revocation.KeyCompromise, expectError: false},
		{method1: byAccount, reason1: revocation.KeyCompromise, method2: byKey, reason2: revocation.KeyCompromise, expectError: true},
		{method1: byKey, reason1: revocation.KeyCompromise, method2: byKey, reason2: revocation.KeyCompromise, expectError: true},
	}

	for _, tc := range testCases {
		t.Run(fmt.Sprintf("%s/%d/%s/%d", tc.method1, tc.reason1, tc.method2, tc.reason2), func(t *testing.T) {
			issueClient, err := makeClient()
			test.AssertNotError(t, err, "creating acme client")

			certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			test.AssertNotError(t, err, "creating random cert key")

			// Try to issue a certificate for the name.
			res, err := authAndIssue(issueClient, certKey, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "")
			test.AssertNotError(t, err, "authAndIssue failed")
			cert := res.certs[0]
			issuer := res.certs[1]

			// Set up the account and key that we'll use to revoke the cert.
			var revokeClient *client
			var revokeKey crypto.Signer
			switch tc.method1 {
			case byAccount:
				// When revoking by account, use the same client and key as were used
				// for the original issuance.
				revokeClient = issueClient
				revokeKey = revokeClient.PrivateKey

			case byKey:
				// When revoking by key, create a brand new client and use it with
				// the cert's key for revocation.
				revokeClient, err = makeClient()
				test.AssertNotError(t, err, "creating second acme client")
				revokeKey = certKey

			default:
				t.Fatalf("unrecognized revocation method %q", tc.method1)
			}

			// Revoke the cert using the specified key and client.
			err = revokeClient.RevokeCertificate(
				revokeClient.Account,
				cert,
				revokeKey,
				int(tc.reason1),
			)
			test.AssertNotError(t, err, "initial revocation should have succeeded")

			// Check the CRL for the certificate again. It should now be
			// revoked.
			waitAndCheckRevoked(t, cert, issuer, tc.reason1)

			// Set up the account and key that we'll use to *re*-revoke the cert.
			switch tc.method2 {
			case byAccount:
				// When revoking by account, use the same client and key as were used
				// for the original issuance.
				revokeClient = issueClient
				revokeKey = revokeClient.PrivateKey

			case byKey:
				// When revoking by key, create a brand new client and use it with
				// the cert's key for revocation.
				revokeClient, err = makeClient()
				test.AssertNotError(t, err, "creating second acme client")
				revokeKey = certKey

			default:
				t.Fatalf("unrecognized revocation method %q", tc.method2)
			}

			// Re-revoke the cert using the specified key and client.
			err = revokeClient.RevokeCertificate(
				revokeClient.Account,
				cert,
				revokeKey,
				int(tc.reason2),
			)

			switch tc.expectError {
			case true:
				test.AssertError(t, err, "second revocation should have failed")

				// Check the CRL for the certificate again. It should still be
				// revoked, with the same reason.
				waitAndCheckRevoked(t, cert, issuer, tc.reason1)

			case false:
				test.AssertNotError(t, err, "second revocation should have succeeded")

				// Check the CRL for the certificate again. It should now be
				// revoked with reason keyCompromise.
				waitAndCheckRevoked(t, cert, issuer, tc.reason2)
			}
		})
	}
}

func TestRevokeWithKeyCompromiseBlocksKey(t *testing.T) {
	type authMethod string
	var (
		byAccount authMethod = "byAccount"
		byKey     authMethod = "byKey"
	)

	// Test keyCompromise revocation both when revoking by certificate key and
	// revoking by subscriber key. Both should work, although with slightly
	// different behavior.
	for _, method := range []authMethod{byKey, byAccount} {
		c, err := makeClient("mailto:example@letsencrypt.org")
		test.AssertNotError(t, err, "creating acme client")

		certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		test.AssertNotError(t, err, "failed to generate cert key")

		res, err := authAndIssue(c, certKey, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "")
		test.AssertNotError(t, err, "authAndIssue failed")
		cert := res.certs[0]
		issuer := res.certs[1]

		// Revoke the cert with reason keyCompromise, either authenticated via the
		// issuing account, or via the certificate key itself.
		switch method {
		case byAccount:
			err = c.RevokeCertificate(c.Account, cert, c.PrivateKey, int(revocation.KeyCompromise))
		case byKey:
			err = c.RevokeCertificate(acme.Account{}, cert, certKey, int(revocation.KeyCompromise))
		}
		test.AssertNotError(t, err, "failed to revoke certificate")

		// Check the CRL. It should be revoked with reason = 1 (keyCompromise).
		waitAndCheckRevoked(t, cert, issuer, revocation.KeyCompromise)

		// Attempt to create a new account using the compromised key. This should
		// work when the key was just *reported* as compromised, but fail when
		// the compromise was demonstrated/proven.
		_, err = c.NewAccount(certKey, false, true)
		switch method {
		case byAccount:
			test.AssertNotError(t, err, "NewAccount failed with a non-blocklisted key")
		case byKey:
			test.AssertError(t, err, "NewAccount didn't fail with a blocklisted key")
			test.AssertEquals(t, err.Error(), `acme: error code 400 "urn:ietf:params:acme:error:badPublicKey": Error creating new account :: invalid account key: public key is forbidden`)
		}
	}
}

func TestBadKeyRevoker(t *testing.T) {
	revokerClient, err := makeClient()
	test.AssertNotError(t, err, "creating acme client")
	revokeeClient, err := makeClient()
	test.AssertNotError(t, err, "creating acme client")
	neutralClient, err := makeClient()
	test.AssertNotError(t, err, "creating acme client")

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "failed to generate cert key")

	// Issue a cert from the revokee client, which we'll revoke soon
	toBeRevoked, err := authAndIssue(revokeeClient, certKey, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "")
	test.AssertNotError(t, err, "authAndIssue failed")
	t.Logf("Generated to-be-revoked cert with serial %x", toBeRevoked.certs[0].SerialNumber)

	// Issue two more certs from two more accounts, one of which we'll use to
	// revoke the original cert.
	bundles := []*issuanceResult{}
	for _, c := range []*client{revokerClient, neutralClient} {
		bundle, err := authAndIssue(c, certKey, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "")
		test.AssertNotError(t, err, "authAndIssue failed")
		t.Logf("TestBadKeyRevoker: Issued cert with serial %x", bundle.certs[0].SerialNumber)
		bundles = append(bundles, bundle)
	}

	// Sign the revocation request using the certificate key, so we treat it as
	// a demonstration of compromise and cascade the revocation.
	err = revokerClient.RevokeCertificate(
		acme.Account{},
		toBeRevoked.certs[0],
		certKey,
		int(revocation.KeyCompromise),
	)
	test.AssertNotError(t, err, "failed to revoke certificate")

	waitAndCheckRevoked(t, toBeRevoked.certs[0], toBeRevoked.certs[1], revocation.KeyCompromise)

	for _, bundle := range bundles {
		waitAndCheckRevoked(t, bundle.certs[0], bundle.certs[1], revocation.KeyCompromise)
	}
}

func TestBadKeyRevokerByAccount(t *testing.T) {
	revokeClient, err := makeClient()
	test.AssertNotError(t, err, "creating acme client")
	neutralClient, err := makeClient()
	test.AssertNotError(t, err, "creating acme client")

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "failed to generate cert key")

	// Issue a cert from the revoke client, which we'll revoke soon
	toBeRevoked, err := authAndIssue(revokeClient, certKey, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "")
	test.AssertNotError(t, err, "authAndIssue failed")
	t.Logf("Generated to-be-revoked cert with serial %x", toBeRevoked.certs[0].SerialNumber)

	// Issue two more certs, one from the original account and one from an
	// unrelated account. We don't use separate revoker/revokee accounts here
	// because you can only revoke *your own* certs when signing the request with
	// your account key.
	bundles := []*issuanceResult{}
	for _, c := range []*client{revokeClient, neutralClient} {
		bundle, err := authAndIssue(c, certKey, []acme.Identifier{{Type: "dns", Value: random_domain()}}, true, "")
		test.AssertNotError(t, err, "authAndIssue failed")
		t.Logf("TestBadKeyRevokerByAccount: Issued cert with serial %x", bundle.certs[0].SerialNumber)
		bundles = append(bundles, bundle)
	}

	// Sign the revocation request using the revokeClient's account key, so we
	// don't treat it as a demonstration of compromise and don't cascade it.
	err = revokeClient.RevokeCertificate(
		revokeClient.Account,
		toBeRevoked.certs[0],
		revokeClient.PrivateKey,
		int(revocation.KeyCompromise),
	)
	test.AssertNotError(t, err, "failed to revoke certificate")

	waitAndCheckRevoked(t, toBeRevoked.certs[0], toBeRevoked.certs[1], revocation.KeyCompromise)

	allCRLs := getAllCRLs(t)
	for _, bundle := range bundles {
		checkUnrevoked(t, allCRLs, bundle.certs[0])
	}
}

// waitForAuthzStatusChange uses an acme client to poll some (a slice of)
// authorizations watching for them to change to a desired status. It is willing
// to repeatedly fetch the authorizations up to five times, accumulating ~3.5
// seconds total wait time with backoff+jitter, before reporting failure.
// Observed status change of ALL authorizations is success, ending the loop.
func waitForAuthzStatusChange(t *testing.T, aClient *client, authzs []string, wantStatus core.AcmeStatus) {
	t.Helper()

	for try := range 5 {
		time.Sleep(core.RetryBackoff(try, 100*time.Millisecond, 2*time.Second, 2.5))

		var allStatus []string

		for authz := range authzs {
			respAuth, err := aClient.FetchAuthorization(aClient.Account, authzs[authz])
			t.Logf("Authorization fetched: %v", respAuth)
			test.AssertNotError(t, err, "FetchAuthorization Failed")

			allStatus = append(allStatus, respAuth.Status)
		}

		slices.Sort(allStatus)
		uniqStatus := slices.Compact(allStatus)

		if len(uniqStatus) == 1 && uniqStatus[0] == string(wantStatus) {
			// Success, all authorizations match our desired result
			return
		}
	}

	t.Fatalf("exhausted authz polling attempts, status values still not as desired")
}

func TestRevokeAuthzUponRevokeCert(t *testing.T) {
	t.Parallel()

	if !strings.Contains(os.Getenv("BOULDER_CONFIG_DIR"), "test/config-next") {
		t.Skip("RevokeAuthzUponRevokeCert is only configured in config-next")
	}

	// Two acme clients, both alike in dignity
	clientRed, err := makeClient("mailto:example@letsencrypt.org")
	test.AssertNotError(t, err, "creating acme client")
	clientBlue, err := makeClient("mailto:example@letsencrypt.org")
	test.AssertNotError(t, err, "creating acme client")

	// With different keys
	certKeyRed, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "failed to generate cert key")
	certKeyBlue, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	test.AssertNotError(t, err, "failed to generate cert key")

	// Share one set of domains for BOTH client certs
	redVsBlueIdents := []acme.Identifier{
		{Type: "dns", Value: random_domain()},
		{Type: "dns", Value: random_domain()},
		{Type: "dns", Value: random_domain()},
	}

	// Both clients issue certs for the shared-control set of domains
	res, err := authAndIssue(clientRed, certKeyRed, redVsBlueIdents, true, "")
	test.AssertNotError(t, err, "authAndIssue failed")

	res, err = authAndIssue(clientBlue, certKeyBlue, redVsBlueIdents, true, "")
	test.AssertNotError(t, err, "authAndIssue failed")
	certBlue := res.certs[0]
	authzBlue := res.Order.Authorizations

	// Red client revokes the Blue client cert with reason "Unspecified"
	err = clientRed.RevokeCertificate(clientRed.Account, certBlue, clientRed.PrivateKey, int(revocation.Unspecified))
	test.AssertNotError(t, err, "failed to revoke certificate")

	// Authorizations for shared-control domains held by Blue client should be revoked
	t.Logf("Blue cert revoked by Red client, poll authz for Idents: %v", redVsBlueIdents)
	waitForAuthzStatusChange(t, clientBlue, authzBlue, core.StatusRevoked)
}
