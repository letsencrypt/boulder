package acme

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// EncodeDNS01KeyAuthorization encodes a key authorization and provides a value to be put in the TXT record for the _acme-challenge DNS entry.
func EncodeDNS01KeyAuthorization(keyAuth string) string {
	h := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// EncodeDNSPersist01AccountDigest encodes a dns-persist-01 TXT record value for the given issuer domain, account and domain.
// An empty domain opts out of the domain correlation mitigation, so the record can be reused across domains.
// this does not encode persistuntil by itself, but you can use it by appending "; persistuntil=int(timestamp)"
func EncodeDNSPersist01AccountDigest(issuerdomain string, account Account, domain string, iswild bool) string {
	if domain == "" {
		domain = "*"
	}
	// the domain length must be a single octet, which %c does not give for lengths of 128 and above
	prehash := make([]byte, 0, 1+len(domain)+len(account.Thumbprint)+len(account.URL))
	prehash = append(prehash, byte(len(domain)))
	prehash = append(prehash, domain...)
	prehash = append(prehash, account.Thumbprint...)
	prehash = append(prehash, account.URL...)
	h := sha256.Sum256(prehash)
	digest := "sha-256/" + base64.RawURLEncoding.EncodeToString(h[:])
	if iswild {
		return fmt.Sprintf("%s; accountdigest=%s; policy=wildcard", issuerdomain, digest)
	}
	return fmt.Sprintf("%s; accountdigest=%s", issuerdomain, digest)
}

// CraftDNSPersistTXTRecord is a helper function that crafts a dns-persist-01 TXT record value valid for the authorization's domain.
// It uses the first issuer domain name from the authorization's challenge, or from the directory if the authorization has none.
func (c Client) CraftDNSPersistTXTRecord(account Account, auth Authorization) (string, error) {
	var issuerDomains []string
	for _, chal := range auth.Challenges {
		if chal.Type == ChallengeTypeDNSPersist01 && len(chal.IssuerDomainNames) > 0 {
			issuerDomains = chal.IssuerDomainNames
			break
		}
	}
	if len(issuerDomains) == 0 {
		issuerDomains = c.dir.Meta.IssuerDomainNames
	}
	if len(issuerDomains) == 0 {
		return "", errors.New("acme: no issuer domain names in the dns-persist-01 challenge or the directory")
	}
	return EncodeDNSPersist01AccountDigest(issuerDomains[0], account, auth.Identifier.Value, auth.Wildcard), nil
}

// Helper function to determine whether a challenge is "finished" by its status.
func checkUpdatedChallengeStatus(challenge Challenge) (bool, error) {
	switch challenge.Status {
	case "pending":
		// Challenge objects are created in the "pending" state.
		// TODO: https://github.com/letsencrypt/boulder/issues/3346
		// return true, errors.New("acme: unexpected 'pending' challenge state")
		return false, nil

	case "processing":
		// They transition to the "processing" state when the client responds to the
		//   challenge and the server begins attempting to validate that the client has completed the challenge.
		return false, nil

	case "valid":
		// If validation is successful, the challenge moves to the "valid" state
		return true, nil

	case "invalid":
		// if there is an error, the challenge moves to the "invalid" state.
		if challenge.Error.Type != "" {
			return true, challenge.Error
		}
		return true, errors.New("acme: challenge is invalid, no error provided")

	default:
		return true, fmt.Errorf("acme: unknown challenge status: %s", challenge.Status)
	}
}

// ChallengePayload represents optional fields that an ACME server may expect when responding to a challenge.
type ChallengePayload struct {
	// AncestorDomain requests ACME server to use persist record at ancestor domain to validate subdomain in ident.
	AncestorDomain string `json:"ancestorDomain,omitempty"`
}

// UpdateChallengeWithPayload notifies the server that a challenge is ready for
// validation, including custom parameters in the JWS request payload.
func (c Client) UpdateChallengeWithPayload(account Account, challenge Challenge, payload interface{}) (Challenge, error) {
	resp, err := c.post(challenge.URL, account.URL, account.PrivateKey, payload, &challenge, http.StatusOK)
	if err != nil {
		return challenge, err
	}

	if loc := resp.Header.Get("Location"); loc != "" {
		challenge.URL = loc
	}
	challenge.AuthorizationURL = fetchLink(resp, "up")

	if finished, err := checkUpdatedChallengeStatus(challenge); finished {
		return challenge, err
	}

	pollInterval, pollTimeout := c.getPollingDurations()
	end := time.Now().Add(pollTimeout)
	for {
		if time.Now().After(end) {
			return challenge, errors.New("acme: challenge update timeout")
		}
		time.Sleep(pollInterval)

		resp, err := c.post(challenge.URL, account.URL, account.PrivateKey, "", &challenge, http.StatusOK)
		if err != nil {
			// i don't think it's worth exiting the loop on this error
			// it could just be connectivity issue that's resolved before the timeout duration
			continue
		}

		if loc := resp.Header.Get("Location"); loc != "" {
			challenge.URL = loc
		}
		challenge.AuthorizationURL = fetchLink(resp, "up")

		if finished, err := checkUpdatedChallengeStatus(challenge); finished {
			return challenge, err
		}
	}
}

// UpdateChallenge responds to a challenge to indicate to the server to complete the challenge.
func (c Client) UpdateChallenge(account Account, challenge Challenge) (Challenge, error) {
	return c.UpdateChallengeWithPayload(account, challenge, struct{}{})
}

// FetchChallenge fetches an existing challenge from the given url.
func (c Client) FetchChallenge(account Account, challengeURL string) (Challenge, error) {
	challenge := Challenge{}
	resp, err := c.post(challengeURL, account.URL, account.PrivateKey, "", &challenge, http.StatusOK)
	if err != nil {
		return challenge, err
	}

	challenge.URL = resp.Header.Get("Location")
	challenge.AuthorizationURL = fetchLink(resp, "up")

	return challenge, nil
}
