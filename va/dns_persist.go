package va

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/letsencrypt/boulder/core"
	berrors "github.com/letsencrypt/boulder/errors"
	"github.com/letsencrypt/boulder/identifier"
)

type dnsPersistIssueValueParams struct {
	accountDigest string
	policy        string
	persistUntil  time.Time
}

// isWSP checks if a rune is an RFC 5234 WSP (SP / HTAB) character, as
// referenced by RFC 8659.
func isWSP(r rune) bool {
	return r == '\t' || r == ' '
}

// craftAccountDigest makes valid accountDigest for given account, hash algoithem and domain name.
// You can use entire accountdigest at hashalgstr to copy its hash algorithm, like in Posix crypt()
func craftAccountDigest(hashalgstr, validationTargetDomain, thumbprint, accountURI string) (string, error) {
	accountIdentSuffix := thumbprint + accountURI

	hashalgstr, _, _ = strings.Cut(hashalgstr, "/")
	var hashAlg hash.Hash
	switch hashalgstr {
	case "sha-256":
		hashAlg = crypto.SHA256.New()
	case "sha-384":
		hashAlg = crypto.SHA384.New()
	case "sha-512":
		hashAlg = crypto.SHA512.New()
	case "sha3-256":
		hashAlg = crypto.SHA3_256.New()
	case "sha3-384":
		hashAlg = crypto.SHA3_384.New()
	case "sha3-512":
		hashAlg = crypto.SHA3_512.New()
	default:
		return "", berrors.MalformedError("accountdigest has unsupported hash algorithm %s", hashalgstr)
	}

	hashAlg.Reset()
	// domain name never exceed 256 bits, but lets make G115 happy
	accountHashIn := []byte{byte(len(validationTargetDomain) & 0xFF)}
	accountHashIn = append(accountHashIn, []byte(validationTargetDomain)...)
	accountHashIn = append(accountHashIn, accountIdentSuffix...)
	hashAlg.Write(accountHashIn)
	accountDigesthash := base64.RawURLEncoding.EncodeToString(hashAlg.Sum(nil))
	return fmt.Sprintf("%s/%s", hashalgstr, accountDigesthash), nil
}

// parseDNSPersistRecord parses a raw TXT record string per RFC 8659 issue-value
// syntax. It returns the normalized issuer-domain-name and parsed parameters on
// success, or an error if the record is malformed.
func parseDNSPersistRecord(record string) (string, *dnsPersistIssueValueParams, error) {
	parts := strings.Split(record, ";")
	rawIssuer := strings.TrimFunc(parts[0], isWSP)
	if rawIssuer == "" {
		return "", nil, errors.New("empty issuer-domain-name")
	}

	normalizedIssuer, err := core.NormalizeIssuerDomainName(rawIssuer)
	if err != nil {
		return "", nil, fmt.Errorf("malformed issuer-domain-name %q: %w", rawIssuer, err)
	}

	params := &dnsPersistIssueValueParams{}

	seenTags := make(map[string]bool)
	seenTag := func(tag string) bool {
		if seenTags[tag] {
			return true
		}
		seenTags[tag] = true
		return false
	}

	for _, param := range parts[1:] {
		// Clean optional WSP from the parameter.
		param = strings.TrimFunc(param, isWSP)
		if param == "" {
			return normalizedIssuer, nil, errors.New("empty parameter or trailing semicolon provided")
		}

		// Capture each tag=value pair.
		tagValue := strings.SplitN(param, "=", 2)
		if len(tagValue) != 2 {
			return normalizedIssuer, nil, fmt.Errorf("malformed parameter %q should be tag=value pair", param)
		}
		tag := strings.TrimFunc(tagValue[0], isWSP)
		value := strings.TrimFunc(tagValue[1], isWSP)
		if tag == "" {
			return normalizedIssuer, nil, fmt.Errorf("malformed parameter %q, empty tag", param)
		}

		// Ensure values contain no whitespace, control, or non-ASCII
		// characters.
		for _, r := range value {
			if (r >= 0x21 && r <= 0x3A) || (r >= 0x3C && r <= 0x7E) {
				continue
			}
			return normalizedIssuer, nil, fmt.Errorf("malformed value %q for tag %q", value, tag)
		}

		// Per the RFC 8659, matching of tags is case insensitive; canonicalize
		// before checking whether the tag is recognized.
		canonicalTag := strings.ToLower(tag)

		switch canonicalTag {
		case "accounturi":
			// from draft-ietf-acme-dns-persist-04, validation parameter is replace to accountdigest.
			// draft requires us to reject txt record with accounturi parameter
			if value != "" {
				return normalizedIssuer, nil, fmt.Errorf("raw accounturi parameters are rejected. use accountdigest")
			}

		case "accountdigest":
			if seenTag(canonicalTag) {
				return normalizedIssuer, nil, fmt.Errorf("duplicate parameter %q", tag)
			}
			if value == "" {
				return normalizedIssuer, nil, fmt.Errorf("empty value provided for mandatory accountdigest")
			}
			params.accountDigest = value

		case "policy":
			if seenTag(canonicalTag) {
				return normalizedIssuer, nil, fmt.Errorf("duplicate parameter %q", tag)
			}
			params.policy = value

		case "persistuntil":
			if seenTag(canonicalTag) {
				return normalizedIssuer, nil, fmt.Errorf("duplicate parameter %q", tag)
			}
			persistUntilVal, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return normalizedIssuer, nil, fmt.Errorf("malformed persistUntil timestamp %q", value)
			}
			params.persistUntil = time.Unix(persistUntilVal, 0).UTC()

		default:
			// Per draft-ietf-acme-dns-persist-04 section 4.1, "the server MUST ignore any
			// parameter within the issue-value that has an unrecognized tag."
			continue
		}
	}
	if params.accountDigest == "" {
		return normalizedIssuer, nil, errors.New("missing mandatory accountdigest parameter")
	}
	return normalizedIssuer, params, nil
}

// checkDNSPersistRecord checks whether a parsed dns-persist-01 record
// authorizes issuance for the given account URI , account's jwk thumbprint,
// and wildcard status at the given time.
// It returns nil if the record authorizes issuance, or a berrors.Unauthorized
// error for authorization failures.
func checkDNSPersistRecord(params *dnsPersistIssueValueParams, alloweddigests []string, wildcardName bool, validatedAt time.Time) error {
	// Per draft-ietf-acme-dns-persist-04 section 4.1, accounturi values are
	// compared using Simple String Comparison per RFC 3986 section 6.2.1, with
	// no case-folding or other normalization.

	if !slices.Contains(alloweddigests, params.accountDigest) {
		return berrors.UnauthorizedError("accountdigest mismatch: accountdigest %q is not valid for this challenge", params.accountDigest)
	}
	// Per draft-ietf-acme-dns-persist-04 section 4.1, the policy parameter's
	// defined values MUST be treated as case-insensitive. If the policy
	// parameter's value is anything other than "wildcard", the CA MUST proceed
	// as if the policy parameter were not present.
	if wildcardName && strings.ToLower(params.policy) != "wildcard" {
		return berrors.UnauthorizedError("policy mismatch: expected \"wildcard\", got %q", params.policy)
	}
	if !params.persistUntil.IsZero() && validatedAt.After(params.persistUntil) {
		return berrors.UnauthorizedError("validation time %s is after persistUntil %s",
			validatedAt.Format(time.RFC3339), params.persistUntil.Format(time.RFC3339))
	}
	return nil
}

func (va *ValidationAuthorityImpl) validateDNSPersist01(
	ctx context.Context,
	ident identifier.ACMEIdentifier,
	AccountURI string,
	keyAuthorization string,
	wildcardName bool,
	ClientPayload []byte) ([]core.ValidationRecord, error) {
	if ident.Type != identifier.TypeDNS {
		return nil, berrors.MalformedError("Identifier type for DNS-PERSIST-01 challenge was not DNS")
	}
	targetdomain := ident.Value
	var challengeUpdate struct {
		AncestorDomain string `json:"ancestorDomain,omitempty"`
	}
	// do rough early check here so we can send client error early without invalidating order
	err := json.Unmarshal(ClientPayload, &challengeUpdate)
	if len(ClientPayload) != 0 && err != nil {
		return nil, berrors.MalformedError("Error unmarshaling challenge response: %s", err)
	}

	if challengeUpdate.AncestorDomain != "" {
		if !strings.HasSuffix(ident.Value, challengeUpdate.AncestorDomain) ||
			ident.Value == challengeUpdate.AncestorDomain {
			return nil, berrors.MalformedError("%s is not ancestor domain of %s",
				challengeUpdate.AncestorDomain, ident.Value)
		}
		if !strings.Contains(challengeUpdate.AncestorDomain, ".") {
			return nil, berrors.MalformedError("%s is not valid domain",
				challengeUpdate.AncestorDomain)
		}
		targetdomain = challengeUpdate.AncestorDomain
		wildcardName = true
	}

	if va.issuerDomain == "" {
		// Belt and suspenders check: the VA should not have been configured to
		// perform DNS-PERSIST-01 validation if it does not have an issuer
		// domain name configured for comparison.
		return nil, berrors.InternalServerError("no issuer domain name configured for DNS-PERSIST-01 challenge validation")
	}

	// recalc account key's thumbprint from keyAuthorization
	_, accThumbprintStr, found := strings.Cut(keyAuthorization, ".")
	accThumbprint, err := base64.RawURLEncoding.DecodeString(accThumbprintStr)
	if !found || err != nil || len(accThumbprint) != 32 {
		return nil, berrors.InternalServerError("couldn't fetch account key thumbprint for %s", AccountURI)
	}

	challengeSubdomain := fmt.Sprintf("%s.%s", core.DNSPersistPrefix, targetdomain)
	txts, resolver, err := va.dnsClient.LookupTXT(ctx, challengeSubdomain)
	if err != nil {
		return nil, berrors.DNSError("Retrieving TXT records for DNS-PERSIST-01 challenge: %s", err)
	}
	if len(txts.Final) == 0 {
		return nil, berrors.UnauthorizedError("No TXT record found for DNS-PERSIST-01 challenge")
	}
	validatedAt := va.clk.Now().UTC()

	var syntaxErrs []string
	var authorizationErrs []string
	for _, rr := range txts.Final {
		record := strings.Join(rr.Txt, "")

		receivedIssuer, params, err := parseDNSPersistRecord(record)
		if err != nil {
			if receivedIssuer == va.issuerDomain {
				syntaxErrs = append(syntaxErrs, fmt.Sprintf(
					"Parsing DNS-PERSIST-01 challenge TXT record with issuer-domain-name %q: %s", receivedIssuer, err))
			}
			// Record is malformed, skip.
			continue
		}
		if receivedIssuer != va.issuerDomain {
			// Record is well-formed but for a different CA, skip.
			continue
		}

		// get valid account hashes for this algorithms
		domainDigest, err := craftAccountDigest(params.accountDigest, targetdomain, accThumbprintStr, AccountURI)
		if err != nil {
			syntaxErrs = append(syntaxErrs, fmt.Sprintf(
				"Checking DNS-PERSIST-01 challenge TXT record with issuer-domain-name %q: %s", receivedIssuer, err))
			continue
		}
		globalDigest, _ := craftAccountDigest(params.accountDigest, "*", accThumbprintStr, AccountURI)

		err = checkDNSPersistRecord(params, []string{domainDigest, globalDigest}, wildcardName, validatedAt)
		if err != nil {
			authorizationErrs = append(authorizationErrs, fmt.Sprintf(
				"Checking DNS-PERSIST-01 challenge TXT record with issuer-domain-name %q: %s", receivedIssuer, err))
			continue
		}

		return []core.ValidationRecord{{
			Hostname:      targetdomain,
			ResolverAddrs: []string{resolver},
		}}, nil
	}

	if len(syntaxErrs) > 0 {
		return nil, berrors.MalformedError("%s", strings.Join(syntaxErrs, "; "))
	}
	if len(authorizationErrs) > 0 {
		return nil, berrors.UnauthorizedError("%s", strings.Join(authorizationErrs, "; "))
	}
	return nil, berrors.UnauthorizedError("No valid TXT record found for DNS-PERSIST-01 challenge")
}
