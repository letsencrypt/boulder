# `ceremony`

```sh
ceremony --config path/to/config.yml
```

`ceremony` is a tool designed for Certificate Authority specific key and certificate ceremonies. The main design principle is that unlike most ceremony tooling there is a single user input, a configuration file, which is required to complete a root, intermediate, or key ceremony. The goal is to make ceremonies as simple as possible and allow for simple verification of a single file, instead of verification of a large number of independent commands.

`ceremony` has these modes:

- `root`: generates a signing key on HSM and creates a self-signed root certificate that uses the generated key, outputting a PEM public key, and a PEM certificate. After generating such a root for public trust purposes, it should be submitted to [as many root programs as is possible/practical](https://github.com/daknob/root-programs).
- `intermediate`: creates a intermediate certificate and signs it using a signing key already on a HSM, outputting a PEM certificate
- `cross-csr`: creates a CSR for signing by a third party, outputting a PEM CSR.
- `cross-certificate`: issues a certificate for one CA, signed by another CA. Although this does produce a Subordinate CA Certificate (an "intermediate"), this is a distinct ceremony because the resulting certificate must reflect the existing certificate in certain critical ways.
- `key`: generates a signing key on HSM, outputting a PEM public key
- `mtca`: creates an unsigned Merkle Tree CA certificate for an ML-DSA key which has already been generated, outputting a PEM certificate
- `crl`: creates a CRL with the IDP extension and `onlyContainsCACerts = true` from the provided profile and signs it using a signing key already on a HSM, outputting a PEM CRL

These modes are set in the `ceremony-type` field of the configuration file.

This tool always generates key pairs such that the public and private key are both stored on the device with the same label. Ceremony types that use a key on a device ask for a "signing key label". During setup this label is used to find the public key of a keypair. Once the public key is loaded, the private key is looked up by CKA\_ID.

## Configuration format

`ceremony` uses YAML for its configuration file, mainly as it allows for commenting. Each ceremony type has a different set of configuration fields.

### Root ceremony

- `ceremony-type`: string describing the ceremony type, `root`.
- `pkcs11`: object containing PKCS#11 related fields.

    | Field | Description |
    | --- | --- |
    | `module` | Path to the PKCS#11 module to use to communicate with a HSM. |
    | `pin` | Specifies the login PIN, should only be provided if the HSM device requires one to interact with the slot. |
    | `store-key-in-slot` | Specifies which HSM object slot the generated signing key should be stored in. |
    | `store-key-with-label` | Specifies the HSM object label for the generated signing key. Both public and private key objects are stored with this label. |

- `key`: object containing key generation related fields.

    | Field | Description |
    | --- | --- |
    | `type` | Specifies the type of key to be generated, either `rsa` or `ecdsa`. If `rsa` the generated key will have an exponent of 65537 and a modulus length specified by `rsa-mod-length`. If `ecdsa` the curve is specified by `ecdsa-curve`. |
    | `ecdsa-curve` | Specifies the ECDSA curve to use when generating key, either `P-256`, `P-384`, or `P-521`. |
    | `rsa-mod-length` | Specifies the length of the RSA modulus, either `2048` or `4096`. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `public-key-path` | Path to store generated PEM public key. |
    | `certificate-path` | Path to store signed PEM certificate. |

- `certificate-profile`: object containing profile for certificate to generate. Fields are documented [below](#certificate-profile-format).

Example:

```yaml
ceremony-type: root
pkcs11:
    module: /usr/lib/opensc-pkcs11.so
    store-key-in-slot: 0
    store-key-with-label: root signing key
key:
    type: ecdsa
    ecdsa-curve: P-384
outputs:
    public-key-path: /home/user/root-signing-pub.pem
    certificate-path: /home/user/root-cert.pem
certificate-profile:
    signature-algorithm: ECDSAWithSHA384
    common-name: CA intermediate
    organization: good guys
    country: US
    not-before: 2020-01-01 12:00:00
    not-after: 2040-01-01 12:00:00
    key-usages:
        - Cert Sign
        - CRL Sign
```

This config generates a ECDSA P-384 key in the HSM with the object label `root signing key` and uses this key to sign a self-signed certificate. The public key for the key generated is written to `/home/user/root-signing-pub.pem` and the certificate is written to `/home/user/root-cert.pem`.

### Intermediate ceremony

- `ceremony-type`: string describing the ceremony type, `intermediate`.
- `pkcs11`: object containing PKCS#11 related fields.

    | Field | Description |
    | --- | --- |
    | `module` | Path to the PKCS#11 module to use to communicate with a HSM. |
    | `pin` | Specifies the login PIN, should only be provided if the HSM device requires one to interact with the slot. |
    | `signing-key-slot` | Specifies which HSM object slot the signing key is in. |
    | `signing-key-label` | Specifies the HSM object label for the signing keypair's public key. |

- `inputs`: object containing paths for inputs

    | Field | Description |
    | --- | --- |
    | `issuer-certificate-path` | Path to PEM issuer certificate. |
    | `public-key-path` | Path to PEM subject public key for certificate. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `certificate-path` | Path to store signed PEM certificate. |

- `certificate-profile`: object containing profile for certificate to generate. Fields are documented [below](#certificate-profile-format).

Example:

```yaml
ceremony-type: intermediate
pkcs11:
    module: /usr/lib/opensc-pkcs11.so
    signing-key-slot: 0
    signing-key-label: root signing key
inputs:
    issuer-certificate-path: /home/user/root-cert.pem
    public-key-path: /home/user/intermediate-signing-pub.pem
outputs:
    certificate-path: /home/user/intermediate-cert.pem
certificate-profile:
    signature-algorithm: ECDSAWithSHA384
    common-name: CA root
    organization: good guys
    country: US
    not-before: 2020-01-01 12:00:00
    not-after: 2040-01-01 12:00:00
    crl-url:  http://good-guys.com/crl
    issuer-url:  http://good-guys.com/root
    policies:
        - oid: 1.2.3
        - oid: 4.5.6
    key-usages:
        - Digital Signature
        - Cert Sign
        - CRL Sign
```

This config generates an intermediate certificate signed by a key in the HSM, identified by the object label `root signing key` and the object ID `ffff`. The subject key used is taken from `/home/user/intermediate-signing-pub.pem` and the issuer is `/home/user/root-cert.pem`, the resulting certificate is written to `/home/user/intermediate-cert.pem`.

Note: Intermediate certificates always include the extended key usages id-kp-serverAuth as required by 7.1.2.2.g of the CABF Baseline Requirements.

### Cross-Certificate ceremony

- `ceremony-type`: string describing the ceremony type, `cross-certificate`.
- `pkcs11`: object containing PKCS#11 related fields.

    | Field | Description |
    | --- | --- |
    | `module` | Path to the PKCS#11 module to use to communicate with a HSM. |
    | `pin` | Specifies the login PIN, should only be provided if the HSM device requires one to interact with the slot. |
    | `signing-key-slot` | Specifies which HSM object slot the signing key is in. |
    | `signing-key-label` | Specifies the HSM object label for the signing keypair's public key. |

- `inputs`: object containing paths for inputs

    | Field | Description |
    | --- | --- |
    | `issuer-certificate-path` | Path to PEM issuer certificate. |
    | `public-key-path` | Path to PEM subject public key for certificate. |
    | `certificate-to-cross-sign-path` | Path to PEM self-signed certificate that this ceremony is a cross-sign of. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `certificate-path` | Path to store signed PEM certificate. |

- `certificate-profile`: object containing profile for certificate to generate. Fields are documented [below](#certificate-profile-format).

Example:

```yaml
ceremony-type: cross-certificate
pkcs11:
    module: /usr/lib/opensc-pkcs11.so
    signing-key-slot: 0
    signing-key-label: root signing key
inputs:
    issuer-certificate-path: /home/user/root-cert.pem
    public-key-path: /home/user/root-signing-pub-2.pem
    certificate-to-cross-sign-path: /home/user/root-cert-2.pem
outputs:
    certificate-path: /home/user/root-cert-2-cross.pem
certificate-profile:
    signature-algorithm: ECDSAWithSHA384
    common-name: CA root 2
    organization: good guys
    country: US
    not-before: 2020-01-01 12:00:00
    not-after: 2040-01-01 12:00:00
    crl-url:  http://good-guys.com/crl
    issuer-url:  http://good-guys.com/root
    policies:
        - oid: 1.2.3
        - oid: 4.5.6
    key-usages:
        - Digital Signature
        - Cert Sign
        - CRL Sign
    ekus: server
```

This config generates a cross-sign of the already-created "CA root 2", issued from the similarly-already-created "CA root". The subject key used is taken from `/home/user/root-signing-pub-2.pem`. The Subject Key Identifier is taken from `/home/user/root-cert-2-cross.pem`. The issuer is `/home/user/root-cert.pem`, and the Issuer and Authority Key Identifier fields are taken from that cert. The resulting certificate is written to `/home/user/root-cert-2-cross.pem`.

### Cross-CSR ceremony

- `ceremony-type`: string describing the ceremony type, `cross-csr`.
- `pkcs11`: object containing PKCS#11 related fields.

    | Field | Description |
    | --- | --- |
    | `module` | Path to the PKCS#11 module to use to communicate with a HSM. |
    | `pin` | Specifies the login PIN, should only be provided if the HSM device requires one to interact with the slot. |
    | `signing-key-slot` | Specifies which HSM object slot the signing key is in. |
    | `signing-key-label` | Specifies the HSM object label for the signing keypair's public key. |

- `inputs`: object containing paths for inputs

    | Field | Description |
    | --- | --- |
    | `public-key-path` | Path to PEM subject public key for certificate. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `csr-path` | Path to store PEM CSR for cross-signing, optional. |

- `certificate-profile`: object containing profile for certificate to generate. Fields are documented [below](#certificate-profile-format). Should only include Subject related fields `common-name`, `organization`, `country`.

Example:

```yaml
ceremony-type: cross-csr
pkcs11:
    module: /usr/lib/opensc-pkcs11.so
    signing-key-slot: 0
    signing-key-label: intermediate signing key
inputs:
    public-key-path: /home/user/intermediate-signing-pub.pem
outputs:
    csr-path: /home/user/csr.pem
certificate-profile:
    common-name: CA root
    organization: good guys
    country: US
```

This config generates a CSR signed by a key in the HSM, identified by the object label `intermediate signing key`, and writes it to `/home/user/csr.pem`.

### Key ceremony

- `ceremony-type`: string describing the ceremony type, `key`.
- `pkcs11`: object containing PKCS#11 related fields.

    | Field | Description |
    | --- | --- |
    | `module` | Path to the PKCS#11 module to use to communicate with a HSM. |
    | `pin` | Specifies the login PIN, should only be provided if the HSM device requires one to interact with the slot. |
    | `store-key-in-slot` | Specifies which HSM object slot the generated signing key should be stored in. |
    | `store-key-with-label` | Specifies the HSM object label for the generated signing key. Both public and private key objects are stored with this label. |

- `key`: object containing key generation related fields.

    | Field | Description |
    | --- | --- |
    | `type` | Specifies the type of key to be generated, one of `rsa`, `ecdsa`, or `mldsa`. If `rsa` the generated key will have an exponent of 65537 and a modulus length specified by `rsa-mod-length`. If `ecdsa` the curve is specified by `ecdsa-curve`. If `mldsa` the parameter set is specified by `mldsa-parameter-set`. |
    | `ecdsa-curve` | Specifies the ECDSA curve to use when generating key, either `P-256`, `P-384`, or `P-521`. |
    | `rsa-mod-length` | Specifies the length of the RSA modulus, either `2048` or `4096`. |
    | `mldsa-parameter-set` | Specifies the ML-DSA parameter set to use when generating key, either `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `public-key-path` | Path to store generated PEM public key. |
    | `pkcs11-config-path` | Optional. Path to store a JSON PKCS#11 config file for the generated key. |
    | `luna-attestation-path` | Optional. Path to store the HSM's attestation of the generated key, which Thales calls a Public Key Confirmation. It is the DER PKCS#7 bundle of certificates that `cmu getpkc` produces, and is not verified. Only works with a Thales Luna HSM, and only for `rsa` and `ecdsa` keys. |

Example:

```yaml
ceremony-type: key
pkcs11:
    module: /usr/lib/opensc-pkcs11.so
    store-key-in-slot: 0
    store-key-with-label: intermediate signing key
key:
    type: ecdsa
    ecdsa-curve: P-384
outputs:
    public-key-path: /home/user/intermediate-signing-pub.pem
    pkcs11-config-path: /home/user/intermediate-signing-key.pkcs11.json
```

This config generates an ECDSA P-384 key in the HSM with the object label `intermediate signing key`. The public key is written to `/home/user/intermediate-signing-pub.pem`.

### MTCA ceremony

A Merkle Tree CA's certificate is unsigned ([RFC 9925](https://www.rfc-editor.org/rfc/rfc9925)), so this ceremony needs only the CA's public key, and does not use the HSM.

- `ceremony-type`: string describing the ceremony type, `mtca`.
- `inputs`: object containing paths for inputs

    | Field | Description |
    | --- | --- |
    | `public-key-path` | Path to the PEM public key written by the ceremony which generated the CA's key. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `certificate-path` | Path to store unsigned PEM certificate. |

- `certificate-profile`: object containing profile for certificate to generate.

    | Field | Description |
    | --- | --- |
    | `policy-url` | Required. The URL of a specific subsection of a specific version of our markdown CPS. It is not included in the certificate. |
    | `mtcaid` | Specifies the relative OID which identifies the CA, e.g. `44947.4.1`. It becomes the certificate's subject and subject key identifier. |
    | `not-before` | Specifies the certificate notBefore date, in the format `2006-01-02 15:04:05`. The time will be interpreted as UTC. |
    | `not-after` | Specifies the certificate notAfter date, in the format `2006-01-02 15:04:05`. The time will be interpreted as UTC. |
    | `tlog-prefix` | Specifies the URL under which the CA's issuance logs are served. Its last path component must be the `mtcaid`. |

- `skip-lints`: list of names of lints to ignore when linting the certificate.

Example:

```yaml
ceremony-type: mtca
inputs:
    public-key-path: /home/user/mtca-signing-pub.pem
outputs:
    certificate-path: /home/user/mtca-cert.pem
certificate-profile:
    policy-url: https://github.com/letsencrypt/cp-cps/blob/v7.0/CP-CPS.md#74-mtca-profile
    mtcaid: 44947.4.1
    not-before: 2027-01-15 00:00:00
    not-after: 2037-01-14 23:59:59
    tlog-prefix: https://mtc.example.com/44947.4.1
skip-lints:
    - e_algorithm_identifier_improper_encoding
    - e_public_key_type_not_allowed
    - e_signature_algorithm_not_supported
    - e_ca_common_name_missing
    - e_ca_country_name_missing
    - e_ca_organization_name_missing
    - e_subject_dn_not_printable_characters
    - e_ext_authority_key_identifier_no_key_identifier
    - e_invalid_ca_certificate_policies
    - e_sub_ca_certificate_policies_missing
    - e_sub_ca_crl_distribution_points_missing
    - e_validity_period_greater_than_8_years
    - n_mp_allowed_eku
    - n_sub_ca_eku_missing
    - w_sub_ca_aia_missing
    - n_ca_digital_signature_not_set
```

This config creates an unsigned certificate for the MTCA `44947.4.1`, containing the public key in `/home/user/mtca-signing-pub.pem`, and writes it to `/home/user/mtca-cert.pem`. It skips many lints because the zlint framework doesn't have good support for MTCAs yet.

### Staging Keyfile (No HSM) Ceremony

This is DANGEROUS. Do not use it unless you know exactly what you're doing. It is not acceptable for use in production environments. It exists solely for use in integration test and staging environments, where software HSMs do not yet have support for ML-DSA key generation and signing operations.

- `ceremony-type`: string describing the ceremony type, `staging-mldsa-keyfile-no-hsm`.
- `key`: object containing key generation related fields.

    | Field | Description |
    | --- | --- |
    | `type` | Specifies the type of key to be generated. Must be 'mldsa'. |
    | `mldsa-parameter-set` | Specifies the ML-DSA parameter set to use when generating key. Must be `ML-DSA-44`. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `public-key-path`  | Path to store generated PEM public key. |
    | `private-key-path` | Path to store generated PEM private key. |

Example:

```yaml
ceremony-type: staging-mldsa-keyfile-no-hsm
key:
    type: mldsa
    mldsa-parameter-set: ML-DSA-44
outputs:
    public-key-path: /home/user/mtca.pub.pem
    private-key-path: /home/user/mtca.key.pem
```

This config generates an ML-DSA-44 key and writes the private key to `/home/user/mtca.key.pem`.

### CRL ceremony

- `ceremony-type`: string describing the ceremony type, `crl`.
- `pkcs11`: object containing PKCS#11 related fields.

    | Field | Description |
    | --- | --- |
    | `module` | Path to the PKCS#11 module to use to communicate with a HSM. |
    | `pin` | Specifies the login PIN, should only be provided if the HSM device requires one to interact with the slot. |
    | `signing-key-slot` | Specifies which HSM object slot the signing key is in. |
    | `signing-key-label` | Specifies the HSM object label for the signing keypair's public key. |

- `inputs`: object containing paths for inputs

    | Field | Description |
    | --- | --- |
    | `issuer-certificate-path` | Path to PEM issuer certificate. |

- `outputs`: object containing paths to write outputs.

    | Field | Description |
    | --- | --- |
    | `crl-path` | Path to store signed PEM CRL. |

- `crl-profile`: object containing profile for the CRL.

    | Field | Description |
    | --- | --- |
    | `this-update` | Specifies the CRL thisUpdate date, in the format `2006-01-02 15:04:05`. The time will be interpreted as UTC. |
    | `next-update` | Specifies the CRL nextUpdate date, in the format `2006-01-02 15:04:05`. The time will be interpreted as UTC. |
    | `number` | Specifies the CRL number. Each CRL should have a unique monotonically increasing number. |
    | `revoked-certificates` | Specifies any revoked certificates that should be included in the CRL. May be empty. If present it should be a list of objects with the fields `certificate-path`, containing the path to the revoked certificate, `revocation-date`, containing the date the certificate was revoked, in the format `2006-01-02 15:04:05`, and `revocation-reason`, containing a non-zero CRLReason code for the revocation taken from RFC 5280. |

Example:

```yaml
ceremony-type: crl
pkcs11:
    module: /usr/lib/opensc-pkcs11.so
    signing-key-slot: 0
    signing-key-label: root signing key
inputs:
    issuer-certificate-path: /home/user/root-cert.pem
outputs:
    crl-path: /home/user/crl.pem
crl-profile:
    this-update: 2020-01-01 12:00:00
    next-update: 2021-01-01 12:00:00
    number: 80
    revoked-certificates:
        - certificate-path: /home/user/revoked-cert.pem
          revocation-date: 2019-12-31 12:00:00
```

This config generates a CRL that must only contain subordinate CA certificates signed by a key in the HSM, identified by the object label `root signing key` and object ID `ffff`. The CRL will have the number `80` and will contain revocation information for the certificate `/home/user/revoked-cert.pem`. Each of the revoked certificates provided are checked to ensure they have the `IsCA` flag set to `true`.

### Certificate profile format

The certificate profile defines a restricted set of fields that are used to generate root and intermediate certificates.

| Field | Description |
| --- | --- |
| `policy-url` | Required. The URL of a specific subsection of a specific version of our markdown CPS, e.g. `https://github.com/letsencrypt/cp-cps/blob/v6.1/CP-CPS.md#root-ca-certificate-profile`. |
| `signature-algorithm` | Specifies the signing algorithm to use, one of `SHA256WithRSA`, `SHA384WithRSA`, `SHA512WithRSA`, `ECDSAWithSHA256`, `ECDSAWithSHA384`, `ECDSAWithSHA512` |
| `common-name` | Specifies the subject commonName |
| `organization` | Specifies the subject organization |
| `country` | Specifies the subject country |
| `not-before` | Specifies the certificate notBefore date, in the format `2006-01-02 15:04:05`. The time will be interpreted as UTC. |
| `not-after` | Specifies the certificate notAfter date, in the format `2006-01-02 15:04:05`. The time will be interpreted as UTC. |
| `crl-url` | Specifies the cRLDistributionPoints URL |
| `issuer-url` | Specifies the AIA caIssuer URL |
| `policies` | Specifies contents of a certificatePolicies extension. Should contain a list of policies with the field `oid`, indicating the policy OID. |
| `key-usages` | Specifies list of key usage bits should be set, list can contain `Digital Signature`, `CRL Sign`, and `Cert Sign` |
| `ekus` | Must be `none`, `server`, or `both`. |
