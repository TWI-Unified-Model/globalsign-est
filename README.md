# est

[![GoDoc](https://godoc.org/github.com/globalsign/est?status.svg)](https://godoc.org/github.com/globalsign/est)
[![Build Status](https://github.com/globalsign/est/actions/workflows/go.yml/badge.svg)](https://github.com/globalsign/est/actions/workflows/go.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/globalsign/est)](https://goreportcard.com/report/github.com/globalsign/est)

An implementation of the Enrollment over Secure Transport (EST) certificate
enrollment protocol as defined by [RFC7030](https://tools.ietf.org/html/rfc7030).

The implementation provides:

 * An EST client library;
 * An EST client command line utility using the client library; and
 * An EST server which can be used for testing and development purposes.

The implementation is intended to be mostly feature-complete, including
support for:

 * The optional `/csrattrs` and `/serverkeygen` operations, with support for
   server-generated private keys returned with or without additional
   encryption
 * The optional additional path segment
 * Optional HTTP-based client authentication on top of certificate-based
   TLS authentication

In addition, a non-standard operation is implemented enabling EST-like
enrollment using the privacy preserving protocol for distributing credentials
for keys on a Trusted Platform Module (TPM) 2.0 device, as described in Part 1,
section 24 of the Trusted Platform Module 2.0 Library specification.

## Installation

    go install github.com/globalsign/est/cmd/estserver@latest
    go install github.com/globalsign/est/cmd/estclient@latest

## Quickstart

### Starting the server

When started with no configuration file, the EST server listens on
localhost:8443 and generates a random, transient Certificate Authority (CA)
which can be used for testing:

    user@host:$ estserver &
    [1] 62405

Refer to the documentation for more details on using a configuration file.

### Getting the CA certificates

Because we're using a random, transient CA, we must retrieve the CA certificates
in insecure mode to establish an explicit trust anchor for subsequent EST
operations. Since we only need the root CA certificate to establish a trust
anchor, we use the `-rootout` flag:

    user@host:$ estclient cacerts -server localhost:8443 -insecure -rootout -out anchor.pem

We will also obtain and store the full CA certificates chain, since we'll use
it shortly to demonstrate reenrollment. Since we now have an explicit trust
anchor, we can use it instead of the `-insecure` option. Since we're storing
the full chain, we don't use the `-rootout` option here:

    user@host:$ estclient cacerts -server localhost:8443 -explicit anchor.pem -out cacerts.pem

### Enrolling with an existing private key

First we generate a new private key, here using openssl:

    user@host:$ openssl genrsa 4096 > key.pem
    Generating RSA private key, 4096 bit long modulus
    .................+++
    .............+++
    e is 65537 (0x10001)

Then we generate a PKCS#10 certificate signing request, and enroll using the
explicit trust anchor we previously obtained:

    user@host:$ estclient csr -key key.pem -cn 'John Doe' -emails 'john@doe.com' -out csr.pem
    user@host:$ estclient enroll -server localhost:8443 -explicit anchor.pem -csr csr.pem -out cert.pem

Using a configuration file, we can enroll with a private key resident on a
hardware module, such as a hardware security module (HSM) or a Trusted Platform
Module 2.0 (TPM) device. Refer to the documentation for more details.

### Enforcing proof of possession

If one would like to enforce the PoP as defined in [RFC 7030 section 3.5](https://www.rfc-editor.org/rfc/rfc7030#section-3.5), we have to pass the signing key to EST client so it can include the challenge password in the CSR and then sign it once again.  

    user@host:$ estclient enroll -server localhost:8443 -explicit anchor.pem -csr csr.pem -signingkey key.pem -out cert.pem

Reminder,

* the `tls-unique` value mentioned in RFC 7030 is specific to TLS v1.2
* the options `-key` and `-signingkey` are not necessarily the same
  * `-key` is used for mTLS purpose like during an initial enroll
  * `-signingkey` is the key signing the CSR and therefore the one to be enrolled

### Enrolling with a server-generated private key

If we're unable or unwilling to create our own private key, the EST server can
generate one for us, and return it along with our certificate:

    user@host:$ estclient serverkeygen -server localhost:8443 -explicit anchor.pem -cn 'Jane Doe' -out cert.pem -keyout key.pem

Note that we can omit the `-csr` option when enrolling and the EST client can
dynamically generate a CSR for us using fields passed at the command line and
the private key we specified, or an automatically-generated ephemeral private
key if we are requesting server-side private key generation.

### Reenrolling

Whichever way we generated our private key, we can now use it to reenroll.

To reenroll a previously obtained certificate, we must use it to authenticate
ourselves during the TLS handshake with the EST server. Since our random,
transient CA uses an intermediate CA certificate, we must provide a chain of
certificates to the EST client, or the TLS handshake may fail.

Although providing the root CA certificate is optional for a TLS handshake,
the simplest option is to provide the certificate we received along with the
full chain of CA certificates which we previously obtained. To do this, we
can just append those CA certificates to the certificate we received, and
use that chain to reenroll:

    user@host:$ cat cert.pem cacerts.pem >> certs.pem
    user@host:$ estclient reenroll -server localhost:8443 -explicit anchor.pem -key key.pem -certs certs.pem -out newcert.pem

Note that when we omit the `-csr` option when reenrolling, the EST client
automatically generates a CSR for us by copying the subject field and subject
alternative name extension from the certificate we're renewing.

## Attested credential acquisition (TACRA)

This fork adds the three resources of
[draft-novak-lamps-tacra-est](https://datatracker.ietf.org/doc/draft-novak-lamps-tacra-est/)
to the server and to the client library: an Attester in a TEE obtains a
credential by proving, with its Evidence, that it is the workload the
Relying Party expects, in one of two modes.

| Resource | Method and request | Response |
|---|---|---|
| `/.well-known/est/attest-initiate` | `GET`, query `target`, `credential_type` and `credential_hint`; `Accept: application/est-attest-initiate+json` | the Freshness Kind of the Target, a Handle when the kind is `present-*`, the acceptable Evidence formats and key algorithms |
| `/.well-known/est/attest-enroll` | `POST application/est-attest-enroll+json`: a CSR and Evidence bound to it | the certificate, `application/pkcs7-mime` base64 (as simpleenroll) |
| `/.well-known/est/attest-retrieve` | `POST application/est-attest-retrieve+json`: a CEK public key and Evidence bound to it | `application/est-attest-bundle+json`: the credential in a container sealed to the CEK (`hpke-base`, HPKE in base mode under DHKEM(P-256) or MLKEM768-P256, the suite following the encoding of CEKpub)) |

Every request is checked against the profile's syntax before anything else
(`attest_syntax.go`); a request the profile does not describe is refused
with 400 and a reason. The server runs with one of three backends.

### The mock backend: a mock CA, a mock TEE and a mock Verifier

For development and tests. The configuration names the Targets the CAS
serves, each with its mechanism and Freshness Kind, and the public key of
the mock TEE provider whose Evidence the mock Verifier accepts:

    user@host:$ openssl ecparam -name prime256v1 -genkey -noout -out provider.key
    user@host:$ openssl pkey -in provider.key -pubout -out provider.pub
    user@host:$ cat estserver.json
    {
        "attest": {
            "trusted_provider_public_key": "provider.pub",
            "targets": [
                { "name": "https://db.example", "mechanism": "enroll", "freshness_kind": "present-nonce", "credential_types": ["x509"] },
                { "name": "https://ledger.example", "mechanism": "retrieve", "freshness_kind": "absent-timestamp", "max_age": 120, "credential_types": ["api-key", "x509"] }
            ]
        }
    }
    user@host:$ estserver -config estserver.json &

`estserver -sampleconfig` prints a complete sample. Without a `mock_ca`
section the CA is transient, and without a `tls` section the server listens
on port 8443 with a transient certificate, as in the Quickstart. The first
leg of an acquisition is a `GET`:

    user@host:$ curl -sk -H "Accept: application/est-attest-initiate+json" \
        "https://localhost:8443/.well-known/est/attest-initiate?target=https://db.example&credential_type=x509"
    {"freshness_kind":"present-nonce","handle":"SGqaUOg9ylgU9U51os-mt05bvO9_miwNAdJqU8Tzk64","expires_in":300,"acceptable_evidence":["application/eat+cwt; eat_profile=\"https://twi.confidentialcomputing.io/tacra-est-mock/1.0.0\""],"acceptable_csk":["ecdsa-p256-sha256"],"mode":"enroll"}

    user@host:$ curl -sk -H "Accept: application/est-attest-initiate+json" \
        "https://localhost:8443/.well-known/est/attest-initiate?target=https://ledger.example&credential_type=x509"
    {"freshness_kind":"absent-timestamp","max_age":120,"acceptable_evidence":["application/eat+cwt; eat_profile=\"https://twi.confidentialcomputing.io/tacra-est-mock/1.0.0\""],"acceptable_cek":["MLKEM768-P256+HKDF-SHA256+AES-256-GCM","DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"],"mode":"retrieve"}

A Target the configuration does not name is refused with 404, and a
`credential_type` its policy does not list with 422, the body naming the
ones it supports, and a credential type the profile does not define with 400.
On the second leg the Evidence is appraised first: a request whose
attestation failed is refused with 403 whatever its `credential_type`.
A request that names no `credential_type`
takes what the policy gives: x509 at enrollment, x509 at retrieval. Named,
the type is released or refused: the mock Secret Vault releases `x509` (the
certificate as an `x509` item, its key as an `x509` item with the format `pkcs8`, the CA chain
as `x509` items with the purpose `ca`), `api-key` (a hex token) and `psk`;
every item's value is the unpadded base64url of the credential's octets. It
does not mint a `wic` at enrollment yet, which the profile allows. A request to the resource of the other mode, `attest-enroll` for a
Target provisioned by retrieval, is refused with 400. The second leg needs
Evidence: the library makes the mock TEE's (`est.NewMockEvidence`,
signed with `provider.key`) and the client sends it (`est.Client`'s
`InitiateRemoteAttestation`, `EnrollCredential` and `RetrieveCredential`).
`attest_mock_flow_test.go` runs the whole path through the wire, for every
Freshness Kind, in Enrollment and in Retrieval, with the refusals a changed
input meets, and opens the Retrieval container, whoever sealed it (the
profile carries no origin authentication, its accepted risk), to check the
certificate, its key and the CA chain it releases, under either suite:

    user@host:$ go test -run TestMockFlow .
    ok      github.com/globalsign/est       0.438s

### The TACRA backend: deployed Verifiers and RATS Relying Parties

For a deployment. With a `tacra` section the server has no CA of its own: it
is the CAS of the profile, an untrusted conduit between the Attester and the
Verifiers and RATS Relying Parties (Credential Authorities and Secret Vaults)
it is configured with.
`estserver.json.example` shows the shape; the keys are:

- `tls`: required, with `client_cas`; the resources are reached over mutual
  TLS.
- `tacra.client_cert`, `tacra.client_key`: this server's certificate on its
  calls to the Verifiers and the RATS Relying Parties, which take only callers they know.
- `tacra.verifiers`: by name, `url`, `ca` (of its TLS certificate) and
  `provider`, the TSM report provider of the Evidence it appraises
  (`sev_guest`, `tdx_guest`).
- `tacra.rrps`: by name, `url`, `ca`, `mode` (`enroll` for a Credential
  Authority, `retrieve` for a Secret Vault), `rats_model` (`passport`: this
  server obtains the Attestation Results from the Verifier the RATS Relying Party's policy
  names in `verifiers`; `background-check`: the RATS Relying Party obtains them from the
  Evidence this server forwards).
- `tacra.targets`: each Target the server supports, and the RATS Relying Party that provisions
  it.
- `tacra.acceptable_evidence`: the Evidence media types attest-initiate
  offers (`application/vnd.veraison.tsm-report+cbor` for SEV-SNP and TDX
  reports through configfs-tsm).
- `tacra.ca_certs`: the PEM chain returned at `/cacerts`.
- `wire_log` (optional, at the top level): a file where every attest-*
  exchange is written as it crossed the wire, one JSON object per line.

The configuration is decoded strictly: an unknown member, or the mock
backend's `mock_ca` and `attest` sections beside `tacra`, is an error at
start. The backend's tests (`internal/tacra`) cover the wire syntax, the
binding, the sessions and the conduit in process, and the backend's answers
when a Verifier or a RATS Relying Party cannot be reached; `internal/refvectors` checks the
library's messages against the vectors a reference implementation recorded
on Google Cloud SEV-SNP hardware.

### The CAS Server Plug-in backend: a Verifier, a Credential Authority and a Secret Vault

With a `credential_acquisition` section the server hosts the CAS Server
Plug-in of TACRA, the `casserver` module of the TACRA repository
(`internal/cas`). The server is then the Credential Acquisition System Server
and the RATS Relying Party at once: it issues the Freshness Handle, sends the
Evidence to a Verifier, verifies the Attestation Results and the binding of
the key to the Evidence, has the configured Credential Authority certify the
key of an Enrollment, and reads and seals the credential of a Retrieval. The
keys are:

- `tls`: required, with `listen_address`, `certificates` and `private_key`;
  the resources are served over TLS 1.3.
- `credential_acquisition`: the settings of the plug-in, in JSON, as
  [its document](https://github.com/TWI-Unified-Model/tacra/blob/main/casserver/README.md#configuration)
  describes them: `acceptable_evidence`, `verifier`, `target`, `secret_vault`
  and `credential_authority`. A Target in enroll mode needs a
  `credential_authority`: this server has no CA of its own.
- `credential_acquisition.ca_certs`: the PEM chain of the Credential
  Authority, returned at `/cacerts`.

The section does not mix with `tacra`, `mock_ca` or `attest`: the server runs
one backend, and with this section it does not create the mock CA, which is
for testing and development. The classic EST resources are not offered, so
that an attested request is never answered by a classic operation; `/cacerts`
answers when `ca_certs` is set. A refusal of the plug-in, a gRPC status,
becomes the HTTP status of the profile with the same reason:

| Refusal of the plug-in, with its gRPC number | HTTP status |
|---|---|
| `InvalidArgument` (3) | 400 |
| `NotFound` (5) | 404 |
| `PermissionDenied` (7) | 403 |
| `ResourceExhausted` (8) | 429 |
| `Unimplemented` (12): a Credential Type that is not supported for the Target | 422 |
| `Unavailable` (14) | 503 |
| any other | 500 |

For the plug-in, Attestation Results whose nonce does not match the binding
value are a failed Remote Attestation: the answer is 403, where the profile
names 400.

The tests of the backend (`internal/cas`) cover the refusals of a
configuration and the mapping of the statuses. The demonstration in simulation
of the TACRA repository (`readme_demo_simulation.md`) runs this backend with
Veraison, step-ca and HashiCorp Vault.

### The EST Client: `estcasclient`

`cmd/estcasclient` is the CAS Client of the EST binding of TACRA. It serves
the Credential Acquisition API (CAAPI) of TACRA to the CAI beside it, and
carries each call to the EST server as `attest-initiate`, `attest-enroll` and
`attest-retrieve`. It is a conduit: it does not hold any Workload keys, does
not appraise any Evidence, and does not open any container.

An initiation answers with one CSK algorithm or with one CEK algorithm: the
first entry of the policy of the CAS Client that the EST server accepts. By
default the policy allows ECDSA P-256 for the CSK and, for the CEK,
MLKEM768-P256, the hybrid KEM of the hpke-base container, first and ECDH P-256
second; `EST_CLIENT_ALLOWED_CSK` and `EST_CLIENT_ALLOWED_CEK` set it. When the
EST server does not accept any of them, the CAS Client answers the initiation
with `FailedPrecondition` (9), and names what the EST server accepts and what
the policy allows. The CAS Client answers with `Unavailable` (14) when the EST
server names a mechanism that is not supported by TACRA or a Freshness Kind
that is not defined by TACRA, and when the EST server answers
`attest-retrieve` without a container.

| Environment | Meaning | Default |
|---|---|---|
| `EST_CLIENT_LISTEN` | the address of the CAAPI service | `:9090` |
| `EST_SERVER` | the host and port of the EST server | `localhost:8443` |
| `EST_SERVER_CA` | the file of the certificate under which the EST server serves TLS, PEM | none: required |
| `EST_CLIENT_ALLOWED_CSK` | a JSON array: the CSK algorithms that the policy allows, in the order of preference. Allowed values are `ecdsa-p256-sha256` | `["ecdsa-p256-sha256"]` |
| `EST_CLIENT_ALLOWED_CEK` | a JSON array: the CEK algorithms that the policy allows, in the order of preference. Allowed values are `MLKEM768-P256+HKDF-SHA256+AES-256-GCM` and `DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM` | `["MLKEM768-P256+HKDF-SHA256+AES-256-GCM", "DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]` |

The CAS Client does not start with a list that is empty, with a list that
names an algorithm twice, or with an algorithm that is not among the allowed
values.

Its tests run the three calls end to end against the mock backend. The image
of the repository carries both commands, `estserver` and `estcasclient`.
