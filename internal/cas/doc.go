// Package cas is an EST server backend that hosts the CAS Server Plug-in of TACRA
// (github.com/TWI-Unified-Model/tacra/casserver). The EST server is then the Credential Acquisition System Server
// and the RATS Relying Party at once: it issues the Freshness Handle, sends the Evidence to a Verifier, verifies the
// Attestation Results and the binding of the key to the Evidence, has the configured Credential Authority certify
// the key of an Enrollment, and reads and seals the credential of a Retrieval. The EST resources attest-initiate,
// attest-enroll and attest-retrieve carry the three calls; the plug-in decides.
package cas
