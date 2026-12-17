// Command estcasclient is the CAS Client of the EST binding of TACRA: it serves
// the Credential Acquisition API (CAAPI) to the CAI beside it and carries each
// call to the EST server as the attest-initiate, attest-enroll and
// attest-retrieve resources of draft-novak-lamps-tacra-est. It is a conduit: it
// does not hold any Workload keys, does not appraise any Evidence, and does not
// open any container.
//
// An initiation answers with one CSK algorithm or with one CEK algorithm: the
// first entry of the policy of the CAS Client that the EST server accepts. By
// default the policy allows ECDSA P-256 for the CSK and, for the CEK,
// MLKEM768-P256, the hybrid KEM of the hpke-base container, first and ECDH
// P-256 second. When the EST server does not accept any of them, the
// initiation is an error that names what the EST server accepts and what the
// policy allows.
//
// Environment:
//
//	EST_CLIENT_LISTEN       address of the CAAPI service (default ":9090")
//	EST_SERVER              host and port of the EST server (default "localhost:8443")
//	EST_SERVER_CA           file of the certificate under which the EST server serves TLS, PEM
//	EST_CLIENT_ALLOWED_CSK  JSON array of the CSK algorithms that the policy allows, in the order of preference
//	EST_CLIENT_ALLOWED_CEK  JSON array of the CEK algorithms that the policy allows, in the order of preference
//
// The CAS Client does not start with a list that is empty, with a list that
// names an algorithm twice, or with an algorithm that it does not support.
package main
