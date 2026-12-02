// Command estcasclient is the CAS Client of the EST binding of TACRA: it serves
// the Credential Acquisition API (CAAPI) to the CAI beside it and carries each
// call to the EST server as the attest-initiate, attest-enroll and
// attest-retrieve resources of draft-novak-lamps-tacra-est. It is a conduit: it
// does not hold any Workload keys, does not appraise any Evidence, and does not
// open any container.
//
// An initiation answers with one CSK algorithm or with one CEK suite: the first
// entry of the policy of the CAS Client that the EST server accepts. The policy
// allows ecdsa-p256-sha256 for the CSK and, for the CEK, the hybrid suite of
// the hpke-base container first and the P-256 suite second. When the EST server
// does not accept any of them, the initiation is an error that names what the
// EST server accepts and what the policy allows.
//
// Environment:
//
//	EST_CLIENT_LISTEN  address of the CAAPI service (default ":9090")
//	EST_SERVER         host and port of the EST server (default "localhost:8443")
//	EST_SERVER_CA      file of the certificate under which the EST server serves TLS, PEM
package main
