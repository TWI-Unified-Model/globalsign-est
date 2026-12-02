// Command estcasclient is the CAS Client of the EST binding of TACRA: it serves
// the Credential Acquisition API (CAAPI) to the CAI beside it and carries each
// call to the EST server as the attest-initiate, attest-enroll and
// attest-retrieve resources of draft-novak-lamps-tacra-est. It is a conduit: it
// holds no key of the Workload, appraises nothing and opens no container.
//
// Environment:
//
//	EST_CLIENT_LISTEN  address of the CAAPI service (default ":9090")
//	EST_SERVER         host and port of the EST server (default "localhost:8443")
//	EST_SERVER_CA      file of the certificate under which the EST server serves TLS, PEM
package main
