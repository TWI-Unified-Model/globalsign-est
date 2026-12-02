package main

import (
	"slices"

	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"github.com/globalsign/est"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// policy lists the CSK algorithms and the CEK suites that this CAS Client
// allows, each list in the order of preference. An initiation answers with the
// first entry of a list that the EST server accepts.
type policy struct {
	cskAlgorithms []cskAlgorithm
	cekSuites     []cekSuite
}

// cskAlgorithm is a CSK algorithm: its name in acceptable_csk of the EST
// profile, and its value in CAAPI.
type cskAlgorithm struct {
	name  string
	caapi caapiv1.SigningAlgorithm
}

// cekSuite is a CEK suite: its name in acceptable_cek of the EST profile, and
// its value in CAAPI.
type cekSuite struct {
	name  string
	caapi caapiv1.EncryptionAlgorithm
}

// defaultPolicy allows every algorithm that both the EST profile and CAAPI
// define: ECDSA P-256 for the CSK and, for the CEK, the hybrid suite of the
// hpke-base container first and the P-256 suite second.
func defaultPolicy() policy {
	return policy{
		cskAlgorithms: []cskAlgorithm{
			{name: est.SigECDSAP256SHA256, caapi: caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P256},
		},
		cekSuites: []cekSuite{
			{name: est.AcceptableCEKMLKEM768P256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_MLKEM768_P256},
			{name: est.AcceptableCEKDHKEMP256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256},
		},
	}
}

// signingAlgorithm maps the CSK algorithms that the EST server accepts for an
// Enrollment against the policy, and returns the first entry of the policy
// among them. It is an error when the EST server does not accept any of the
// allowed CSK algorithms.
func (p policy) signingAlgorithm(acceptable []string) (caapiv1.SigningAlgorithm, error) {
	allowed := make([]string, 0, len(p.cskAlgorithms))
	for _, algorithm := range p.cskAlgorithms {
		if slices.Contains(acceptable, algorithm.name) {
			return algorithm.caapi, nil
		}
		allowed = append(allowed, algorithm.name)
	}
	return caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_UNSPECIFIED, status.Errorf(codes.FailedPrecondition,
		"the EST server accepts the CSK algorithms %q; the policy of this CAS Client allows %q", acceptable, allowed)
}

// encryptionAlgorithm maps the CEK suites that the EST server accepts for a
// Retrieval against the policy, and returns the first entry of the policy
// among them. It is an error when the EST server does not accept any of the
// allowed CEK suites.
func (p policy) encryptionAlgorithm(acceptable []string) (caapiv1.EncryptionAlgorithm, error) {
	allowed := make([]string, 0, len(p.cekSuites))
	for _, suite := range p.cekSuites {
		if slices.Contains(acceptable, suite.name) {
			return suite.caapi, nil
		}
		allowed = append(allowed, suite.name)
	}
	return caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_UNSPECIFIED, status.Errorf(codes.FailedPrecondition,
		"the EST server accepts the CEK suites %q; the policy of this CAS Client allows %q", acceptable, allowed)
}
