package main

import (
	"fmt"
	"slices"

	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"github.com/globalsign/est"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// policy lists the CSK algorithms and the CEK algorithms that this CAS Client
// allows, each list in the order of preference. An initiation answers with the
// first entry of a list that the EST server accepts.
type policy struct {
	cskAlgorithms []cskAlgorithm
	cekAlgorithms []cekAlgorithm
}

// cskAlgorithm is a CSK algorithm: its name in acceptable_csk of the EST
// profile, and its value in CAAPI.
type cskAlgorithm struct {
	name  string
	caapi caapiv1.SigningAlgorithm
}

// cekAlgorithm is a CEK algorithm: its name in acceptable_cek of the EST
// profile, and its value in CAAPI.
type cekAlgorithm struct {
	name  string
	caapi caapiv1.EncryptionAlgorithm
}

// policyAlgorithm is a CSK algorithm or a CEK algorithm, with its name in the
// EST profile.
type policyAlgorithm interface {
	algorithmName() string
}

func (a cskAlgorithm) algorithmName() string {
	return a.name
}

func (a cekAlgorithm) algorithmName() string {
	return a.name
}

// supportedCSKAlgorithms lists every CSK algorithm that both the EST profile
// and CAAPI define, in the order of the default policy.
var supportedCSKAlgorithms = []cskAlgorithm{
	{name: est.SigECDSAP256SHA256, caapi: caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P256},
}

// supportedCEKAlgorithms lists every CEK algorithm that both the EST profile
// and CAAPI define, in the order of the default policy: MLKEM768-P256, the
// hybrid KEM of the hpke-base container, first and ECDH P-256 second.
var supportedCEKAlgorithms = []cekAlgorithm{
	{name: est.AcceptableCEKMLKEM768P256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_MLKEM768_P256},
	{name: est.AcceptableCEKDHKEMP256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256},
}

// defaultPolicy allows every algorithm that both the EST profile and CAAPI
// define: ECDSA P-256 for the CSK and, for the CEK, MLKEM768-P256, the hybrid
// KEM of the hpke-base container, first and ECDH P-256 second.
func defaultPolicy() policy {
	return policy{
		cskAlgorithms: slices.Clone(supportedCSKAlgorithms),
		cekAlgorithms: slices.Clone(supportedCEKAlgorithms),
	}
}

// newPolicy returns the policy that allows the CSK algorithms and the CEK
// algorithms that the two lists name, each list in the order of preference. A
// nil list stands for the list of the default policy. It is an error when a
// list is empty, when it names an algorithm that this CAS Client does not
// support, or when it names an algorithm twice.
func newPolicy(allowedCSKAlgorithms, allowedCEKAlgorithms []string) (policy, error) {
	p := defaultPolicy()
	if allowedCSKAlgorithms != nil {
		algorithms, err := allowedAlgorithms("CSK", allowedCSKAlgorithms, supportedCSKAlgorithms)
		if err != nil {
			return policy{}, err
		}
		p.cskAlgorithms = algorithms
	}
	if allowedCEKAlgorithms != nil {
		algorithms, err := allowedAlgorithms("CEK", allowedCEKAlgorithms, supportedCEKAlgorithms)
		if err != nil {
			return policy{}, err
		}
		p.cekAlgorithms = algorithms
	}
	return p, nil
}

// allowedAlgorithms returns the supported algorithms that the list names, in
// the order of the list. The kind is CSK or CEK, for the text of an error.
func allowedAlgorithms[A policyAlgorithm](kind string, names []string, supported []A) ([]A, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("the list of allowed %s algorithms is empty", kind)
	}
	supportedNames := make([]string, 0, len(supported))
	for _, algorithm := range supported {
		supportedNames = append(supportedNames, algorithm.algorithmName())
	}
	allowed := make([]A, 0, len(names))
	for i, name := range names {
		position := slices.Index(supportedNames, name)
		if position < 0 {
			return nil, fmt.Errorf("%q is not a %s algorithm that this CAS Client supports; the supported %s algorithms are %q", name, kind, kind, supportedNames)
		}
		if slices.Contains(names[:i], name) {
			return nil, fmt.Errorf("the %s algorithm %q is listed twice", kind, name)
		}
		allowed = append(allowed, supported[position])
	}
	return allowed, nil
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

// encryptionAlgorithm maps the CEK algorithms that the EST server accepts for
// a Retrieval against the policy, and returns the first entry of the policy
// among them. It is an error when the EST server does not accept any of the
// allowed CEK algorithms.
func (p policy) encryptionAlgorithm(acceptable []string) (caapiv1.EncryptionAlgorithm, error) {
	allowed := make([]string, 0, len(p.cekAlgorithms))
	for _, algorithm := range p.cekAlgorithms {
		if slices.Contains(acceptable, algorithm.name) {
			return algorithm.caapi, nil
		}
		allowed = append(allowed, algorithm.name)
	}
	return caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_UNSPECIFIED, status.Errorf(codes.FailedPrecondition,
		"the EST server accepts the CEK algorithms %q; the policy of this CAS Client allows %q", acceptable, allowed)
}
