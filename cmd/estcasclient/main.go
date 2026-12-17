package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"

	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"github.com/globalsign/est"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// bindingHash is the hash of the binding value that the request declares.
const bindingHash = "sha512"

// conduit serves CAAPI over one EST server, with the policy for the CSK
// algorithms and the CEK algorithms that it allows.
type conduit struct {
	caapiv1.UnimplementedCredentialAcquisitionServiceServer
	est    *est.Client
	policy policy
}

// newConduit serves CAAPI over the EST server of client, with the policy for
// the CSK algorithms and the CEK algorithms.
func newConduit(client *est.Client, p policy) *conduit {
	return &conduit{est: client, policy: p}
}

var credentialTypes = map[caapiv1.CredentialType]string{
	caapiv1.CredentialType_CREDENTIAL_TYPE_JWT:     est.CredentialTypeJWT,
	caapiv1.CredentialType_CREDENTIAL_TYPE_PSK:     est.CredentialTypePSK,
	caapiv1.CredentialType_CREDENTIAL_TYPE_API_KEY: est.CredentialTypeAPIKey,
	caapiv1.CredentialType_CREDENTIAL_TYPE_X509:    est.CredentialTypeX509,
	caapiv1.CredentialType_CREDENTIAL_TYPE_WIC:     est.CredentialTypeWIC,
	caapiv1.CredentialType_CREDENTIAL_TYPE_WIT:     est.CredentialTypeWIT,
}

var freshnessKinds = map[string]caapiv1.FreshnessKind{
	est.FreshnessAbsentNone:      caapiv1.FreshnessKind_FRESHNESS_KIND_ABSENT_NONE,
	est.FreshnessAbsentTimestamp: caapiv1.FreshnessKind_FRESHNESS_KIND_ABSENT_TIMESTAMP,
	est.FreshnessAbsentEpoch:     caapiv1.FreshnessKind_FRESHNESS_KIND_ABSENT_EPOCH,
	est.FreshnessPresentNonce:    caapiv1.FreshnessKind_FRESHNESS_KIND_PRESENT_NONCE,
	est.FreshnessPresentEpoch:    caapiv1.FreshnessKind_FRESHNESS_KIND_PRESENT_EPOCH,
}

// freshnessKindName is the name of a Freshness Kind as the EST profile spells
// it. A Freshness Kind that is not defined by TACRA is an error.
func freshnessKindName(kind caapiv1.FreshnessKind) (string, error) {
	for name, value := range freshnessKinds {
		if value == kind {
			return name, nil
		}
	}
	return "", status.Errorf(codes.InvalidArgument, "Freshness Kind %v is not defined by TACRA", kind)
}

func credentialType(t caapiv1.CredentialType) (string, error) {
	name, ok := credentialTypes[t]
	if !ok {
		return "", status.Errorf(codes.InvalidArgument, "Credential Type %v is not defined by TACRA", t)
	}
	return name, nil
}

// grpcError turns a refusal of the EST server into the gRPC status that the
// CAI reads, with the reason that the EST server gave.
func grpcError(err error) error {
	var refusal est.Error
	if !errors.As(err, &refusal) {
		return status.Error(codes.Unavailable, err.Error())
	}
	switch refusal.StatusCode() {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		return status.Error(codes.InvalidArgument, refusal.Error())
	case http.StatusNotFound:
		return status.Error(codes.NotFound, refusal.Error())
	case http.StatusUnprocessableEntity:
		// A Credential Type that is not supported for the Target: gRPC defines
		// Unimplemented as not supported in this service.
		return status.Error(codes.Unimplemented, refusal.Error())
	case http.StatusForbidden, http.StatusUnauthorized:
		return status.Error(codes.PermissionDenied, refusal.Error())
	case http.StatusTooManyRequests:
		return status.Error(codes.ResourceExhausted, refusal.Error())
	default:
		return status.Error(codes.Unavailable, refusal.Error())
	}
}

func optional(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

// InitiateRemoteAttestation is attest-initiate.
func (c *conduit) InitiateRemoteAttestation(ctx context.Context, in *caapiv1.InitiateCredentialAcquistionRequest) (*caapiv1.InitiateCredentialAcquisitionResponse, error) {
	name, err := credentialType(in.GetCredentialType())
	if err != nil {
		return nil, err
	}
	answer, err := c.est.InitiateRemoteAttestation(ctx, in.GetTarget(), name, in.GetCredentialHint())
	if err != nil {
		return nil, grpcError(err)
	}
	return c.initiation(answer)
}

// initiation is the answer of attest-initiate as CAAPI carries it. Only Enroll
// and Retrieve mechanisms are supported by TACRA. The answer is an error when
// it names another mechanism, when it names a Freshness Kind that is not
// defined by TACRA, or when it does not name any CSK algorithm or CEK
// algorithm that the policy allows.
func (c *conduit) initiation(answer *est.AttestationInitiateResponse) (*caapiv1.InitiateCredentialAcquisitionResponse, error) {
	kind, ok := freshnessKinds[answer.FreshnessKind]
	if !ok {
		return nil, status.Errorf(codes.Unavailable, "the EST server answered the Freshness Kind %q, which is not defined by TACRA", answer.FreshnessKind)
	}
	out := &caapiv1.InitiateCredentialAcquisitionResponse{FreshnessKind: kind}
	if len(answer.Handle) > 0 {
		out.FreshnessHandle = answer.Handle
	}
	switch answer.Mechanism {
	case est.MechanismEnroll:
		algorithm, err := c.policy.signingAlgorithm(answer.AcceptableCSK)
		if err != nil {
			return nil, err
		}
		out.Mode = caapiv1.CredentialAcquisitionMode_ACQUISITION_ENROLL
		out.SigningAlgorithm = algorithm.Enum()
	case est.MechanismRetrieve:
		algorithm, err := c.policy.encryptionAlgorithm(answer.AcceptableCEK)
		if err != nil {
			return nil, err
		}
		out.Mode = caapiv1.CredentialAcquisitionMode_ACQUISITION_RETRIEVE
		out.EncryptionAlgorithm = algorithm.Enum()
	default:
		return nil, status.Errorf(codes.Unavailable, "the EST server answered the mechanism %q; the allowed mechanisms are %s and %s",
			answer.Mechanism, est.MechanismEnroll, est.MechanismRetrieve)
	}
	return out, nil
}

// EnrollCredential is attest-enroll.
func (c *conduit) EnrollCredential(ctx context.Context, in *caapiv1.EnrollCredentialRequest) (*caapiv1.EnrollCredentialResponse, error) {
	name, err := credentialType(in.GetCredentialType())
	if err != nil {
		return nil, err
	}
	kind, err := freshnessKindName(in.GetFreshnessKind())
	if err != nil {
		return nil, err
	}
	certificate, err := c.est.EnrollCredential(ctx, &est.AttestedEnrollmentRequest{
		Target:         in.GetTarget(),
		CredentialType: name,
		FreshnessKind:  kind,
		Handle:         in.GetFreshnessElement(),
		CSR:            in.GetCsr(),
		Evidence:       in.GetEvidence(),
		Binding:        est.Binding{Method: est.BindingInput, Hash: bindingHash},
		Profile:        in.GetEvidenceProfile(),
		CredentialHint: optional(in.CredentialHint),
	})
	if err != nil {
		return nil, grpcError(err)
	}
	// The credential goes back as a PEM certificate bundle, which here holds a single certificate.
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	return &caapiv1.EnrollCredentialResponse{PlaintextCredential: bundle}, nil
}

// RetrieveCredential is attest-retrieve. The container goes back to the CAI as
// the EST server answered it. An answer without a container is an error.
func (c *conduit) RetrieveCredential(ctx context.Context, in *caapiv1.RetrieveCredentialRequest) (*caapiv1.RetrieveCredentialResponse, error) {
	name, err := credentialType(in.GetCredentialType())
	if err != nil {
		return nil, err
	}
	kind, err := freshnessKindName(in.GetFreshnessKind())
	if err != nil {
		return nil, err
	}
	sealed, err := c.est.RetrieveCredentialRaw(ctx, &est.AttestedRetrievalRequest{
		Target:         in.GetTarget(),
		CredentialType: name,
		FreshnessKind:  kind,
		Handle:         in.GetFreshnessElement(),
		CEKPub:         in.GetCekPub(),
		Evidence:       in.GetEvidence(),
		Binding:        est.Binding{Method: est.BindingInput, Hash: bindingHash},
		Profile:        in.GetEvidenceProfile(),
		CredentialHint: optional(in.CredentialHint),
	})
	if err != nil {
		return nil, grpcError(err)
	}
	if len(sealed) == 0 {
		return nil, status.Error(codes.Unavailable, "the EST server answered attest-retrieve without a container")
	}
	return &caapiv1.RetrieveCredentialResponse{WrappedCredential: sealed}, nil
}

func main() {
	listen := envOr("EST_CLIENT_LISTEN", ":9090")
	server := envOr("EST_SERVER", "localhost:8443")
	anchorPath := os.Getenv("EST_SERVER_CA")
	if anchorPath == "" {
		fail("EST_SERVER_CA is required: the certificate under which the EST server serves TLS")
	}
	anchor, err := os.ReadFile(anchorPath)
	if err != nil {
		fail("EST_SERVER_CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(anchor) {
		fail("EST_SERVER_CA: no certificate in %s", anchorPath)
	}
	p, err := policyFromEnvironment()
	if err != nil {
		fail("%v", err)
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fail("listen %s: %v", listen, err)
	}
	s := grpc.NewServer()
	caapiv1.RegisterCredentialAcquisitionServiceServer(s, newConduit(&est.Client{Host: server, ExplicitAnchor: pool}, p))
	fmt.Printf("EST Client: CAAPI on %s, EST server %s\n", listen, server)
	if err := s.Serve(ln); err != nil {
		fail("EST Client failed: %v", err)
	}
}

// The variables of the environment that set the policy: each is a JSON array
// of algorithm names, in the order of preference.
const (
	envAllowedCSK = "EST_CLIENT_ALLOWED_CSK"
	envAllowedCEK = "EST_CLIENT_ALLOWED_CEK"
)

// policyFromEnvironment returns the policy that the environment sets. A
// variable that is not set, or is set to the empty string, stands for the
// list of the default policy.
func policyFromEnvironment() (policy, error) {
	allowedCSKAlgorithms, err := allowedList(envAllowedCSK)
	if err != nil {
		return policy{}, err
	}
	allowedCEKAlgorithms, err := allowedList(envAllowedCEK)
	if err != nil {
		return policy{}, err
	}
	p, err := newPolicy(allowedCSKAlgorithms, allowedCEKAlgorithms)
	if err != nil {
		return policy{}, fmt.Errorf("%s and %s: %w", envAllowedCSK, envAllowedCEK, err)
	}
	return p, nil
}

// allowedList reads a list of algorithm names from a variable of the
// environment. The list is nil when the variable is not set or is set to the
// empty string. It is an error when the value is not a JSON array of strings.
func allowedList(key string) ([]string, error) {
	value := os.Getenv(key)
	if value == "" {
		return nil, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(value), &names); err != nil {
		return nil, fmt.Errorf("%s is not a JSON array of algorithm names: %w", key, err)
	}
	if names == nil {
		return nil, fmt.Errorf("%s is not a JSON array of algorithm names: it is null", key)
	}
	return names, nil
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
