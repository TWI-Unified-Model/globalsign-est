package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"github.com/globalsign/est"
	"github.com/globalsign/est/internal/mockca"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	enrollTarget   = "https://enroll.example"
	retrieveTarget = "https://retrieve.example"
)

// testConduit is the EST Client in front of an EST server over TLS that answers the three attest operations with the
// mock CA, the mock TEE provider and the mock Verifier of this repository: one Target in enroll mode, one in retrieve
// mode.
func testConduit(t *testing.T) (*conduit, *ecdsa.PrivateKey) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	provider, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := mockca.NewTransient()
	if err != nil {
		t.Fatal(err)
	}
	attested := mockca.NewAttested(ca, []mockca.TargetPolicy{
		{Name: enrollTarget, Mechanism: est.MechanismEnroll, FreshnessKind: est.FreshnessPresentNonce, CredentialTypes: []string{est.CredentialTypeX509}},
		{Name: retrieveTarget, Mechanism: est.MechanismRetrieve, FreshnessKind: est.FreshnessPresentNonce, CredentialTypes: []string{est.CredentialTypeAPIKey}},
	}, &provider.PublicKey)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "EST server"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := ca.Enroll(ctx, csr, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	caCerts, err := ca.CACerts(ctx, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	router, err := est.NewRouter(&est.ServerConfig{CA: attested, Timeout: 10 * time.Second, AllowedHosts: []string{"localhost"}, RateLimit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(router)
	chain := [][]byte{serverCert.Raw}
	for _, c := range caCerts[:len(caCerts)-1] {
		chain = append(chain, c.Raw)
	}
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: serverKey, Leaf: serverCert}}}
	s.StartTLS()
	t.Cleanup(s.Close)

	roots := x509.NewCertPool()
	roots.AddCert(caCerts[len(caCerts)-1])
	host := strings.TrimPrefix(s.URL, "https://")
	return newConduit(&est.Client{Host: host, ExplicitAnchor: roots, HostHeader: "localhost:" + strings.Split(host, ":")[1]}), provider
}

// Enroll through CAAPI: Initiate answers with the mode, the Freshness Handle and the CSK algorithm, and Enroll
// returns the certificate of the key of the CSR as PEM.
func TestEnrollThroughCAAPI(t *testing.T) {
	c, provider := testConduit(t)
	ctx := context.Background()

	initiated, err := c.InitiateRemoteAttestation(ctx, &caapiv1.InitiateCredentialAcquistionRequest{Target: enrollTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_X509})
	if err != nil {
		t.Fatalf("Initiate: %v", err)
	}
	if initiated.GetMode() != caapiv1.CredentialAcquisitionMode_ACQUISITION_ENROLL || initiated.GetFreshnessKind() != caapiv1.FreshnessKind_FRESHNESS_KIND_PRESENT_NONCE ||
		len(initiated.GetFreshnessHandle()) == 0 || initiated.SigningAlgorithm == nil || initiated.GetSigningAlgorithm() != caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P256 {
		t.Fatalf("Initiate answered %v", initiated)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "workload"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := est.NewMockEvidence(provider, est.FreshnessPresentNonce, initiated.GetFreshnessHandle(), enrollTarget, csr)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := c.EnrollCredential(ctx, &caapiv1.EnrollCredentialRequest{
		Target: enrollTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_X509,
		FreshnessKind: initiated.GetFreshnessKind(), FreshnessElement: initiated.GetFreshnessHandle(),
		Csr: csr, Evidence: evidence, EvidenceProfile: proto.String(est.MockEATProfileType),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	block, rest := pem.Decode(enrolled.GetPlaintextCredential())
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatalf("Enroll returned no PEM certificate: %q", enrolled.GetPlaintextCredential())
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if public, ok := certificate.PublicKey.(*ecdsa.PublicKey); !ok || !public.Equal(&key.PublicKey) {
		t.Fatal("the certificate does not certify the key of the CSR")
	}

	// The same Evidence a second time: the EST server refuses. The description is the body of its answer as it wrote
	// it: the HTTP status, the reason and a line end.
	_, err = c.EnrollCredential(ctx, &caapiv1.EnrollCredentialRequest{
		Target: enrollTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_X509,
		FreshnessKind: initiated.GetFreshnessKind(), FreshnessElement: initiated.GetFreshnessHandle(),
		Csr: csr, Evidence: evidence, EvidenceProfile: proto.String(est.MockEATProfileType),
	})
	requireStatus(t, err, codes.InvalidArgument, "400 handle replay detected\n")
}

// Retrieve through CAAPI: Initiate names the CEK algorithm, and Retrieve returns the container as the EST server
// answered it, which the CEK opens. The CEK of this test is a P-256 key, so the policy of its CAS Client allows ECDH
// P-256 alone, and Initiate names that algorithm although the EST server accepts MLKEM768-P256 too.
func TestRetrieveThroughCAAPI(t *testing.T) {
	c, provider := testConduit(t)
	c.policy = policy{cekAlgorithms: []cekAlgorithm{{name: est.AcceptableCEKDHKEMP256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256}}}
	ctx := context.Background()

	initiated, err := c.InitiateRemoteAttestation(ctx, &caapiv1.InitiateCredentialAcquistionRequest{Target: retrieveTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_API_KEY})
	if err != nil {
		t.Fatalf("Initiate: %v", err)
	}
	if initiated.GetMode() != caapiv1.CredentialAcquisitionMode_ACQUISITION_RETRIEVE || len(initiated.GetFreshnessHandle()) == 0 ||
		initiated.EncryptionAlgorithm == nil || initiated.GetEncryptionAlgorithm() != caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256 {
		t.Fatalf("Initiate answered %v", initiated)
	}

	cek, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cekPub, err := x509.MarshalPKIXPublicKey(cek.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := est.NewMockEvidence(provider, est.FreshnessPresentNonce, initiated.GetFreshnessHandle(), retrieveTarget, cekPub)
	if err != nil {
		t.Fatal(err)
	}
	retrieved, err := c.RetrieveCredential(ctx, &caapiv1.RetrieveCredentialRequest{
		Target: retrieveTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_API_KEY,
		FreshnessKind: initiated.GetFreshnessKind(), FreshnessElement: initiated.GetFreshnessHandle(),
		CekPub: cekPub, Evidence: evidence, EvidenceProfile: proto.String(est.MockEATProfileType),
	})
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	var sealed est.EncryptedCredentialBundle
	if err := json.Unmarshal(retrieved.GetWrappedCredential(), &sealed); err != nil {
		t.Fatalf("Retrieve returned no container: %v", err)
	}
	if _, err := sealed.Open(cek, cekPub, retrieveTarget, initiated.GetFreshnessHandle(), ""); err != nil {
		t.Fatalf("the CEK does not open the container: %v", err)
	}
}

func TestInitiateRefusals(t *testing.T) {
	c, _ := testConduit(t)
	ctx := context.Background()

	_, err := c.InitiateRemoteAttestation(ctx, &caapiv1.InitiateCredentialAcquistionRequest{Target: enrollTarget, CredentialType: caapiv1.CredentialType(99)})
	requireStatus(t, err, codes.InvalidArgument, "Credential Type 99 is not defined by TACRA")
	// A Target that the EST server does not support: its refusal reaches the caller with its status and its reason.
	_, err = c.InitiateRemoteAttestation(ctx, &caapiv1.InitiateCredentialAcquistionRequest{Target: "https://unknown.example", CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_X509})
	requireStatus(t, err, codes.NotFound, "404 target \"https://unknown.example\" is not supported\n")
}

// A Freshness Kind that is not defined by TACRA does not reach the EST server: the second call is refused.
func TestFreshnessKindOfARequest(t *testing.T) {
	c, _ := testConduit(t)
	ctx := context.Background()

	_, err := c.EnrollCredential(ctx, &caapiv1.EnrollCredentialRequest{Target: enrollTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_X509, FreshnessKind: caapiv1.FreshnessKind(99)})
	requireStatus(t, err, codes.InvalidArgument, "Freshness Kind 99 is not defined by TACRA")
	_, err = c.RetrieveCredential(ctx, &caapiv1.RetrieveCredentialRequest{Target: retrieveTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_API_KEY})
	requireStatus(t, err, codes.InvalidArgument, "Freshness Kind FRESHNESS_KIND_UNSPECIFIED is not defined by TACRA")
}

// An answer of attest-retrieve without a container is an error, not a credential.
func TestRetrieveWithoutAContainer(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/est-attest-bundle+json")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	c := newConduit(&est.Client{Host: strings.TrimPrefix(s.URL, "https://"), ExplicitAnchor: roots})

	_, err := c.RetrieveCredential(context.Background(), &caapiv1.RetrieveCredentialRequest{
		Target: retrieveTarget, CredentialType: caapiv1.CredentialType_CREDENTIAL_TYPE_API_KEY,
		FreshnessKind: caapiv1.FreshnessKind_FRESHNESS_KIND_PRESENT_NONCE, FreshnessElement: []byte("0123456789abcdef"),
		CekPub: []byte("cek_pub"), Evidence: []byte("evidence"),
	})
	requireStatus(t, err, codes.Unavailable, "the EST server answered attest-retrieve without a container")
}

type refused struct{ status int }

func (r refused) StatusCode() int { return r.status }
func (r refused) Error() string   { return "refused" }
func (r refused) RetryAfter() int { return 0 }

// A refusal of the EST server reaches the CAAPI caller as the gRPC status of the same reason.
func TestGRPCError(t *testing.T) {
	for _, c := range []struct {
		err  error
		code codes.Code
	}{
		{refused{http.StatusBadRequest}, codes.InvalidArgument},
		{refused{http.StatusRequestEntityTooLarge}, codes.InvalidArgument},
		{refused{http.StatusUnsupportedMediaType}, codes.InvalidArgument},
		{refused{http.StatusNotFound}, codes.NotFound},
		{refused{http.StatusUnprocessableEntity}, codes.Unimplemented},
		{refused{http.StatusForbidden}, codes.PermissionDenied},
		{refused{http.StatusUnauthorized}, codes.PermissionDenied},
		{refused{http.StatusTooManyRequests}, codes.ResourceExhausted},
		{refused{http.StatusServiceUnavailable}, codes.Unavailable},
		{refused{http.StatusInternalServerError}, codes.Unavailable},
		{errors.New("connection refused"), codes.Unavailable},
	} {
		if got := status.Code(grpcError(c.err)); got != c.code {
			t.Errorf("%v: got %v; expected %v", c.err, got, c.code)
		}
	}
}

// requireStatus checks the gRPC code and the whole description of an error.
func requireStatus(t *testing.T, err error, code codes.Code, description string) {
	t.Helper()
	if got := status.Convert(err); err == nil || got.Code() != code || got.Message() != description {
		t.Errorf("got %v; expected %v: %s", err, code, description)
	}
}

// The answer of attest-initiate reaches CAAPI with the mode of its mechanism, and with the CSK algorithm or the CEK
// algorithm that the policy chose.
func TestInitiation(t *testing.T) {
	c := newConduit(nil)
	handle := []byte("0123456789abcdef") // a Freshness Handle of 16 octets, the shortest that TACRA allows

	enroll, err := c.initiation(&est.AttestationInitiateResponse{
		FreshnessKind: est.FreshnessPresentNonce, Handle: handle, Mechanism: est.MechanismEnroll,
		AcceptableCSK: []string{est.SigECDSAP256SHA256},
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if enroll.GetMode() != caapiv1.CredentialAcquisitionMode_ACQUISITION_ENROLL || enroll.GetFreshnessKind() != caapiv1.FreshnessKind_FRESHNESS_KIND_PRESENT_NONCE ||
		string(enroll.GetFreshnessHandle()) != string(handle) || enroll.SigningAlgorithm == nil ||
		enroll.GetSigningAlgorithm() != caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P256 || enroll.EncryptionAlgorithm != nil {
		t.Errorf("enroll: the initiation answered %v", enroll)
	}

	retrieve, err := c.initiation(&est.AttestationInitiateResponse{
		FreshnessKind: est.FreshnessAbsentTimestamp, Mechanism: est.MechanismRetrieve,
		AcceptableCEK: []string{est.AcceptableCEKDHKEMP256, est.AcceptableCEKMLKEM768P256},
	})
	if err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	if retrieve.GetMode() != caapiv1.CredentialAcquisitionMode_ACQUISITION_RETRIEVE || retrieve.GetFreshnessKind() != caapiv1.FreshnessKind_FRESHNESS_KIND_ABSENT_TIMESTAMP ||
		retrieve.FreshnessHandle != nil || retrieve.SigningAlgorithm != nil || retrieve.EncryptionAlgorithm == nil ||
		retrieve.GetEncryptionAlgorithm() != caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_MLKEM768_P256 {
		t.Errorf("retrieve: the initiation answered %v", retrieve)
	}
}

// An answer of attest-initiate that TACRA does not define, or that the policy does not allow, is an error that names
// what the EST server answered and what is allowed. The mechanism "renew", the Freshness Kind "present-counter", the
// CSK algorithm "ecdsa-p384-sha384" and the CEK algorithm with X25519 are invented for these cases: TACRA does not define
// them.
func TestInitiationErrors(t *testing.T) {
	c := newConduit(nil)
	for _, tt := range []struct {
		name        string
		answer      *est.AttestationInitiateResponse
		code        codes.Code
		description string
	}{
		{
			name:        "a mechanism that is not supported by TACRA",
			answer:      &est.AttestationInitiateResponse{FreshnessKind: est.FreshnessPresentNonce, Mechanism: "renew"},
			code:        codes.Unavailable,
			description: `the EST server answered the mechanism "renew"; the allowed mechanisms are enroll and retrieve`,
		},
		{
			name: "a Freshness Kind that is not defined by TACRA",
			answer: &est.AttestationInitiateResponse{
				FreshnessKind: "present-counter", Mechanism: est.MechanismEnroll, AcceptableCSK: []string{est.SigECDSAP256SHA256},
			},
			code:        codes.Unavailable,
			description: `the EST server answered the Freshness Kind "present-counter", which is not defined by TACRA`,
		},
		{
			name: "enroll: the EST server does not accept any of the allowed CSK algorithms",
			answer: &est.AttestationInitiateResponse{
				FreshnessKind: est.FreshnessPresentNonce, Mechanism: est.MechanismEnroll, AcceptableCSK: []string{"ecdsa-p384-sha384"},
			},
			code:        codes.FailedPrecondition,
			description: `the EST server accepts the CSK algorithms ["ecdsa-p384-sha384"]; the policy of this CAS Client allows ["ecdsa-p256-sha256"]`,
		},
		{
			name:        "enroll: the EST server does not name any CSK algorithm",
			answer:      &est.AttestationInitiateResponse{FreshnessKind: est.FreshnessPresentNonce, Mechanism: est.MechanismEnroll},
			code:        codes.FailedPrecondition,
			description: `the EST server accepts the CSK algorithms []; the policy of this CAS Client allows ["ecdsa-p256-sha256"]`,
		},
		{
			name: "retrieve: the EST server does not accept any of the allowed CEK algorithms",
			answer: &est.AttestationInitiateResponse{
				FreshnessKind: est.FreshnessPresentNonce, Mechanism: est.MechanismRetrieve, AcceptableCEK: []string{"DHKEM(X25519, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"},
			},
			code: codes.FailedPrecondition,
			description: `the EST server accepts the CEK algorithms ["DHKEM(X25519, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]; ` +
				`the policy of this CAS Client allows ["MLKEM768-P256+HKDF-SHA256+AES-256-GCM" "DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]`,
		},
		{
			name:   "retrieve: the EST server does not name any CEK algorithm",
			answer: &est.AttestationInitiateResponse{FreshnessKind: est.FreshnessPresentNonce, Mechanism: est.MechanismRetrieve},
			code:   codes.FailedPrecondition,
			description: `the EST server accepts the CEK algorithms []; ` +
				`the policy of this CAS Client allows ["MLKEM768-P256+HKDF-SHA256+AES-256-GCM" "DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, err := c.initiation(tt.answer)
			requireStatus(t, err, tt.code, tt.description)
			if out != nil {
				t.Errorf("an answer came with the error: %v", out)
			}
		})
	}
}

// The policy decides, not the order in which the EST server lists what it accepts: the first allowed CEK algorithm
// that the EST server accepts is the one of the Retrieval.
func TestPolicyOrder(t *testing.T) {
	hybrid, p256 := defaultPolicy().cekAlgorithms[0], defaultPolicy().cekAlgorithms[1]
	both := []string{est.AcceptableCEKDHKEMP256, est.AcceptableCEKMLKEM768P256}
	for _, tt := range []struct {
		name       string
		policy     policy
		acceptable []string
		expect     caapiv1.EncryptionAlgorithm
	}{
		{"MLKEM768-P256 first, and the EST server accepts both", policy{cekAlgorithms: []cekAlgorithm{hybrid, p256}}, both, hybrid.caapi},
		{"MLKEM768-P256 first, and the EST server accepts ECDH P-256 only", policy{cekAlgorithms: []cekAlgorithm{hybrid, p256}}, both[:1], p256.caapi},
		{"ECDH P-256 first, and the EST server accepts both", policy{cekAlgorithms: []cekAlgorithm{p256, hybrid}}, both, p256.caapi},
		{"ECDH P-256 only, and the EST server accepts both", policy{cekAlgorithms: []cekAlgorithm{p256}}, both, p256.caapi},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := tt.policy.encryptionAlgorithm(tt.acceptable); err != nil || got != tt.expect {
				t.Errorf("got %v and %v; expected %v", got, err, tt.expect)
			}
		})
	}

	// A policy that allows MLKEM768-P256 only does not fall back to an algorithm that it does not list.
	_, err := policy{cekAlgorithms: []cekAlgorithm{hybrid}}.encryptionAlgorithm(both[:1])
	requireStatus(t, err, codes.FailedPrecondition, `the EST server accepts the CEK algorithms ["DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]; `+
		`the policy of this CAS Client allows ["MLKEM768-P256+HKDF-SHA256+AES-256-GCM"]`)
}

// Every entry of the default policy has a name and a value that CAAPI defines, and each name is listed once.
func TestDefaultPolicy(t *testing.T) {
	p := defaultPolicy()
	if len(p.cskAlgorithms) == 0 || len(p.cekAlgorithms) == 0 {
		t.Fatalf("the default policy allows %d CSK algorithms and %d CEK algorithms", len(p.cskAlgorithms), len(p.cekAlgorithms))
	}
	seen := map[string]bool{}
	for _, algorithm := range p.cskAlgorithms {
		if _, defined := caapiv1.SigningAlgorithm_name[int32(algorithm.caapi)]; !defined || algorithm.caapi == caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_UNSPECIFIED || algorithm.name == "" || seen[algorithm.name] {
			t.Errorf("the CSK algorithm %q -> %v", algorithm.name, algorithm.caapi)
		}
		seen[algorithm.name] = true
	}
	for _, algorithm := range p.cekAlgorithms {
		if _, defined := caapiv1.EncryptionAlgorithm_name[int32(algorithm.caapi)]; !defined || algorithm.caapi == caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_UNSPECIFIED || algorithm.name == "" || seen[algorithm.name] {
			t.Errorf("the CEK algorithm %q -> %v", algorithm.name, algorithm.caapi)
		}
		seen[algorithm.name] = true
	}
}

// Every EST Freshness Kind has one CAAPI Freshness Kind, and back.
func TestFreshnessKinds(t *testing.T) {
	if len(freshnessKinds) != len(caapiv1.FreshnessKind_name)-1 {
		t.Fatalf("%d EST Freshness Kinds for %d CAAPI Freshness Kinds", len(freshnessKinds), len(caapiv1.FreshnessKind_name)-1)
	}
	for name, kind := range freshnessKinds {
		if got, err := freshnessKindName(kind); err != nil || got != name {
			t.Errorf("%s -> %v -> %q, %v", name, kind, got, err)
		}
	}
	_, err := freshnessKindName(caapiv1.FreshnessKind_FRESHNESS_KIND_UNSPECIFIED)
	requireStatus(t, err, codes.InvalidArgument, "Freshness Kind FRESHNESS_KIND_UNSPECIFIED is not defined by TACRA")
}
