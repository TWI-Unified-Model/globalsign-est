package est_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/globalsign/est"
	"github.com/globalsign/est/internal/mockca"
)

// The mock path end to end, through the wire: attest-initiate, attest-enroll
// and attest-retrieve for every Freshness Kind against this fork's mock CA,
// mock TEE and mock Verifier, and the refusals a changed input meets. The
// requests cross the wire as a client's do, so the profile's syntax rules apply
// to them (attest_syntax.go).

const (
	flowEpochMarker = "epoch-2026-10-11"
	flowMaxAge      = 120 // seconds: the policy's window for absent-timestamp
	flowStaleBy     = 10 * time.Minute
	flowBindingHash = "sha512"
	flowWorkloadCN  = "workload"
	flowOtherCN     = "other"
	flowOtherTarget = "https://elsewhere.example"
	flowServerCN    = "mock flow EST server"
	flowRateLimit   = 1000
	flowHint        = "payments" // a Credential Hint, for a credential group of its own
)

var flowKinds = []string{
	est.FreshnessPresentNonce, est.FreshnessPresentEpoch, est.FreshnessAbsentEpoch,
	est.FreshnessAbsentTimestamp, est.FreshnessAbsentNone,
}

func flowEnrollTarget(kind string) string {
	return "https://db-" + kind + ".example"
}

func flowRetrieveTarget(kind string) string {
	return "https://ledger-" + kind + ".example"
}

// mockFlow is the attested mock CA behind an EST server over TLS, with a
// server certificate from that CA, and a client that trusts the CA.
type mockFlow struct {
	client   *est.Client
	provider *ecdsa.PrivateKey
	issuer   *x509.Certificate
	// ciphers is the list of acceptable algorithms that the latest
	// attest-initiate returned; the mock Evidence binds it
	ciphers []string
}

// flowCEKPub is CEKpub as the request carries it for a P-256 CEK: the DER SubjectPublicKeyInfo.
func flowCEKPub(t *testing.T, cek *ecdh.PrivateKey) []byte {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(cek.PublicKey())
	if err != nil {
		t.Fatalf("CEKpub: %v", err)
	}
	return spki
}

func newMockFlow(t *testing.T) *mockFlow {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	provider, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate mock provider key: %v", err)
	}
	// One Target per Freshness Kind and mechanism: the CAS decides both per
	// Target, opaquely to the Attester.
	var targets []mockca.TargetPolicy
	for _, kind := range flowKinds {
		targets = append(targets,
			mockca.TargetPolicy{
				Name: flowEnrollTarget(kind), Mechanism: est.MechanismEnroll, FreshnessKind: kind,
				EpochMarker: flowEpochMarker, MaxAge: flowMaxAge, CredentialTypes: []string{est.CredentialTypeX509},
			},
			mockca.TargetPolicy{
				Name: flowRetrieveTarget(kind), Mechanism: est.MechanismRetrieve, FreshnessKind: kind,
				EpochMarker: flowEpochMarker, MaxAge: flowMaxAge,
				CredentialTypes: []string{est.CredentialTypeAPIKey, est.CredentialTypeX509},
			},
		)
	}
	ca, err := mockca.NewTransient()
	if err != nil {
		t.Fatalf("failed to create mock CA: %v", err)
	}
	attested := mockca.NewAttested(ca, targets, &provider.PublicKey)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate EST server key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: flowServerCN},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}, serverKey)
	if err != nil {
		t.Fatalf("failed to create EST server certificate request: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("failed to parse EST server certificate request: %v", err)
	}
	serverCert, err := ca.Enroll(ctx, csr, "", nil)
	if err != nil {
		t.Fatalf("failed to enroll for EST server certificate: %v", err)
	}
	caCerts, err := ca.CACerts(ctx, "", nil)
	if err != nil {
		t.Fatalf("failed to obtain CA certificates: %v", err)
	}

	router, err := est.NewRouter(&est.ServerConfig{
		CA: attested, Timeout: testTimeout, AllowedHosts: []string{"localhost"}, RateLimit: flowRateLimit,
	})
	if err != nil {
		t.Fatalf("failed to create router: %v", err)
	}
	s := httptest.NewUnstartedServer(router)
	// The server presents its certificate with the CA's intermediates; the
	// client trusts the root.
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
	client := &est.Client{Host: host, ExplicitAnchor: roots, HostHeader: "localhost:" + strings.Split(host, ":")[1]}
	return &mockFlow{client: client, provider: provider, issuer: caCerts[0]}
}

// handle is the freshness element the Attester binds for kind, after
// attest-initiate for the Target: the Handle the EST server returned for the
// present kinds, the epoch marker the Attester holds, its own clock's
// timestamp element, or nothing.
func (f *mockFlow) handle(t *testing.T, target, credentialType, kind string) []byte {
	t.Helper()
	return f.handleWithHint(t, target, credentialType, "", kind)
}

func (f *mockFlow) handleWithHint(t *testing.T, target, credentialType, credentialHint, kind string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	resp, err := f.client.InitiateRemoteAttestation(ctx, target, credentialType, credentialHint)
	if err != nil {
		t.Fatalf("attest-initiate for %s: %v", target, err)
	}
	if resp.FreshnessKind != kind {
		t.Fatalf("attest-initiate for %s: freshness kind %q, want %q", target, resp.FreshnessKind, kind)
	}
	f.ciphers = resp.AcceptableCSK
	if resp.Mechanism == est.MechanismRetrieve {
		f.ciphers = resp.AcceptableCEK
	}
	switch kind {
	case est.FreshnessPresentNonce, est.FreshnessPresentEpoch:
		if len(resp.Handle) == 0 {
			t.Fatalf("attest-initiate for %s: no Handle with %s", target, kind)
		}
		return []byte(resp.Handle)
	case est.FreshnessAbsentEpoch:
		return []byte(flowEpochMarker)
	case est.FreshnessAbsentTimestamp:
		return est.TimestampElement(time.Now())
	}
	return nil
}

func (f *mockFlow) evidence(t *testing.T, kind string, handle []byte, target string, subject []byte) []byte {
	t.Helper()
	evidence, err := est.NewMockEvidence(f.provider, kind, handle, target, subject, f.ciphers)
	if err != nil {
		t.Fatalf("failed to create mock Evidence: %v", err)
	}
	return evidence
}

func (f *mockFlow) enroll(kind string, handle, csr, evidence []byte) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	return f.client.EnrollCredential(ctx, &est.AttestedEnrollmentRequest{
		Target: flowEnrollTarget(kind), CredentialType: est.CredentialTypeX509, FreshnessKind: kind,
		Handle: handle, CSR: csr, Evidence: evidence,
		Binding: est.Binding{Method: est.BindingInput, Hash: flowBindingHash}, Profile: est.MockEATProfileType,
	})
}

func (f *mockFlow) retrieve(kind string, handle, cekPub, evidence []byte) (*est.EncryptedCredentialBundle, error) {
	return f.retrieveAs(kind, est.CredentialTypeAPIKey, nil, handle, cekPub, evidence)
}

func (f *mockFlow) retrieveAs(kind, credentialType string, hint *string, handle, cekPub, evidence []byte) (*est.EncryptedCredentialBundle, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	return f.client.RetrieveCredential(ctx, &est.AttestedRetrievalRequest{
		Target: flowRetrieveTarget(kind), CredentialType: credentialType, FreshnessKind: kind,
		Handle: handle, CEKPub: cekPub, Evidence: evidence,
		Binding: est.Binding{Method: est.BindingInput, Hash: flowBindingHash}, Profile: est.MockEATProfileType,
		CredentialHint: hint,
	})
}

// retrieveX509 acquires an x.509 credential by retrieval for the Target of
// kind, with a CEK of its own, and opens the container; it returns the bundle
// and the Evidence the request carried.
func (f *mockFlow) retrieveX509(t *testing.T, kind string, hint *string) (*est.CredentialBundle, []byte, string) {
	t.Helper()
	target := flowRetrieveTarget(kind)
	cek, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate CEK: %v", err)
	}
	cekPub := flowCEKPub(t, cek)
	handle := f.handle(t, target, est.CredentialTypeX509, kind)
	evidence := f.evidence(t, kind, handle, target, cekPub)
	sealed, err := f.retrieveAs(kind, est.CredentialTypeX509, hint, handle, cekPub, evidence)
	if err != nil {
		t.Fatalf("retrieval of an x.509 credential: %v", err)
	}
	hintText := ""
	if hint != nil {
		hintText = *hint
	}
	bundle, err := sealed.Open(cek, cekPub, target, handle, hintText)
	if err != nil {
		t.Fatalf("container does not open under the CEK: %v", err)
	}
	return bundle, evidence, sealed.AAD.GroupID
}

func flowCSR(t *testing.T, commonName string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}}, key)
	if err != nil {
		t.Fatalf("failed to create certificate request: %v", err)
	}
	return csr
}

func requireRefusal(t *testing.T, err error, reason string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("expected a refusal mentioning %q, got: %v", reason, err)
	}
}

// TestMockFlowEnroll: for every Freshness Kind, Evidence bound to another CSR
// or to another Target is refused, and the honest enrollment yields a
// certificate for the CSR's subject from the mock CA.
// Evidence bound to another list of acceptable algorithms is refused as well.
func TestMockFlowEnroll(t *testing.T) {
	f := newMockFlow(t)
	for _, kind := range flowKinds {
		t.Run(kind, func(t *testing.T) {
			target := flowEnrollTarget(kind)
			csr := flowCSR(t, flowWorkloadCN)

			handle := f.handle(t, target, est.CredentialTypeX509, kind)
			_, err := f.enroll(kind, handle, flowCSR(t, flowOtherCN), f.evidence(t, kind, handle, target, csr))
			requireRefusal(t, err, "not bound")

			handle = f.handle(t, target, est.CredentialTypeX509, kind)
			_, err = f.enroll(kind, handle, csr, f.evidence(t, kind, handle, flowOtherTarget, csr))
			requireRefusal(t, err, "not bound")

			// Evidence bound to the list without its first algorithm: a conduit
			// that removed the algorithm on the way to the Attester leaves such a
			// list.
			handle = f.handle(t, target, est.CredentialTypeX509, kind)
			changed, err := est.NewMockEvidence(f.provider, kind, handle, target, csr, f.ciphers[1:])
			if err != nil {
				t.Fatalf("failed to create mock Evidence: %v", err)
			}
			_, err = f.enroll(kind, handle, csr, changed)
			requireRefusal(t, err, "not bound")

			handle = f.handle(t, target, est.CredentialTypeX509, kind)
			cert, err := f.enroll(kind, handle, csr, f.evidence(t, kind, handle, target, csr))
			if err != nil {
				t.Fatalf("enrollment: %v", err)
			}
			if cert.Subject.CommonName != flowWorkloadCN {
				t.Fatalf("certificate for %q, want %q", cert.Subject.CommonName, flowWorkloadCN)
			}
			if err := cert.CheckSignatureFrom(f.issuer); err != nil {
				t.Fatalf("certificate not from the mock CA: %v", err)
			}
		})
	}
}

// TestMockFlowRetrieve: for every Freshness Kind, the container is sealed to
// the CEK the request carried, names the Target and the handle it was made
// for, opens under no other key, and releases the Credential Type the request
// named. A container anyone else sealed to the same CEK opens too: the
// profile carries no origin authentication, its accepted risk.
// Evidence bound to the list of acceptable algorithms without its most
// preferred algorithm is refused.
func TestMockFlowRetrieve(t *testing.T) {
	f := newMockFlow(t)
	for _, kind := range flowKinds {
		t.Run(kind, func(t *testing.T) {
			target := flowRetrieveTarget(kind)
			cek, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("failed to generate CEK: %v", err)
			}
			cekPub := flowCEKPub(t, cek)
			handle := f.handle(t, target, est.CredentialTypeAPIKey, kind)
			downgraded, err := est.NewMockEvidence(f.provider, kind, handle, target, cekPub, f.ciphers[1:])
			if err != nil {
				t.Fatalf("failed to create mock Evidence: %v", err)
			}
			_, err = f.retrieve(kind, handle, cekPub, downgraded)
			requireRefusal(t, err, "not bound")

			handle = f.handle(t, target, est.CredentialTypeAPIKey, kind)
			sealed, err := f.retrieve(kind, handle, cekPub, f.evidence(t, kind, handle, target, cekPub))
			if err != nil {
				t.Fatalf("retrieval: %v", err)
			}
			if sealed.Container != est.BundleContainer || sealed.Suite != est.BundleSuiteDHKEMP256 {
				t.Fatalf("container %q with suite %+v, want %q with %+v", sealed.Container, sealed.Suite, est.BundleContainer, est.BundleSuiteDHKEMP256)
			}
			if string(sealed.AAD.Target) != target || !bytes.Equal(sealed.AAD.Handle, handle) {
				t.Fatalf("container for %q with handle %x, want %q with %x", sealed.AAD.Target, sealed.AAD.Handle, target, handle)
			}
			bundle, err := sealed.Open(cek, cekPub, target, handle, "")
			if err != nil {
				t.Fatalf("container does not open under the CEK: %v", err)
			}
			if sealed.AAD.GroupID == "" || len(bundle.CredentialItems) != 1 || bundle.CredentialItems[0].Type != est.CredentialTypeAPIKey {
				t.Fatalf("bundle %+v, container of group %q: want one api-key item", bundle.CredentialItems, sealed.AAD.GroupID)
			}
			other, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("failed to generate another CEK: %v", err)
			}
			if _, err := sealed.Open(other, flowCEKPub(t, other), target, handle, ""); err == nil {
				t.Fatal("container opened under another CEK")
			}
			if _, err := sealed.Open(cek, cekPub, target, []byte("other"), ""); !errors.Is(err, est.ErrBundleAAD) {
				t.Fatalf("container accepted for another freshness element: %v", err)
			}
			// the suite member must be one the profile sets, and the one CEKpub's encoding names
			wrongSuite := *sealed
			wrongSuite.Suite = est.BundleSuiteMLKEM768P256
			if _, err := wrongSuite.Open(cek, cekPub, target, handle, ""); !errors.Is(err, est.ErrBundleContainer) {
				t.Fatalf("container with another suite member accepted: %v", err)
			}
			// the accepted risk of the profile: the EST client or server saw CEKpub and can seal a container of
			// its own to it, which opens, and the Attester cannot tell who sealed it
			planted := &est.CredentialBundle{CredentialItems: []est.CredentialItem{
				est.NewCredentialItem(est.CredentialTypeAPIKey, []byte("the intermediary's key")),
			}}
			substituted, err := est.SealCredentialBundle(planted, "another-group", cekPub, handle, target, "")
			if err != nil {
				t.Fatalf("sealing a container as the intermediary: %v", err)
			}
			got, err := substituted.Open(cek, cekPub, target, handle, "")
			if err != nil {
				t.Fatalf("the intermediary's container does not open, but the profile accepts that it does: %v", err)
			}
			if len(got.CredentialItems) != 1 || got.CredentialItems[0].Value != planted.CredentialItems[0].Value {
				t.Fatalf("the intermediary's container opened to %+v", got.CredentialItems)
			}
			// the hybrid suite: an MLKEM768-P256 CEK, carried as its encapsulation key
			hybrid, err := hpke.MLKEM768P256().GenerateKey()
			if err != nil {
				t.Fatalf("failed to generate an MLKEM768-P256 CEK: %v", err)
			}
			hybridPub := hybrid.PublicKey().Bytes()
			handle = f.handle(t, target, est.CredentialTypeAPIKey, kind)
			sealed, err = f.retrieve(kind, handle, hybridPub, f.evidence(t, kind, handle, target, hybridPub))
			if err != nil {
				t.Fatalf("retrieval with an MLKEM768-P256 CEK: %v", err)
			}
			if sealed.Suite != est.BundleSuiteMLKEM768P256 || len(sealed.Enc) != 1153 {
				t.Fatalf("suite %+v with enc of %d octets, want MLKEM768-P256 with 1153", sealed.Suite, len(sealed.Enc))
			}
			if _, err := sealed.Open(hybrid, hybridPub, target, handle, ""); err != nil {
				t.Fatalf("the hybrid container does not open under its CEK: %v", err)
			}
		})
	}
}

// TestMockFlowCredentialTypeNotSupported: a credential_type the RATS Relying
// Party does not support for the Target is refused with 422, at attest-initiate
// and on the second leg alike, and the body names the ones it supports; a wic
// this mock does not mint yet. On the second leg the attestation comes first:
// Evidence that fails appraisal is refused with 403 whatever the type asked.
func TestMockFlowCredentialTypeNotSupported(t *testing.T) {
	f := newMockFlow(t)
	kind := est.FreshnessPresentNonce
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	for _, c := range []struct{ target, credentialType string }{
		{flowEnrollTarget(kind), est.CredentialTypeWIC},
		{flowRetrieveTarget(kind), est.CredentialTypePSK},
	} {
		_, err := f.client.InitiateRemoteAttestation(ctx, c.target, c.credentialType, "")
		var estErr est.Error
		if !errors.As(err, &estErr) || estErr.StatusCode() != http.StatusUnprocessableEntity {
			t.Fatalf("attest-initiate for %s with %s: %v, want 422", c.target, c.credentialType, err)
		}
		if !strings.Contains(err.Error(), "supported:") {
			t.Fatalf("the 422 body names no supported credential types: %v", err)
		}
	}
	// a Target the server does not serve is a resource it does not have: 404
	_, err := f.client.InitiateRemoteAttestation(ctx, "https://nobody.example", est.CredentialTypeX509, "")
	var notFound est.Error
	if !errors.As(err, &notFound) || notFound.StatusCode() != http.StatusNotFound {
		t.Fatalf("attest-initiate for a Target not supported: %v, want 404", err)
	}
	// a type the initiate did not carry is a mismatch with the attest-initiate: 400
	target := flowRetrieveTarget(kind)
	cek, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate CEK: %v", err)
	}
	cekPub := flowCEKPub(t, cek)
	handle := f.handle(t, target, est.CredentialTypeAPIKey, kind)
	_, err = f.retrieveAs(kind, est.CredentialTypeX509, nil, handle, cekPub, f.evidence(t, kind, handle, target, cekPub))
	var estErr est.Error
	if !errors.As(err, &estErr) || estErr.StatusCode() != http.StatusBadRequest {
		t.Fatalf("attest-retrieve with a credential_type its attest-initiate did not carry: %v, want 400", err)
	}
	// an attest-initiate without a type lets the second leg name one: a type the
	// Target does not support is 422, but only after the Evidence passed; the
	// same request with Evidence that fails appraisal is 403
	handle = f.handle(t, target, "", kind)
	_, err = f.retrieveAs(kind, est.CredentialTypePSK, nil, handle, cekPub, f.evidence(t, kind, handle, target, cekPub))
	if !errors.As(err, &estErr) || estErr.StatusCode() != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "supported:") {
		t.Fatalf("attest-retrieve with a credential_type the Target does not support, Evidence good: %v, want 422 naming the supported types", err)
	}
	handle = f.handle(t, target, "", kind)
	bad := f.evidence(t, kind, handle, target, cekPub)
	bad[len(bad)-1] ^= 0xff
	_, err = f.retrieveAs(kind, est.CredentialTypePSK, nil, handle, cekPub, bad)
	if !errors.As(err, &estErr) || estErr.StatusCode() != http.StatusForbidden {
		t.Fatalf("attest-retrieve with a credential_type the Target does not support, Evidence bad: %v, want 403 (attestation first)", err)
	}
}

// TestMockFlowPrivateKeyNotCredentialType: private-key is not a Credential Type. An attest-initiate that names it is
// refused with 400, like any other value of credential_type that the profile does not define.
func TestMockFlowPrivateKeyNotCredentialType(t *testing.T) {
	f := newMockFlow(t)
	kind := est.FreshnessPresentNonce
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	for _, target := range []string{flowEnrollTarget(kind), flowRetrieveTarget(kind)} {
		_, err := f.client.InitiateRemoteAttestation(ctx, target, "private-key", "")
		var estErr est.Error
		if !errors.As(err, &estErr) || estErr.StatusCode() != http.StatusBadRequest {
			t.Fatalf("attest-initiate for %s with the credential_type private-key: %v, expected 400", target, err)
		}
	}
}

// TestMockFlowRetrieveX509Credential: attest-retrieve of an x.509 credential
// releases, in the container sealed to the CEK, a certificate the mock CA
// issued to the attested workload, the PKCS#8 private key that matches it and
// the CA's chain; a replica of the workload (the same Evidence profile and
// Credential Hint) is given the same credential, another Credential Hint a
// credential of another group.
func TestMockFlowRetrieveX509Credential(t *testing.T) {
	f := newMockFlow(t)
	kind := est.FreshnessPresentNonce
	bundle, evidence, group := f.retrieveX509(t, kind, nil)

	// the items, each of the Credential Type x509: the certificate, its private key (the format pkcs8) and the CA
	// chain (the purpose "ca"), every value the base64url of the octets it carries
	var leaf, keyDER []byte
	var chain []*x509.Certificate
	for _, item := range bundle.CredentialItems {
		octets, err := item.Bytes()
		if err != nil {
			t.Fatalf("item %q: %v", item.Type, err)
		}
		switch {
		case item.Type == est.CredentialTypeX509 && item.Format == "" && len(item.Purpose) == 0:
			leaf = octets
		case item.Type == est.CredentialTypeX509 && len(item.Purpose) == 1 && item.Purpose[0] == "ca":
			c, err := x509.ParseCertificate(octets)
			if err != nil {
				t.Fatalf("CA chain: %v", err)
			}
			chain = append(chain, c)
		case item.Type == est.CredentialTypeX509 && item.Format == est.CredentialItemFormatPKCS8 && len(item.Purpose) == 0:
			keyDER = octets
		default:
			t.Fatalf("an item the mock Secret Vault does not release: %+v", item)
		}
	}
	if len(leaf) == 0 || len(keyDER) == 0 || len(chain) == 0 {
		t.Fatalf("bundle without the certificate, its key or the CA chain: %v", bundle.CredentialItems)
	}

	// the certificate: issued to the attested workload, by the mock CA
	cert, err := x509.ParseCertificate(leaf)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	claims, err := est.VerifyMockEvidence(evidence, &f.provider.PublicKey)
	if err != nil {
		t.Fatalf("the request's Evidence: %v", err)
	}
	attested := claims.Issuer + ":" + hex.EncodeToString(claims.PCRs[est.MockTEEWorkloadPCR])
	if cert.Subject.CommonName != attested {
		t.Fatalf("certificate for %q, want the attested workload %q", cert.Subject.CommonName, attested)
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])
	for _, c := range chain[:len(chain)-1] {
		intermediates.AddCert(c)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates}); err != nil {
		t.Fatalf("certificate does not verify under the bundle's CA chain: %v", err)
	}
	if !bytes.Equal(chain[0].Raw, f.issuer.Raw) {
		t.Fatal("the bundle's chain is not the mock CA's")
	}

	// the key: the private key of the certificate, able to sign
	parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("private key of type %T, want ECDSA", parsed)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("the private key does not match the certificate's public key")
	}
	digest := sha256.Sum256([]byte(flowWorkloadCN))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("signing with the released key: %v", err)
	}
	if !ecdsa.VerifyASN1(cert.PublicKey.(*ecdsa.PublicKey), digest[:], signature) {
		t.Fatal("a signature by the released key does not verify under the certificate")
	}

	// the metadata names the Target and the certificate's expiry
	if bundle.Metadata["target"] != flowRetrieveTarget(kind) {
		t.Fatalf("metadata target %q, want %q", bundle.Metadata["target"], flowRetrieveTarget(kind))
	}
	if bundle.Metadata["not_after"] != cert.NotAfter.UTC().Format(time.RFC3339) {
		t.Fatalf("metadata not_after %q, certificate expires %s", bundle.Metadata["not_after"], cert.NotAfter.UTC().Format(time.RFC3339))
	}

	// a replica of the workload is given the same credential
	again, _, againGroup := f.retrieveX509(t, kind, nil)
	if againGroup != group {
		t.Fatalf("a replica got group %q, the first %q", againGroup, group)
	}
	if !bytes.Equal(leafOf(again), cert.Raw) {
		t.Fatal("a replica got another certificate")
	}

	// another Credential Hint: another group, another certificate
	hint := flowHint
	hinted, _, hintedGroup := f.retrieveX509(t, kind, &hint)
	if hintedGroup == group {
		t.Fatalf("the Credential Hint %q did not make a group of its own", hint)
	}
	if bytes.Equal(leafOf(hinted), cert.Raw) {
		t.Fatal("the hinted group got the first group's certificate")
	}
}

// leafOf is the certificate of a released x509 bundle: the x509 item that carries no format and no purpose, where the
// private key carries the format pkcs8 and the certificates of the CA chain the purpose "ca".
func leafOf(bundle *est.CredentialBundle) []byte {
	for _, item := range bundle.CredentialItems {
		if item.Type == est.CredentialTypeX509 && item.Format == "" && len(item.Purpose) == 0 {
			octets, _ := item.Bytes()
			return octets
		}
	}
	return nil
}

// TestMockFlowPresentNonceHandleOnce: a present-nonce Handle serves one
// enrollment.
func TestMockFlowPresentNonceHandleOnce(t *testing.T) {
	f := newMockFlow(t)
	kind := est.FreshnessPresentNonce
	target := flowEnrollTarget(kind)
	csr := flowCSR(t, flowWorkloadCN)
	handle := f.handle(t, target, est.CredentialTypeX509, kind)
	if _, err := f.enroll(kind, handle, csr, f.evidence(t, kind, handle, target, csr)); err != nil {
		t.Fatalf("enrollment: %v", err)
	}
	_, err := f.enroll(kind, handle, csr, f.evidence(t, kind, handle, target, csr))
	requireRefusal(t, err, "replay")
}

// TestMockFlowAbsentTimestamp: the handle of absent-timestamp is the
// Attester's timestamp element, the one the Evidence binds and its issued-at
// repeats; Evidence older than the policy's window, a handle that is not the
// Evidence's timestamp, and a request without a handle are refused.
func TestMockFlowAbsentTimestamp(t *testing.T) {
	f := newMockFlow(t)
	kind := est.FreshnessAbsentTimestamp
	target := flowEnrollTarget(kind)
	csr := flowCSR(t, flowWorkloadCN)

	then := time.Now().Add(-flowStaleBy)
	stale, err := est.NewMockEvidenceAt(f.provider, kind, est.TimestampElement(then), target, csr, f.ciphers, then)
	if err != nil {
		t.Fatalf("failed to create stale Evidence: %v", err)
	}
	_, err = f.enroll(kind, est.TimestampElement(then), csr, stale)
	requireRefusal(t, err, "stale")

	now := time.Now()
	evidence := f.evidence(t, kind, est.TimestampElement(now), target, csr)
	_, err = f.enroll(kind, est.TimestampElement(now.Add(time.Second)), csr, evidence)
	requireRefusal(t, err, "not bound")

	_, err = f.enroll(kind, nil, csr, evidence)
	requireRefusal(t, err, "no handle with absent-timestamp")

	if _, err := est.NewMockEvidence(f.provider, kind, nil, target, csr, f.ciphers); err == nil {
		t.Fatal("mock Evidence of absent-timestamp made without a timestamp element")
	}
}

// TestMockFlowCredentialHintCorrelated: a Credential Hint named at attest-initiate
// must come back unchanged on the present-nonce second leg, and one that
// attest-initiate omitted may be named there.
func TestMockFlowCredentialHintCorrelated(t *testing.T) {
	f := newMockFlow(t)
	kind := est.FreshnessPresentNonce
	target := flowRetrieveTarget(kind)
	cek, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate CEK: %v", err)
	}
	cekPub := flowCEKPub(t, cek)
	named, other := "payments", "ledger"
	handle := f.handleWithHint(t, target, est.CredentialTypeAPIKey, named, kind)
	_, err = f.retrieveAs(kind, est.CredentialTypeAPIKey, &other, handle, cekPub, f.evidence(t, kind, handle, target, cekPub))
	requireRefusal(t, err, "credential hint")
	handle = f.handleWithHint(t, target, est.CredentialTypeAPIKey, named, kind)
	_, err = f.retrieveAs(kind, est.CredentialTypeAPIKey, nil, handle, cekPub, f.evidence(t, kind, handle, target, cekPub))
	requireRefusal(t, err, "credential hint")
	handle = f.handleWithHint(t, target, est.CredentialTypeAPIKey, named, kind)
	if _, err := f.retrieveAs(kind, est.CredentialTypeAPIKey, &named, handle, cekPub, f.evidence(t, kind, handle, target, cekPub)); err != nil {
		t.Fatalf("the hint repeated: %v", err)
	}
	handle = f.handle(t, target, est.CredentialTypeAPIKey, kind)
	if _, err := f.retrieveAs(kind, est.CredentialTypeAPIKey, &named, handle, cekPub, f.evidence(t, kind, handle, target, cekPub)); err != nil {
		t.Fatalf("a hint named only on the second leg: %v", err)
	}
}
