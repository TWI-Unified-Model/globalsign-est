package tacra

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/globalsign/est"
)

// The EST server's answers when what stands behind it does not answer: a RATS Relying Party it cannot reach (502, Bad Gateway) and,
// in the Passport model, a verifier it cannot reach (503, Service Unavailable). Each is a real failure, a TCP port
// that nothing listens on, reached through the TLS clients the server builds from its configuration.

const caFileMode = 0o600 // owner read and write

// closedPort is the address of a local TCP port that nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// caFile writes a self-signed CA certificate, the trust anchor the server's TLS clients are configured with.
func caFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caFileMode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUnreachable(t *testing.T) {
	ca := caFile(t)
	const target = "https://db-none.tacra.example"
	b, err := New(Config{
		Verifiers: map[string]Verifier{"veraison": {URL: "https://" + closedPort(t), CA: ca, Provider: "sev_guest"}},
		RelyingParties: map[string]RelyingParty{"ca": {URL: "https://" + closedPort(t), CA: ca,
			Mode: est.MechanismEnroll, Verifiers: []string{"veraison"}}},
		Targets:            map[string]string{target: "ca"},
		AcceptableEvidence: []string{"application/vnd.veraison.tsm-report+cbor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := est.NewRouter(&est.ServerConfig{CA: b})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/.well-known/est/attest-initiate?credential_type=x509&target=https%3A%2F%2Fdb-none.tacra.example", nil))
	if got, want := rec.Body.String(), "502 RATS Relying Party ca unreachable\n"; rec.Code != http.StatusBadGateway || got != want {
		t.Errorf("attest-initiate with the RATS Relying Party down: %d %q, want %q", rec.Code, got, want)
	}

	// An absent-none Enrollment, which does not carry a Handle: the server reads the TSM provider of the Evidence to choose
	// the verifier (verifierFor), so the Evidence is a TSM report with that field and nothing else.
	evidence, err := cbor.Marshal(map[string]string{"provider": "sev_guest"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"target": target, "freshness_kind": est.FreshnessAbsentNone,
		"csr":      base64.RawURLEncoding.EncodeToString([]byte("a CSR the server forwards unopened")),
		"evidence": base64.RawURLEncoding.EncodeToString(evidence),
		"binding":  map[string]string{"method": est.BindingInput, "hash": "sha512"}})
	if err != nil {
		t.Fatal(err)
	}
	enroll := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/.well-known/est/attest-enroll", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/est-attest-enroll+json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// The attest-initiate above failed, so the server does not hold a list of acceptable algorithms for the Target:
	// it cannot compute the binding value for the Verifier.
	rec = enroll()
	if got, expected := rec.Body.String(), "400 an attest-initiate has not returned a list of acceptable algorithms for this Target\n"; rec.Code != http.StatusBadRequest || got != expected {
		t.Errorf("attest-enroll before an attest-initiate returned a list: %d %q, expected %q", rec.Code, got, expected)
	}
	// With a list kept for the Target, the request reaches the Verifier.
	b.keepCiphers(target, &est.AttestationInitiateResponse{Mechanism: est.MechanismEnroll, AcceptableCSK: []string{est.SigECDSAP256SHA256}})
	rec = enroll()
	if got, want := rec.Body.String(), "503 verifier unavailable\n"; rec.Code != http.StatusServiceUnavailable || got != want {
		t.Errorf("attest-enroll with the verifier down: %d %q, want %q", rec.Code, got, want)
	}
}
