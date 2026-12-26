package tacra

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/globalsign/est"
)

// certFile writes the certificate of a TLS server of the test, the trust anchor of the TLS client that the EST server
// builds for it.
func certFile(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.pem")
	block := &pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), caFileMode); err != nil {
		t.Fatal(err)
	}
	return path
}

// In Passport the nonce of the Verifier session is the binding value over the list of acceptable algorithms that
// attest-initiate returned for the Target. The RATS Relying Party and the Verifier are TLS servers of the test: the
// RATS Relying Party answers attest-initiate with a list of two algorithms, and the Verifier records the nonce of the
// session that the EST server requests and refuses the session.
func TestVerifierSessionNonceCoversTheList(t *testing.T) {
	const target = "https://db-none.tacra.example"
	ciphers := []string{"ecdsa-p384-sha384", est.SigECDSAP256SHA256}
	relyingParty := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tacra/v1/initiate" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(gatewayInitiation{FreshnessKind: est.FreshnessAbsentNone,
			Mode: est.MechanismEnroll, AcceptableCSK: ciphers})
	}))
	defer relyingParty.Close()
	nonces := make(chan string, 2)
	verifier := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonces <- r.URL.Query().Get("nonce")
		http.Error(w, "the session is refused", http.StatusInternalServerError)
	}))
	defer verifier.Close()

	b, err := New(Config{
		Verifiers: map[string]Verifier{"veraison": {URL: verifier.URL, CA: certFile(t, verifier), Provider: "sev_guest"}},
		RelyingParties: map[string]RelyingParty{"ca": {URL: relyingParty.URL, CA: certFile(t, relyingParty),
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
	if rec.Code != http.StatusOK {
		t.Fatalf("attest-initiate: %d %q", rec.Code, rec.Body.String())
	}

	// The Evidence is a TSM report with the provider field only: the server reads that field to choose the Verifier.
	csr := []byte("a CSR that the server forwards unopened")
	evidence, err := cbor.Marshal(map[string]string{"provider": "sev_guest"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"target": target, "freshness_kind": est.FreshnessAbsentNone,
		"csr":      base64.RawURLEncoding.EncodeToString(csr),
		"evidence": base64.RawURLEncoding.EncodeToString(evidence),
		"binding":  map[string]string{"method": est.BindingInput, "hash": "sha512"}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/.well-known/est/attest-enroll", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/est-attest-enroll+json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got, expected := rec.Body.String(), "503 verifier refused a session: HTTP 500\n"; rec.Code != http.StatusServiceUnavailable || got != expected {
		t.Fatalf("attest-enroll with a Verifier that refuses the session: %d %q, expected %q", rec.Code, got, expected)
	}

	expected := base64.URLEncoding.EncodeToString(bindingValue(nil, target, csr, ciphers))
	select {
	case got := <-nonces:
		if got != expected {
			t.Fatalf("the nonce of the Verifier session is %q, expected the binding value over the list of attest-initiate, %q", got, expected)
		}
	default:
		t.Fatal("the EST server did not request a Verifier session")
	}
}

// An answer of the RATS Relying Party to attest-initiate that does not carry the list of acceptable algorithms for its
// mode is refused with 502. The RATS Relying Party is a TLS server of the test.
func TestInitiateAnswerWithoutTheList(t *testing.T) {
	const target = "https://db-none.tacra.example"
	relyingParty := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(gatewayInitiation{FreshnessKind: est.FreshnessAbsentNone, Mode: est.MechanismEnroll})
	}))
	defer relyingParty.Close()
	b, err := New(Config{
		RelyingParties: map[string]RelyingParty{"ca": {URL: relyingParty.URL, CA: certFile(t, relyingParty),
			Mode: est.MechanismEnroll, RATSModel: backgroundCheck}},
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
	if got, expected := rec.Body.String(), "502 RATS Relying Party ca: enroll without acceptable_csk\n"; rec.Code != http.StatusBadGateway || got != expected {
		t.Fatalf("attest-initiate: %d %q, expected %q", rec.Code, got, expected)
	}
}
