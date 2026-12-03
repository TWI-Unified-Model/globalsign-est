package cas

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"github.com/TWI-Unified-Model/tacra/casserver"
	"github.com/TWI-Unified-Model/tacra/constants"
	"github.com/globalsign/est"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A refusal of the plug-in names its reason as a gRPC status. The EST server answers with the HTTP status of the
// same reason and the same text.
func TestRefusal(t *testing.T) {
	if refusal(nil) != nil {
		t.Fatal("no error must stay no error")
	}
	for _, c := range []struct {
		name   string
		err    error
		status int
		text   string
	}{
		{"a request that is not well formed", status.Error(codes.InvalidArgument, "CSR must be specified"), http.StatusBadRequest, "CSR must be specified"},
		{"a Target or a Freshness Handle that is not known", status.Error(codes.NotFound, "unknown Freshness Handle"), http.StatusNotFound, "unknown Freshness Handle"},
		{"a refusal of policy or of attestation", status.Error(codes.PermissionDenied, "remote attestation failed"), http.StatusForbidden, "remote attestation failed"},
		{"a Credential Type that is not supported for the Target", status.Error(codes.Unimplemented, "not supported"), http.StatusUnprocessableEntity, "not supported"},
		{"too many requests", status.Error(codes.ResourceExhausted, "slow down"), http.StatusTooManyRequests, "slow down"},
		{"a Verifier that does not answer", status.Error(codes.Unavailable, "the Verifier is unavailable"), http.StatusServiceUnavailable, "the Verifier is unavailable"},
		{"any other status of the plug-in", status.Error(codes.Internal, "encoding the container"), http.StatusInternalServerError, "encoding the container"},
		{"an error that is not a status", errors.New("ohno"), http.StatusInternalServerError, "ohno"},
		{"an error that already carries an HTTP status", fail(http.StatusBadGateway, "no certificate"), http.StatusBadGateway, "no certificate"},
	} {
		got, ok := refusal(c.err).(est.Error)
		if !ok {
			t.Errorf("%s: the refusal does not carry an HTTP status", c.name)
			continue
		}
		if got.StatusCode() != c.status || got.Error() != c.text {
			t.Errorf("%s: got %d %q; expected %d %q", c.name, got.StatusCode(), got.Error(), c.status, c.text)
		}
	}
}

// launchMeasurement stands for the launch measurement of an admitted Workload in the policy for a Target. The plug-in
// reads it as hex. This test does not appraise any Evidence, so the value is short and is not compared with any
// measurement.
const launchMeasurement = "a0a1a2"

// A Target in enroll mode needs a Credential Authority: this EST server has no CA of its own.
func TestNewRefusesEnrollWithoutACredentialAuthority(t *testing.T) {
	cfg := &Config{Config: casserver.Config{
		Target: map[string]*casserver.TargetConfig{
			"https://server.example": {Mode: constants.CredentialAcquisitionModeEnroll, Verifiers: []string{"veraison"}, Measurements: []string{launchMeasurement}},
		},
	}}
	const expected = `credential_acquisition: Target "https://server.example" is in enroll mode and no credential_authority is configured`
	_, err := New(cfg, logrus.New())
	if err == nil || err.Error() != expected {
		t.Fatalf("got %v; expected the error %q", err, expected)
	}
}

// The classic EST resources are not offered by this backend; cacerts answers when ca_certs names certificates.
func TestClassicResources(t *testing.T) {
	ctx := context.Background()
	const classic = "this EST server provisions credentials only through the attest-* resources"
	notOffered := func(name string, err error) {
		t.Helper()
		refused, ok := err.(est.Error)
		if !ok || refused.StatusCode() != http.StatusNotImplemented || refused.Error() != classic {
			t.Errorf("%s: got %v; expected 501 %q", name, err, classic)
		}
	}
	b := &Backend{}
	_, err := b.CACerts(ctx, "", nil)
	notOffered("cacerts without ca_certs", err)
	_, err = b.Enroll(ctx, nil, "", nil)
	notOffered("simpleenroll", err)
	_, err = b.Reenroll(ctx, nil, nil, "", nil)
	notOffered("simplereenroll", err)
	_, _, err = b.ServerKeyGen(ctx, nil, "", nil)
	notOffered("serverkeygen", err)
	_, _, _, err = b.TPMEnroll(ctx, nil, nil, nil, nil, "", nil)
	notOffered("tpmenroll", err)
	if attrs, err := b.CSRAttrs(ctx, "", nil); err != nil || len(attrs.OIDs) != 0 || len(attrs.Attributes) != 0 {
		t.Errorf("csrattrs: got %+v, %v; expected no attributes", attrs, err)
	}

	chain := []*x509.Certificate{{Raw: []byte{1}}, {Raw: []byte{2}}}
	b.cacerts = chain
	got, err := b.CACerts(ctx, "", nil)
	if err != nil || len(got) != 2 || got[0] != chain[0] || got[1] != chain[1] {
		t.Errorf("cacerts: got %v, %v; expected the certificates of ca_certs", got, err)
	}
}

// The certificate of an Enrollment is the first of the chain that the Credential Authority returned. An empty chain,
// or octets that are not a certificate, are refused with 502 and their reason.
func TestLeaf(t *testing.T) {
	_, err := leaf(nil)
	if refused, ok := err.(est.Error); !ok || refused.StatusCode() != http.StatusBadGateway || refused.Error() != "the Credential Authority returned no certificate" {
		t.Errorf("an empty chain: got %v", err)
	}
	// The text ends with the error of the Go parser, which differs between versions of Go: the test compares what
	// this backend writes.
	const notACertificate = "the Credential Authority returned octets that are not a certificate: "
	_, err = leaf([][]byte{{0x30, 0x00}})
	if refused, ok := err.(est.Error); !ok || refused.StatusCode() != http.StatusBadGateway || !strings.HasPrefix(refused.Error(), notACertificate) {
		t.Errorf("octets that are not a certificate: got %v; expected 502 and a text that begins %q", err, notACertificate)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client.example"}},
		&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client.example"}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := leaf([][]byte{der, {0x30, 0x00}})
	if err != nil || certificate.Subject.CommonName != "client.example" {
		t.Errorf("a chain of two: got %v, %v; expected the first certificate", certificate, err)
	}
}
