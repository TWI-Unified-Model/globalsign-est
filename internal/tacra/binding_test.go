package tacra

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"slices"
	"testing"

	"github.com/globalsign/est"
)

// The hardware vector of the TACRA Binding: the present-nonce Enrollment of a run on an AMD SEV-SNP guest on Google
// Cloud (20261223T211451Z), whose REPORT_DATA equals SHA-512(binding_input). The report was verified to the AMD root.
func TestBindingValueHardwareVector(t *testing.T) {
	handle, _ := hex.DecodeString("cb1ec84e9bd927c0f7e77d9925b5f91219a7255912c8dc38e65cbdd19e7668a1")
	subject, _ := hex.DecodeString("3081d130780201003016311430120603550403130b706c6174666f726d72756e3059301306072a8648ce3d020106082a8648ce3d030107034200047d34f0b408ec4ffa7d88e32aabbd35f67ab0e3ef2255e956725e9431e8ac7b49f028340dcd5a891c759854ef12416b4516c8f60c051202cfe0c41686fe291550a000300a06082a8648ce3d0403020349003046022100b13194eba720dc4dd0233674a3e4005c02800fcd21832a8469429a577927183c022100a855d7f0dfe6e9f46d2c533a9768f4abf6768d5f14519a2ce7186fddfd4ca307")
	reportData, _ := hex.DecodeString("5df3e398092d68ea2e733c7408f445bb3e9ec47c2f0ff90c9604fb8fe461b9a3f71fcf488cb03bebae0d9447b28fdeb5cae0fa9c9493ae78a17c3ad6cffdd873")
	const target = "https://vault.example/secrets/db"
	ciphers := []string{"ecdsa-p384-sha384", "ecdsa-p256-sha256"}
	if len(subject) != 212 || len(reportData) != 64 {
		t.Fatalf("vector: subject %d octets, REPORT_DATA %d", len(subject), len(reportData))
	}
	if got := bindingValue(handle, target, subject, ciphers); !bytes.Equal(got, reportData) {
		t.Fatalf("binding value %x, expected REPORT_DATA %x", got, reportData)
	}
	if got := est.BindingDigest(handle, target, subject, ciphers); !bytes.Equal(got, reportData) {
		t.Fatalf("est.BindingDigest %x differs from REPORT_DATA: the mock and the backend are meant to bind one way", got)
	}
}

// The binding: four length-prefixed values, the freshness element, the Target, the subject and the list of acceptable
// algorithms, where each name on the list is length-prefixed as well; the same octets that est.BindingDigest of the
// mock computes.
func TestBindingValueFourValues(t *testing.T) {
	handle, subject := []byte("a Handle"), []byte("a CSR")
	const target = "https://db.tacra.example"
	ciphers := []string{"ab", "c"}
	var list []byte
	for _, name := range ciphers {
		list = binary.BigEndian.AppendUint32(list, uint32(len(name)))
		list = append(list, name...)
	}
	var in []byte
	for _, v := range [][]byte{handle, []byte(target), subject, list} {
		in = binary.BigEndian.AppendUint32(in, uint32(len(v)))
		in = append(in, v...)
	}
	expected := sha512.Sum512(in)
	if got := bindingValue(handle, target, subject, ciphers); !bytes.Equal(got, expected[:]) {
		t.Fatalf("binding value %x, expected %x", got, expected)
	}
	if got := est.BindingDigest(handle, target, subject, ciphers); !bytes.Equal(got, expected[:]) {
		t.Fatalf("est.BindingDigest %x differs from the value of the backend %x: one layout is meant", got, expected)
	}
	if bytes.Equal(bindingValue(handle, target, subject, ciphers), bindingValue(handle, "https://other.tacra.example", subject, ciphers)) {
		t.Fatal("the Target is not bound")
	}
	for name, other := range map[string][]string{
		"the boundary between the two names moved": {"a", "bc"},
		"the two names joined":                     {"abc"},
		"the two names in the other order":         {"c", "ab"},
		"the list without its first name":          {"c"},
		"an empty list":                            nil,
	} {
		if bytes.Equal(bindingValue(handle, target, subject, other), expected[:]) {
			t.Fatalf("%s: the binding value is the same", name)
		}
	}
}

// The server keeps, for each Target, the list of acceptable algorithms that the latest attest-initiate response
// carried: acceptable_csk for Enrollment and acceptable_cek for Retrieval.
func TestKeptCiphers(t *testing.T) {
	b := &Backend{ciphers: map[string][]string{}}
	const enroll, retrieve = "https://db-nonce.tacra.example", "https://ledger-nonce.tacra.example"
	if _, err := b.keptCiphers(enroll); status(err) != http.StatusBadRequest {
		t.Fatalf("a Target without an attest-initiate: %v", err)
	}
	csk := []string{"ecdsa-p384-sha384", est.SigECDSAP256SHA256}
	cek := []string{est.AcceptableCEKMLKEM768P256, est.AcceptableCEKDHKEMP256}
	b.keepCiphers(enroll, &est.AttestationInitiateResponse{Mechanism: est.MechanismEnroll, AcceptableCSK: csk})
	b.keepCiphers(retrieve, &est.AttestationInitiateResponse{Mechanism: est.MechanismRetrieve, AcceptableCEK: cek})
	if got, err := b.keptCiphers(enroll); err != nil || !slices.Equal(got, csk) {
		t.Fatalf("Enrollment: %q, %v", got, err)
	}
	if got, err := b.keptCiphers(retrieve); err != nil || !slices.Equal(got, cek) {
		t.Fatalf("Retrieval: %q, %v", got, err)
	}
	// a later attest-initiate for the Target replaces the list
	b.keepCiphers(enroll, &est.AttestationInitiateResponse{Mechanism: est.MechanismEnroll, AcceptableCSK: csk[1:]})
	if got, err := b.keptCiphers(enroll); err != nil || !slices.Equal(got, csk[1:]) {
		t.Fatalf("after a later attest-initiate: %q, %v", got, err)
	}
}
