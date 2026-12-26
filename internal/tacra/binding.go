package tacra

import (
	"crypto/sha512"
	"encoding/binary"
)

// bindingValue is SHA-512 of the binding input of the TACRA section "Binding Credential Keys to Evidence": the
// freshness element, the Target, the subject and the list of acceptable algorithms, each preceded by its length as a
// 32-bit big-endian integer. The binding does not cover an identifier of any party.
//
//	binding_input = len32(handle) || handle || len32(target) || target || len32(subject) || subject
//	             || len32(ciphers) || ciphers
//
// ciphers is the list of acceptable algorithms that attest-initiate returned: for each algorithm on the list,
// len32(name) || name, where name is the name of the algorithm. The value is the nonce of the Verifier session: the
// Verifier finds it in the Evidence, and the RATS Relying Party recomputes it. est.BindingDigest of the mock computes
// the same octets (binding_test.go).
func bindingValue(handle []byte, target string, subject []byte, ciphers []string) []byte {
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
	sum := sha512.Sum512(in)
	return sum[:]
}
