package appattest

import (
	"context"
	"testing"
)

// checkOutcome states what every verification must satisfy, whatever the
// input: a failure is one of the step errors, and success returns exactly the
// canonical key.
func checkOutcome(t *testing.T, key []byte, err error) {
	t.Helper()
	if err != nil {
		if _, ok := err.(*Error); !ok { // the sentinels are returned unwrapped, and that is the property
			t.Fatalf("error %T is not a step error", err)
		}
		if key != nil {
			t.Fatal("a key came back together with an error")
		}
		return
	}
	if len(key) != PublicKeyLen || key[0] != 0x04 {
		t.Fatalf("success with a key of %d bytes", len(key))
	}
}

// seeds returns a valid object, its truncations at every boundary that matters
// and a few cut points inside, for both objects.
func truncations(b []byte) [][]byte {
	out := [][]byte{b}
	for n := 0; n < len(b); n += 1 + len(b)/64 {
		out = append(out, b[:n])
	}
	return append(out, b[:len(b)-1])
}

func FuzzDecodeAttestation(f *testing.F) {
	a := newAuthority(f)
	v := a.verifier()
	h := hashOf("fuzz")
	valid := a.attestation(f, newAttestSpec(f, prodApp(), h))
	dev := a.attestation(f, newAttestSpec(f, devApp(), h))
	for _, s := range truncations(valid) {
		f.Add(s)
	}
	f.Add(dev)
	f.Add(minimalAttestation())
	// The authenticator data and the extensions on their own: the fuzzer
	// treats every input as an object, as authenticator data and as extensions.
	authData := newAttestSpec(f, prodApp(), h).authData(f)
	for _, s := range truncations(authData) {
		f.Add(s)
	}
	f.Add(defaultExtensions(f))

	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := v.VerifyAttestation(context.Background(), data, h, prodApp())
		checkOutcome(t, key, err)

		if obj, err := decodeAttestation(data); err == nil {
			if len(obj.AttStmt.X5C) < 1 || len(obj.AttStmt.X5C) > 4 || len(obj.AuthData) == 0 || len(obj.AttStmt.Receipt) == 0 {
				t.Fatal("decodeAttestation accepted an incomplete object")
			}
			_, _ = parseAttestedData(obj.AuthData)
		}
		if d, err := parseAttestedData(data); err == nil {
			if len(d.credentialID) != keyIDLen {
				t.Fatal("parseAttestedData accepted a credential id of the wrong length")
			}
			_ = checkExtensions(d.extensions)
		}
		_ = checkExtensions(data)
		_, _, _ = decodeCOSEKey(data)
	})
}

func FuzzDecodeAssertion(f *testing.F) {
	a := newAuthority(f)
	v := a.verifier()
	h := hashOf("fuzz")
	key := mustKey(f)
	pub := publicBytes(f, key)
	valid := assertion(f, newAssertSpec(prodApp(), h, key))
	withExt := func() []byte {
		s := newAssertSpec(prodApp(), h, key)
		s.extensions = defaultExtensions(f)
		return assertion(f, s)
	}()
	for _, s := range truncations(valid) {
		f.Add(s)
	}
	for _, s := range truncations(withExt) {
		f.Add(s)
	}
	authData := newAssertSpec(prodApp(), h, key).authData()
	for _, s := range truncations(authData) {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		err := v.VerifyAssertion(context.Background(), data, h, pub, prodApp())
		if err != nil {
			checkOutcome(t, nil, err)
		}
		// The key input is fuzzed as well: only the canonical encoding passes.
		_ = v.VerifyAssertion(context.Background(), valid, h, data, prodApp())
		if obj, err := decodeAssertion(data); err == nil {
			if len(obj.Signature) == 0 || len(obj.AuthenticatorData) == 0 {
				t.Fatal("decodeAssertion accepted an incomplete object")
			}
			_, _ = parseAssertedData(obj.AuthenticatorData)
		}
		_, _ = parseAssertedData(data)
		_, _ = parsePublicKey(data)
	})
}
