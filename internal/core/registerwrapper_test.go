package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func wrapperBody(t testing.TB, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func validWrapper() map[string]any {
	return map[string]any{
		"challenge":   "c1.k1.AAAA.BBBB",
		"request":     encodeB64([]byte(`{"app":"example-app"}`)),
		"attestation": encodeB64(bytes.Repeat([]byte{1}, 3000)),
	}
}

func TestParseRegisterRequestReadsAFirstRegistrationAndARenewal(t *testing.T) {
	first, err := ParseRegisterRequest(wrapperBody(t, validWrapper()))
	if err != nil {
		t.Fatal(err)
	}
	if first.IsRenewal() || len(first.Attestation) != 3000 || string(first.Request) != `{"app":"example-app"}` || first.Challenge != "c1.k1.AAAA.BBBB" {
		t.Fatalf("first registration parsed wrongly: %s", first)
	}

	m := validWrapper()
	delete(m, "attestation")
	m["assertion"] = encodeB64([]byte("assertion"))
	renewal, err := ParseRegisterRequest(wrapperBody(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if !renewal.IsRenewal() || string(renewal.Assertion) != "assertion" || renewal.Attestation != nil {
		t.Fatalf("renewal parsed wrongly: %s", renewal)
	}
}

func TestParseRegisterRequestKeepsTheRequestBytesExactly(t *testing.T) {
	// Whitespace, member order and line breaks inside the registration belong to the
	// bytes the device hashed: nothing may normalise them.
	raw := []byte("{ \"app\" :\n\"example-app\"\r\n}\n")
	m := validWrapper()
	m["request"] = encodeB64(raw)
	got, err := ParseRegisterRequest(wrapperBody(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Request, raw) {
		t.Fatalf("request bytes changed: %q", got.Request)
	}
}

func TestParseRegisterRequestRefusals(t *testing.T) {
	with := func(mod func(map[string]any)) []byte {
		m := validWrapper()
		mod(m)
		return wrapperBody(t, m)
	}
	big := encodeB64(bytes.Repeat([]byte{1}, maxAttestationBytes+1))
	tests := []struct {
		name string
		body []byte
		want Reason
	}{
		{"empty body", nil, ReasonMalformed},
		{"not JSON", []byte("nope"), ReasonMalformed},
		{"an array", []byte("[]"), ReasonMalformed},
		{"trailing data", append(wrapperBody(t, validWrapper()), []byte(" {}")...), ReasonMalformed},
		{"invalid UTF-8", []byte("{\"challenge\":\"\xff\"}"), ReasonMalformed},
		{"over the cap", bytes.Repeat([]byte(" "), MaxRegisterBytes+1), ReasonTooLarge},
		{"duplicate member", []byte(`{"challenge":"a","challenge":"b","request":"AA","attestation":"AA"}`), ReasonDuplicateKey},
		{"unknown member", with(func(m map[string]any) { m["extra"] = 1 }), ReasonUnknownField},
		{"member name case", []byte(`{"Challenge":"a","request":"AA","attestation":"AA"}`), ReasonUnknownField},
		{"null member", []byte(`{"challenge":"a","request":null,"attestation":"AA"}`), ReasonMalformed},
		{"challenge missing", with(func(m map[string]any) { delete(m, "challenge") }), ReasonMalformed},
		{"challenge not a string", with(func(m map[string]any) { m["challenge"] = 1 }), ReasonMalformed},
		{"request missing", with(func(m map[string]any) { delete(m, "request") }), ReasonMalformed},
		{"request padded base64", with(func(m map[string]any) { m["request"] = "AAAA==" }), ReasonMalformed},
		{"request standard alphabet", with(func(m map[string]any) { m["request"] = "ab+/" }), ReasonMalformed},
		{"request with a line feed", with(func(m map[string]any) { m["request"] = "AAAA\nAAAA" }), ReasonMalformed},
		{"request non-canonical trailing bits", with(func(m map[string]any) { m["request"] = "AB" }), ReasonMalformed},
		{"request empty", with(func(m map[string]any) { m["request"] = "" }), ReasonMalformed},
		{"request too large", with(func(m map[string]any) {
			m["request"] = encodeB64(bytes.Repeat([]byte{1}, MaxRegistrationBytes+1))
		}), ReasonTooLarge},
		{"attestation too large", with(func(m map[string]any) { m["attestation"] = big }), ReasonTooLarge},
		{"assertion too large", with(func(m map[string]any) {
			delete(m, "attestation")
			m["assertion"] = encodeB64(bytes.Repeat([]byte{1}, maxAssertionBytes+1))
		}), ReasonTooLarge},
		{"attestation not base64", with(func(m map[string]any) { m["attestation"] = "!!!" }), ReasonMalformed},
		{"no proof", with(func(m map[string]any) { delete(m, "attestation") }), ReasonMalformed},
		{"both proofs", with(func(m map[string]any) { m["assertion"] = "AAAA" }), ReasonMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseRegisterRequest(tt.body)
			wantFailure(t, err, Rejected(tt.want))
		})
	}
}

func TestParseRegisterRequestAcceptsTheLargestPermittedProofs(t *testing.T) {
	m := validWrapper()
	m["request"] = encodeB64(bytes.Repeat([]byte{1}, MaxRegistrationBytes))
	m["attestation"] = encodeB64(bytes.Repeat([]byte{1}, 3000))
	if _, err := ParseRegisterRequest(wrapperBody(t, m)); err != nil {
		t.Fatalf("largest registration refused: %v", err)
	}
	m = validWrapper()
	m["attestation"] = encodeB64(bytes.Repeat([]byte{1}, maxAttestationBytes))
	if _, err := ParseRegisterRequest(wrapperBody(t, m)); err != nil {
		t.Fatalf("largest attestation refused: %v", err)
	}
}

func TestRegisterRequestPrintsNothingItHolds(t *testing.T) {
	secret := "SECRET-TOKEN-0123456789"
	r := RegisterRequest{Challenge: secret, Request: []byte(secret), Attestation: []byte(secret)}
	for _, s := range []string{
		r.String(), r.GoString(), fmt.Sprintf("%v %+v %#v %s %d", r, r, r, r, r), r.LogValue().String(),
	} {
		if strings.Contains(s, secret) {
			t.Fatalf("output contains the secret: %s", s)
		}
	}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("a RegisterRequest has a JSON form")
	}
}

func TestValidHostMatchesWhatTheSignatureCheckAccepts(t *testing.T) {
	for host, want := range map[string]bool{
		"push.example.test":      true,
		"push.example.test:8443": true,
		"[::1]:8080":             true,
		"":                       false,
		"push.example.test\nx":   false,
		"a b":                    false,
		"push/example":           false,
		strings.Repeat("a", 256): false,
	} {
		if got := ValidHost(host); got != want {
			t.Errorf("ValidHost(%q) = %v, want %v", host, got, want)
		}
	}
}
