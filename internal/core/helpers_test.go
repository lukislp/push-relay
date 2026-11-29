package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Shared fixtures. Every key is TEST ONLY: made from a repeated byte or a label,
// never from anything secret.

var testNow = time.Unix(1795467000, 0).UTC()

// testToken is a canonical device token.
const testToken = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// testKey returns a 32-byte TEST ONLY key filled with b.
func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, KeyLen) }

func testRing(t testing.TB, purpose Purpose, fill byte) *KeyRing {
	t.Helper()
	r, err := NewKeyRing(purpose, "k1", map[string][]byte{"k0": testKey(fill + 1), "k1": testKey(fill)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// seqReader yields a counter pattern: deterministic, never repeating within a test.
type seqReader struct{ n byte }

func (r *seqReader) Read(p []byte) (int, error) {
	for i := range p {
		r.n++
		p[i] = r.n
	}
	return len(p), nil
}

func exampleProfile(t testing.TB) *Profile {
	t.Helper()
	return loadProfile(t, "example-profile.json")
}

func testServer(seed byte) (ed25519.PrivateKey, string) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return priv, encodeB64(priv.Public().(ed25519.PublicKey))
}

// testRegistration returns a valid registration bound to the server of the given seed.
func testRegistration(seed byte) Registration {
	priv, _ := testServer(seed)
	return Registration{
		App: "example-app", Platform: PlatformIOS, Environment: EnvProduction, Token: testToken,
		Types:    []PushType{TypeAlert, TypeBackground, TypeLiveActivity},
		ServerID: ServerID(priv.Public().(ed25519.PublicKey)),
	}
}

func testTicket(t testing.TB, seed byte, mod func(*Ticket)) Ticket {
	t.Helper()
	tk, err := NewTicket(testRegistration(seed), bytes.Repeat([]byte{0x04}, 65), testNow.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if mod != nil {
		mod(&tk)
	}
	return tk
}

// envFixture builds signed envelopes for the example profile.
type envFixture struct {
	t       testing.TB
	tickets *KeyRing
	priv    ed25519.PrivateKey
	pubB64  string
	v       *Verifier
}

func newEnvFixture(t testing.TB) *envFixture {
	t.Helper()
	f := &envFixture{t: t, tickets: testRing(t, PurposeTicket, 0x10)}
	f.priv, f.pubB64 = testServer(1)
	v, err := NewVerifier(exampleProfile(t), f.tickets)
	if err != nil {
		t.Fatal(err)
	}
	f.v = v
	return f
}

func (f *envFixture) sealTicket(mod func(*Ticket)) string {
	f.t.Helper()
	s, err := SealTicket(f.tickets, testTicket(f.t, 1, mod), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// alertBody returns the members of a valid alert envelope.
func (f *envFixture) alertMap() map[string]any {
	return map[string]any{
		"v": 1, "app": "example-app", "ticket": f.sealTicket(nil), "type": "alert", "ts": testNow.Unix(),
		"id": encodeB64(bytes.Repeat([]byte{7}, 16)), "pub": f.pubB64,
		"delivery": map[string]any{"urgency": "normal", "ttl": 60},
		"body":     map[string]any{"kid": "c1", "e": encodeB64(bytes.Repeat([]byte{9}, 12+256+16))},
	}
}

// request marshals m, signs it for host and returns the request.
func (f *envFixture) request(m map[string]any) EnvelopeRequest {
	f.t.Helper()
	body, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.requestRaw(body)
}

func (f *envFixture) requestRaw(body []byte) EnvelopeRequest {
	const host = "push.example.test"
	sig := ed25519.Sign(f.priv, SignedMessage(host, body))
	return EnvelopeRequest{Host: host, Signature: encodeB64(sig), Body: body}
}

func (f *envFixture) verify(req EnvelopeRequest, now time.Time) (Push, error) {
	return f.v.Verify(req, now)
}

// wantFailure asserts that err is a *Failure with exactly the wanted result.
func wantFailure(t testing.TB, err error, want Result) {
	t.Helper()
	got := failureOf(err)
	if got == nil {
		t.Fatalf("got %v, want failure %v", err, want)
	}
	if got.Result != want {
		t.Fatalf("got %v, want %v", got.Result, want)
	}
}

func failureOf(err error) *Failure {
	if f, ok := err.(*Failure); ok { //nolint:errorlint // Verify returns *Failure directly
		return f
	}
	return nil
}

// repeat is strings.Repeat, short for table literals.
func repeat(s string, n int) string { return strings.Repeat(s, n) }
