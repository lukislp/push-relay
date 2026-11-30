package relay

// Fixtures and fakes shared by the tests of this package. Every key is TEST ONLY: a
// repeated byte, never anything secret. The fakes live in test code only; the
// production binary contains none of them.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

var testNow = time.Unix(1795467000, 0).UTC()

const (
	testHost  = "push.example.test"
	testToken = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	// otherToken is a second valid device token.
	otherToken = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100" //nolint:gosec // a TEST ONLY device token
)

var b64 = base64.RawURLEncoding

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: testNow} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// seqReader yields a counter pattern: deterministic and never repeating within a test.
type seqReader struct{ n byte }

func (r *seqReader) Read(p []byte) (int, error) {
	for i := range p {
		r.n++
		p[i] = r.n
	}
	return len(p), nil
}

// failReader never yields a byte.
type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("no randomness") }

func key32(b byte) []byte { return bytes.Repeat([]byte{b}, core.KeyLen) }

// fakeKeys is a ports.KeySource with settable content that counts its calls.
type fakeKeys struct {
	mu    sync.Mutex
	keys  map[string]map[string][]byte
	err   error
	calls map[string]int
}

func newFakeKeys() *fakeKeys {
	return &fakeKeys{
		keys: map[string]map[string][]byte{
			ports.KeyTypeTicket:    {"k0": key32(0x10), "k1": key32(0x11)},
			ports.KeyTypeChallenge: {"k0": key32(0x20), "k1": key32(0x21)},
			ports.KeyTypeDeviceRef: {"k0": key32(0x30), "k1": key32(0x31)},
		},
		calls: map[string]int{},
	}
}

func (f *fakeKeys) Keys(_ context.Context, keyType string) (map[string][]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[keyType]++
	if f.err != nil {
		return nil, f.err
	}
	m, ok := f.keys[keyType]
	if !ok {
		return nil, ports.ErrNoKeys
	}
	out := map[string][]byte{}
	for k, v := range m {
		out[k] = append([]byte(nil), v...)
	}
	return out, nil
}

func (f *fakeKeys) set(keyType string, keys map[string][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[keyType] = keys
}

func (f *fakeKeys) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeKeys) callsOf(keyType string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[keyType]
}

// fakeVerifier is a ports.AttestationVerifier that records how it was called.
type fakeVerifier struct {
	key        []byte
	attestErr  error
	assertErr  error
	attestN    int
	assertN    int
	hash       [32]byte
	app        ports.AppIdentity
	attestBlob []byte
	assertBlob []byte
	gotKey     []byte
}

func newVerifier() *fakeVerifier { return &fakeVerifier{key: bytes.Repeat([]byte{0x04}, 65)} }

func (v *fakeVerifier) VerifyAttestation(_ context.Context, attestation []byte, hash [32]byte, app ports.AppIdentity) ([]byte, error) {
	v.attestN++
	v.hash, v.app, v.attestBlob = hash, app, attestation
	if v.attestErr != nil {
		return nil, v.attestErr
	}
	return v.key, nil
}

func (v *fakeVerifier) VerifyAssertion(_ context.Context, assertion []byte, hash [32]byte, publicKey []byte, app ports.AppIdentity) error {
	v.assertN++
	v.hash, v.app, v.assertBlob, v.gotKey = hash, app, assertion, publicKey
	return v.assertErr
}

func (v *fakeVerifier) calls() int { return v.attestN + v.assertN }

// fakeGateway is a ports.PushGateway that records the pushes it got.
type fakeGateway struct {
	res  core.Result
	err  error
	got  []core.Push
	hook func()
}

func (g *fakeGateway) Deliver(_ context.Context, p core.Push) (core.Result, error) {
	g.got = append(g.got, p)
	if g.hook != nil {
		g.hook()
	}
	return g.res, g.err
}

// loadExampleProfile loads the example profile of the contract.
func loadExampleProfile(t testing.TB) *core.Profile {
	t.Helper()
	data, err := os.ReadFile("../../contract/relay.v1/example-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := core.ParseProfile(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// env bundles the parts every use-case test needs.
type env struct {
	t       testing.TB
	profile *core.Profile
	src     *fakeKeys
	clock   *fakeClock
	rings   *KeyRings
	rnd     *seqReader
}

func newEnv(t testing.TB) *env {
	t.Helper()
	e := &env{t: t, profile: loadExampleProfile(t), src: newFakeKeys(), clock: newClock(), rnd: &seqReader{}}
	e.rings = NewKeyRings(e.src, e.clock, 0)
	return e
}

func (e *env) ring(p core.Purpose) *core.KeyRing {
	e.t.Helper()
	r, err := e.rings.Ring(context.Background(), p)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// server is a test server identity.
type server struct {
	priv ed25519.PrivateKey
	pub  string
	id   string
}

func newServer(seed byte) server {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	return server{priv: priv, pub: b64.EncodeToString(pub), id: core.ServerID(pub)}
}

// ticketFor seals a ticket for the server, with the attested key, issued at iat.
func (e *env) ticketFor(s server, mod func(*core.Ticket), iat time.Time) string {
	e.t.Helper()
	reg := core.Registration{
		App: "example-app", Platform: core.PlatformIOS, Environment: core.EnvProduction, Token: testToken,
		Types:    []core.PushType{core.TypeAlert, core.TypeBackground, core.TypeLiveActivity},
		ServerID: s.id,
	}
	tk, err := core.NewTicket(reg, bytes.Repeat([]byte{0x04}, 65), iat)
	if err != nil {
		e.t.Fatal(err)
	}
	if mod != nil {
		mod(&tk)
	}
	sealed, err := core.SealTicket(e.ring(core.PurposeTicket), tk, e.rnd)
	if err != nil {
		e.t.Fatal(err)
	}
	return sealed
}

// challenge issues a challenge with the challenge ring.
func (e *env) challenge() string {
	e.t.Helper()
	c, err := core.IssueChallenge(e.ring(core.PurposeChallenge), e.clock.Now(), e.rnd)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// regJSON returns a registration body; mod edits the members before encoding.
func regJSON(s server, mod func(map[string]any)) []byte {
	m := map[string]any{
		"app": "example-app", "platform": "ios", "env": "production", "token": testToken,
		"types": []string{"alert", "background"}, "server_id": s.id,
	}
	if mod != nil {
		mod(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// wrapper returns the body of POST /v1/register.
func wrapper(challenge string, request []byte, proofName string, proof []byte) []byte {
	m := map[string]any{"challenge": challenge, "request": b64.EncodeToString(request)}
	if proofName != "" {
		m[proofName] = b64.EncodeToString(proof)
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// resultJSON is the wire form of a result, for readable comparisons.
func resultJSON(r core.Result) string {
	b, err := json.Marshal(r)
	if err != nil {
		return "<invalid: " + err.Error() + ">"
	}
	return string(b)
}

func wantResult(t testing.TB, got, want core.Result) {
	t.Helper()
	if resultJSON(got) != resultJSON(want) {
		t.Fatalf("result = %s, want %s", resultJSON(got), resultJSON(want))
	}
}
