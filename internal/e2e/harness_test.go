// Package e2e holds the end-to-end tests of the relay: real HTTP servers built from the
// real handlers and use cases, with fakes only for what the next changes add (the push
// gateway and the attestation verifier) and for the clock, the randomness and the key
// store. It contains no production code and nothing here is linked into the binary.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
	"github.com/lukislp/push-relay/internal/relay"
)

// Everything below is TEST ONLY: keys are repeated bytes or seeds from labels.

const (
	publicHost = "push.example.test"
	testToken  = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	newToken   = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100" //nolint:gosec // a TEST ONLY device token
)

var (
	t0  = time.Unix(1795467000, 0).UTC()
	b64 = base64.RawURLEncoding
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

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
type seqReader struct {
	mu sync.Mutex
	n  byte
}

func (r *seqReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range p {
		r.n++
		p[i] = r.n
	}
	return len(p), nil
}

// memKeys is an in-memory ports.KeySource whose failure can be switched on.
type memKeys struct {
	mu   sync.Mutex
	keys map[string]map[string][]byte
	fail error
}

func newMemKeys(fill byte) *memKeys {
	k := func(b byte) []byte { return bytes.Repeat([]byte{b}, core.KeyLen) }
	return &memKeys{keys: map[string]map[string][]byte{
		ports.KeyTypeTicket:    {"k0": k(fill + 1), "k1": k(fill + 2)},
		ports.KeyTypeChallenge: {"k0": k(fill + 3), "k1": k(fill + 4)},
		ports.KeyTypeDeviceRef: {"k0": k(fill + 5), "k1": k(fill + 6)},
	}}
}

func (m *memKeys) Keys(_ context.Context, keyType string) (map[string][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return nil, m.fail
	}
	out := map[string][]byte{}
	for kid, key := range m.keys[keyType] {
		out[kid] = append([]byte(nil), key...)
	}
	return out, nil
}

func (m *memKeys) setFailure(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = err
}

// verifier is a fake attestation verifier. It checks that it is called with exactly the
// hash the test computed from the challenge and the request bytes it sent.
type verifier struct {
	mu         sync.Mutex
	key        []byte
	wantHash   [sha256.Size]byte
	wantKey    []byte // the key an assertion must be checked against
	attestN    int
	assertN    int
	badHash    int
	badKey     int
	proofError error
}

func (v *verifier) VerifyAttestation(_ context.Context, _ []byte, hash [32]byte, _ ports.AppIdentity) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.attestN++
	if hash != v.wantHash {
		v.badHash++
		return nil, ports.ErrProofInvalid
	}
	if v.proofError != nil {
		return nil, v.proofError
	}
	return v.key, nil
}

func (v *verifier) VerifyAssertion(_ context.Context, _ []byte, hash [32]byte, publicKey []byte, _ ports.AppIdentity) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.assertN++
	if hash != v.wantHash {
		v.badHash++
		return ports.ErrProofInvalid
	}
	if !bytes.Equal(publicKey, v.wantKey) {
		v.badKey++
		return ports.ErrProofInvalid
	}
	return v.proofError
}

func (v *verifier) calls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.attestN + v.assertN
}

// counts returns the calls so far: attestations, assertions, calls with a wrong hash, calls with a wrong key.
func (v *verifier) counts() (attest, assert, badHash, badKey int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.attestN, v.assertN, v.badHash, v.badKey
}

// expectKey sets the key the next assertion must be checked against.
func (v *verifier) expectKey(key []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.wantKey = key
}

// expect sets the hash the next verifier call must receive.
func (v *verifier) expect(challenge string, request []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.wantHash = core.AttestationHash(challenge, request)
}

// gateway is a fake push gateway that records the pushes it got.
type gateway struct {
	mu  sync.Mutex
	res core.Result
	got []core.Push
}

func (g *gateway) Deliver(_ context.Context, p core.Push) (core.Result, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.got = append(g.got, p)
	return g.res, nil
}

// setResult sets the verdict the gateway gives from now on.
func (g *gateway) setResult(r core.Result) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.res = r
}

func (g *gateway) pushes() []core.Push {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]core.Push(nil), g.got...)
}

// harness is one relay instance in two functions, as production runs it, on real sockets.
type harness struct {
	t       testing.TB
	clock   *fakeClock
	src     *memKeys
	rnd     *seqReader
	ver     *verifier
	gw      *gateway
	profile *core.Profile
	rings   *relay.KeyRings

	challenge *relay.Challenge
	register  *relay.Register
	push      *relay.Push
	apps      *relay.AppInfo
	health    *relay.Health

	registerURL string
	pushURL     string
	client      *http.Client

	mu        sync.Mutex
	responses [][]byte // every response body seen, for the privacy scans
}

func newHarness(t testing.TB) *harness { return newHarnessWith(t, 0x10, true) }

// newHarnessWithKeys is an instance with its own keys: another deployment of the same app.
func newHarnessWithKeys(t testing.TB, fill byte) *harness { return newHarnessWith(t, fill, true) }

// newHarnessNoAdapters is the shape of this change's binary: no gateway, no verifier.
func newHarnessNoAdapters(t testing.TB) *harness { return newHarnessWith(t, 0x10, false) }

func newHarnessWith(t testing.TB, fill byte, adapters bool) *harness {
	t.Helper()
	data, err := os.ReadFile("../../contract/relay.v1/example-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	profile, err := core.ParseProfile(data)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t: t, clock: &fakeClock{t: t0}, src: newMemKeys(fill), rnd: &seqReader{}, profile: profile,
		ver: &verifier{key: bytes.Repeat([]byte{0x04}, 65)}, gw: &gateway{res: core.Accepted()},
		client: &http.Client{Timeout: 10 * time.Second},
	}
	verifiers, gateways := relay.Verifiers{}, relay.Gateways{}
	if adapters {
		verifiers[core.PlatformIOS], gateways[core.PlatformIOS] = h.ver, h.gw
	}
	h.rings = relay.NewKeyRings(h.src, h.clock, 0)
	h.challenge = relay.NewChallenge(h.rings, h.clock, h.rnd)
	h.register = relay.NewRegister(profile, h.rings, h.clock, h.rnd, verifiers)
	h.push, err = relay.NewPush(profile, h.rings, h.clock, publicHost, gateways)
	if err != nil {
		t.Fatal(err)
	}
	h.apps = relay.NewAppInfo(profile)
	h.health = relay.NewHealth(profile, h.rings, core.PurposeTicket, core.PurposeChallenge, core.PurposeDeviceRef)

	deps := httpserver.Deps{Challenge: h.challenge, Register: h.register, Push: h.push, Apps: h.apps, Health: h.health}
	h.registerURL = h.serve(httpserver.GroupRegister, deps)
	h.pushURL = h.serve(httpserver.GroupPush, deps)
	return h
}

// serve starts a real http.Server, built by httpserver.New, for one route group.
func (h *harness) serve(g httpserver.Group, deps httpserver.Deps) string {
	h.t.Helper()
	handler, err := httpserver.Handler(g, deps)
	if err != nil {
		h.t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	srv := httpserver.New(l.Addr().String(), handler)
	go func() { _ = srv.Serve(l) }()
	h.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return "http://" + l.Addr().String()
}

// do sends one request and returns the status and the body; the body is kept for the scans.
func (h *harness) do(base, method, path string, headers map[string]string, body []byte) (int, []byte) {
	h.t.Helper()
	req, err := http.NewRequest(method, base+path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	h.mu.Lock()
	h.responses = append(h.responses, got)
	h.mu.Unlock()
	return resp.StatusCode, got
}

var jsonHeaders = map[string]string{"Content-Type": "application/json"}

// postJSON posts a body with the JSON content type.
func (h *harness) postJSON(base, path string, body []byte) (int, []byte) {
	return h.do(base, "POST", path, jsonHeaders, body)
}

// newChallenge asks the register function for a challenge.
func (h *harness) newChallenge() string {
	h.t.Helper()
	code, body := h.postJSON(h.registerURL, "/v1/challenge", nil)
	var out struct {
		Challenge string `json:"challenge"`
	}
	if code != 200 || json.Unmarshal(body, &out) != nil || out.Challenge == "" {
		h.t.Fatalf("challenge: %d %s", code, body)
	}
	return out.Challenge
}

// server is a test server identity (an Ed25519 key).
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

// registrationJSON is the exact registration bytes a device would hash.
func registrationJSON(s server, token string, ticket string) []byte {
	m := map[string]any{
		"app": "example-app", "platform": "ios", "env": "production", "token": token,
		"types": []string{"alert", "background", "liveactivity"}, "server_id": s.id,
	}
	if ticket != "" {
		m["ticket"] = ticket
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// registerBody builds the body of POST /v1/register.
func registerBody(challenge string, request []byte, proofName string, proof []byte) []byte {
	b, err := json.Marshal(map[string]any{
		"challenge": challenge, "request": b64.EncodeToString(request), proofName: b64.EncodeToString(proof),
	})
	if err != nil {
		panic(err)
	}
	return b
}

// registered is the answer of a successful registration.
type registered struct {
	Result    string `json:"result"`
	Ticket    string `json:"ticket"`
	DeviceRef string `json:"device_ref"`
	ExpiresAt int64  `json:"expires_at"`
}

// registerFirst performs a first registration of token for the server and returns the answer.
func (h *harness) registerFirst(s server, token string) registered {
	h.t.Helper()
	challenge := h.newChallenge()
	request := registrationJSON(s, token, "")
	h.ver.expect(challenge, request)
	code, body := h.postJSON(h.registerURL, "/v1/register", registerBody(challenge, request, "attestation", []byte("attestation")))
	var out registered
	if code != 200 || json.Unmarshal(body, &out) != nil || out.Result != "accepted" || out.Ticket == "" {
		h.t.Fatalf("first registration: %d %s", code, body)
	}
	return out
}

// envelope returns the members of a valid alert envelope for the ticket.
func (h *harness) envelope(s server, ticket string) map[string]any {
	return map[string]any{
		"v": 1, "app": "example-app", "ticket": ticket, "type": "alert", "ts": h.clock.Now().Unix(),
		"id": b64.EncodeToString(bytes.Repeat([]byte{7}, 16)), "pub": s.pub,
		"delivery": map[string]any{"urgency": "normal", "ttl": 3600},
		"body":     map[string]any{"kid": "c1", "e": b64.EncodeToString(bytes.Repeat([]byte{9}, 12+256+16))},
	}
}

// sign marshals the envelope and signs it for host, the way a server's client library does.
func sign(s server, m map[string]any, host string) (headers map[string]string, body []byte) {
	body, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	sig := ed25519.Sign(s.priv, core.SignedMessage(host, body))
	return map[string]string{"Content-Type": "application/json", "Relay-Signature": b64.EncodeToString(sig)}, body
}

// pushResult sends a signed envelope to the push function and returns the status and the body.
func (h *harness) pushEnvelope(s server, m map[string]any, host string) (int, []byte) {
	headers, body := sign(s, m, host)
	return h.do(h.pushURL, "POST", "/v1/push", headers, body)
}

// wantBody asserts an exact response body.
func wantBody(t testing.TB, got []byte, want string) {
	t.Helper()
	if string(got) != want {
		t.Fatalf("body = %s, want %s", got, want)
	}
}

// errBoom is a generic failure for the key store.
var errBoom = errors.New("store unreachable")
