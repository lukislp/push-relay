package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/apns"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
	"github.com/lukislp/push-relay/internal/relay"
)

// This file is the end-to-end test of the wiring: real HTTP handlers, the real push
// gateway, the file key source with generated test keys, and a local TLS/HTTP-2 fake of
// the provider. Only the attestation verifier is a stand-in, because the real one trusts
// the provider's embedded root and its test authority lives in its own package (no
// test-only constructor is exported from production code to get around that).

var b64 = base64.RawURLEncoding

// provReq is one request as the fake provider saw it.
type provReq struct {
	Path   string
	Header http.Header
	Body   []byte
}

type fakeProvider struct {
	srv    *httptest.Server
	pool   *x509.CertPool
	mu     sync.Mutex
	reqs   []provReq
	script func(i int, r provReq) (status int, reason string)
}

func newFakeProvider(t *testing.T, script func(i int, r provReq) (int, string)) *fakeProvider {
	t.Helper()
	p := &fakeProvider{script: script}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := provReq{Path: r.URL.Path, Header: r.Header.Clone(), Body: body}
		p.mu.Lock()
		i := len(p.reqs)
		p.reqs = append(p.reqs, req)
		script := p.script
		p.mu.Unlock()
		status, reason := 200, ""
		if script != nil {
			status, reason = script(i, req)
		}
		if status == 200 {
			w.WriteHeader(200)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if reason != "" {
			_, _ = w.Write([]byte(`{"reason":"` + reason + `"}`))
		}
	}))
	p.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	p.srv.EnableHTTP2 = true
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	p.pool = x509.NewCertPool()
	p.pool.AddCert(p.srv.Certificate())
	return p
}

// options points the gateway at the fake for both environments.
func (p *fakeProvider) options() apns.Options {
	addr := p.srv.Listener.Addr().String()
	return apns.Options{
		RootCAs:   p.pool,
		Endpoints: map[core.Environment]string{core.EnvProduction: addr, core.EnvDevelopment: addr},
	}
}

func (p *fakeProvider) requests() []provReq {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]provReq(nil), p.reqs...)
}

func (p *fakeProvider) setScript(s func(i int, r provReq) (int, string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.script = s
}

// fakeVerifier accepts exactly one attestation and one assertion and records what it was asked.
type fakeVerifier struct {
	mu         sync.Mutex
	key        []byte
	attests    []attestCall
	assertions []assertCall
}

type attestCall struct {
	hash [32]byte
	app  ports.AppIdentity
}

type assertCall struct {
	hash [32]byte
	key  []byte
	app  ports.AppIdentity
}

func (f *fakeVerifier) VerifyAttestation(_ context.Context, attestation []byte, hash [32]byte, app ports.AppIdentity) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attests = append(f.attests, attestCall{hash, app})
	if string(attestation) != "test-only-attestation" {
		return nil, ports.ErrProofInvalid
	}
	return f.key, nil
}

func (f *fakeVerifier) VerifyAssertion(_ context.Context, assertion []byte, hash [32]byte, publicKey []byte, app ports.AppIdentity) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assertions = append(f.assertions, assertCall{hash, append([]byte(nil), publicKey...), app})
	if string(assertion) != "test-only-assertion" {
		return ports.ErrProofInvalid
	}
	return nil
}

// instance is a running relay (function "all") over real HTTP with the file key source.
type instance struct {
	t        *testing.T
	platform core.Platform
	url      string
	host     string
	provider *fakeProvider
	verifier *fakeVerifier
	asm      *assembly
	server   ed25519.PrivateKey
	provPub  *ecdsa.PublicKey
	keyRoot  string
}

func writeKeys(t *testing.T) (root string, providerPub *ecdsa.PublicKey) {
	t.Helper()
	root = t.TempDir()
	put := func(keyType, kid, text string) {
		dir := filepath.Join(root, keyType)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, kid), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, kt := range []string{"ticket", "challenge", "device-ref"} {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		put(kt, "k1", base64.StdEncoding.EncodeToString(raw)+"\n")
	}
	pemText := providerKeyPEM()
	for _, kt := range []string{"apns-production", "apns-development"} {
		put(kt, testProviderKID, pemText)
	}
	block, _ := pem.Decode([]byte(pemText))
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return root, &parsed.(*ecdsa.PrivateKey).PublicKey
}

func newInstance(t *testing.T) *instance {
	return newInstanceFor(t, core.PlatformIOS, exampleProfilePath)
}

// newInstanceFor starts the relay on a profile and registers devices of platform.
func newInstanceFor(t *testing.T, platform core.Platform, profilePath string) *instance {
	t.Helper()
	root, provPub := writeKeys(t)
	env := goodEnv()
	env["RELAY_PROFILE_PATH"] = profilePath
	env["RELAY_KEY_SOURCE"], env["RELAY_KEY_FILE_ROOT"] = "file", root
	provider := newFakeProvider(t, nil)
	verifier := &fakeVerifier{key: append([]byte{4}, bytes.Repeat([]byte{7}, 64)...)}
	asm, err := assemble(configFor(t, env), runtimeWith(nil), seams{apns: provider.options(), verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(asm.handler)
	t.Cleanup(srv.Close)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &instance{t: t, url: srv.URL, platform: platform, host: "push.example.test", provider: provider, verifier: verifier, asm: asm, server: priv, provPub: provPub, keyRoot: root}
}

func (in *instance) post(path, body, signature string) (int, string) {
	in.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, in.url+path, strings.NewReader(body))
	if err != nil {
		in.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if signature != "" {
		req.Header.Set("Relay-Signature", signature)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		in.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (in *instance) serverID() string {
	return core.ServerID(in.server.Public().(ed25519.PublicKey))
}

type issued struct {
	Result    string `json:"result"`
	Ticket    string `json:"ticket"`
	DeviceRef string `json:"device_ref"`
}

// register runs challenge and registration; previous is the old ticket of a renewal.
func (in *instance) register(token, previous string) (issued, [32]byte, string) {
	in.t.Helper()
	_, body := in.post("/v1/challenge", "{}", "")
	var ch struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal([]byte(body), &ch); err != nil {
		in.t.Fatalf("challenge: %s", body)
	}
	types := []string{"alert", "background", "liveactivity"}
	if in.platform != core.PlatformIOS {
		types = []string{"alert", "background"} // no Live Activities outside iOS
	}
	reg := map[string]any{
		"app": "example-app", "platform": string(in.platform), "env": "production", "token": token,
		"types": types, "server_id": in.serverID(),
	}
	proof := "attestation"
	if previous != "" {
		reg["ticket"], proof = previous, "assertion"
	}
	regBytes, err := json.Marshal(reg)
	if err != nil {
		in.t.Fatal(err)
	}
	wrapper := fmt.Sprintf(`{"challenge":%q,"request":%q,%q:%q}`, ch.Challenge, b64.EncodeToString(regBytes), proof, b64.EncodeToString([]byte("test-only-"+proof)))
	code, answer := in.post("/v1/register", wrapper, "")
	if code != 200 {
		in.t.Fatalf("register: %d %s", code, answer)
	}
	var out issued
	if err := json.Unmarshal([]byte(answer), &out); err != nil {
		in.t.Fatalf("register answer: %s", answer)
	}
	return out, core.AttestationHash(ch.Challenge, regBytes), answer
}

// envelope signs an alert envelope for the configured host and returns the body, the
// signature and the envelope id.
func (in *instance) envelope(ticket string, mod func(m map[string]any)) (body, signature, id string) {
	in.t.Helper()
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		in.t.Fatal(err)
	}
	id = b64.EncodeToString(idBytes)
	content := make([]byte, 12+256+16)
	if _, err := rand.Read(content); err != nil {
		in.t.Fatal(err)
	}
	m := map[string]any{
		"v": 1, "app": "example-app", "ticket": ticket, "type": "alert", "ts": time.Now().Unix(), "id": id,
		"pub":      b64.EncodeToString(in.server.Public().(ed25519.PublicKey)),
		"delivery": map[string]any{"urgency": "normal", "ttl": 60},
		"body":     map[string]any{"kid": "c1", "e": b64.EncodeToString(content), "group": "Z3JvdXA"},
	}
	if mod != nil {
		mod(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		in.t.Fatal(err)
	}
	sig := ed25519.Sign(in.server, core.SignedMessage(in.host, raw))
	return string(raw), b64.EncodeToString(sig), id
}

func (in *instance) push(ticket string, mod func(m map[string]any)) (string, string) {
	in.t.Helper()
	body, sig, id := in.envelope(ticket, mod)
	code, answer := in.post("/v1/push", body, sig)
	if code != 200 {
		in.t.Fatalf("push: %d %s", code, answer)
	}
	return answer, id
}

func apnsID(t *testing.T, envelopeID string) string {
	t.Helper()
	raw, err := b64.DecodeString(envelopeID)
	if err != nil || len(raw) != 16 {
		t.Fatal("bad envelope id")
	}
	h := fmt.Sprintf("%x", raw)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

const testDeviceToken = "00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0"

func TestTheWholeFlowOverRealHandlersReachesTheProviderWithExactlyTheExpectedRequest(t *testing.T) {
	in := newInstance(t)

	// First registration: the verifier saw exactly the hash of the challenge and the request,
	// and the identity of the profile.
	first, hash, _ := in.register(testDeviceToken, "")
	if first.Result != "accepted" || !strings.HasPrefix(first.Ticket, "t1.") || first.DeviceRef == "" {
		t.Fatalf("registration: %+v", first)
	}
	if len(in.verifier.attests) != 1 || in.verifier.attests[0].hash != hash {
		t.Fatalf("the verifier was asked %+v, want one call with the attestation hash", in.verifier.attests)
	}
	if got := in.verifier.attests[0].app; got != (ports.AppIdentity{TeamID: "ABCDE12345", BundleID: "org.example.app", Environment: core.EnvProduction}) {
		t.Errorf("identity given to the verifier: %+v", got)
	}

	answer, id := in.push(first.Ticket, nil)
	if answer != `{"result":"accepted"}` {
		t.Fatalf("push: %s", answer)
	}
	reqs := in.provider.requests()
	if len(reqs) != 1 {
		t.Fatalf("the provider saw %d requests", len(reqs))
	}
	r := reqs[0]
	if r.Path != "/3/device/"+testDeviceToken {
		t.Errorf("path = %q", r.Path)
	}
	for header, want := range map[string]string{
		"Apns-Topic": "org.example.app", "Apns-Push-Type": "alert", "Apns-Priority": "10",
		"Apns-Collapse-Id": id, "Apns-Id": apnsID(t, id),
	} {
		if got := r.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if exp := r.Header.Get("Apns-Expiration"); exp == "" || exp == "0" {
		t.Errorf("expiration = %q", exp)
	}
	var payload struct {
		APS struct {
			Alert struct {
				TitleLocKey string `json:"title-loc-key"`
				LocKey      string `json:"loc-key"`
			} `json:"alert"`
			ThreadID          string `json:"thread-id"`
			InterruptionLevel string `json:"interruption-level"`
			MutableContent    int    `json:"mutable-content"`
		} `json:"aps"`
		E   string `json:"e"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(r.Body, &payload); err != nil {
		t.Fatalf("payload: %v\n%s", err, r.Body)
	}
	if payload.KID != "c1" || payload.E == "" || payload.APS.ThreadID != "Z3JvdXA" || payload.APS.MutableContent != 1 ||
		payload.APS.InterruptionLevel != "active" {
		t.Errorf("payload: %s", r.Body)
	}
	if payload.APS.Alert.LocKey != "push.fallback.body" || payload.APS.Alert.TitleLocKey != "push.fallback.title" {
		t.Errorf("the fallback keys are not the profile's delivery settings: %s", r.Body)
	}
	assertProviderToken(t, r.Header.Get("Authorization"), in.provPub, "ABCDE12345")

	// A renewal: the verifier is asked about the key inside the old ticket, the new ticket works.
	renewed, hash2, _ := in.register("11"+testDeviceToken[2:], first.Ticket)
	if renewed.Result != "accepted" || renewed.Ticket == first.Ticket {
		t.Fatalf("renewal: %+v", renewed)
	}
	if len(in.verifier.assertions) != 1 || in.verifier.assertions[0].hash != hash2 ||
		!bytes.Equal(in.verifier.assertions[0].key, in.verifier.key) {
		t.Fatalf("the verifier was asked %+v for the renewal", in.verifier.assertions)
	}
	if answer, _ := in.push(renewed.Ticket, nil); answer != `{"result":"accepted"}` {
		t.Fatalf("push with the renewed ticket: %s", answer)
	}
	if got := in.provider.requests(); len(got) != 2 || got[1].Path != "/3/device/11"+testDeviceToken[2:] {
		t.Errorf("the renewed token did not reach the provider: %d requests", len(got))
	}
}

// assertProviderToken checks the Authorization header: ES256 over header.claims with the
// provider key the key source holds, and the team and key id of the profile and key file.
func assertProviderToken(t *testing.T, authorization string, pub *ecdsa.PublicKey, team string) {
	t.Helper()
	token, ok := strings.CutPrefix(authorization, "bearer ")
	parts := strings.Split(token, ".")
	if !ok || len(parts) != 3 {
		t.Fatalf("Authorization = %q", authorization)
	}
	var header struct{ Alg, KID string }
	var claims struct{ ISS string }
	for i, dst := range []any{&header, &claims} {
		raw, err := b64.DecodeString(parts[i])
		if err != nil || json.Unmarshal(raw, dst) != nil {
			t.Fatalf("token part %d does not decode", i)
		}
	}
	if header.Alg != "ES256" || header.KID != testProviderKID || claims.ISS != team {
		t.Errorf("token header %+v claims %+v", header, claims)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatal("token signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the provider token is not signed with the provider key of the key source")
	}
}

// The answers of the provider and the result a server sees, through the real gateway and
// the real handlers. Every row also passes the application layer's filter.
var providerAnswers = []struct {
	name    string
	status  int
	reason  string
	want    string
	gateway core.Result
}{
	{"accepted", 200, "", `{"result":"accepted"}`, core.Accepted()},
	{"unknown token", 400, "BadDeviceToken", `{"result":"token_invalid"}`, core.TokenInvalid()},
	{"token of another topic", 400, "DeviceTokenNotForTopic", `{"result":"token_invalid"}`, core.TokenInvalid()},
	{"unregistered", 410, "Unregistered", `{"result":"token_invalid"}`, core.TokenInvalid()},
	{"bad collapse id", 400, "BadCollapseId", `{"result":"rejected","reason":"bad_delivery"}`, core.Rejected(core.ReasonBadDelivery)},
	{"bad expiration", 400, "BadExpirationDate", `{"result":"rejected","reason":"bad_delivery"}`, core.Rejected(core.ReasonBadDelivery)},
	{"empty payload", 400, "PayloadEmpty", `{"result":"rejected","reason":"bad_body"}`, core.Rejected(core.ReasonBadBody)},
	{"missing token", 400, "MissingDeviceToken", `{"result":"rejected","reason":"bad_token"}`, core.Rejected(core.ReasonBadToken)},
	{"bad path", 404, "BadPath", `{"result":"rejected","reason":"bad_token"}`, core.Rejected(core.ReasonBadToken)},
	{"payload too large", 413, "PayloadTooLarge", `{"result":"rejected","reason":"too_large"}`, core.Rejected(core.ReasonTooLarge)},
	{"throttled", 429, "TooManyRequests", `{"result":"rate_limited","retry_after":60}`, core.RateLimited(60 * time.Second)},
	{"a header the relay derives is refused", 400, "BadTopic", `{"result":"unavailable","handed_off":false}`, core.Unavailable(false)},
	{"forbidden", 403, "Forbidden", `{"result":"unavailable","handed_off":false}`, core.Unavailable(false)},
	{"shutting down", 503, "ServiceUnavailable", `{"result":"unavailable","handed_off":false}`, core.Unavailable(false)},
	{"idle timeout", 400, "IdleTimeout", `{"result":"unavailable","handed_off":true}`, core.Unavailable(true)},
	{"server error", 500, "InternalServerError", `{"result":"unavailable","handed_off":true}`, core.Unavailable(true)},
	{"unknown status", 418, "Teapot", `{"result":"unavailable","handed_off":true}`, core.Unavailable(true)},
	{"redirect", 302, "", `{"result":"unavailable","handed_off":true}`, core.Unavailable(true)},
}

func TestEveryAnswerOfTheProviderReachesTheServerAsTheMappedResult(t *testing.T) {
	in := newInstance(t)
	first, _, _ := in.register(testDeviceToken, "")
	for _, tt := range providerAnswers {
		t.Run(tt.name, func(t *testing.T) {
			in.provider.setScript(func(int, provReq) (int, string) { return tt.status, tt.reason })
			before := len(in.provider.requests())
			answer, _ := in.push(first.Ticket, nil)
			if answer != tt.want {
				t.Errorf("the server sees %s, want %s", answer, tt.want)
			}
			if n := len(in.provider.requests()) - before; n != 1 {
				t.Errorf("%d provider requests for one push", n)
			}
		})
	}
}

// TestAProviderKeyThatCannotBeUsedReachesTheServerAsNotSent covers the failures that happen
// before anything is written: the key source cannot deliver the provider key, or the key
// cannot be parsed. The server must see handed_off false (it may retry an alert), and the
// provider must have seen nothing.
func TestAProviderKeyThatCannotBeUsedReachesTheServerAsNotSent(t *testing.T) {
	const notSent = `{"result":"unavailable","handed_off":false}`
	breakKey := map[string]func(t *testing.T, in *instance){
		"the key source has no provider key": func(t *testing.T, in *instance) {
			if err := os.RemoveAll(filepath.Join(in.keyRoot, "apns-production")); err != nil {
				t.Fatal(err)
			}
		},
		"the provider key does not parse": func(t *testing.T, in *instance) {
			file := filepath.Join(in.keyRoot, "apns-production", testProviderKID)
			if err := os.WriteFile(file, []byte("not a key\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, brk := range breakKey {
		t.Run(name, func(t *testing.T) {
			in := newInstance(t)
			first, _, _ := in.register(testDeviceToken, "")
			brk(t, in)
			if answer, _ := in.push(first.Ticket, nil); answer != notSent {
				t.Errorf("the server sees %s, want %s", answer, notSent)
			}
			if n := len(in.provider.requests()); n != 0 {
				t.Errorf("%d requests reached the provider", n)
			}
		})
	}
}

// TestEveryResultOfTheGatewayPassesTheApplicationLayersFilter feeds the real adapter every
// answer of the provider and every refusal of its own, and requires each result to be one
// the use case lets through unchanged: nothing it can produce is turned into "unavailable,
// maybe delivered".
func TestEveryResultOfTheGatewayPassesTheApplicationLayersFilter(t *testing.T) {
	in := newInstance(t)
	gw := in.asm.gateways[core.PlatformIOS]
	push := func() core.Push {
		return core.Push{
			App: "example-app", ServerID: in.serverID(), ID: "AAECAwQFBgcICQoLDA0ODw", Platform: core.PlatformIOS,
			Environment: core.EnvProduction, Token: core.DeviceToken(testDeviceToken), Type: core.TypeAlert,
			Urgency: core.UrgencyNormal, TTL: time.Hour, Collapse: "AAECAwQFBgcICQoLDA0ODw",
			Alert: &core.AlertBody{KID: "c1", E: "QUJDREVGRw"},
		}
	}
	for _, tt := range providerAnswers {
		in.provider.setScript(func(int, provReq) (int, string) { return tt.status, tt.reason })
		res, err := gw.Deliver(context.Background(), push())
		if err != nil || res != tt.gateway {
			t.Errorf("%s: gateway gave %s, %v, want %s", tt.name, res, err, tt.gateway)
		}
		if !relay.GatewayMayReturn(res) {
			t.Errorf("%s: the application layer would turn %s into unavailable, handed_off true", tt.name, res)
		}
	}

	in.provider.setScript(nil)
	before := len(in.provider.requests())
	refusals := map[string]struct {
		mod  func(p *core.Push)
		want core.Reason
	}{
		"platform":    {func(p *core.Push) { p.Platform = "android" }, core.ReasonBadPlatform},
		"environment": {func(p *core.Push) { p.Environment = "staging" }, core.ReasonBadEnvironment},
		"token":       {func(p *core.Push) { p.Token = core.DeviceToken("zz") }, core.ReasonBadToken},
		"id":          {func(p *core.Push) { p.ID = "x" }, core.ReasonBadID},
		"ttl":         {func(p *core.Push) { p.TTL = -time.Second }, core.ReasonBadDelivery},
		"type":        {func(p *core.Push) { p.Type = "sms" }, core.ReasonTypeNotAllowed},
		"urgency":     {func(p *core.Push) { p.Urgency = "high" }, core.ReasonUrgencyNotAllowed},
		"body":        {func(p *core.Push) { p.Alert = nil }, core.ReasonBadBody},
	}
	for name, tt := range refusals {
		p := push()
		tt.mod(&p)
		res, err := gw.Deliver(context.Background(), p)
		if err != nil || res != core.Rejected(tt.want) {
			t.Errorf("%s: gateway gave %s, %v, want rejected %s", name, res, err, tt.want)
		}
		if !relay.GatewayMayReturn(res) {
			t.Errorf("%s: %s would be turned into unavailable, handed_off true", name, res)
		}
	}
	if n := len(in.provider.requests()) - before; n != 0 {
		t.Errorf("refused pushes sent %d requests", n)
	}
}

func TestAStartedRelayIsReadyAndTheGatewayIsOneLongLivedObject(t *testing.T) {
	in := newInstance(t)
	resp, err := http.Get(in.url + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != `{"status":"ok"}` {
		t.Fatalf("healthz: %d %s", resp.StatusCode, b)
	}
	first := in.asm.gateways[core.PlatformIOS]
	in.register(testDeviceToken, "")
	if in.asm.gateways[core.PlatformIOS] != first || len(in.asm.gateways) != 1 {
		t.Error("the gateway was replaced")
	}
}
