package apns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// Everything below is TEST ONLY: keys, tokens, ids and hosts protect nothing.

const (
	testTeam   = "TEAM123456"
	testBundle = "com.example.app"
	testKID    = "KEYID00001"
	// A 64-hex-character device token and a 16-byte envelope id (bytes 0..15).
	testToken = "00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0"
	testID    = "AAECAwQFBgcICQoLDA0ODw"
	testUUID  = "00010203-0405-0607-0809-0a0b0c0d0e0f"
)

var testNow = time.Unix(1_795_467_000, 0).UTC()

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

// testKey is a TEST ONLY P-256 key and its PKCS#8 PEM text.
type testKey struct {
	priv *ecdsa.PrivateKey
	pem  []byte
}

func newTestKey(t testing.TB) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv: priv, pem: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
}

type fakeKeys struct {
	mu    sync.Mutex
	keys  map[string]map[string][]byte // key type -> kid -> pem
	calls int
	err   error
}

func (k *fakeKeys) Keys(_ context.Context, keyType string) (map[string][]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls++
	if k.err != nil {
		return nil, k.err
	}
	out := map[string][]byte{}
	for kid, v := range k.keys[keyType] {
		out[kid] = v
	}
	return out, nil
}

func (k *fakeKeys) set(keyType, kid string, pemText []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.keys == nil {
		k.keys = map[string]map[string][]byte{}
	}
	if k.keys[keyType] == nil {
		k.keys[keyType] = map[string][]byte{}
	}
	k.keys[keyType][kid] = pemText
}

func (k *fakeKeys) callCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls
}

// answer is one scripted reply of the fake provider.
type answer struct {
	status   int
	reason   string
	timeout  time.Duration // sleep before answering
	drop     bool          // close every connection after reading the request, answer nothing
	location string        // Location header of a redirect
}

// seen is one request as the fake provider received it.
type seen struct {
	Method, Path, Proto string
	Header              http.Header
	Body                []byte
	TLSVersion          uint16
	ALPN                string
}

// provider is a fake of the push provider: a TLS server speaking HTTP/2, a test
// certificate, a record of every request, scripted answers.
type provider struct {
	srv    *httptest.Server
	pool   *x509.CertPool
	mu     sync.Mutex
	reqs   []seen
	script func(i int, s seen) answer
	conns  []net.Conn
}

type trackListener struct {
	net.Listener
	p *provider
}

func (l trackListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.p.mu.Lock()
		l.p.conns = append(l.p.conns, c)
		l.p.mu.Unlock()
	}
	return c, err
}

func newProvider(t testing.TB, script func(i int, s seen) answer) *provider {
	t.Helper()
	p := &provider{script: script}
	if p.script == nil {
		p.script = func(int, seen) answer { return answer{status: 200} }
	}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(p.handle))
	p.srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the fake's own noise must not reach stderr
	p.srv.EnableHTTP2 = true
	p.srv.Listener = trackListener{p.srv.Listener, p}
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	p.pool = x509.NewCertPool()
	p.pool.AddCert(p.srv.Certificate())
	return p
}

func (p *provider) addr() string { return p.srv.Listener.Addr().String() }

func (p *provider) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
}

func (p *provider) requests() []seen {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]seen(nil), p.reqs...)
}

func (p *provider) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s := seen{Method: r.Method, Path: r.URL.Path, Proto: r.Proto, Header: r.Header.Clone(), Body: body}
	if r.TLS != nil {
		s.TLSVersion, s.ALPN = r.TLS.Version, r.TLS.NegotiatedProtocol
	}
	p.mu.Lock()
	i := len(p.reqs)
	p.reqs = append(p.reqs, s)
	p.mu.Unlock()
	a := p.script(i, s)
	if a.drop {
		p.closeAll()
		return
	}
	if a.timeout > 0 {
		select {
		case <-time.After(a.timeout):
		case <-r.Context().Done():
			return
		}
	}
	if a.location != "" {
		w.Header().Set("Location", a.location)
	}
	if a.status == 0 || a.status == 200 {
		w.Header().Set("apns-id", s.Header.Get("apns-id"))
		w.WriteHeader(200)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	if a.reason != "" {
		_, _ = w.Write([]byte(`{"reason":"` + a.reason + `"}`))
	}
}

func baseConfig() Config {
	return Config{
		Platform:     core.PlatformIOS,
		TeamID:       testTeam,
		BundleID:     testBundle,
		Environments: []core.Environment{core.EnvProduction, core.EnvDevelopment},
		Fallback:     Fallback{TitleKey: "push.fallback.title", BodyKey: "push.fallback.body"},
		LiveActivity: LiveActivityConfig{
			AttributesType: "SessionAttributes",
			TitleKeySuffix: ".title",
			BodyKeySuffix:  ".body",
			AlertSound:     "chime.aiff",
		},
	}
}

// harness wires a gateway to two fake providers, one per environment.
type harness struct {
	t     *testing.T
	prod  *provider
	dev   *provider
	keys  *fakeKeys
	clock *fakeClock
	gw    *Gateway
	key   testKey
}

func newHarness(t *testing.T, mods ...func(*Config)) *harness {
	t.Helper()
	h := &harness{t: t, keys: &fakeKeys{}, clock: &fakeClock{t: testNow}, key: newTestKey(t)}
	h.prod = newProvider(t, nil)
	h.dev = newProvider(t, nil)
	h.keys.set(KeyTypeProduction, testKID, h.key.pem)
	h.keys.set(KeyTypeDevelopment, testKID, h.key.pem)
	cfg := baseConfig()
	for _, m := range mods {
		m(&cfg)
	}
	pool := x509.NewCertPool()
	pool.AddCert(h.prod.srv.Certificate())
	pool.AddCert(h.dev.srv.Certificate())
	gw, err := New(cfg, h.keys, h.clock, Options{
		RootCAs: pool,
		Endpoints: map[core.Environment]string{
			core.EnvProduction:  h.prod.addr(),
			core.EnvDevelopment: h.dev.addr(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h
}

func (h *harness) deliver(p core.Push) core.Result {
	h.t.Helper()
	res, err := h.gw.Deliver(context.Background(), p)
	if err != nil {
		h.t.Fatalf("Deliver returned an error: %v", err)
	}
	return res
}

// Push builders ----------------------------------------------------------------

func alertPush() core.Push {
	return core.Push{
		App: "example-app", ServerID: "srv", ID: testID, Platform: core.PlatformIOS, Environment: core.EnvProduction,
		Token: core.DeviceToken(testToken), Type: core.TypeAlert, Urgency: core.UrgencyNormal, TTL: time.Hour,
		Collapse: testID,
		Alert:    &core.AlertBody{KID: "k1", E: "QUJDREVGRw", Group: "R1JPVVA"},
	}
}

func backgroundPush() core.Push {
	p := alertPush()
	p.Type, p.Alert = core.TypeBackground, nil
	return p
}

func liveActivityPush(event core.LiveActivityEvent) core.Push {
	p := alertPush()
	p.Type, p.Alert = core.TypeLiveActivity, nil
	la := &core.LiveActivityBody{
		Token: core.DeviceToken(strings.Repeat("ab", 32)), Event: event, State: []byte(`{"phase":"work","left":1500}`),
	}
	p.Token = la.Token
	p.LiveActivity = la
	return p
}

// answers -----------------------------------------------------------------------

func status(code int, reason string) func(int, seen) answer {
	return func(int, seen) answer { return answer{status: code, reason: reason} }
}
