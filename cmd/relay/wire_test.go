package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/lukislp/push-relay/internal/adapters/apns"
	"github.com/lukislp/push-relay/internal/adapters/appattest"
	"github.com/lukislp/push-relay/internal/adapters/keys"
	"github.com/lukislp/push-relay/internal/adapters/ssmkeys"
	"github.com/lukislp/push-relay/internal/adapters/system"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// The adapters are checked against their ports here as well as in wire.go, so the
// assertion is part of the tests a reviewer reads.
var (
	_ ports.AttestationVerifier = (*appattest.Verifier)(nil)
	_ ports.PushGateway         = (*apns.Gateway)(nil)
)

// testProviderKID is a TEST ONLY provider key id: 10 upper-case letters or digits.
const testProviderKID = "KEYID00001"

var providerKey = sync.OnceValue(func() string {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
})

// providerKeyPEM is a TEST ONLY provider key in the PEM text a key source hands out.
func providerKeyPEM() string { return providerKey() }

// recordingSource records the key types it is asked for.
type recordingSource struct {
	inner ports.KeySource
	mu    sync.Mutex
	asked map[string]int
}

func (r *recordingSource) Keys(ctx context.Context, keyType string) (map[string][]byte, error) {
	r.mu.Lock()
	if r.asked == nil {
		r.asked = map[string]int{}
	}
	r.asked[keyType]++
	r.mu.Unlock()
	return r.inner.Keys(ctx, keyType)
}

func (r *recordingSource) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for t := range r.asked {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

func envFor(function string) map[string]string {
	env := goodEnv()
	env["RELAY_FUNCTION"] = function
	return env
}

func configFor(t *testing.T, env map[string]string) config {
	t.Helper()
	c, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func runtimeWith(environ func() []string) runtime {
	return runtime{environ: environ, clock: system.Clock{}, rnd: system.Random()}
}

func doRequest(t *testing.T, h http.Handler, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestEachRouteGroupBuildsExactlyTheAdaptersItNeeds(t *testing.T) {
	tests := map[string]struct{ verifiers, gateways int }{
		"register": {1, 0},
		"push":     {0, 1},
		"all":      {1, 1},
	}
	for group, want := range tests {
		t.Run(group, func(t *testing.T) {
			a, err := assemble(configFor(t, envFor(group)), runtimeWith(keyEnv()), seams{})
			if err != nil {
				t.Fatal(err)
			}
			if len(a.verifiers) != want.verifiers || len(a.gateways) != want.gateways {
				t.Fatalf("%d verifiers and %d gateways, want %d and %d", len(a.verifiers), len(a.gateways), want.verifiers, want.gateways)
			}
			if want.verifiers == 1 {
				if _, ok := a.verifiers[core.PlatformIOS].(*appattest.Verifier); !ok {
					t.Errorf("the iOS verifier is %T", a.verifiers[core.PlatformIOS])
				}
			}
			if want.gateways == 1 {
				if _, ok := a.gateways[core.PlatformIOS].(*apns.Gateway); !ok {
					t.Errorf("the iOS gateway is %T", a.gateways[core.PlatformIOS])
				}
			}
		})
	}
}

// TestAFunctionOfOneGroupNeverMeetsTheDeliveryConfigurationOfTheOther shows the adapter of
// the other group is not even constructed: a profile whose delivery settings the gateway
// refuses still starts as a register function.
func TestAFunctionOfOneGroupNeverMeetsTheDeliveryConfigurationOfTheOther(t *testing.T) {
	broken := filepath.Join(t.TempDir(), "profile.json")
	raw, err := os.ReadFile(exampleProfilePath)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), `"fallback_body_key": "push.fallback.body",`, `"fallback_colour": "SECRETVALUE",`, 1)
	if text == string(raw) {
		t.Fatal("test bug: the example profile changed")
	}
	if err := os.WriteFile(broken, []byte(text), 0o600); err != nil { //nolint:gosec // G703: broken is a path inside t.TempDir()
		t.Fatal(err)
	}

	for group, wantStart := range map[string]bool{"register": true, "push": false, "all": false} {
		env := envFor(group)
		env["RELAY_PROFILE_PATH"] = broken
		_, err := assemble(configFor(t, env), runtimeWith(keyEnv()), seams{})
		if (err == nil) != wantStart {
			t.Errorf("%s: err = %v, want start = %v", group, err, wantStart)
		}
		if err != nil {
			for _, want := range []string{"fallback_colour", "fallback_body_key"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: the error does not mention %s (every problem at once):\n%v", group, want, err)
				}
			}
			if strings.Contains(err.Error(), "SECRETVALUE") {
				t.Errorf("%s: the error quotes a setting value:\n%v", group, err)
			}
		}
	}
}

// TestAProfileNamingAPlatformWithoutAdaptersRefusesToStart pins the state between the core
// knowing macos and the wiring serving it: no function starts with such a profile, so
// nothing registers a device that no verifier or gateway can serve.
func TestAProfileNamingAPlatformWithoutAdaptersRefusesToStart(t *testing.T) {
	if _, wired := platforms[core.PlatformMacOS]; wired {
		t.Skip("macos is wired: the profile is served")
	}
	for group := range map[string]bool{"register": true, "push": true, "all": true} {
		env := envFor(group)
		env["RELAY_PROFILE_PATH"] = filepath.Join("..", "..", "contract", "relay.v1", "vectors", "profiles", "macos-profile.json")
		_, err := assemble(configFor(t, env), runtimeWith(keyEnv()), seams{})
		if err == nil || !strings.Contains(err.Error(), `"macos"`) {
			t.Errorf("%s: err = %v, want a refusal naming macos", group, err)
		}
	}
}

// TestEachRouteGroupAsksOnlyForTheKeyTypesItMayRead drives every route of a function over
// a recording key source and compares what was asked for with the key type lists the
// infrastructure module grants the two functions.
func TestEachRouteGroupAsksOnlyForTheKeyTypesItMayRead(t *testing.T) {
	tests := map[string]struct{ allowed, required []string }{
		"register": {
			allowed:  []string{"challenge", "device-ref", "ticket"},
			required: []string{"challenge", "device-ref", "ticket"},
		},
		"push": {
			allowed:  []string{"apns-development", "apns-production", "ticket"},
			required: []string{"apns-development", "apns-production", "ticket"},
		},
	}
	for group, want := range tests {
		t.Run(group, func(t *testing.T) {
			rec := &recordingSource{}
			a, err := assemble(configFor(t, envFor(group)), runtimeWith(keyEnv()),
				seams{keySource: func(inner ports.KeySource) ports.KeySource { rec.inner = inner; return rec }})
			if err != nil {
				t.Fatal(err)
			}
			if code, body := doRequest(t, a.handler, "GET", "/healthz", ""); code != 200 {
				t.Fatalf("healthz: %d %s", code, body)
			}
			if group == "register" {
				_, body := doRequest(t, a.handler, "POST", "/v1/challenge", "{}")
				var ch struct {
					Challenge string `json:"challenge"`
				}
				if err := json.Unmarshal([]byte(body), &ch); err != nil {
					t.Fatal(err)
				}
				reg := `{"app":"example-app","platform":"ios","env":"production","token":"` + strings.Repeat("ab", 32) +
					`","types":["alert"],"server_id":"` + core.ServerID(make([]byte, 32)) + `"}`
				wrapped := `{"challenge":"` + ch.Challenge + `","request":"` + base64.RawURLEncoding.EncodeToString([]byte(reg)) + `","attestation":"AAAA"}`
				doRequest(t, a.handler, "POST", "/v1/register", wrapped)
			} else {
				doRequest(t, a.handler, "POST", "/v1/push", `{"v":1}`)
			}
			got := rec.types()
			for _, ty := range got {
				if !slices.Contains(want.allowed, ty) {
					t.Errorf("the %s function asked for the key type %q, which its role may not read", group, ty)
				}
			}
			if !slices.Equal(got, want.required) {
				t.Errorf("asked for %v, want %v (a smaller set would make this test prove nothing)", got, want.required)
			}
		})
	}
}

// TestTheInfraKeyTypeListsAreEnoughToStart builds each function with the exact lists the
// infrastructure module gives it, as an allow-list of the cloud key source.
func TestTheInfraKeyTypeListsAreEnoughToStart(t *testing.T) {
	srv := newFakeSSM(t)
	for fn, types := range map[string]string{
		"register": "challenge,ticket,device-ref",
		"push":     "ticket,apns-production,apns-development",
	} {
		env := envFor(fn)
		env["RELAY_KEY_SOURCE"], env["RELAY_KEY_TYPES"] = "ssm", types
		env["RELAY_KEY_SSM_PATH"], env["AWS_REGION"] = "/push-relay/example", "eu-central-1"
		a, err := assemble(configFor(t, env), runtimeWith(nil), srv.seams())
		if err != nil {
			t.Fatalf("%s: %v", fn, err)
		}
		if code, body := doRequest(t, a.handler, "GET", "/healthz", ""); code != 200 {
			t.Errorf("%s: healthz %d %s", fn, code, body)
		}
	}
	allowed := map[string]bool{
		"/push-relay/example/challenge": true, "/push-relay/example/ticket": true, "/push-relay/example/device-ref": true,
		"/push-relay/example/apns-production": true, "/push-relay/example/apns-development": true,
	}
	for _, p := range srv.paths() {
		if !allowed[p] {
			t.Errorf("the cloud key source asked for %q", p)
		}
	}
}

func TestTheCloudKeySourceIsBuiltOnlyForSSMAndNeverAsksOutsideItsList(t *testing.T) {
	keyDir := t.TempDir()
	for _, kt := range []string{"ticket", "challenge", "device-ref"} {
		if err := os.MkdirAll(filepath.Join(keyDir, kt), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(keyDir, kt, "k1"), []byte(testKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fileEnv := goodEnv()
	fileEnv["RELAY_KEY_SOURCE"], fileEnv["RELAY_KEY_FILE_ROOT"] = "file", keyDir

	for name, tt := range map[string]struct {
		env  map[string]string
		want func(ports.KeySource) bool
	}{
		"env":  {goodEnv(), func(s ports.KeySource) bool { _, ok := s.(*keys.Env); return ok }},
		"file": {fileEnv, func(s ports.KeySource) bool { _, ok := s.(*keys.File); return ok }},
	} {
		a, err := assemble(configFor(t, tt.env), runtimeWith(keyEnv()), seams{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !tt.want(a.source) {
			t.Errorf("%s: the key source is %T", name, a.source)
		}
	}

	srv := newFakeSSM(t)
	env := envFor("push")
	env["RELAY_KEY_SOURCE"], env["RELAY_KEY_TYPES"] = "ssm", "ticket,apns-production,apns-development"
	env["RELAY_KEY_SSM_PATH"], env["AWS_REGION"] = "/p/a", "eu-central-1"
	a, err := assemble(configFor(t, env), runtimeWith(nil), srv.seams())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.source.(*ssmkeys.Source); !ok {
		t.Fatalf("the key source is %T", a.source)
	}
	for _, outside := range []string{"challenge", "device-ref", "../ticket", "apns-other"} {
		_, err := a.source.Keys(context.Background(), outside)
		if !errors.Is(err, ssmkeys.ErrKeyTypeNotAllowed) {
			t.Errorf("a key type outside the list (%q): %v", outside, err)
		}
	}
	if n := len(srv.paths()); n != 0 {
		t.Errorf("the cloud service saw %d requests for key types outside the list", n)
	}
}

func TestAPushFunctionWhoseListLacksAProviderKeyTypeRefusesToStart(t *testing.T) {
	srv := newFakeSSM(t)
	env := envFor("push")
	env["RELAY_KEY_SOURCE"], env["RELAY_KEY_TYPES"] = "ssm", "ticket,apns-production" // the profile accepts development tokens too
	env["RELAY_KEY_SSM_PATH"], env["AWS_REGION"] = "/p/a", "eu-central-1"
	_, err := assemble(configFor(t, env), runtimeWith(nil), srv.seams())
	if err == nil || !strings.Contains(err.Error(), "apns-development") || !strings.Contains(err.Error(), "RELAY_KEY_TYPES") {
		t.Fatalf("err = %v", err)
	}
	if n := len(srv.paths()); n != 0 {
		t.Errorf("startup made %d requests to the cloud service", n)
	}
}

func TestACloudSourceWithBadSettingsRefusesToStartWithAClearError(t *testing.T) {
	env := envFor("push")
	env["RELAY_KEY_SOURCE"], env["RELAY_KEY_TYPES"] = "ssm", "ticket,apns-production,apns-development"
	env["RELAY_KEY_SSM_PATH"], env["AWS_REGION"] = "relative/path/", "not-a-region"
	_, err := assemble(configFor(t, env), runtimeWith(nil), seams{})
	if err == nil {
		t.Fatal("bad cloud settings were accepted")
	}
	if strings.Contains(err.Error(), "relative/path") || strings.Contains(err.Error(), "not-a-region") {
		t.Errorf("the error quotes a value: %v", err)
	}
}

// TestHealthReflectsTheAdaptersTheFunctionNeeds: a push function whose provider key is
// missing is not ready, a register function does not care, and neither call a provider.
func TestHealthReflectsTheAdaptersTheFunctionNeeds(t *testing.T) {
	noProviderKeys := func() []string {
		return []string{
			"RELAY_KEY_TICKET__k1=" + testKey,
			"RELAY_KEY_CHALLENGE__k1=" + testKey,
			"RELAY_KEY_DEVICE_REF__k1=" + testKey,
		}
	}
	provider := newFakeProvider(t, nil)
	push, err := assemble(configFor(t, envFor("push")), runtimeWith(noProviderKeys), seams{apns: provider.options()})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := doRequest(t, push.handler, "GET", "/healthz", ""); code != 503 || body != `{"status":"unavailable"}` {
		t.Errorf("push without provider keys: %d %s", code, body)
	}
	register, err := assemble(configFor(t, envFor("register")), runtimeWith(noProviderKeys), seams{apns: provider.options()})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := doRequest(t, register.handler, "GET", "/healthz", ""); code != 200 || body != `{"status":"ok"}` {
		t.Errorf("register without provider keys: %d %s", code, body)
	}
	pushOK, err := assemble(configFor(t, envFor("push")), runtimeWith(keyEnv()), seams{apns: provider.options()})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := doRequest(t, pushOK.handler, "GET", "/healthz", ""); code != 200 || body != `{"status":"ok"}` {
		t.Errorf("push with provider keys: %d %s", code, body)
	}
	if n := len(provider.requests()); n != 0 {
		t.Errorf("health checks sent %d requests to the provider", n)
	}
}

// TestProductionCodeNeverNamesTheTestOptionsOfTheAdapters is the guard behind "never
// reachable from configuration": no non-test file of this package calls the test endpoint of
// the cloud key source, sets an endpoint, root certificates or transport of the gateway,
// or builds seams with anything in them.
func TestProductionCodeNeverNamesTheTestOptionsOfTheAdapters(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		checked++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if x.Sel.Name == "WithTestEndpoint" {
					t.Errorf("%s uses ssmkeys.WithTestEndpoint", path)
				}
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok && (id.Name == "RootCAs" || id.Name == "Endpoints" || id.Name == "Transport") {
					t.Errorf("%s sets %s of the gateway options", path, id.Name)
				}
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "seams" && len(x.Elts) != 0 {
					t.Errorf("%s builds seams with content", path)
				}
			}
			return true
		})
	}
	if checked < 3 {
		t.Fatalf("looked at %d production files: the guard would check nothing", checked)
	}
}

// fakeSSM is a TLS fake of the cloud key service: it answers GetParametersByPath for the
// key types of the instance and records the paths it was asked for.
type fakeSSM struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []string
}

func newFakeSSM(t *testing.T) *fakeSSM {
	t.Helper()
	f := &fakeSSM{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct{ Path string }
		_ = json.Unmarshal(raw, &req)
		f.mu.Lock()
		f.got = append(f.got, req.Path)
		f.mu.Unlock()
		name, value := req.Path+"/k1", testKey
		if strings.Contains(req.Path, "/apns-") {
			name, value = req.Path+"/"+testProviderKID, providerKeyPEM()
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Parameters": []map[string]any{{"Name": name, "Type": "SecureString", "Value": value}},
		})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSSM) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

// testCredentials are obviously fake credentials for the fake service.
type testCredentials struct{}

func (testCredentials) Credentials(context.Context) (ssmkeys.Credentials, error) {
	return ssmkeys.Credentials{ //nolint:gosec // G101: obviously fake values for a local fake service
		AccessKeyID:     "TESTONLYACCESSKEY0",
		SecretAccessKey: "test-only-secret-0000000000",
		SessionToken:    "test-only-session-token-0000",
	}, nil
}

func (f *fakeSSM) seams() seams {
	pool := x509.NewCertPool()
	pool.AddCert(f.srv.Certificate())
	return seams{
		ssm:         []ssmkeys.Option{ssmkeys.WithTestEndpoint(f.srv.URL, pool)},
		credentials: testCredentials{},
		apns:        apns.Options{},
	}
}
