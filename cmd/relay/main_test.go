package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/adapters/system"
	"github.com/lukislp/push-relay/internal/core"
)

const exampleProfilePath = "../../contract/relay.v1/example-profile.json"

// testKey is a TEST ONLY symmetric key in the env encoding: 32 bytes of 0x07.
var testKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x07", 32)))

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func goodEnv() map[string]string {
	return map[string]string{
		"RELAY_PUBLIC_HOST":  "push.example.test",
		"RELAY_PROFILE_PATH": exampleProfilePath,
		"RELAY_KEY_SOURCE":   "env",
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	c, err := loadConfig(envMap(goodEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.Function != httpserver.GroupAll || c.KeyRefresh != 10*time.Minute ||
		c.PublicHost != "push.example.test" || c.KeySource != "env" {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadConfigReadsEverySetting(t *testing.T) {
	env := goodEnv()
	env["RELAY_ADDR"] = "127.0.0.1:9000"
	env["RELAY_FUNCTION"] = "push"
	env["RELAY_KEY_SOURCE"] = "file"
	env["RELAY_KEY_FILE_ROOT"] = "/keys"
	env["RELAY_KEY_REFRESH"] = "90s"
	env["RELAY_KEY_TYPES"] = "ticket, apns-production"
	c, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "127.0.0.1:9000" || c.Function != httpserver.GroupPush || c.KeySource != "file" ||
		c.KeyFileRoot != "/keys" || c.KeyRefresh != 90*time.Second {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadConfigListsEveryProblemAtOnce(t *testing.T) {
	_, err := loadConfig(envMap(map[string]string{
		"RELAY_ADDR":        "nonsense",
		"RELAY_FUNCTION":    "both",
		"RELAY_KEY_REFRESH": "1s",
		"RELAY_KEY_SOURCE":  "file",
	}))
	if err == nil {
		t.Fatal("an invalid configuration was accepted")
	}
	for _, want := range []string{
		"RELAY_ADDR", "RELAY_PUBLIC_HOST", "RELAY_FUNCTION", "RELAY_PROFILE_PATH", "RELAY_KEY_FILE_ROOT", "RELAY_KEY_REFRESH",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not mention %s:\n%v", want, err)
		}
	}
}

func TestLoadConfigRefusals(t *testing.T) {
	tests := []struct {
		name string
		mod  func(map[string]string)
		want string
	}{
		{"no host", func(e map[string]string) { delete(e, "RELAY_PUBLIC_HOST") }, "RELAY_PUBLIC_HOST"},
		{"host with a slash", func(e map[string]string) { e["RELAY_PUBLIC_HOST"] = "push.example.test/x" }, "RELAY_PUBLIC_HOST"},
		{"host with a newline", func(e map[string]string) { e["RELAY_PUBLIC_HOST"] = "push.example.test\nx" }, "RELAY_PUBLIC_HOST"},
		{"no profile", func(e map[string]string) { delete(e, "RELAY_PROFILE_PATH") }, "RELAY_PROFILE_PATH"},
		{"no key source", func(e map[string]string) { delete(e, "RELAY_KEY_SOURCE") }, "RELAY_KEY_SOURCE"},
		{"unknown key source", func(e map[string]string) { e["RELAY_KEY_SOURCE"] = "vault" }, "RELAY_KEY_SOURCE"},
		{"file without root", func(e map[string]string) { e["RELAY_KEY_SOURCE"] = "file" }, "RELAY_KEY_FILE_ROOT"},
		{"cloud source without a path", func(e map[string]string) { e["RELAY_KEY_SOURCE"] = "ssm" }, "RELAY_KEY_SSM_PATH"},
		{"cloud source without a region", func(e map[string]string) { e["RELAY_KEY_SOURCE"] = "ssm" }, "AWS_REGION"},
		{"cloud source without an allow-list", func(e map[string]string) { e["RELAY_KEY_SOURCE"] = "ssm" }, "RELAY_KEY_TYPES"},
		{"host with the default port", func(e map[string]string) { e["RELAY_PUBLIC_HOST"] = "push.example.test:443" }, "RELAY_PUBLIC_HOST"},
		{"host in upper case", func(e map[string]string) { e["RELAY_PUBLIC_HOST"] = "Push.Example.test" }, "RELAY_PUBLIC_HOST"},
		{"refresh too short", func(e map[string]string) { e["RELAY_KEY_REFRESH"] = "5s" }, "RELAY_KEY_REFRESH"},
		{"refresh too long", func(e map[string]string) { e["RELAY_KEY_REFRESH"] = "48h" }, "RELAY_KEY_REFRESH"},
		{"refresh not a duration", func(e map[string]string) { e["RELAY_KEY_REFRESH"] = "ten minutes" }, "RELAY_KEY_REFRESH"},
		{"unknown function", func(e map[string]string) { e["RELAY_FUNCTION"] = "admin" }, "RELAY_FUNCTION"},
		{"address without a port", func(e map[string]string) { e["RELAY_ADDR"] = "localhost" }, "RELAY_ADDR"},
		{"address with a bad port", func(e map[string]string) { e["RELAY_ADDR"] = ":99999" }, "RELAY_ADDR"},
		{"key types lack what register needs", func(e map[string]string) {
			e["RELAY_FUNCTION"] = "register"
			e["RELAY_KEY_TYPES"] = "ticket"
		}, `"challenge"`},
		{"key types lack what push needs", func(e map[string]string) {
			e["RELAY_FUNCTION"] = "push"
			e["RELAY_KEY_TYPES"] = "apns-production"
		}, `"ticket"`},
		{"malformed key type", func(e map[string]string) { e["RELAY_KEY_TYPES"] = "ticket,Bad_Type" }, "RELAY_KEY_TYPES"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := goodEnv()
			tt.mod(env)
			_, err := loadConfig(envMap(env))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestLoadConfigAcceptsTheInfraKeyTypeLists(t *testing.T) {
	// The lists infra/modules/aws-lambda-instance sets for the two functions.
	for fn, types := range map[string]string{
		"register": "challenge,ticket,device-ref",
		"push":     "ticket,apns-production,apns-development",
	} {
		env := goodEnv()
		env["RELAY_FUNCTION"], env["RELAY_KEY_TYPES"] = fn, types
		if _, err := loadConfig(envMap(env)); err != nil {
			t.Errorf("%s: %v", fn, err)
		}
	}
}

func TestLoadConfigErrorsNeverQuoteValues(t *testing.T) {
	env := goodEnv()
	env["RELAY_PUBLIC_HOST"] = "secret-host-value/x"
	env["RELAY_KEY_SOURCE"] = "secret-source-value"
	_, err := loadConfig(envMap(env))
	if err == nil || strings.Contains(err.Error(), "secret-") {
		t.Fatalf("error quotes a value: %v", err)
	}
}

// keyEnv returns an environment with a full set of env-source keys, the provider keys
// included.
func keyEnv() func() []string {
	pemText := providerKeyPEM()
	return func() []string {
		return []string{
			"RELAY_KEY_TICKET__k1=" + testKey,
			"RELAY_KEY_CHALLENGE__k1=" + testKey,
			"RELAY_KEY_DEVICE_REF__k1=" + testKey,
			"RELAY_KEY_APNS_PRODUCTION__" + testProviderKID + "=" + pemText,
			"RELAY_KEY_APNS_DEVELOPMENT__" + testProviderKID + "=" + pemText,
		}
	}
}

func testConfig(t *testing.T) config {
	t.Helper()
	c, err := loadConfig(envMap(goodEnv()))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBuildServesChallengeAppsAndHealthzAndRefusesAProofThatDoesNotVerify(t *testing.T) {
	h, err := build(testConfig(t), keyEnv(), system.Clock{}, system.Random())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	get := func(path string) (int, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	post := func(path, body string) (int, string) {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := get("/healthz"); code != 200 || body != `{"status":"ok"}` {
		t.Errorf("healthz: %d %s", code, body)
	}
	code, body := get("/v1/apps/example-app")
	var info map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &info) != nil || info["contract"] != "relay.v1" {
		t.Errorf("apps: %d %s", code, body)
	}
	code, body = post("/v1/challenge", "")
	if code != 200 || !strings.HasPrefix(body, `{"challenge":"c1.k1.`) {
		t.Errorf("challenge: %d %s", code, body)
	}
	// A well-formed registration reaches the real attestation verifier, which refuses bytes
	// that are no attestation: a typed refusal, never a ticket.
	var ch struct {
		Challenge string `json:"challenge"`
	}
	_, body = post("/v1/challenge", "{}")
	if err := json.Unmarshal([]byte(body), &ch); err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 32)
	reg := `{"app":"example-app","platform":"ios","env":"production","token":"` + strings.Repeat("ab", 32) +
		`","types":["alert"],"server_id":"` + core.ServerID(pub) + `"}`
	wrapped := `{"challenge":"` + ch.Challenge + `","request":"` + base64.RawURLEncoding.EncodeToString([]byte(reg)) + `","attestation":"AAAA"}`
	if code, body = post("/v1/register", wrapped); code != 200 || body != `{"result":"rejected","reason":"bad_attestation"}` {
		t.Errorf("register with a garbage attestation: %d %s", code, body)
	}
}

func TestBuildFailsClearlyWhenTheProfileOrTheKeySourceIsBroken(t *testing.T) {
	c := testConfig(t)
	c.ProfilePath = filepath.Join(t.TempDir(), "missing.json")
	if _, err := build(c, keyEnv(), system.Clock{}, system.Random()); err == nil || !strings.Contains(err.Error(), "RELAY_PROFILE_PATH") {
		t.Errorf("missing profile: %v", err)
	}

	bad := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(bad, []byte(`{"app_id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c = testConfig(t)
	c.ProfilePath = bad
	if _, err := build(c, keyEnv(), system.Clock{}, system.Random()); err == nil {
		t.Error("an invalid profile was accepted")
	}

	c = testConfig(t)
	c.KeySource, c.KeyFileRoot = "file", filepath.Join(t.TempDir(), "nope")
	if _, err := build(c, keyEnv(), system.Clock{}, system.Random()); err == nil {
		t.Error("a missing key directory was accepted")
	}
}

func TestAnInstanceWithoutKeysStartsButIsNotReady(t *testing.T) {
	h, err := build(testConfig(t), func() []string { return nil }, system.Clock{}, system.Random())
	if err != nil {
		t.Fatalf("a missing key must not stop the process: %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != `{"status":"unavailable"}` {
		t.Fatalf("healthz: %d %s", rec.Code, rec.Body)
	}
}

func TestThePushFunctionServesNoRegistrationRoute(t *testing.T) {
	env := goodEnv()
	env["RELAY_FUNCTION"] = "push"
	c, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	h, err := build(c, keyEnv(), system.Clock{}, system.Random())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/challenge", "/v1/register", "/v1/apps/example-app"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, rec.Code)
		}
	}
}

func TestRunServesAndShutsDownGracefully(t *testing.T) {
	h, err := build(testConfig(t), keyEnv(), system.Clock{}, system.Random())
	if err != nil {
		t.Fatal(err)
	}
	// Reserve a free port, release it, and let run bind it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), httpserver.New(addr, h)) }()

	var resp *http.Response
	for range 50 {
		resp, err = http.Get("http://" + addr + "/healthz")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("server did not come up: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run returned %v after shutdown, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after the context was cancelled")
	}
}
