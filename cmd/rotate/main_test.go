package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/awsrotate"
	"github.com/lukislp/push-relay/internal/adapters/cfworker"
	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotator"
)

func noenv(string) string { return "" }

func TestParseRun(t *testing.T) {
	base := []string{"-app", "studyatrium", "-edge-host", "push.example.org", "-cloudflare-account-id", "0123456789abcdef0123456789abcdef", "-worker-name", "push-relay-edge-studyatrium"}
	cfg, err := parseRun(base, noenv, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DryRun || cfg.Scope != rotator.ScopeAll || cfg.Force != rotation.ForceNone || cfg.Lead != 72*time.Hour || len(cfg.Regions) != 2 || cfg.Actions {
		t.Fatalf("defaults: %+v", cfg)
	}
	if cfg.Holder != "manual" {
		t.Errorf("holder outside the workflow = %q", cfg.Holder)
	}
	cfg, err = parseRun(append([]string{"-dry-run=false", "-force", "challenge", "-lead-hours", "2", "-scope", "relay"}, base...), func(k string) string {
		return map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}[k]
	}, io.Discard)
	if err != nil || cfg.DryRun || cfg.Force != rotation.ForceChallenge || cfg.Lead != 2*time.Hour || !cfg.Actions || cfg.Holder != "run 123/2" {
		t.Fatalf("explicit: %+v %v", cfg, err)
	}
	if p := cfg.policy(); p.Lead != 2*time.Hour || p.Cadence != 90*24*time.Hour || p.Validate() != nil {
		t.Fatalf("policy: %+v", p)
	}
	for name, args := range map[string][]string{
		"lead of 1 hour (no repair window)": append([]string{"-lead-hours", "1"}, base...),
		"lead below 1 hour":                 append([]string{"-lead-hours", "0"}, base...),
		"unknown force":                     append([]string{"-force", "apns-production"}, base...),
		"unknown scope":                     append([]string{"-scope", "everything"}, base...),
		"force edge, relay scope":           append([]string{"-force", "edge", "-scope", "relay"}, base...),
		"force ticket, edge scope":          append([]string{"-force", "ticket", "-scope", "edge"}, base...),
		"no app":                            {"-edge-host", "push.example.org", "-scope", "relay"},
		"no edge host":                      {"-app", "a", "-scope", "relay"},
		"edge scope without cf":             {"-app", "a", "-edge-host", "h", "-scope", "edge"},
		"duplicate regions":                 append([]string{"-regions", "eu-west-1,eu-west-1"}, base...),
		"positional":                        append(append([]string{}, base...), "extra"),
	} {
		if _, err := parseRun(args, noenv, io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseRun([]string{"-app", "a", "-edge-host", "h", "-scope", "relay"}, noenv, io.Discard); err != nil {
		t.Errorf("the relay scope needs no Cloudflare values: %v", err)
	}
}

func TestParseAlert(t *testing.T) {
	ok := []string{"-app", "studyatrium", "-alarm-topic-arn", "arn:aws:sns:eu-central-1:123456789012:push-relay-studyatrium-alarms", "-run-url", "https://github.com/lukislp/push-relay/actions/runs/123"}
	cfg, err := parseAlert(ok, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	subject, message := alertText(cfg)
	if message != "key rotation for studyatrium failed in run https://github.com/lukislp/push-relay/actions/runs/123" || !strings.Contains(subject, "studyatrium") {
		t.Fatalf("alert text: %q %q", subject, message)
	}
	bad := append([]string{}, ok...)
	bad[5] = "https://evil.example/actions/runs/1"
	if _, err := parseAlert(bad, io.Discard); err == nil {
		t.Error("a foreign run URL was accepted")
	}
}

// A cancelled run (and a timeout) gets its own fixed text; any other outcome is refused.
func TestParseAlertOutcome(t *testing.T) {
	ok := []string{"-app", "studyatrium", "-alarm-topic-arn", "arn:aws:sns:eu-central-1:123456789012:push-relay-studyatrium-alarms", "-run-url", "https://github.com/lukislp/push-relay/actions/runs/123"}
	cfg, err := parseAlert(append([]string{"-outcome", "cancelled"}, ok...), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	subject, message := alertText(cfg)
	if message != "key rotation for studyatrium was cancelled in run https://github.com/lukislp/push-relay/actions/runs/123" || !strings.Contains(subject, "was cancelled") {
		t.Fatalf("alert text: %q %q", subject, message)
	}
	if _, err := parseAlert(append([]string{"-outcome", "<script>"}, ok...), io.Discard); err == nil {
		t.Error("an unknown outcome was accepted")
	}
}

func TestUsage(t *testing.T) {
	var stderr bytes.Buffer
	for _, args := range [][]string{nil, {"rotate-everything"}, {"run", "-scope", "x"}, {"alert"}} {
		if code := realMain(context.Background(), args, noenv, io.Discard, &stderr); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// world is one TLS fake for every endpoint of a run: the AWS services, the Cloudflare
// API and the edge. It answers the read-only calls and records every other call.
type world struct {
	mu       sync.Mutex
	writes   []string
	keyID    string
	srv      *httptest.Server
	alarmHit bool
	// tokenExpires is the end date the API token check reports; empty means far away.
	tokenExpires string
}

func newWorld(t *testing.T) *world {
	w := &world{keyID: "AKIDEXAMPLE0000000"}
	w.srv = httptest.NewTLSServer(http.HandlerFunc(w.serve))
	t.Cleanup(w.srv.Close)
	return w
}

func (w *world) serve(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	target := r.Header.Get("X-Amz-Target")
	switch {
	case target == "AmazonSSM.DescribeParameters":
		var req struct{ ParameterFilters []struct{ Values []string } }
		_ = json.Unmarshal(body, &req)
		_, _ = rw.Write([]byte(`{"Parameters":[{"Name":"` + req.ParameterFilters[0].Values[0] + `/20261130-1","Type":"SecureString"}]}`))
	case form.Get("Action") == "ListAccessKeys":
		_, _ = rw.Write([]byte(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId>` + w.keyID + `</AccessKeyId><Status>Active</Status><CreateDate>2026-11-26T00:00:00Z</CreateDate></member></AccessKeyMetadata><IsTruncated>false</IsTruncated></ListAccessKeysResult></ListAccessKeysResponse>`))
	case form.Get("Action") == "Publish":
		w.mu.Lock()
		w.alarmHit = true
		w.mu.Unlock()
		_, _ = rw.Write([]byte(`<PublishResponse/>`))
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/secrets"):
		_, _ = rw.Write([]byte(`{"success":true,"result":[{"name":"AWS_CREDENTIALS","type":"secret_text"}]}`))
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/versions"):
		_, _ = rw.Write([]byte(`{"success":true,"result":{"items":[{"id":"11111111-2222-3333-4444-555555555555","number":3}]}}`))
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/deployments"):
		_, _ = rw.Write([]byte(`{"success":true,"result":{"deployments":[{"versions":[{"version_id":"11111111-2222-3333-4444-555555555555","percentage":100}]}]}}`))
	case strings.HasPrefix(r.URL.Path, "/2021-10-31/functions/"):
		_, _ = rw.Write([]byte(`{"FunctionUrl":"` + w.srv.URL + `/fn/","AuthType":"AWS_IAM"}`))
	case r.URL.Path == "/user/tokens/verify":
		expires := w.tokenExpires
		if expires == "" {
			expires = "2099-01-01T00:00:00Z"
		}
		_, _ = rw.Write([]byte(`{"success":true,"result":{"status":"active","expires_on":"` + expires + `"}}`))
	case r.URL.Path == "/healthz":
		_, _ = rw.Write([]byte(`{"status":"ok","credential":"` + rotation.Fingerprint(w.keyID) + `","regions":{}}`))
	case r.URL.Path == "/v1/challenge":
		_, _ = rw.Write([]byte(`{"challenge":"c1.20261130-1.AAAA.BBBB"}`))
	default:
		w.mu.Lock()
		w.writes = append(w.writes, r.Method+" "+r.URL.Path+" "+target+form.Get("Action"))
		w.mu.Unlock()
		rw.WriteHeader(500)
	}
}

func (w *world) env() environment {
	pool := w.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	secrets := map[string]string{
		awsrotate.EnvAccessKeyID:     "AKIDEXAMPLE00000",
		awsrotate.EnvSecretAccessKey: "sessionsecret-0123456789",
		awsrotate.EnvSessionToken:    "sessiontoken-0123456789",
		cfworker.EnvToken:            "cf-token-0123456789abcdef",
	}
	getenv := func(k string) string { return secrets[k] }
	return environment{
		getenv:    getenv,
		clock:     fixedClock{time.Date(2027, 3, 1, 3, 17, 0, 0, time.UTC)},
		random:    strings.NewReader(strings.Repeat("r", 4096)),
		awsCreds:  awsrotate.NewEnvCredentialsFrom(func(k string) (string, bool) { v, ok := secrets[k]; return v, ok }),
		awsOpts:   []awsrotate.Option{awsrotate.WithTestEndpoint(w.srv.URL, pool)},
		cfOpts:    []cfworker.Option{cfworker.WithTestEndpoint(w.srv.URL, pool)},
		edgeRoots: pool,
	}
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }
func (fixedClock) Sleep(ctx context.Context, _ time.Duration) error {
	return ctx.Err()
}

// TestDryRunEndToEnd runs `rotate run` with its defaults (a dry run) against the
// fakes: everything due is planned, nothing is written, no secret is printed, and the
// summary lands in the file.
func TestDryRunEndToEnd(t *testing.T) {
	w := newWorld(t)
	host := strings.TrimPrefix(w.srv.URL, "https://")
	summary := filepath.Join(t.TempDir(), "summary.md")
	cfg, err := parseRun([]string{"-app", "studyatrium", "-edge-host", host, "-cloudflare-account-id", "0123456789abcdef0123456789abcdef",
		"-worker-name", "push-relay-edge-studyatrium", "-summary-file", summary, "-github-actions"}, noenv, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRotation(context.Background(), cfg, w.env(), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
	if len(w.writes) != 0 {
		t.Fatalf("a dry run made non-read calls: %v", w.writes)
	}
	out := stdout.String()
	for _, want := range []string{"plan: stage ticket kid", "plan: stage challenge kid", "phase A", "4 function endpoints to prove", "dry run: nothing was changed", "::add-mask::" + w.keyID} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{"sessionsecret", "sessiontoken", "cf-token"} {
		if strings.Contains(out, secret) || strings.Contains(stderr.String(), secret) {
			t.Errorf("a secret reached the output: %s", secret)
		}
	}
	if strings.Count(out, w.keyID) != 1 {
		t.Errorf("the access key id appears outside its mask command:\n%s", out)
	}
	data, err := os.ReadFile(summary) //nolint:gosec // a temp file of the test
	if err != nil || !strings.Contains(string(data), "Key rotation for studyatrium (dry run)") || strings.Contains(string(data), w.keyID) {
		t.Fatalf("summary: %v\n%s", err, data)
	}
}

// TestTokenAlertExitCode: a token that ends within 14 days fails the run (exit 1, so the
// workflow's alert step publishes), and names the end date and the replacement command.
func TestTokenAlertExitCode(t *testing.T) {
	for _, tt := range []struct {
		name    string
		expires string // the fixed clock is 2027-03-01 03:17 UTC
		code    int
	}{
		{"far away", "", 0},
		{"31 days", "2027-04-01T03:17:00Z", 0},
		{"20 days: warning only", "2027-03-21T03:17:00Z", 0},
		{"14 days: alert", "2027-03-15T03:17:00Z", 1},
		{"3 days: alert", "2027-03-04T03:17:00Z", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.tokenExpires = tt.expires
			host := strings.TrimPrefix(w.srv.URL, "https://")
			cfg, err := parseRun([]string{"-app", "studyatrium", "-edge-host", host, "-cloudflare-account-id", "0123456789abcdef0123456789abcdef",
				"-worker-name", "push-relay-edge-studyatrium"}, noenv, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := runRotation(context.Background(), cfg, w.env(), &stdout, &stderr)
			if code != tt.code {
				t.Fatalf("exit %d, want %d\n%s\n%s", code, tt.code, stdout.String(), stderr.String())
			}
			if tt.code == 1 {
				out := stdout.String() + stderr.String()
				for _, want := range []string{"the API token expires at " + tt.expires[:10], "gh secret set CLOUDFLARE_API_TOKEN --env rotation-<app>"} {
					if !strings.Contains(out, want) {
						t.Errorf("output lacks %q:\n%s", want, out)
					}
				}
			}
		})
	}
}

func TestAssembleDryRunRefusesEveryWrite(t *testing.T) {
	w := newWorld(t)
	host := strings.TrimPrefix(w.srv.URL, "https://")
	args := []string{"-app", "studyatrium", "-edge-host", host, "-cloudflare-account-id", "0123456789abcdef0123456789abcdef", "-worker-name", "push-relay-edge-studyatrium"}
	cfg, _ := parseRun(args, noenv, io.Discard)
	a, err := assemble(cfg, w.env(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if a.deps.KeyWriter != a.refusing || a.deps.AccessKeyWriter != a.refusing || a.deps.EdgeWriter != a.refusing || a.deps.Prober != a.refusing {
		t.Fatal("a dry run is wired with a real writer")
	}
	cfg, _ = parseRun(append([]string{"-dry-run=false"}, args...), noenv, io.Discard)
	a, err = assemble(cfg, w.env(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if a.deps.KeyWriter == a.refusing || a.deps.AccessKeyWriter == a.refusing || a.deps.EdgeWriter == a.refusing {
		t.Fatal("an acting run is wired with the refusing writers")
	}
}

func TestAlertEndToEnd(t *testing.T) {
	w := newWorld(t)
	cfg, err := parseAlert([]string{"-app", "studyatrium", "-alarm-topic-arn", "arn:aws:sns:eu-central-1:123456789012:push-relay-studyatrium-alarms", "-run-url", "https://github.com/lukislp/push-relay/actions/runs/1"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if code := runAlert(context.Background(), cfg, w.env(), &stdout, io.Discard); code != 0 || !w.alarmHit {
		t.Fatalf("exit %d, published %v: %s", code, w.alarmHit, stdout.String())
	}
}
