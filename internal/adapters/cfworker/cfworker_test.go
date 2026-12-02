package cfworker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lukislp/push-relay/internal/rotationports"
)

const (
	account = "0123456789abcdef0123456789abcdef"
	script  = "push-relay-edge-app"
	token   = "test-token-0123456789abcdef" //nolint:gosec // G101: TEST ONLY
	version = "11111111-2222-3333-4444-555555555555"
)

type seen struct {
	method, path, auth string
	body               []byte
}

func setup(t *testing.T, handler func(s seen) (int, string)) (*Worker, *[]seen) {
	t.Helper()
	var mu sync.Mutex
	var calls []seen
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s := seen{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), body: b}
		mu.Lock()
		calls = append(calls, s)
		mu.Unlock()
		status, out := handler(s)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(out))
	}))
	t.Cleanup(srv.Close)
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	w, err := New(Config{AccountID: account, Script: script, Token: token}, WithTestEndpoint(srv.URL, pool))
	if err != nil {
		t.Fatal(err)
	}
	return w, &calls
}

const scriptPath = "/accounts/" + account + "/workers/scripts/" + script

func TestPutCredentialFormat(t *testing.T) {
	const id, secret = "AKIDEXAMPLE0000002", `wJalr"XUtnFEMI\K7MDENG+bPxRfiCYEXAMPLEKEY` //nolint:gosec // G101: a documentation placeholder with a quote and a backslash, TEST ONLY
	w, calls := setup(t, func(s seen) (int, string) {
		if s.method != http.MethodPut || s.path != scriptPath+"/secrets" || s.auth != "Bearer "+token {
			return 400, `{"success":false,"errors":[{"code":10000,"message":"no"}]}`
		}
		return 200, `{"success":true,"errors":[],"result":{"name":"AWS_CREDENTIALS","type":"secret_text"}}`
	})
	key := rotationports.NewKey{ID: id, Secret: []byte(secret)}
	if err := w.PutCredential(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	var outer map[string]string
	dec := json.NewDecoder(bytes.NewReader((*calls)[0].body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&outer); err != nil {
		t.Fatal(err)
	}
	if outer["name"] != SecretName || outer["type"] != "secret_text" || len(outer) != 3 {
		t.Fatalf("outer = %v", outer)
	}
	// The secret's text has exactly the two members the edge accepts, nothing else.
	var inner map[string]any
	if err := json.Unmarshal([]byte(outer["text"]), &inner); err != nil {
		t.Fatal(err)
	}
	if len(inner) != 2 || inner["access_key_id"] != id || inner["secret_access_key"] != secret {
		t.Fatalf("inner = %v", inner)
	}
	if strings.Count(outer["text"], "access_key_id") != 1 || strings.Contains(outer["text"], "session") {
		t.Fatal("a repeated or extra member")
	}
	if s := fmt.Sprintf("%v %+v %#v", w, w, w); strings.Contains(s, token) {
		t.Fatal("the worker prints its token")
	}
}

func TestPutCredentialFailureHidesBody(t *testing.T) {
	w, _ := setup(t, func(seen) (int, string) {
		return 403, `{"success":false,"errors":[{"code":10000,"message":"Authentication error for token test-token"}]}`
	})
	err := w.PutCredential(context.Background(), rotationports.NewKey{ID: "AKIDEXAMPLE0000002", Secret: []byte("secretsecretsecretsecret")})
	if err == nil || strings.Contains(err.Error(), "Authentication") || strings.Contains(err.Error(), "secretsecret") || !strings.Contains(err.Error(), "10000") {
		t.Fatalf("err = %v", err)
	}
	if err := w.PutCredential(context.Background(), rotationports.NewKey{ID: "AKID", Secret: []byte("with space")}); err == nil {
		t.Fatal("a secret with a space was sent")
	}
}

func TestDeploymentsAndRedeploy(t *testing.T) {
	answer := `{"success":true,"result":{"deployments":[{"id":"d2","versions":[{"version_id":"` + version + `","percentage":100}]},{"id":"d1","versions":[{"version_id":"99999999-2222-3333-4444-555555555555","percentage":100}]}]}}`
	w, calls := setup(t, func(s seen) (int, string) {
		switch {
		case s.method == http.MethodGet && s.path == scriptPath+"/deployments":
			return 200, answer
		case s.method == http.MethodPost && s.path == scriptPath+"/deployments":
			return 200, `{"success":true,"result":{}}`
		}
		return 404, `{"success":false}`
	})
	ctx := context.Background()
	v, err := w.CurrentVersion(ctx)
	if err != nil || v != version {
		t.Fatalf("version = %q %v", v, err)
	}
	if err := w.Redeploy(ctx, v); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Strategy string `json:"strategy"`
		Versions []struct {
			VersionID  string  `json:"version_id"`
			Percentage float64 `json:"percentage"`
		} `json:"versions"`
	}
	if err := json.Unmarshal((*calls)[1].body, &body); err != nil || body.Strategy != "percentage" || len(body.Versions) != 1 || body.Versions[0].VersionID != version || body.Versions[0].Percentage != 100 {
		t.Fatalf("deploy body = %s", (*calls)[1].body)
	}
	if err := w.Redeploy(ctx, `x","percentage":0`); err == nil {
		t.Fatal("an invalid version was sent")
	}
	answer = `{"success":true,"result":{"deployments":[{"versions":[{"version_id":"` + version + `","percentage":50},{"version_id":"99999999-2222-3333-4444-555555555555","percentage":50}]}]}}`
	if _, err := w.CurrentVersion(ctx); err == nil {
		t.Fatal("a split deployment was accepted")
	}
}

func TestTokenAndLegacy(t *testing.T) {
	deleted := map[string]bool{}
	w, _ := setup(t, func(s seen) (int, string) {
		switch {
		case s.path == "/user/tokens/verify":
			return 200, `{"success":true,"result":{"id":"x","status":"active","expires_on":"2027-12-01T00:00:00Z"}}`
		case strings.HasPrefix(s.path, scriptPath+"/secrets/") && s.method == http.MethodDelete:
			name := strings.TrimPrefix(s.path, scriptPath+"/secrets/")
			deleted[name] = true
			if name == "AWS_ACCESS_KEY_ID" {
				return 404, `{"success":false,"errors":[{"code":10056}]}`
			}
			return 200, `{"success":true,"result":null}`
		}
		return 404, `{"success":false}`
	})
	ctx := context.Background()
	st, err := w.Token(ctx)
	if err != nil || !st.Checked || !st.Active || st.Expires.Year() != 2027 {
		t.Fatalf("token = %+v %v", st, err)
	}
	if err := w.DeleteLegacyCredential(ctx); err != nil {
		t.Fatalf("a secret already gone must count as deleted: %v", err)
	}
	if !deleted["AWS_ACCESS_KEY_ID"] || !deleted["AWS_SECRET_ACCESS_KEY"] || deleted[SecretName] {
		t.Fatalf("deleted %v", deleted)
	}
}

func TestSecrets(t *testing.T) {
	const older = "99999999-2222-3333-4444-555555555555"
	answer := `{"success":true,"result":[{"name":"AWS_CREDENTIALS","type":"secret_text"},{"name":"AWS_SECRET_ACCESS_KEY","type":"secret_text"},{"name":"OTHER","type":"secret_text"}]}`
	deployed := version
	w, _ := setup(t, func(s seen) (int, string) {
		switch {
		case s.method == http.MethodGet && s.path == scriptPath+"/secrets":
			return 200, answer
		case s.method == http.MethodGet && s.path == scriptPath+"/deployments":
			return 200, `{"success":true,"result":{"deployments":[{"versions":[{"version_id":"` + deployed + `","percentage":100}]}]}}`
		case s.method == http.MethodGet && s.path == scriptPath+"/versions":
			// Newest first, but the highest number decides.
			return 200, `{"success":true,"result":{"items":[{"id":"` + older + `","number":7},{"id":"` + version + `","number":8}]}}`
		}
		return 404, `{"success":false}`
	})
	ctx := context.Background()
	st, err := w.Secrets(ctx)
	if err != nil || !st.Checked || !st.Combined || !st.Legacy || !st.DeployedIsLatest {
		t.Fatalf("consistent: %+v %v", st, err)
	}
	deployed = older // rolled back: an older version serves
	if st, err = w.Secrets(ctx); err != nil || st.DeployedIsLatest {
		t.Fatalf("rolled back: %+v %v", st, err)
	}
	deployed = `11111111-2222-3333-4444-555555555555","percentage":50},{"version_id":"` + older // a split deployment
	if st, err = w.Secrets(ctx); err != nil || st.DeployedIsLatest {
		t.Fatalf("split: %+v %v", st, err)
	}
	deployed = version
	answer = `{"success":true,"result":[{"name":"AWS_ACCESS_KEY_ID","type":"secret_text"}]}`
	if st, err = w.Secrets(ctx); err != nil || st.Combined || !st.Legacy {
		t.Fatalf("legacy only: %+v %v", st, err)
	}
}

func TestConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"bad account": {AccountID: "x", Script: script, Token: token},
		"bad script":  {AccountID: account, Script: "Bad Name", Token: token},
		"no token":    {AccountID: account, Script: script},
		"token space": {AccountID: account, Script: script, Token: "token with spaces in it 0123"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "token with") {
			t.Errorf("%s: the error shows the token", name)
		}
	}
}
