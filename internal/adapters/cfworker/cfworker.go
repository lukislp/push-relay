// Package cfworker is the rotation tool's Cloudflare adapter: it stores the edge
// credential as the Worker secret AWS_CREDENTIALS in one API call, reads and restores
// the Worker's deployment (the rollback of phase A), deletes the legacy secret pair,
// and checks the API token. It implements rotationports.EdgeConfig and
// rotationports.EdgeConfigWriter.
//
// The secret value goes from the new key's buffer straight into one request body,
// which is wiped after the call. Errors carry the operation, the HTTP status and
// Cloudflare's numeric error codes, never a message, a body or a value. The API token
// is read from the environment by the wiring and kept in memory only.
package cfworker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// SecretName is the Worker secret that holds the combined credential (ADR 0002,
// section 4.1): a JSON object with exactly access_key_id and secret_access_key.
const SecretName = "AWS_CREDENTIALS"

// LegacySecretNames are the two separate secrets of the old format.
var LegacySecretNames = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}

// EnvToken is the environment variable the wiring reads the API token from.
const EnvToken = "CLOUDFLARE_API_TOKEN" //nolint:gosec // G101: the name of an environment variable, not a credential

const defaultBase = "https://api.cloudflare.com/client/v4"

// Config names the Worker.
type Config struct {
	AccountID string
	Script    string
	// Token is the API token. It is never printed (see Worker's formatting).
	Token string
}

// Error is the error of a call.
type Error struct {
	Op     string
	Status int
	Codes  []int
	Detail string
}

func (e *Error) Error() string {
	switch {
	case e.Detail != "":
		return "cfworker: " + e.Op + ": " + e.Detail
	case len(e.Codes) > 0:
		return fmt.Sprintf("cfworker: %s: HTTP %d, codes %v", e.Op, e.Status, e.Codes)
	}
	return fmt.Sprintf("cfworker: %s: HTTP %d", e.Op, e.Status)
}

// Worker is the adapter.
type Worker struct {
	base    string
	account string
	script  string
	token   string
	http    *http.Client
}

var (
	_ rotationports.EdgeConfig       = (*Worker)(nil)
	_ rotationports.EdgeConfigWriter = (*Worker)(nil)
)

const redacted = "cfworker.Worker{redacted}"

// String returns a fixed text without the token.
func (*Worker) String() string { return redacted }

// GoString is String, for %#v.
func (*Worker) GoString() string { return redacted }

var (
	accountPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	scriptPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	versionPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Option adjusts a Worker.
type Option func(*Worker, *x509.CertPool) (*x509.CertPool, error)

// WithTestEndpoint sends every call to baseURL (https) and trusts roots. For tests;
// production wiring never calls it.
func WithTestEndpoint(baseURL string, roots *x509.CertPool) Option {
	return func(w *Worker, _ *x509.CertPool) (*x509.CertPool, error) {
		u, err := url.Parse(baseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, errors.New("the test endpoint must be an https URL")
		}
		w.base = strings.TrimRight(baseURL, "/")
		return roots, nil
	}
}

// New validates the configuration. It makes no request.
func New(cfg Config, opts ...Option) (*Worker, error) {
	if !accountPattern.MatchString(cfg.AccountID) {
		return nil, &Error{Op: "config", Detail: "the account id is not 32 hex characters"}
	}
	if !scriptPattern.MatchString(cfg.Script) {
		return nil, &Error{Op: "config", Detail: "the worker name is not valid"}
	}
	if len(cfg.Token) < 20 || len(cfg.Token) > 256 || strings.ContainsFunc(cfg.Token, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return nil, &Error{Op: "config", Detail: EnvToken + " is missing or malformed"}
	}
	w := &Worker{base: defaultBase, account: cfg.AccountID, script: cfg.Script, token: cfg.Token}
	var roots *x509.CertPool
	for _, opt := range opts {
		r, err := opt(w, roots)
		if err != nil {
			return nil, &Error{Op: "config", Detail: err.Error()}
		}
		roots = r
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	w.http = &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			DisableCompression:    true,
			ForceAttemptHTTP2:     true,
		},
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return w, nil
}

func (w *Worker) scriptPath() string {
	return "/accounts/" + w.account + "/workers/scripts/" + w.script
}

// envelope is the common shape of an API answer.
type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code int `json:"code"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

const maxBody = 1 << 20

func (w *Worker) do(ctx context.Context, op, method, path string, body []byte) (int, envelope, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, w.base+path, rdr)
	if err != nil {
		return 0, envelope{}, &Error{Op: op, Detail: "the request cannot be built"}
	}
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("User-Agent", "push-relay-rotate")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := w.http.Do(req)
	if err != nil {
		return 0, envelope{}, &Error{Op: op, Detail: "the request failed (connection, TLS or timeout)"}
	}
	defer func() { _ = resp.Body.Close() }()
	buf, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(buf) > maxBody {
		return resp.StatusCode, envelope{}, &Error{Op: op, Status: resp.StatusCode, Detail: "the answer could not be read or is too large"}
	}
	var env envelope
	if err := json.Unmarshal(buf, &env); err != nil {
		if resp.StatusCode >= 300 {
			return resp.StatusCode, envelope{}, &Error{Op: op, Status: resp.StatusCode}
		}
		return resp.StatusCode, envelope{}, &Error{Op: op, Status: resp.StatusCode, Detail: "the answer is not the expected JSON"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !env.Success {
		e := &Error{Op: op, Status: resp.StatusCode}
		for _, x := range env.Errors {
			e.Codes = append(e.Codes, x.Code)
		}
		return resp.StatusCode, env, e
	}
	return resp.StatusCode, env, nil
}

// RenewHint tells a person how to replace the API token (ADR 0002, decision 5). It is
// provider text, so it lives here and reaches the planner as part of the token state.
const RenewHint = "Create a new Cloudflare API token (scope: Account, Workers Scripts, Edit; one account; 12 months) " +
	"and set it with: gh secret set CLOUDFLARE_API_TOKEN --env rotation-<app>"

// Token checks the API token with /user/tokens/verify.
func (w *Worker) Token(ctx context.Context) (rotation.TokenState, error) {
	_, env, err := w.do(ctx, "verify token", http.MethodGet, "/user/tokens/verify", nil)
	if err != nil {
		return rotation.TokenState{}, err
	}
	var res struct {
		Status    string `json:"status"`
		ExpiresOn string `json:"expires_on"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil {
		return rotation.TokenState{}, &Error{Op: "verify token", Detail: "the result is not the expected JSON"}
	}
	state := rotation.TokenState{Checked: true, Active: res.Status == "active", RenewHint: RenewHint}
	if res.ExpiresOn != "" {
		at, err := time.Parse(time.RFC3339, res.ExpiresOn)
		if err != nil {
			return rotation.TokenState{}, &Error{Op: "verify token", Detail: "the expiry is not RFC 3339"}
		}
		state.Expires = at.UTC()
	}
	return state, nil
}

// Secrets lists the Worker's secret names (the API returns names and types, never
// values) and reports whether the combined credential and the legacy pair exist.
func (w *Worker) Secrets(ctx context.Context) (rotation.SecretState, error) {
	_, env, err := w.do(ctx, "list secrets", http.MethodGet, w.scriptPath()+"/secrets", nil)
	if err != nil {
		return rotation.SecretState{}, err
	}
	var res []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil {
		return rotation.SecretState{}, &Error{Op: "list secrets", Detail: "the result is not the expected JSON"}
	}
	state := rotation.SecretState{Checked: true}
	for _, s := range res {
		switch s.Name {
		case SecretName:
			state.Combined = true
		case LegacySecretNames[0], LegacySecretNames[1]:
			state.Legacy = true
		}
	}
	// The secret list describes the latest version. Whether that version is the one
	// the edge serves is a second, separate fact: compare the deployment with the
	// latest version. A deployment that is not one version at 100 % never counts as
	// the latest.
	deployed, derr := w.CurrentVersion(ctx)
	latest, err := w.LatestVersion(ctx)
	if err != nil {
		return rotation.SecretState{}, err
	}
	state.DeployedIsLatest = derr == nil && deployed == latest
	state.LatestHint = LatestHint
	return state, nil
}

// LatestHint tells a person how to make the intended Worker version the latest one
// again after a rollback (audit findings F-05, F-06). It is the adapter's text: it names
// the provider, its command and the runbook.
const LatestHint = "Do not run wrangler deploy yet: it would bring the latest version back, with a credential that may name a deleted key. " +
	"First put a working credential again with wrangler secret put AWS_CREDENTIALS (a new access key if the old secret is gone), " +
	"then deploy the version you want with wrangler deploy, and check /healthz " +
	"(docs/ops/cloudflare-setup.md, section 4, on rollbacks and docs/rotation-tool.md)."

// LatestVersion returns the id of the Worker's newest version (the highest version
// number), from the versions list (read-only, within Workers Scripts Edit).
func (w *Worker) LatestVersion(ctx context.Context) (string, error) {
	_, env, err := w.do(ctx, "list versions", http.MethodGet, w.scriptPath()+"/versions", nil)
	if err != nil {
		return "", err
	}
	var res struct {
		Items []struct {
			ID     string `json:"id"`
			Number int64  `json:"number"`
		} `json:"items"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil || len(res.Items) == 0 {
		return "", &Error{Op: "list versions", Detail: "no version in the answer"}
	}
	best := res.Items[0]
	for _, it := range res.Items[1:] {
		if it.Number > best.Number {
			best = it
		}
	}
	if !versionPattern.MatchString(best.ID) {
		return "", &Error{Op: "list versions", Detail: "the version id is not valid"}
	}
	return best.ID, nil
}

// CurrentVersion returns the one version the Worker serves at 100 %. A split
// (gradual) deployment is an error: the rollback could not restore it.
func (w *Worker) CurrentVersion(ctx context.Context) (string, error) {
	_, env, err := w.do(ctx, "list deployments", http.MethodGet, w.scriptPath()+"/deployments", nil)
	if err != nil {
		return "", err
	}
	var res struct {
		Deployments []struct {
			Versions []struct {
				VersionID  string  `json:"version_id"`
				Percentage float64 `json:"percentage"`
			} `json:"versions"`
		} `json:"deployments"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil || len(res.Deployments) == 0 {
		return "", &Error{Op: "list deployments", Detail: "no deployment in the answer"}
	}
	latest := res.Deployments[0]
	if len(latest.Versions) != 1 || latest.Versions[0].Percentage != 100 || !versionPattern.MatchString(latest.Versions[0].VersionID) {
		return "", &Error{Op: "list deployments", Detail: "the latest deployment is not one version at 100 %"}
	}
	return latest.Versions[0].VersionID, nil
}

// Redeploy serves version at 100 %.
func (w *Worker) Redeploy(ctx context.Context, version string) error {
	if !versionPattern.MatchString(version) {
		return &Error{Op: "deploy", Detail: "the version id is not valid"}
	}
	body := []byte(`{"strategy":"percentage","versions":[{"percentage":100,"version_id":"` + version + `"}]}`)
	_, _, err := w.do(ctx, "deploy", http.MethodPost, w.scriptPath()+"/deployments", body)
	return err
}

// PutCredential stores the key as AWS_CREDENTIALS in one call. The body is built in a
// buffer that is wiped afterwards.
func (w *Worker) PutCredential(ctx context.Context, key rotationports.NewKey) error {
	if !visible(key.ID) || len(key.Secret) == 0 || !visible(string(key.Secret)) {
		return &Error{Op: "put secret", Detail: "the key is not visible ASCII"}
	}
	body := CredentialBody(key.ID, key.Secret)
	defer wipe(body)
	_, _, err := w.do(ctx, "put secret", http.MethodPut, w.scriptPath()+"/secrets", body)
	return err
}

// CredentialBody builds the request body of the secret: the secret's text is the JSON
// object {"access_key_id":..,"secret_access_key":..} with exactly these two members,
// itself carried as a JSON string. Exported for the test that pins the format to the
// edge's parser.
func CredentialBody(id string, secret []byte) []byte {
	inner := make([]byte, 0, 64+len(id)+len(secret))
	inner = append(inner, `{"access_key_id":`...)
	inner = appendJSONString(inner, []byte(id))
	inner = append(inner, `,"secret_access_key":`...)
	inner = appendJSONString(inner, secret)
	inner = append(inner, '}')
	defer wipe(inner)

	out := make([]byte, 0, 2*len(inner)+64)
	out = append(out, `{"name":"`+SecretName+`","text":`...)
	out = appendJSONString(out, inner)
	out = append(out, `,"type":"secret_text"}`...)
	return out
}

// DeleteLegacyCredential deletes the old pair; a secret already gone counts as
// deleted.
func (w *Worker) DeleteLegacyCredential(ctx context.Context) error {
	for _, name := range LegacySecretNames {
		status, _, err := w.do(ctx, "delete legacy secret", http.MethodDelete, w.scriptPath()+"/secrets/"+name, nil)
		if err != nil && status != http.StatusNotFound {
			return err
		}
	}
	return nil
}

// appendJSONString appends s as a JSON string. s is visible ASCII (checked by the
// callers) or JSON text built here, so only '"' and '\\' need escaping; anything below
// 0x20 is escaped as \u00XX for safety.
func appendJSONString(dst, s []byte) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	for _, c := range s {
		switch {
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
		case c < 0x20:
			dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
		default:
			dst = append(dst, c)
		}
	}
	return append(dst, '"')
}

func visible(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
