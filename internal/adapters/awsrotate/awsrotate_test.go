package awsrotate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/internal/sigv4"
	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// Test credentials (TEST ONLY): AWS's documentation placeholders.
var testCreds = Credentials{ //nolint:gosec // G101: documentation placeholders, TEST ONLY
	AccessKeyID:     "AKIDEXAMPLE",
	SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
	SessionToken:    "session-token-for-tests-0123456789",
}

type staticCreds struct{ c Credentials }

func (s staticCreds) Credentials(context.Context) (Credentials, error) { return s.c, nil }

// request is what the fake saw, after it verified the signature.
type request struct {
	method, path, target, service, region, keyID string
	form                                         url.Values
	body                                         []byte
	session                                      string
}

type fake struct {
	mu       sync.Mutex
	t        *testing.T
	seen     []request
	handler  func(r request) (int, string, map[string]string)
	secrets  map[string]string // access key id -> secret, for verifying signatures
	srv      *httptest.Server
	baseHost string
}

func newFake(t *testing.T, handler func(r request) (int, string, map[string]string)) *fake {
	f := &fake{t: t, handler: handler, secrets: map[string]string{testCreds.AccessKeyID: testCreds.SecretAccessKey}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.baseHost = strings.TrimPrefix(f.srv.URL, "https://")
	return f
}

func (f *fake) client(t *testing.T) *Client {
	t.Helper()
	pool := f.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c, err := NewClient(staticCreds{testCreds}, WithTestEndpoint(f.srv.URL, pool))
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return time.Date(2027, 3, 1, 3, 17, 0, 0, time.UTC) }
	return c
}

// serve verifies the SigV4 signature by signing the same request again with the
// secret of the key id named in it.
func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	auth := r.Header.Get("Authorization")
	cred, _, _ := strings.Cut(strings.TrimPrefix(auth, sigv4.Algorithm+" Credential="), ",")
	parts := strings.Split(cred, "/")
	if len(parts) != 5 {
		http.Error(w, "no auth", http.StatusForbidden)
		return
	}
	keyID, region, service := parts[0], parts[2], parts[3]
	f.mu.Lock()
	secret, known := f.secrets[keyID]
	f.mu.Unlock()
	at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	headers := map[string]string{}
	for _, h := range []string{"content-type", "x-amz-target"} {
		if v := r.Header.Get(h); v != "" {
			headers[h] = v
		}
	}
	session := r.Header.Get("X-Amz-Security-Token")
	want, err := sigv4.Sign(sigv4.Request{Method: r.Method, Host: r.Host, Path: r.URL.EscapedPath(), Query: r.URL.Query(), Headers: headers, Body: body},
		sigv4.Scope{Region: region, Service: service, Time: at},
		sigv4.Credentials{AccessKeyID: keyID, SecretAccessKey: secret, SessionToken: session})
	if !known || err != nil || want.Authorization != auth {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>secret detail</Message></Error></ErrorResponse>`))
		return
	}
	req := request{method: r.Method, path: r.URL.Path, target: r.Header.Get("X-Amz-Target"), service: service, region: region, keyID: keyID, body: body, session: session}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		req.form, _ = url.ParseQuery(string(body))
	}
	f.mu.Lock()
	f.seen = append(f.seen, req)
	f.mu.Unlock()
	status, out, hdr := f.handler(req)
	for k, v := range hdr {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(out))
}

func (f *fake) last() request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[len(f.seen)-1]
}

const userName = "push-relay-app-edge"

func TestEdgeUserList(t *testing.T) {
	f := newFake(t, func(r request) (int, string, map[string]string) {
		if r.form.Get("Action") != "ListAccessKeys" || r.form.Get("UserName") != userName || r.service != "iam" || r.region != "us-east-1" {
			return 400, "", nil
		}
		return 200, `<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata>
<member><UserName>u</UserName><AccessKeyId>AKIDEXAMPLE0000000</AccessKeyId><Status>Active</Status><CreateDate>2026-12-01T10:00:00Z</CreateDate></member>
<member><UserName>u</UserName><AccessKeyId>AKIDEXAMPLE0000001</AccessKeyId><Status>Inactive</Status><CreateDate>2027-03-01T10:00:00Z</CreateDate></member>
</AccessKeyMetadata><IsTruncated>false</IsTruncated></ListAccessKeysResult></ListAccessKeysResponse>`, nil
	})
	u, err := NewEdgeUser(f.client(t), userName)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := u.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !keys[0].Active || keys[1].Active || keys[0].Fingerprint != "tU2Px6jm" || keys[1].Created.Year() != 2027 {
		t.Fatalf("keys = %+v", keys)
	}
	if f.last().session != testCreds.SessionToken {
		t.Error("the session token was not sent")
	}
}

func TestEdgeUserCreateAndLifecycle(t *testing.T) {
	const newSecret = "newSecretValue/0123456789abcdefghijklmnop"
	f := newFake(t, func(r request) (int, string, map[string]string) {
		switch r.form.Get("Action") {
		case "CreateAccessKey":
			return 200, `<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><UserName>u</UserName><AccessKeyId>AKIDEXAMPLE0000002</AccessKeyId><Status>Active</Status><SecretAccessKey>` + newSecret + `</SecretAccessKey><CreateDate>2027-03-01T03:17:00Z</CreateDate></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`, nil
		case "UpdateAccessKey":
			if r.form.Get("Status") != "Inactive" || r.form.Get("AccessKeyId") != "AKIDEXAMPLE0000002" {
				return 400, "", nil
			}
			return 200, `<UpdateAccessKeyResponse/>`, nil
		case "DeleteAccessKey":
			return 404, `<ErrorResponse><Error><Code>NoSuchEntity</Code><Message>gone</Message></Error></ErrorResponse>`, nil
		case "GetAccessKeyLastUsed":
			if r.form.Has("UserName") {
				return 400, "", nil
			}
			if r.form.Get("AccessKeyId") == "AKIDEXAMPLE0000002" {
				return 200, `<GetAccessKeyLastUsedResponse><GetAccessKeyLastUsedResult><UserName>u</UserName><AccessKeyLastUsed><ServiceName>N/A</ServiceName><Region>N/A</Region></AccessKeyLastUsed></GetAccessKeyLastUsedResult></GetAccessKeyLastUsedResponse>`, nil
			}
			return 200, `<GetAccessKeyLastUsedResponse><GetAccessKeyLastUsedResult><AccessKeyLastUsed><LastUsedDate>2027-03-01T02:00:00Z</LastUsedDate></AccessKeyLastUsed></GetAccessKeyLastUsedResult></GetAccessKeyLastUsedResponse>`, nil
		}
		return 400, "", nil
	})
	u, _ := NewEdgeUser(f.client(t), userName)
	ctx := context.Background()
	k, err := u.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if k.ID != "AKIDEXAMPLE0000002" || string(k.Secret) != newSecret || k.Created.IsZero() {
		t.Fatal("create did not return the key")
	}
	if s := fmt.Sprintf("%v %+v %#v %s", k, k, k, k); strings.Contains(s, newSecret) || strings.Contains(s, k.ID) {
		t.Fatalf("formatting a new key shows it: %s", s)
	}
	k.Wipe()
	if err := u.SetActive(ctx, "AKIDEXAMPLE0000002", false); err != nil {
		t.Fatal(err)
	}
	if err := u.Delete(ctx, "AKIDEXAMPLE0000002"); err != nil {
		t.Fatalf("a missing key must count as deleted: %v", err)
	}
	if _, used, err := u.LastUsed(ctx, "AKIDEXAMPLE0000002"); err != nil || used {
		t.Fatalf("never used: used=%v err=%v", used, err)
	}
	at, used, err := u.LastUsed(ctx, "AKIDEXAMPLE0000000")
	if err != nil || !used || at.Hour() != 2 {
		t.Fatalf("last used: %v %v %v", at, used, err)
	}
	if err := u.SetActive(ctx, "bad id!", true); err == nil {
		t.Error("an invalid id is sent")
	}
}

func TestEdgeUserErrorsCarryNoMessage(t *testing.T) {
	f := newFake(t, func(request) (int, string, map[string]string) {
		return 403, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>User arn:aws:iam::123456789012:user/x is not authorized</Message></Error></ErrorResponse>`, nil
	})
	u, _ := NewEdgeUser(f.client(t), userName)
	_, err := u.List(context.Background())
	if !HasCode(err, "AccessDenied") || strings.Contains(err.Error(), "123456789012") || strings.Contains(err.Error(), "authorized") {
		t.Fatalf("err = %v", err)
	}
	// A create answer without a valid secret is an error, not a key.
	f.handler = func(request) (int, string, map[string]string) {
		return 200, `<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><AccessKeyId>AKIDEXAMPLE0000002</AccessKeyId><SecretAccessKey>short</SecretAccessKey><CreateDate>2027-03-01T03:17:00Z</CreateDate></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`, nil
	}
	if _, err := u.Create(context.Background()); err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("err = %v", err)
	}
	// A wrong signature is refused by the fake: the test of the test.
	f.mu.Lock()
	f.secrets[testCreds.AccessKeyID] = "another secret value 0123456789"
	f.mu.Unlock()
	if _, err := u.List(context.Background()); !HasCode(err, "SignatureDoesNotMatch") {
		t.Fatalf("the fake accepted a bad signature: %v", err)
	}
}

func TestKeyStore(t *testing.T) {
	var puts []map[string]any
	pages := 0
	f := newFake(t, func(r request) (int, string, map[string]string) {
		switch r.target {
		case "AmazonSSM.DescribeParameters":
			var req struct {
				ParameterFilters []struct {
					Key, Option string
					Values      []string
				}
				NextToken string
			}
			_ = json.Unmarshal(r.body, &req)
			if len(req.ParameterFilters) != 1 || req.ParameterFilters[0].Key != "Path" || req.ParameterFilters[0].Option != "OneLevel" || req.ParameterFilters[0].Values[0] != "/push-relay/app/ticket" {
				return 400, `{"__type":"ValidationException"}`, nil
			}
			pages++
			if req.NextToken == "" {
				return 200, `{"Parameters":[{"Name":"/push-relay/app/ticket/20261130-1","Type":"SecureString"}],"NextToken":"t2"}`, nil
			}
			return 200, `{"Parameters":[{"Name":"/push-relay/app/ticket/2027030404-1","Type":"SecureString"}]}`, nil
		case "AmazonSSM.PutParameter":
			var m map[string]any
			if err := json.Unmarshal(r.body, &m); err != nil {
				return 400, "", nil
			}
			puts = append(puts, m)
			if m["Name"] == "/push-relay/app/ticket/20261130-1" {
				return 400, `{"__type":"com.amazonaws.ssm#ParameterAlreadyExists","message":"exists"}`, nil
			}
			return 200, `{"Version":1,"Tier":"Standard"}`, nil
		case "AmazonSSM.DeleteParameter":
			return 400, `{"__type":"ParameterNotFound"}`, map[string]string{"X-Amzn-ErrorType": "ParameterNotFound:http://internal.amazon.com/coral/com.amazonaws.ssm/"}
		}
		return 400, "", nil
	})
	ks, err := NewKeyStore(f.client(t), "/push-relay/app")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	kids, err := ks.Kids(ctx, "eu-west-1", rotation.Ticket)
	if err != nil || len(kids) != 2 || kids[1] != "2027030404-1" || pages != 2 {
		t.Fatalf("kids = %v, %v, pages %d", kids, err, pages)
	}
	if f.last().region != "eu-west-1" || f.last().service != "ssm" {
		t.Error("signed for the wrong region or service")
	}
	value := []byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err := ks.PutKey(ctx, "eu-central-1", rotation.Challenge, "2027030404-1", value); err != nil {
		t.Fatal(err)
	}
	got := puts[0]
	if got["Name"] != "/push-relay/app/challenge/2027030404-1" || got["Type"] != "SecureString" || got["Overwrite"] != false || got["Value"] != string(value) || len(got) != 5 {
		t.Fatalf("put body = %v", got)
	}
	err = ks.PutKey(ctx, "eu-central-1", rotation.Ticket, "20261130-1", value)
	if !errors.Is(err, rotationports.ErrKeyExists) || strings.Contains(err.Error(), string(value)) {
		t.Fatalf("an existing kid: %v", err)
	}
	if err := ks.DeleteKey(ctx, "eu-central-1", rotation.Ticket, "20261130-1"); err != nil {
		t.Fatalf("a missing parameter must count as deleted: %v", err)
	}
	for _, bad := range []func() error{
		func() error { return ks.PutKey(ctx, "eu-central-1", "apns-production", "k1", value) },
		func() error { return ks.PutKey(ctx, "eu-central-1", rotation.Ticket, "../x", value) },
		func() error {
			return ks.PutKey(ctx, "eu-central-1", rotation.Ticket, "k1", []byte(`"},"Overwrite":true,"x":"`))
		},
		func() error { return ks.DeleteKey(ctx, "eu-central-1", "apns-development", "k1") },
		func() error { _, err := ks.Kids(ctx, "eu-central-1", "apns-production"); return err },
		func() error { _, err := ks.Kids(ctx, "nowhere", rotation.Ticket); return err },
	} {
		if bad() == nil {
			t.Error("an invalid request was sent")
		}
	}
}

func TestKeyStoreRefusesOddListings(t *testing.T) {
	for name, page := range map[string]string{
		"a nested name":  `{"Parameters":[{"Name":"/push-relay/app/ticket/a/b","Type":"SecureString"}]}`,
		"another path":   `{"Parameters":[{"Name":"/push-relay/other/ticket/k1","Type":"SecureString"}]}`,
		"a plain string": `{"Parameters":[{"Name":"/push-relay/app/ticket/k1","Type":"String"}]}`,
		"a loop":         `{"Parameters":[],"NextToken":"same"}`,
	} {
		f := newFake(t, func(r request) (int, string, map[string]string) { return 200, page, nil })
		ks, _ := NewKeyStore(f.client(t), "/push-relay/app")
		if _, err := ks.Kids(context.Background(), "eu-central-1", rotation.Ticket); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFunctionsListAndProve(t *testing.T) {
	var srvURL string
	f := newFake(t, func(r request) (int, string, map[string]string) {
		switch {
		case strings.HasPrefix(r.path, "/2021-10-31/functions/"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.path, "/2021-10-31/functions/"), "/url")
			return 200, `{"FunctionUrl":"` + srvURL + `/` + r.region + `/` + name + `/","AuthType":"AWS_IAM"}`, nil
		case strings.HasSuffix(r.path, "/healthz"):
			if r.keyID != "AKIDEXAMPLE0000009" || r.session != "" || r.service != "lambda" {
				return 403, `{"Message":"Forbidden"}`, nil
			}
			return 200, `{"status":"ok"}`, nil
		}
		return 404, "", nil
	})
	srvURL = f.srv.URL
	fns, err := NewFunctions(f.client(t), "push-relay-app", []string{"eu-central-1", "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	eps, err := fns.List(context.Background())
	if err != nil || len(eps) != 4 {
		t.Fatalf("eps = %v, %v", eps, err)
	}
	if eps[3].Region != "eu-west-1" || eps[3].Role != "push" || !strings.HasSuffix(eps[3].URL, "/eu-west-1/push-relay-app-push") {
		t.Fatalf("eps[3] = %+v", eps[3])
	}
	const secret = "proveSecret/0123456789abcdefghijklmnopqr"
	f.mu.Lock()
	f.secrets["AKIDEXAMPLE0000009"] = secret
	f.mu.Unlock()
	key := rotationports.NewKey{ID: "AKIDEXAMPLE0000009", Secret: []byte(secret)}
	if err := fns.Prove(context.Background(), eps[0], key); err != nil {
		t.Fatalf("prove: %v", err)
	}
	// A key the endpoint does not know is refused with 403: ErrForbidden.
	bad := rotationports.NewKey{ID: "AKIDEXAMPLE0000008", Secret: []byte(secret)}
	if err := fns.Prove(context.Background(), eps[0], bad); !errors.Is(err, rotationports.ErrForbidden) {
		t.Fatalf("an unknown key: %v", err)
	}
}

func TestFunctionsRefuseNonIAMURL(t *testing.T) {
	f := newFake(t, func(request) (int, string, map[string]string) {
		return 200, `{"FunctionUrl":"https://x.lambda-url.eu-central-1.on.aws/","AuthType":"NONE"}`, nil
	})
	fns, _ := NewFunctions(f.client(t), "push-relay-app", []string{"eu-central-1"})
	if _, err := fns.List(context.Background()); err == nil {
		t.Fatal("a function URL without IAM auth was accepted")
	}
}

func TestAlarm(t *testing.T) {
	f := newFake(t, func(r request) (int, string, map[string]string) {
		if r.form.Get("Action") != "Publish" || r.region != "eu-central-1" || r.service != "sns" {
			return 400, "", nil
		}
		if strings.HasSuffix(r.form.Get("TopicArn"), "missing-alarms") {
			return 404, `<ErrorResponse><Error><Code>NotFound</Code></Error></ErrorResponse>`, nil
		}
		return 200, `<PublishResponse/>`, nil
	})
	a, err := NewAlarm(f.client(t), "arn:aws:sns:eu-central-1:123456789012:push-relay-app-alarms")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Publish(context.Background(), "s", "key rotation for app failed in run https://github.com/o/r/actions/runs/1"); err != nil {
		t.Fatal(err)
	}
	if f.last().form.Get("Message") == "" {
		t.Error("no message")
	}
	missing, _ := NewAlarm(f.client(t), "arn:aws:sns:eu-central-1:123456789012:push-relay-missing-alarms")
	if err := missing.Publish(context.Background(), "s", "m"); !errors.Is(err, ErrNoTopic) {
		t.Fatalf("a missing topic: %v", err)
	}
	if _, err := NewAlarm(f.client(t), "arn:aws:sns:eu-central-1:1:x"); err == nil {
		t.Error("a bad ARN was accepted")
	}
}

func TestEnvCredentials(t *testing.T) {
	env := map[string]string{EnvAccessKeyID: "AKIDEXAMPLE00000", EnvSecretAccessKey: "secretsecretsecretsecret", EnvSessionToken: "tok-0123456789abcdef"}
	src := NewEnvCredentialsFrom(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	c, err := src.Credentials(context.Background())
	if err != nil || c.SessionToken == "" {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %+v %#v %s", c, c, c, c); strings.Contains(s, "secretsecret") || strings.Contains(s, "tok-") {
		t.Fatalf("credentials print: %s", s)
	}
	env[EnvSecretAccessKey] = "short"
	if _, err := src.Credentials(context.Background()); err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("err = %v", err)
	}
	delete(env, EnvAccessKeyID)
	if _, err := src.Credentials(context.Background()); err == nil {
		t.Fatal("a missing id was accepted")
	}
}

func TestConfigValidation(t *testing.T) {
	c, _ := NewClient(staticCreds{testCreds})
	if _, err := NewEdgeUser(c, "bad user/"); err == nil {
		t.Error("bad user")
	}
	if _, err := NewKeyStore(c, "relative"); err == nil {
		t.Error("bad path")
	}
	if _, err := NewFunctions(c, "push-relay-app", []string{"EU"}); err == nil {
		t.Error("bad region")
	}
	if _, err := NewClient(nil); err == nil {
		t.Error("no credentials")
	}
	if _, err := NewClient(staticCreds{testCreds}, WithTestEndpoint("http://x", nil)); err == nil {
		t.Error("plain http test endpoint")
	}
	if _, err := NewClient(staticCreds{testCreds}, WithTimeout(0)); err == nil {
		t.Error("zero timeout")
	}
	for in, want := range map[string]string{
		"com.amazonaws.ssm#ParameterNotFound":    "ParameterNotFound",
		"ParameterNotFound:http://internal/x":    "ParameterNotFound",
		"Throttling":                             "Throttling",
		"bad code with spaces and <html> inside": "",
	} {
		if got := cleanCode(in); got != want {
			t.Errorf("cleanCode(%q) = %q", in, got)
		}
	}
}
