package ssmkeys

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Everything in this file is TEST ONLY. The access key id and the secret are the
// placeholders AWS prints in its own Signature Version 4 documentation; the
// session token and every key value are invented and mean nothing.
const (
	testAccessKeyID = "AKIAIOSFODNN7EXAMPLE"                     //nolint:gosec // G101: the placeholder printed in the AWS documentation, TEST ONLY
	testSecretKey   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" //nolint:gosec // G101: the placeholder printed in the AWS documentation, TEST ONLY
	testToken       = "TESTONLY-SESSION-TOKEN-SENTINEL-0123456789abcdef"
	testRegion      = "eu-central-1"
	testPrefix      = "/push-relay/testapp"
)

type testCreds struct{ akid, secret, token string }

// envMap is a mutable stand-in for the process environment.
type envMap struct {
	mu sync.Mutex
	m  map[string]string
}

func newEnv(c testCreds) *envMap {
	return &envMap{m: map[string]string{
		EnvAccessKeyID: c.akid, EnvSecretAccessKey: c.secret, EnvSessionToken: c.token, EnvRegion: testRegion,
	}}
}

func (e *envMap) set(k, v string) { e.mu.Lock(); e.m[k] = v; e.mu.Unlock() }
func (e *envMap) unset(k string)  { e.mu.Lock(); delete(e.m, k); e.mu.Unlock() }
func (e *envMap) lookup(k string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.m[k]
	return v, ok
}

var defaultCreds = testCreds{testAccessKeyID, testSecretKey, testToken}

// reply is one scripted answer of the fake.
type reply struct {
	status int
	ctype  string // default application/x-amz-json-1.1
	header map[string]string
	body   string
	delay  time.Duration
	block  bool // wait until the client gives up
}

type seen struct {
	httpPath string
	method   string
	akid     string
	auth     string
	body     requestBody
	rawBody  string
}

// fake is a Parameter Store that speaks the JSON protocol over TLS, checks the
// SigV4 signature of every request with its own, independent verifier, checks
// target, content type and body, and serves scripted answers.
type fake struct {
	t       *testing.T
	srv     *httptest.Server
	pool    *x509.CertPool
	mu      sync.Mutex
	secrets map[string]testCreds
	script  []reply
	seen    []seen
	quiet   bool
	failed  int
}

// errorf reports a problem of a request as a test failure, unless the test
// expects failures (a control that a wrong signature is caught).
func (f *fake) errorf(format string, args ...any) {
	f.mu.Lock()
	quiet := f.quiet
	if quiet {
		f.failed++
	}
	f.mu.Unlock()
	if !quiet {
		f.t.Errorf(format, args...)
	}
}

// expectFailures makes the fake count problems instead of failing the test.
func (f *fake) expectFailures() { f.mu.Lock(); f.quiet = true; f.mu.Unlock() }

func (f *fake) failures() int { f.mu.Lock(); defer f.mu.Unlock(); return f.failed }

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, secrets: map[string]testCreds{defaultCreds.akid: defaultCreds}}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.handle))
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.srv.StartTLS()
	f.pool = x509.NewCertPool()
	f.pool.AddCert(f.srv.Certificate())
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) push(r ...reply) {
	f.mu.Lock()
	f.script = append(f.script, r...)
	f.mu.Unlock()
}

func (f *fake) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen(nil), f.seen...)
}

func (f *fake) handle(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	rec := seen{httpPath: r.URL.RequestURI(), method: r.Method, auth: r.Header.Get("Authorization"), rawBody: string(raw)}
	if err := json.Unmarshal(raw, &rec.body); err != nil {
		f.errorf("fake: the request body is not the expected JSON: %v", err)
	}
	akid, err := f.verify(r, raw)
	rec.akid = akid
	if err != nil {
		f.errorf("fake: signature or request check failed: %v", err)
	}
	f.mu.Lock()
	f.seen = append(f.seen, rec)
	var rep reply
	unscripted := len(f.script) == 0
	if !unscripted {
		rep, f.script = f.script[0], f.script[1:]
	} else {
		rep = reply{status: 500, body: `{"__type":"InternalServerError"}`}
	}
	f.mu.Unlock()
	if unscripted {
		f.errorf("fake: unscripted request")
	}

	if err != nil {
		rep = reply{status: 403, body: `{"__type":"InvalidSignatureException","message":"fake: bad signature"}`}
	}
	if rep.delay > 0 {
		time.Sleep(rep.delay)
	}
	if rep.block {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
		return
	}
	ct := rep.ctype
	if ct == "" {
		ct = "application/x-amz-json-1.1"
	}
	w.Header().Set("Content-Type", ct)
	for k, v := range rep.header {
		w.Header().Set(k, v)
	}
	if rep.status == 0 {
		rep.status = 200
	}
	w.WriteHeader(rep.status)
	_, _ = io.WriteString(w, rep.body)
}

// verify is an independent implementation of the server side of SigV4 for this
// one request shape. It deliberately shares no code with internal/sigv4.
func (f *fake) verify(r *http.Request, body []byte) (string, error) {
	if r.Method != http.MethodPost || r.URL.Path != "/" || r.URL.RawQuery != "" {
		return "", fmt.Errorf("unexpected method or path: %s %s", r.Method, r.URL.RequestURI())
	}
	if got := r.Header.Get("Content-Type"); got != "application/x-amz-json-1.1" {
		return "", fmt.Errorf("content type %q", got)
	}
	if got := r.Header.Get("X-Amz-Target"); got != "AmazonSSM.GetParametersByPath" {
		return "", fmt.Errorf("target %q", got)
	}
	var b requestBody
	if err := json.Unmarshal(body, &b); err != nil {
		return "", err
	}
	if !b.WithDecryption || b.Recursive || b.MaxResults != 10 || !strings.HasPrefix(b.Path, testPrefix+"/") {
		return "", fmt.Errorf("unexpected body fields")
	}
	auth := r.Header.Get("Authorization")
	rest, ok := strings.CutPrefix(auth, "AWS4-HMAC-SHA256 ")
	if !ok {
		return "", errors.New("no AWS4-HMAC-SHA256 authorization")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(rest, ", ") {
		k, v, _ := strings.Cut(part, "=")
		fields[k] = v
	}
	cred := strings.Split(fields["Credential"], "/")
	if len(cred) != 5 || cred[2] != testRegion || cred[3] != "ssm" || cred[4] != "aws4_request" {
		return "", fmt.Errorf("credential scope %q", fields["Credential"])
	}
	f.mu.Lock()
	c, known := f.secrets[cred[0]]
	f.mu.Unlock()
	if !known {
		return cred[0], errors.New("unknown access key id")
	}
	if r.Header.Get("X-Amz-Security-Token") != c.token {
		return cred[0], errors.New("session token mismatch")
	}
	amzDate := r.Header.Get("X-Amz-Date")
	ts, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil || !strings.HasPrefix(amzDate, cred[1]) {
		return cred[0], errors.New("bad x-amz-date")
	}
	if d := time.Since(ts); d < -time.Minute || d > time.Minute {
		return cred[0], fmt.Errorf("x-amz-date %s is far from now", amzDate)
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	want := map[string]bool{"content-type": false, "host": false, "x-amz-date": false, "x-amz-security-token": false, "x-amz-target": false}
	for _, h := range signed {
		if _, need := want[h]; need {
			want[h] = true
		}
	}
	for h, present := range want {
		if !present {
			return cred[0], fmt.Errorf("header %s is not signed", h)
		}
	}
	var canon strings.Builder
	for _, h := range signed {
		v := r.Header.Get(h)
		if h == "host" {
			v = r.Host
		}
		canon.WriteString(h + ":" + strings.TrimSpace(v) + "\n")
	}
	sum := sha256.Sum256(body)
	creq := "POST\n/\n\n" + canon.String() + "\n" + fields["SignedHeaders"] + "\n" + hex.EncodeToString(sum[:])
	csum := sha256.Sum256([]byte(creq))
	scope := strings.Join(cred[1:], "/")
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(csum[:])
	mac := func(key []byte, data string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(data))
		return m.Sum(nil)
	}
	k := mac([]byte("AWS4"+c.secret), cred[1])
	k = mac(k, cred[2])
	k = mac(k, cred[3])
	k = mac(k, "aws4_request")
	if !hmac.Equal([]byte(hex.EncodeToString(mac(k, sts))), []byte(fields["Signature"])) {
		return cred[0], errors.New("signature mismatch")
	}
	return cred[0], nil
}

// source builds a Source against the fake with the given key types.
func (f *fake) source(t *testing.T, env *envMap, types []string, opts ...Option) *Source {
	t.Helper()
	opts = append([]Option{WithTestEndpoint(f.srv.URL, f.pool)}, opts...)
	s, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: types, Credentials: NewEnvCredentialsFrom(env.lookup)}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// --- builders for answers and key values ---

type param struct{ Name, Type, Value string }

func page(next string, params ...param) reply {
	list := make([]map[string]any, 0, len(params))
	for _, p := range params {
		list = append(list, map[string]any{
			"ARN": "arn:aws:ssm:" + testRegion + ":123456789012:parameter" + p.Name, "DataType": "text",
			"Name": p.Name, "Type": p.Type, "Value": p.Value, "Version": 1, "LastModifiedDate": 1.7e9,
		})
	}
	doc := map[string]any{"Parameters": list}
	if next != "" {
		doc["NextToken"] = next
	}
	b, _ := json.Marshal(doc)
	return reply{body: string(b)}
}

func secure(name, value string) param { return param{Name: name, Type: "SecureString", Value: value} }

func errReply(status int, code string) reply {
	return reply{status: status, body: `{"__type":"` + code + `","message":"SENTINEL-SERVICE-MESSAGE do not echo"}`}
}

// symKey returns a 32-byte key whose bytes start at seed, and its base64 text.
func symKey(seed byte) ([]byte, string) {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k, base64.StdEncoding.EncodeToString(k)
}

// testPEM returns a PEM "PRIVATE KEY" block around bytes that are not a key.
func testPEM(fill byte) string {
	body := make([]byte, 138)
	for i := range body {
		body[i] = fill
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: body}))
}

func pname(typ, kid string) string { return testPrefix + "/" + typ + "/" + kid }
