package ssmkeys

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

// --- hostile input can never leave the configured sub-path ---

func TestHostileKeyTypeIsRefusedLocallyWithoutAnyRequest(t *testing.T) {
	f := newFake(t)
	s := f.source(t, newEnv(defaultCreds), []string{"ticket", "challenge"})
	for _, hostile := range []string{
		"", " ", "../challenge", "ticket/../challenge", "ticket/..", "..", ".", "*", "ticket*", "tick*",
		"ticket/", "/ticket", "/", "ticket%2F..%2Fchallenge", "ticket%00", "ticket\n", "ticket\r\nHost: evil",
		"ticket ", " ticket", "Ticket", "TICKET", "ticke", "tickets", "ticket\x00", "ticket\xe2\x80\xae", "t\xc3\xadcket",
		"apns-production", // a real type, but not this function's
		"device-ref",      // a real type, but not this function's
		"ticket/a", "ticket?x=1", "ticket#", "ticket;challenge", "ticket,challenge",
	} {
		keys, err := s.Keys(context.Background(), hostile)
		if keys != nil || !errors.Is(err, ErrKeyTypeNotAllowed) {
			t.Errorf("keyType %q: keys=%v err=%v", hostile, keys, err)
		}
		if Retryable(err) {
			t.Errorf("keyType %q: refusal is retryable", hostile)
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d requests were made for key types that are not in the allow-list", n)
	}
}

func TestAKeyTypeOfAnotherFunctionCannotBeTried(t *testing.T) {
	// The register function lists challenge, ticket and device-ref; the push
	// function lists ticket, apns-production and apns-development.
	f := newFake(t)
	s := f.source(t, newEnv(defaultCreds), []string{"ticket", "apns-production", "apns-development"})
	for _, other := range []string{"challenge", "device-ref"} {
		if _, err := s.Keys(context.Background(), other); !errors.Is(err, ErrKeyTypeNotAllowed) {
			t.Errorf("%s: err = %v", other, err)
		}
	}
	if len(f.requests()) != 0 {
		t.Fatal("a request was made")
	}
}

func TestHostileConfiguredPathIsRefusedAtConstruction(t *testing.T) {
	for _, hostile := range []string{
		"", "/", "relative", "relative/path", "../etc", "/..", "/a/..", "/a/../b", "/a/./b", "/./a", "/a/.", "/a/*", "/*", "/a*/b",
		"/a/", "//a", "/a//b", "/a b", "/a\tb", "/a\nb", "/a\r\nb", "/a\x00b", "/a%2Fb", "/a%2e%2e/b", "/a?x=1", "/a#b", "/a;b", "/a,b",
		"/a\\b", "/a:b", "/a@b", "/\xc3\xa9", "/a/\xe2\x80\xae", "/" + strings.Repeat("a", 1000), "/" + strings.Repeat("a/", 14) + "a", "/...",
		" /a", "/a ", "/a/...",
	} {
		_, err := New(Config{Region: testRegion, PathPrefix: hostile, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentials()})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("path %q: err = %v", hostile, err)
		}
	}
	for _, ok := range []string{"/push-relay/studyatrium", "/a", "/a.b/c_d/e-f", "/push-relay/mow_deck.v2"} {
		if _, err := New(Config{Region: testRegion, PathPrefix: ok, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentials()}); err != nil {
			t.Errorf("path %q: %v", ok, err)
		}
	}
}

func TestHostileAllowListEntriesAreRefusedAtConstruction(t *testing.T) {
	for _, list := range [][]string{
		nil, {}, {""}, {"../ticket"}, {"ticket", "../challenge"}, {"ticket/x"}, {"*"}, {"unknown"}, {"Ticket"}, {"ticket", "ticket"},
		{"ticket\n"}, {"tic ket"}, {"device_ref"}, {strings.Repeat("a", 65)},
	} {
		_, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: list, Credentials: NewEnvCredentials()})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("list %q: err = %v", list, err)
		}
	}
}

func TestParseKeyTypes(t *testing.T) {
	got, err := ParseKeyTypes("challenge,ticket, device-ref")
	if err != nil || strings.Join(got, "|") != "challenge|ticket|device-ref" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", "  ", ",", "ticket,", ",ticket", "ticket,,challenge"} {
		if _, err := ParseKeyTypes(bad); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestEveryRequestPathIsExactlyThePrefixPlusTheAllowedType(t *testing.T) {
	f := newFake(t)
	_, v := symKey(1)
	// Three of the six calls below are allowed and make one request each.
	for _, typ := range []string{"ticket", "challenge", "challenge"} {
		f.push(page("", secure(pname(typ, "a"), v)))
	}
	s := f.source(t, newEnv(defaultCreds), []string{"ticket", "challenge"})
	for _, typ := range []string{"ticket", "../x", "challenge", "ticket/../challenge", "*", "challenge"} {
		_, _ = s.Keys(context.Background(), typ)
	}
	if n := len(f.requests()); n != 3 {
		t.Fatalf("%d requests, want 3", n)
	}
	for _, r := range f.requests() {
		if r.httpPath != "/" {
			t.Errorf("HTTP path %q", r.httpPath)
		}
		if r.body.Path != testPrefix+"/ticket" && r.body.Path != testPrefix+"/challenge" {
			t.Errorf("Parameter Store path %q is outside the allowed sub-paths", r.body.Path)
		}
	}
}

func TestTheKidSyntaxIsTheCoresKidSyntax(t *testing.T) {
	key := make([]byte, core.KeyLen)
	for _, kid := range []string{
		"a", "A", "0", "_", "-", "a-b_C9", "0123456789abcdef", "0123456789abcdefg", "", "a.b", "a b", "a/b", "é", "a\n", "a%41", "..", "20261201-1", "AB12CD34EF",
		strings.Repeat("x", 16), strings.Repeat("x", 17),
	} {
		_, err := core.NewKeyRing(core.PurposeTicket, kid, map[string][]byte{kid: key})
		if coreAccepts, ours := err == nil, validKID(kid); coreAccepts != ours {
			t.Errorf("kid %q: core accepts = %v, adapter accepts = %v", kid, coreAccepts, ours)
		}
	}
	if symmetricKeyLen != core.KeyLen {
		t.Errorf("symmetricKeyLen = %d, core.KeyLen = %d", symmetricKeyLen, core.KeyLen)
	}
}

// --- the endpoint override cannot be reached by accident ---

func TestWithoutTheTestOptionTheEndpointIsTheRegionalSSMEndpointWhateverTheEnvironmentSays(t *testing.T) {
	for _, name := range []string{"RELAY_SSM_ENDPOINT", "RELAY_KEY_SSM_ENDPOINT", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM", "SSM_ENDPOINT", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "HTTP_PROXY"} {
		t.Setenv(name, "https://evil.example.com")
	}
	s, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentials()})
	if err != nil {
		t.Fatal(err)
	}
	if s.url != "https://ssm.eu-central-1.amazonaws.com/" || s.host != "ssm.eu-central-1.amazonaws.com" {
		t.Fatalf("endpoint = %q host = %q", s.url, s.host)
	}
	// Prove it on the wire side as well: the request goes to that host, not to the one in the environment.
	var gotURL atomic.Value
	s.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotURL.Store(r.URL.String())
		return nil, errors.New("stop")
	})}
	t.Setenv(EnvAccessKeyID, testAccessKeyID)
	t.Setenv(EnvSecretAccessKey, testSecretKey)
	t.Setenv(EnvSessionToken, testToken)
	_, _ = s.Keys(context.Background(), "ticket")
	if u, _ := gotURL.Load().(string); u != "https://ssm.eu-central-1.amazonaws.com/" {
		t.Fatalf("request URL = %q", u)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTestEndpointMustBeAPlainHTTPSURL(t *testing.T) {
	for _, bad := range []string{"", "http://127.0.0.1", "ftp://x", "https://", "https://user:pw@127.0.0.1", "https://127.0.0.1?x=1", "https://127.0.0.1#f", "//127.0.0.1", "127.0.0.1:443", "https://127.0.0.1\n"} {
		_, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentials()}, WithTestEndpoint(bad, nil))
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("endpoint %q: err = %v", bad, err)
		}
	}
}

func TestInvalidRegionIsRefusedSoItCannotReshapeTheHost(t *testing.T) {
	for _, bad := range []string{"", "eu-central-1.evil.com", "eu-central-1/", "evil.com#", "EU-CENTRAL-1", "eu_central_1", "eu-central-1\n", "a@b"} {
		_, err := New(Config{Region: bad, PathPrefix: testPrefix, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentials()})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("region %q: err = %v", bad, err)
		}
	}
}

// The package's production files must not read configuration that could move the
// endpoint, skip certificate checks, log or write. This is a source-level guard
// next to the behavioural tests above.
func TestProductionSourceHasNoEnvEndpointNoInsecureTLSNoLogNoFileWrites(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		checked++
		af, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			switch p {
			case "log", "log/slog", "net/http/httputil", "net/http/httptrace":
				t.Errorf("%s imports %s", file, p)
			}
			if strings.Contains(p, ".") && !strings.HasPrefix(p, "github.com/lukislp/push-relay/") {
				t.Errorf("%s imports a third-party package %s", file, p)
			}
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				id, ok := x.X.(*ast.Ident)
				if !ok {
					return true
				}
				full := id.Name + "." + x.Sel.Name
				switch full {
				case "os.Getenv", "os.LookupEnv", "os.Environ", "os.ExpandEnv", "os.Expand":
					if file != "credentials.go" {
						t.Errorf("%s uses %s: only credentials.go reads the environment", file, full)
					}
				case "os.Stdout", "os.Stderr", "os.Stdin", "os.WriteFile", "os.Create", "os.OpenFile", "os.ReadFile", "os.Open",
					"os.Remove", "os.Mkdir", "os.MkdirAll", "os.Setenv", "os.Unsetenv", "http.DefaultClient", "http.Get", "http.Post", "http.DefaultTransport":
					t.Errorf("%s uses %s", file, full)
				case "fmt.Print", "fmt.Printf", "fmt.Println", "fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln":
					t.Errorf("%s uses %s: the package writes nothing", file, full)
				}
				if x.Sel.Name == "InsecureSkipVerify" {
					t.Errorf("%s mentions InsecureSkipVerify", file)
				}
			}
			return true
		})
	}
	if checked < 5 {
		t.Fatalf("only %d production files were checked", checked)
	}
}

// --- privacy: no secret in any error or formatted value ---

const (
	sentinelValue   = "SENTINELVALUEXYZ0123456789ABCDEFGHIJKLMNOPQRSTUV"
	sentinelMessage = "SENTINEL-SERVICE-MESSAGE"
)

// leaks lists the sentinel strings that appear in anything printed about err.
func leaks(err error, secrets ...string) []string {
	var texts []string
	for e := err; e != nil; e = errors.Unwrap(e) {
		texts = append(texts, e.Error(), fmt.Sprintf("%v|%+v|%#v|%s|%q", e, e, e, e, e))
	}
	var found []string
	for _, text := range texts {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				found = append(found, s)
			}
		}
	}
	return found
}

func allSecrets() []string {
	return []string{testSecretKey, testToken, "AWS4-HMAC-SHA256", "Signature=", "SignedHeaders", sentinelValue, sentinelMessage, "x-amz-security-token"}
}

func TestNoErrorPathExposesAValueACredentialASignatureOrTheMessage(t *testing.T) {
	const sym = sentinelValue // base64-looking text of the wrong length
	pemBad := "-----BEGIN PRIVATE KEY-----\n" + sentinelValue + "\n-----END RSA THING-----"
	type scenario struct {
		name string
		typ  string
		reps []reply
		env  func(*envMap)
		opts []Option
	}
	_, ok := symKey(1)
	scenarios := []scenario{
		{name: "wrong length value", typ: "ticket", reps: []reply{page("", secure(pname("ticket", "a"), sym))}},
		{name: "value with a bad alphabet", typ: "ticket", reps: []reply{page("", secure(pname("ticket", "a"), sentinelValue+"-_=="))}},
		{name: "valid value, plain String parameter", typ: "ticket", reps: []reply{page("", param{pname("ticket", "a"), "String", ok})}},
		{name: "valid value, bad kid", typ: "ticket", reps: []reply{page("", secure(pname("ticket", "bad kid"), ok))}},
		{name: "bad PEM", typ: "apns-production", reps: []reply{page("", secure(pname("apns-production", "K"), pemBad))}},
		{name: "oversized", typ: "ticket", reps: []reply{page("", secure(pname("ticket", "a"), ok))}, opts: []Option{WithMaxResponseBytes(50)}},
		{name: "too many parameters", typ: "ticket", reps: []reply{page("", secure(pname("ticket", "a"), ok), secure(pname("ticket", "b"), ok))}, opts: []Option{WithMaxParameters(1)}},
		{name: "malformed JSON with a value inside", typ: "ticket", reps: []reply{{body: `{"Parameters":[{"Name":"` + pname("ticket", "a") + `","Type":"SecureString","Value":"` + sentinelValue + `"`}}},
		{name: "wrong JSON type around a value", typ: "ticket", reps: []reply{{body: `{"Parameters":[{"Name":"` + pname("ticket", "a") + `","Type":"SecureString","Value":"` + sentinelValue + `","Version":"x"}]}`}}},
		{name: "wrong content type with a value", typ: "ticket", reps: []reply{{ctype: "text/plain", body: sentinelValue}}},
		{name: "redirect", typ: "ticket", reps: []reply{{status: 302, header: map[string]string{"Location": "https://x.example/" + sentinelValue}}}},
		{name: "access denied with a message", typ: "ticket", reps: []reply{errReply(400, "AccessDeniedException")}},
		{name: "throttling", typ: "ticket", reps: []reply{errReply(400, "ThrottlingException")}},
		{name: "expired token", typ: "ticket", reps: []reply{errReply(400, "ExpiredTokenException")}},
		{name: "5xx", typ: "ticket", reps: []reply{errReply(503, "ServiceUnavailable")}},
		{name: "kms", typ: "ticket", reps: []reply{errReply(400, "InvalidKeyId")}},
		{name: "unknown code with a secret inside", typ: "ticket", reps: []reply{{status: 400, body: `{"__type":"` + testSecretKey + `","message":"` + testToken + `"}`}}},
		{name: "error code in the header", typ: "ticket", reps: []reply{{status: 400, header: map[string]string{"X-Amzn-ErrorType": "ThrottlingException:" + sentinelValue + testToken}, body: "{}"}}},
		{name: "empty", typ: "ticket", reps: []reply{page("")}},
		{name: "missing token variable", typ: "ticket", env: func(e *envMap) { e.unset(EnvSessionToken) }},
		{name: "malformed secret variable", typ: "ticket", env: func(e *envMap) { e.set(EnvSecretAccessKey, testSecretKey+" "+testToken) }},
		{name: "malformed token variable", typ: "ticket", env: func(e *envMap) { e.set(EnvSessionToken, testToken+"\n"+testSecretKey) }},
		{name: "key type refused", typ: "../" + testSecretKey},
		{name: "page limit", typ: "ticket", reps: []reply{page("a"), page("b")}, opts: []Option{WithMaxPages(1)}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			f := newFake(t)
			env := newEnv(defaultCreds)
			if sc.env != nil {
				sc.env(env)
			}
			f.push(sc.reps...)
			s := f.source(t, env, []string{"ticket", "apns-production"}, sc.opts...)
			keys, err := s.Keys(context.Background(), sc.typ)
			if err == nil {
				t.Fatalf("the scenario was meant to fail, got keys %v", keys)
			}
			if got := leaks(err, allSecrets()...); len(got) > 0 {
				t.Errorf("the error leaks %q: %v", got, err)
			}
		})
	}
}

func TestTransportAndContextErrorsExposeNothing(t *testing.T) {
	f := newFake(t)
	f.push(reply{block: true})
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"}, WithTimeout(100*1000*1000))
	_, err := s.Keys(context.Background(), "ticket")
	if err == nil {
		t.Fatal("expected a timeout")
	}
	if got := leaks(err, allSecrets()...); len(got) > 0 {
		t.Errorf("leaks %q: %v", got, err)
	}
	// A connection that is refused outright: the Go error would name the address.
	f.srv.Close()
	_, err = s.Keys(context.Background(), "ticket")
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "dial") {
		t.Errorf("the transport error carries the Go error text: %v", err)
	}
}

func TestFormattingTheSourceOrItsCredentialsNeverPrintsASecret(t *testing.T) {
	env := newEnv(defaultCreds)
	creds, err := NewEnvCredentialsFrom(env.lookup).Credentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentialsFrom(env.lookup)})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{creds, &creds, []Credentials{creds}, s.creds} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			out := fmt.Sprintf(verb, v)
			for _, secret := range []string{testSecretKey, testToken, testAccessKeyID} {
				if strings.Contains(out, secret) {
					t.Errorf("%s of %T prints %q", verb, v, secret)
				}
			}
		}
	}
	var sv secretValue = []byte(`"` + sentinelValue + `"`)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, sv); strings.Contains(out, sentinelValue) {
			t.Errorf("%s of a secretValue prints the value", verb)
		}
	}
}

func TestNothingIsWrittenToStdoutStderrTheStandardLoggerOrTheDefaultSlogHandler(t *testing.T) {
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	origOut, origErr := os.Stdout, os.Stderr
	origLog, origSlog := log.Writer(), slog.Default()
	var slogOut strings.Builder
	os.Stdout, os.Stderr = outW, errW
	log.SetOutput(io.Discard)
	var logged strings.Builder
	log.SetOutput(&logged)
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogOut, &slog.HandlerOptions{Level: slog.LevelDebug})))
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		os.Stdout, os.Stderr = origOut, origErr
		log.SetOutput(origLog)
		slog.SetDefault(origSlog)
	}
	defer restore()

	f := newFake(t)
	_, v := symKey(1)
	f.push(
		page("t", secure(pname("ticket", "a"), v)), page("", secure(pname("ticket", "b"), v)), // success, two pages
		page("", secure(pname("ticket", "a"), "bad"+sentinelValue)), // decode failure
		errReply(400, "AccessDeniedException"),
		reply{body: "{"},
		page(""),
	)
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	for i := 0; i < 5; i++ {
		_, _ = s.Keys(context.Background(), "ticket")
	}
	_, _ = s.Keys(context.Background(), "nope")

	restore()
	_ = outW.Close()
	_ = errW.Close()
	gotOut, _ := io.ReadAll(outR)
	gotErr, _ := io.ReadAll(errR)
	if len(gotOut) != 0 || len(gotErr) != 0 || logged.Len() != 0 || slogOut.Len() != 0 {
		t.Fatalf("output was written: stdout=%q stderr=%q log=%q slog=%q", gotOut, gotErr, logged.String(), slogOut.String())
	}
}
