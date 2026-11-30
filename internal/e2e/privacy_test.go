package e2e

// Privacy properties. Each test backs one or more claims of docs/privacy-claims.md and is
// named after the property it protects. Nothing here runs in parallel: some tests replace
// process-wide sinks (standard output and error, the default loggers, the working directory).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/core"
)

// flow records what one run of exercise sent, so the tests can look for it in the answers.
type flow struct {
	first, renewed registered
	srv            server
	challenges     []string
}

// exercise sends the whole life of a device and every kind of refusal at the instance,
// without moving the clock, so the same call can be repeated against a settled instance.
func exercise(t testing.TB, h *harness) flow {
	t.Helper()
	srv := newServer(1)
	f := flow{srv: srv}
	f.first = h.registerFirst(srv, testToken)

	// A renewal with a changed token.
	challenge := h.newChallenge()
	f.challenges = append(f.challenges, challenge)
	request := registrationJSON(srv, newToken, f.first.Ticket)
	h.ver.expect(challenge, request)
	h.ver.expectKey(h.ver.key)
	_, body := h.postJSON(h.registerURL, "/v1/register", registerBody(challenge, request, "assertion", []byte("assertion")))
	if err := json.Unmarshal(body, &f.renewed); err != nil || f.renewed.Result != "accepted" {
		t.Fatalf("renewal: %s", body)
	}

	// Pushes: accepted with both tickets, then every refusal kind.
	for _, ticket := range []string{f.first.Ticket, f.renewed.Ticket} {
		h.pushEnvelope(srv, h.envelope(srv, ticket), publicHost)
	}
	hdr, signed := sign(srv, h.envelope(srv, f.first.Ticket), publicHost)
	h.do(h.pushURL, "POST", "/v1/push", hdr, bytes.Replace(signed, []byte(`"ttl":3600`), []byte(`"ttl":3601`), 1))
	h.pushEnvelope(srv, h.envelope(srv, f.first.Ticket), "evil.example.test")
	other := newServer(2)
	h.pushEnvelope(other, h.envelope(other, f.first.Ticket), publicHost)
	skew := h.envelope(srv, f.first.Ticket)
	skew["ts"] = h.clock.Now().Unix() + 3600
	h.pushEnvelope(srv, skew, publicHost)
	typ := h.envelope(srv, f.first.Ticket)
	typ["type"] = "sms"
	h.pushEnvelope(srv, typ, publicHost)
	h.gw.setResult(core.TokenInvalid())
	h.pushEnvelope(srv, h.envelope(srv, f.first.Ticket), publicHost)
	h.gw.setResult(core.Accepted())

	// Registration refusals.
	c := h.newChallenge()
	f.challenges = append(f.challenges, c)
	h.postJSON(h.registerURL, "/v1/register", registerBody(c, registrationJSON(srv, testToken, "t1.k1.AAAA"), "assertion", []byte("x")))
	h.postJSON(h.registerURL, "/v1/register", []byte(`{"challenge":"c1.x"}`))
	h.postJSON(h.registerURL, "/v1/register", []byte("not json"))

	// Transport refusals and the plain routes.
	h.do(h.pushURL, "POST", "/v1/push", jsonHeaders, bytes.Repeat([]byte("a"), 8193))
	h.do(h.registerURL, "POST", "/v1/register", jsonHeaders, bytes.Repeat([]byte("a"), 16385))
	h.do(h.pushURL, "GET", "/v1/push", nil, nil)
	h.do(h.pushURL, "POST", "/v1/push", map[string]string{"Content-Type": "text/plain"}, []byte("{}"))
	h.do(h.pushURL, "GET", "/nope", nil, nil)
	h.do(h.registerURL, "GET", "/healthz", nil, nil)
	h.do(h.registerURL, "GET", "/v1/apps/example-app", nil, nil)
	h.do(h.registerURL, "GET", "/v1/apps/another-app", nil, nil)
	return f
}

// ---- no log sink ---------------------------------------------------------------------

// recordingHandler is a slog.Handler that remembers that it was used.
type recordingHandler struct {
	mu      sync.Mutex
	records []string
}

func (r *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (r *recordingHandler) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, rec.Message)
	return nil
}

func (r *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *recordingHandler) WithGroup(string) slog.Handler      { return r }

// capture replaces every sink a handler could write to and returns a function that stops
// capturing and reports what reached them: standard output and error (as file descriptors,
// so a direct os.Stderr.Write is seen too), the default slog logger and the standard log.
func capture(t *testing.T) (stop func() (stdout, stderr string, slogRecords []string, stdLog string)) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	oldSlog, oldLogOut := slog.Default(), log.Writer()

	var wg sync.WaitGroup
	pipe := func() (*os.File, *bytes.Buffer) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		buf := &bytes.Buffer{}
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = io.Copy(buf, r) }()
		return w, buf
	}
	wOut, outBuf := pipe()
	wErr, errBuf := pipe()
	os.Stdout, os.Stderr = wOut, wErr
	rec := &recordingHandler{}
	slog.SetDefault(slog.New(rec))
	var std bytes.Buffer
	log.SetOutput(&std)

	var once sync.Once
	stop = func() (string, string, []string, string) {
		once.Do(func() {
			os.Stdout, os.Stderr = oldOut, oldErr
			slog.SetDefault(oldSlog)
			log.SetOutput(oldLogOut)
			_ = wOut.Close()
			_ = wErr.Close()
			wg.Wait()
		})
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return outBuf.String(), errBuf.String(), append([]string(nil), rec.records...), std.String()
	}
	t.Cleanup(func() { stop() })
	return stop
}

func TestNoRequestDataReachesAnyLogSink(t *testing.T) {
	h := newHarness(t) // built first: the harness itself may print setup errors
	stop := capture(t)
	exercise(t, h)
	stdout, stderr, records, stdLog := stop()
	if stdout != "" || stderr != "" || len(records) != 0 || stdLog != "" {
		t.Fatalf("something was logged.\nstdout: %q\nstderr: %q\nslog records: %q\nlog: %q", stdout, stderr, records, stdLog)
	}
}

func TestTheCaptureInstrumentSeesWhatItShould(t *testing.T) {
	// A negative control: if the sinks were not really replaced the test above would pass for nothing.
	stop := capture(t)
	_, _ = fmt.Fprint(os.Stdout, "to stdout")
	_, _ = fmt.Fprint(os.Stderr, "to stderr")
	slog.Info("to slog")
	log.Print("to log")
	stdout, stderr, records, stdLog := stop()
	if stdout != "to stdout" || stderr != "to stderr" || len(records) != 1 || !strings.Contains(stdLog, "to log") {
		t.Fatalf("capture missed output: %q %q %q %q", stdout, stderr, records, stdLog)
	}
}

// ---- no echo -------------------------------------------------------------------------

func TestNoResponseEchoesATokenATicketAKeyOrAPublicKey(t *testing.T) {
	h := newHarness(t)
	f := exercise(t, h)

	secrets := map[string]string{
		"token":                  testToken,
		"token (upper case)":     strings.ToUpper(testToken),
		"renewed token":          newToken,
		"first ticket":           f.first.Ticket,
		"renewed ticket":         f.renewed.Ticket,
		"server public key":      f.srv.pub,
		"server id":              f.srv.id,
		"attested key (b64url)":  b64.EncodeToString(h.ver.key),
		"attested key (b64 std)": base64.StdEncoding.EncodeToString(h.ver.key),
		"attested key (hex)":     hex.EncodeToString(h.ver.key),
		"attestation":            b64.EncodeToString([]byte("attestation")),
		"assertion":              b64.EncodeToString([]byte("assertion")),
		"envelope id":            b64.EncodeToString(bytes.Repeat([]byte{7}, 16)),
		"alert content":          b64.EncodeToString(bytes.Repeat([]byte{9}, 12+256+16)),
	}
	for _, c := range f.challenges {
		secrets["challenge "+c[:8]] = c
	}
	h.mu.Lock()
	responses := append([][]byte(nil), h.responses...)
	h.mu.Unlock()
	if len(responses) < 20 {
		t.Fatalf("only %d responses were recorded: the exercise did not run", len(responses))
	}
	for i, body := range responses {
		// A registration answer legitimately carries the ticket it issues, and a challenge answer
		// the challenge it issues; each carries nothing else.
		own := map[string]bool{}
		var reg registered
		if json.Unmarshal(body, &reg) == nil && reg.Ticket != "" {
			own[reg.Ticket] = true
		}
		var ch struct {
			Challenge string `json:"challenge"`
		}
		if json.Unmarshal(body, &ch) == nil && ch.Challenge != "" {
			own[ch.Challenge] = true
		}
		for name, secret := range secrets {
			if own[secret] {
				continue
			}
			if strings.Contains(string(body), secret) {
				t.Errorf("response %d echoes the %s: %s", i, name, body)
			}
		}
	}
}

// ---- nothing on disk -----------------------------------------------------------------

func TestNothingIsWrittenToDiskByAnyRequest(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	t.Chdir(dir)
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, dir)
	}
	exercise(t, h)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("a request left files behind: %v", names)
	}
}

// importsOfDir returns the imports of the non-test Go files of dir, per file.
func importsOfDir(t *testing.T, dir string) map[string][]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources in %s: %v", dir, err)
	}
	out := map[string][]string{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range f.Imports {
			p, _ := strconv.Unquote(spec.Path.Value)
			out[file] = append(out[file], p)
		}
	}
	return out
}

func readSources(t *testing.T, dir string) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources in %s: %v", dir, err)
	}
	out := map[string]string{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		b, err := os.ReadFile(file) //nolint:gosec // the package's own sources
		if err != nil {
			t.Fatal(err)
		}
		out[file] = string(b)
	}
	return out
}

func TestTheRequestPathCannotTouchTheFileSystemOrALogger(t *testing.T) {
	// The code that handles a request imports no file or logging package. The one exception is
	// httpserver's use of "log" to build the discarding error log of the server.
	banned := map[string]bool{"os": true, "io/ioutil": true, "log/slog": true, "os/exec": true, "syscall": true}
	for _, dir := range []string{"../relay", "../adapters/httpserver"} {
		for file, imports := range importsOfDir(t, dir) {
			for _, imp := range imports {
				if banned[imp] || (imp == "log" && !strings.Contains(file, "httpserver")) {
					t.Errorf("%s imports %q: the request path may not write files or logs", file, imp)
				}
			}
		}
	}
	for file, src := range readSources(t, "../adapters/httpserver") {
		if regexp.MustCompile(`\blog\.(Print|Fatal|Panic|Default|SetOutput|Output)`).MatchString(src) {
			t.Errorf("%s calls the standard logger", file)
		}
	}
}

// ---- no client-identifying input -----------------------------------------------------

func TestTheHandlerReadsNoClientIdentifyingInput(t *testing.T) {
	// Static: the only request headers read are the two the contract defines, and the peer
	// address and the Host are never read.
	allowed := map[string]bool{"Content-Type": true, "Relay-Signature": true}
	read := regexp.MustCompile(`Header\.(?:Get|Values|Add|Set|Del)\("([^"]+)"`)
	banned := regexp.MustCompile(`RemoteAddr|\.Host\b|X-Forwarded|Forwarded|X-Real|CF-Connecting|True-Client|User-Agent|Cookie|Referer|Origin|Authorization|\.TLS\b|\.Context\(\)\.Value`)
	for file, src := range readSources(t, "../adapters/httpserver") {
		for _, m := range read.FindAllStringSubmatch(src, -1) {
			if !allowed[m[1]] {
				t.Errorf("%s touches the request header %q", file, m[1])
			}
		}
		code := stripComments(src)
		if hits := banned.FindAllString(code, -1); len(hits) > 0 {
			t.Errorf("%s uses client-identifying input: %v", file, hits)
		}
	}
}

// stripComments removes line comments, which may name headers while explaining the rule.
func stripComments(src string) string {
	var out []string
	for _, line := range strings.Split(src, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func TestTheAnswerAndThePushDoNotDependOnWhoAsks(t *testing.T) {
	h := newHarness(t)
	srv := newServer(1)
	ticket := h.registerFirst(srv, testToken).Ticket
	handler, err := httpserver.Handler(httpserver.GroupPush, httpserver.Deps{Push: h.push, Health: h.health})
	if err != nil {
		t.Fatal(err)
	}
	send := func(remote string, extra map[string]string) (int, string) {
		hdr, body := sign(srv, h.envelope(srv, ticket), publicHost)
		req := httptest.NewRequest("POST", "/v1/push", bytes.NewReader(body))
		req.RemoteAddr = remote
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	baseCode, baseBody := send("192.0.2.1:1111", nil)
	if baseCode != http.StatusOK || baseBody != `{"result":"accepted"}` {
		t.Fatalf("baseline: %d %s", baseCode, baseBody)
	}
	identifying := map[string]string{
		"X-Forwarded-For": "203.0.113.7", "X-Real-IP": "203.0.113.8", "Forwarded": "for=203.0.113.9",
		"CF-Connecting-IP": "203.0.113.10", "True-Client-IP": "203.0.113.11", "User-Agent": "Some/1.0 (Device 9000)",
		"Cookie": "session=abc", "Referer": "https://example.invalid/", "Origin": "https://example.invalid",
		"Authorization": "Bearer secret", "Accept-Language": "de-DE",
	}
	before := len(h.gw.pushes())
	for _, remote := range []string{"198.51.100.5:2222", "[2001:db8::1]:3333", "10.0.0.1:4444"} {
		code, body := send(remote, identifying)
		if code != baseCode || body != baseBody {
			t.Errorf("from %s: %d %s differs from the baseline", remote, code, body)
		}
	}
	// The gateway sees the same push whoever asked: nothing about the client reaches it.
	pushes := h.gw.pushes()[before-1:]
	for i, p := range pushes[1:] {
		if p.String() != pushes[0].String() || p.Token != pushes[0].Token || p.ServerID != pushes[0].ServerID || p.ID != pushes[0].ID {
			t.Errorf("push %d differs from the first", i+1)
		}
	}
}

// ---- no per-request state ------------------------------------------------------------

// dump renders everything reachable from v into sb, deterministically, including unexported
// fields, and skips what is not state of the relay: types of this test package (the fakes) and
// the standard library's time and sync internals.
func dump(v reflect.Value, seen map[uintptr]bool, sb *strings.Builder) {
	switch v.Kind() {
	case reflect.Invalid:
		sb.WriteString("<invalid>")
	case reflect.Bool:
		fmt.Fprintf(sb, "%t", v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		fmt.Fprintf(sb, "%d", v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		fmt.Fprintf(sb, "%d", v.Uint())
	case reflect.Float32, reflect.Float64:
		fmt.Fprintf(sb, "%g", v.Float())
	case reflect.String:
		fmt.Fprintf(sb, "%q", v.String())
	case reflect.Slice, reflect.Array:
		sb.WriteString("[")
		for i := 0; i < v.Len(); i++ {
			dump(v.Index(i), seen, sb)
			sb.WriteString(",")
		}
		sb.WriteString("]")
	case reflect.Map:
		keys := v.MapKeys()
		rendered := make([]string, len(keys))
		for i, k := range keys {
			var kb, vb strings.Builder
			dump(k, seen, &kb)
			dump(v.MapIndex(k), seen, &vb)
			rendered[i] = kb.String() + "=>" + vb.String()
		}
		sort.Strings(rendered)
		sb.WriteString("{" + strings.Join(rendered, ",") + "}")
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			sb.WriteString("nil")
			return
		}
		if v.Kind() == reflect.Pointer {
			if seen[v.Pointer()] {
				sb.WriteString("<cycle>")
				return
			}
			seen[v.Pointer()] = true
		}
		dump(v.Elem(), seen, sb)
	case reflect.Struct:
		pkg := v.Type().PkgPath()
		if strings.HasSuffix(pkg, "/internal/e2e") || pkg == "time" || pkg == "sync" || pkg == "sync/atomic" {
			fmt.Fprintf(sb, "<%s skipped>", v.Type())
			return
		}
		sb.WriteString(v.Type().String() + "{")
		for i := 0; i < v.NumField(); i++ {
			sb.WriteString(v.Type().Field(i).Name + ":")
			dump(v.Field(i), seen, sb)
			sb.WriteString(";")
		}
		sb.WriteString("}")
	default: // funcs, channels, unsafe pointers: identity is not state
		fmt.Fprintf(sb, "<%s>", v.Kind())
	}
}

func snapshot(roots map[string]any) string {
	names := make([]string, 0, len(roots))
	for n := range roots {
		names = append(names, n)
	}
	sort.Strings(names)
	var sb strings.Builder
	seen := map[uintptr]bool{}
	for _, n := range names {
		sb.WriteString(n + "=")
		dump(reflect.ValueOf(roots[n]), seen, &sb)
		sb.WriteString("\n")
	}
	return sb.String()
}

func TestTheProcessHoldsNoPerRequestStateAfterTheResponse(t *testing.T) {
	// "State" here means anything the relay's own objects keep after a response that came from
	// a request: the use cases, the key cache and the handlers' dependencies. What they hold for
	// the life of the process is configuration (the profile, the registries, the host) and the
	// key rings. The test warms the instance up once, snapshots every reachable field, runs the
	// whole exercise again, and compares: nothing may differ.
	h := newHarness(t)
	exercise(t, h)
	roots := map[string]any{
		"challenge": h.challenge, "register": h.register, "push": h.push, "apps": h.apps,
		"health": h.health, "rings": h.rings, "profile": h.profile,
	}
	before := snapshot(roots)
	if !strings.Contains(before, "KeyRings") || len(before) < 1000 {
		t.Fatalf("the snapshot is suspiciously small (%d bytes): the instrument is not looking at the objects", len(before))
	}
	exercise(t, h)
	if after := snapshot(roots); after != before {
		t.Fatalf("a request changed the state of the relay's objects:\n%s", firstDifference(before, after))
	}
}

func TestTheSnapshotInstrumentDetectsRetainedState(t *testing.T) {
	// An unnamed struct type: named types of this package are skipped by the snapshot, as fakes.
	c := &struct {
		seen map[string]int
		last []byte
	}{seen: map[string]int{}}
	before := snapshot(map[string]any{"c": c})
	c.seen["a-token"]++
	if snapshot(map[string]any{"c": c}) == before {
		t.Fatal("a map entry added after the snapshot was not detected")
	}
	before = snapshot(map[string]any{"c": c})
	c.last = []byte("remembered")
	if snapshot(map[string]any{"c": c}) == before {
		t.Fatal("a retained byte slice was not detected")
	}
}

// ---- the register itself ---------------------------------------------------------------

// TestEveryTestNamedInThePrivacyClaimsExists keeps docs/privacy-claims.md honest: a claim that
// names a test that was renamed or removed fails here, so no claim is left without its test.
func TestEveryTestNamedInThePrivacyClaimsExists(t *testing.T) {
	doc, err := os.ReadFile("../../docs/privacy-claims.md")
	if err != nil {
		t.Fatal(err)
	}
	names := regexp.MustCompile("`((?:Test|Fuzz)[A-Za-z0-9_]+)`").FindAllStringSubmatch(string(doc), -1)
	if len(names) < 15 {
		t.Fatalf("only %d test names found in the register", len(names))
	}
	defined := map[string]bool{}
	err = filepath.WalkDir("../..", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) //nolint:gosec // walking this repository's own tests
		if err != nil {
			return err
		}
		for _, m := range regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)[A-Za-z0-9_]+)\(`).FindAllStringSubmatch(string(src), -1) {
			defined[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range names {
		if !defined[m[1]] {
			t.Errorf("docs/privacy-claims.md names %s, which no test file defines", m[1])
		}
	}
}

func firstDifference(a, b string) string {
	la, lb := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := 0; i < len(la) && i < len(lb); i++ {
		if la[i] != lb[i] {
			x, y := la[i], lb[i]
			for j := 0; j < len(x) && j < len(y); j++ {
				if x[j] != y[j] {
					lo := max(0, j-60)
					return "before: …" + x[lo:min(len(x), j+60)] + "\nafter:  …" + y[lo:min(len(y), j+60)]
				}
			}
		}
	}
	return "snapshots differ in length"
}
