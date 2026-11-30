package apns

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

// hostile are values an attacker would try in a string field. Several are valid for the
// core in some fields (the b64url ones), the others are not valid anywhere and must be
// refused here as a second line of defence.
var hostile = []string{
	"x\r\nApns-Topic: evil.example",
	"x\nApns-Priority: 10",
	`a"},"aps":{"content-available":1},"x":{"y":"`,
	`","e":"injected`,
	"../../3/device/ffff",
	"a/../b",
	"a?b=c",
	"a#frag",
	"a%2f..%2fb",
	"a b",
	"é",
	"\x00",
	" ",
	"{{}}",
	"-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_",
	"AAAA",
	strings.Repeat("A", 5000),
}

// topLevelKeys returns the members of a JSON object.
func keysOf(t *testing.T, raw []byte) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("payload is not a JSON object: %v", err)
	}
	return m
}

func only(t *testing.T, where string, got map[string]json.RawMessage, allowed ...string) {
	t.Helper()
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	for k := range got {
		if !ok[k] {
			t.Errorf("%s: unexpected member %q", where, k)
		}
	}
}

// checkInert delivers p and asserts that either nothing was sent (a typed refusal) or the
// request has exactly the expected shape: no extra header, the fixed path, the fixed topic,
// and a payload with only the members this adapter writes.
func checkInert(t *testing.T, name string, p core.Push, wantTopic, wantPathToken string) {
	t.Helper()
	h := newHarness(t)
	res := h.deliver(p)
	reqs := h.prod.requests()
	if len(reqs) == 0 {
		if res.Code != core.ResultRejected {
			t.Errorf("%s: nothing sent but the result is %v", name, res)
		}
		return
	}
	if len(reqs) != 1 {
		t.Fatalf("%s: %d requests", name, len(reqs))
	}
	r := reqs[0]
	if r.Path != "/3/device/"+wantPathToken {
		t.Errorf("%s: path %q", name, r.Path)
	}
	if r.Header.Get("Apns-Topic") != wantTopic {
		t.Errorf("%s: topic %q", name, r.Header.Get("Apns-Topic"))
	}
	allowed := map[string]bool{"Authorization": true, "Apns-Push-Type": true, "Apns-Topic": true, "Apns-Priority": true,
		"Apns-Expiration": true, "Apns-Id": true, "Apns-Collapse-Id": true, "Content-Length": true, "Accept-Encoding": true}
	for k, v := range r.Header {
		if !allowed[k] {
			t.Errorf("%s: injected header %q", name, k)
		}
		if len(v) != 1 {
			t.Errorf("%s: header %q repeated", name, k)
		}
	}
	top := keysOf(t, r.Body)
	switch p.Type {
	case core.TypeAlert:
		only(t, name, top, "aps", "e", "kid")
		only(t, name+" aps", keysOf(t, top["aps"]), "alert", "sound", "thread-id", "interruption-level", "mutable-content")
	case core.TypeLiveActivity:
		only(t, name, top, "aps")
		only(t, name+" aps", keysOf(t, top["aps"]), "timestamp", "event", "content-state", "stale-date", "dismissal-date", "attributes-type", "attributes", "alert")
	default:
		only(t, name, top, "aps")
	}
}

func TestAPushCannotInjectAHeaderAPathSegmentOrAJSONMember(t *testing.T) {
	type mutate struct {
		field string
		apply func(p *core.Push, v string)
	}
	mutations := []mutate{
		{"collapse", func(p *core.Push, v string) { p.Collapse = v }},
		{"push id", func(p *core.Push, v string) { p.ID = v }},
		{"alert kid", func(p *core.Push, v string) { p.Alert.KID = v }},
		{"alert e", func(p *core.Push, v string) { p.Alert.E = v }},
		{"alert group", func(p *core.Push, v string) { p.Alert.Group = v }},
		{"device token", func(p *core.Push, v string) { p.Token = core.DeviceToken(v) }},
	}
	for _, m := range mutations {
		for i, v := range hostile {
			p := alertPush()
			m.apply(&p, v)
			checkInert(t, m.field+"#"+strconv.Itoa(i), p, testBundle, testToken)
		}
	}
}

func TestHostileLiveActivityFieldsAreInert(t *testing.T) {
	laTopic := testBundle + ".push-type.liveactivity"
	tok := strings.Repeat("ab", 32)
	for i, v := range hostile {
		for _, event := range []core.LiveActivityEvent{core.EventUpdate, core.EventStart} {
			p := laAlertPush(event)
			p.LiveActivity.Attributes = nil
			if event == core.EventStart {
				p.LiveActivity.Attributes = []byte(`{"a":1}`)
			}
			p.LiveActivity.Alert.Key = v
			checkInert(t, "la alert key#"+strconv.Itoa(i), p, laTopic, tok)

			p = laAlertPush(event)
			p.LiveActivity.Attributes = nil
			if event == core.EventStart {
				p.LiveActivity.Attributes = []byte(`{"a":1}`)
			}
			p.LiveActivity.Alert.Args = []json.Number{json.Number(v)}
			checkInert(t, "la alert arg#"+strconv.Itoa(i), p, laTopic, tok)

			p = liveActivityPush(event)
			p.LiveActivity.State = []byte(v)
			checkInert(t, "la state#"+strconv.Itoa(i), p, laTopic, tok)
		}
	}
}

func TestStateAndAttributesCannotCarryExtraMembersOrTrailingData(t *testing.T) {
	cfg, _ := baseConfig().normalized()
	for _, state := range []string{
		`{"a":1},"aps":{"evil":1}`, `{"a":1}{"b":2}`, `{"a":1}}`, `[1]`, `"str"`, `{"a":`, ``, `{}x`, ` {"a":1}`,
	} {
		p := liveActivityPush(core.EventUpdate)
		p.LiveActivity.State = []byte(state)
		if _, bad := cfg.buildPayload(p, testNow); bad == nil || bad.Result.Reason != core.ReasonBadState {
			t.Errorf("state %q: %v", state, bad)
		}
		p = laAlertPush(core.EventStart)
		p.LiveActivity.Attributes = []byte(state)
		if _, bad := cfg.buildPayload(p, testNow); bad == nil {
			t.Errorf("attributes %q accepted", state)
		}
	}
	// A string that merely looks like injection stays a string value.
	p := liveActivityPush(core.EventUpdate)
	p.LiveActivity.State = []byte(`{"t":"\"},\"aps\":{\"evil\":1}"}`)
	out, bad := cfg.buildPayload(p, testNow)
	if bad != nil {
		t.Fatal(bad)
	}
	var doc struct {
		APS map[string]json.RawMessage `json:"aps"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	only(t, "aps", doc.APS, "timestamp", "event", "content-state")
}

func TestTheDeviceTokenIsValidatedAgainBeforeItEntersThePath(t *testing.T) {
	bad := []string{
		"", "abc", testToken[:30], testToken + "0", // wrong length or odd
		strings.Repeat("g", 64), strings.Repeat("0", 63) + "/", strings.Repeat("0", 32) + "/../../" + strings.Repeat("0", 8),
		strings.Repeat("0", 60) + "%2e%2e", strings.Repeat("0", 63) + "?", strings.Repeat("0", 62) + " 0", strings.Repeat("0", 258),
		strings.Repeat("0", 62) + "\r\n",
	}
	for i, tok := range bad {
		h := newHarness(t)
		p := alertPush()
		p.Token = core.DeviceToken(tok)
		res := h.deliver(p)
		if res.Code != core.ResultRejected || res.Reason != core.ReasonBadToken {
			t.Errorf("token #%d: %v", i, res)
		}
		if len(h.prod.requests()) != 0 {
			t.Errorf("token #%d: a request was sent", i)
		}
	}
	// Valid spellings pass unchanged, upper case included.
	for _, tok := range []string{testToken, strings.ToUpper(testToken), strings.Repeat("a", 256)} {
		h := newHarness(t)
		p := alertPush()
		p.Token = core.DeviceToken(tok)
		if res := h.deliver(p); res.Code != core.ResultAccepted {
			t.Errorf("valid token refused: %v", res)
		}
		if got := h.prod.requests()[0].Path; got != "/3/device/"+tok {
			t.Errorf("path %q", got)
		}
	}
}

func TestABackgroundPushNeverCarriesAStrayAlertBody(t *testing.T) {
	cfg, _ := baseConfig().normalized()
	bg := backgroundPush()
	bg.Alert = &core.AlertBody{KID: "k", E: "AAAA", Group: "BBBB"} // a stray body must not leak into a silent push
	out, _ := cfg.buildPayload(bg, testNow)
	if string(out) != `{"aps":{"content-available":1}}` {
		t.Errorf("background payload %s", out)
	}
}

// Static properties of the production sources ---------------------------------------

func productionFiles(t *testing.T) []string {
	t.Helper()
	all, err := filepath.Glob("*.go")
	if err != nil || len(all) == 0 {
		t.Fatalf("no sources: %v", err)
	}
	var out []string
	for _, f := range all {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	return out
}

func TestProductionCodeNeverSwitchesOffCertificateVerificationOrWritesAnywhere(t *testing.T) {
	forbiddenImports := map[string]bool{
		"log": true, "log/slog": true, "os": true, "io/ioutil": true, "os/exec": true, "net/http/pprof": true,
		"expvar": true, "unsafe": true, "syscall": true, "runtime/debug": true,
	}
	for _, f := range productionFiles(t) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if forbiddenImports[path] {
				t.Errorf("%s imports %q", f, path)
			}
			if !isStdOrCore(path) {
				t.Errorf("%s imports %q: the adapter may use the standard library and internal/core only", f, path)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if x.Name == "InsecureSkipVerify" || x.Name == "VerifyPeerCertificate" || x.Name == "VerifyConnection" ||
					x.Name == "println" || x.Name == "print" {
					t.Errorf("%s: %s", f, x.Name)
				}
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "fmt" && strings.HasPrefix(x.Sel.Name, "Print") ||
					id != nil && id.Name == "fmt" && strings.HasPrefix(x.Sel.Name, "Fprint") {
					t.Errorf("%s: fmt.%s", f, x.Sel.Name)
				}
			}
			return true
		})
	}
}

func isStdOrCore(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".") || path == "github.com/lukislp/push-relay/internal/core"
}

func TestNoSourceFileCarriesAByteOrderMark(t *testing.T) {
	files, _ := filepath.Glob("*")
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // names come from globbing this package's directory
		if err != nil {
			continue
		}
		if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
			t.Errorf("%s starts with a byte order mark", f)
		}
	}
}
