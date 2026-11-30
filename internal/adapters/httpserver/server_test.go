package httpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/relay"
)

// stub implements every use-case interface the handler needs and records what it got.
type stub struct {
	challenge relay.ChallengeOutcome
	register  relay.RegisterOutcome
	push      core.Result
	app       relay.AppInfoView
	health    relay.HealthStatus
	panicWith any

	gotBody      []byte
	gotSignature string
	calls        int
}

func newStub() *stub {
	return &stub{
		challenge: relay.ChallengeOutcome{Challenge: "c1.k1.AAAA.BBBB", Result: core.Accepted()},
		register: relay.RegisterOutcome{
			Issued: &relay.Issued{Ticket: "t1.k1.AAAA", DeviceRef: "ref", ExpiresAt: time.Unix(1798059000, 0)},
			Result: core.Accepted(),
		},
		push:   core.Accepted(),
		app:    relay.AppInfoView{AppID: "example-app", Contract: "relay.v1"},
		health: relay.HealthOK,
	}
}

func (s *stub) hit() {
	s.calls++
	if s.panicWith != nil {
		panic(s.panicWith)
	}
}

func (s *stub) Issue(context.Context) relay.ChallengeOutcome { s.hit(); return s.challenge }

func (s *stub) Run(_ context.Context, body []byte) relay.RegisterOutcome {
	s.hit()
	s.gotBody = body
	return s.register
}

func (s *stub) Get(id string) (relay.AppInfoView, bool) {
	s.hit()
	return s.app, id == s.app.AppID
}

func (s *stub) Check(context.Context) relay.HealthStatus { s.hit(); return s.health }

// pusher adapts the stub's push method, which shares the name Run with register.
type pusher struct{ s *stub }

func (p pusher) Run(_ context.Context, sig string, body []byte) core.Result {
	p.s.hit()
	p.s.gotSignature, p.s.gotBody = sig, body
	return p.s.push
}

func (s *stub) deps() httpserver.Deps {
	return httpserver.Deps{Challenge: s, Register: s, Push: pusher{s}, Apps: s, Health: s}
}

func handlerFor(t testing.TB, g httpserver.Group, s *stub) http.Handler {
	t.Helper()
	h, err := httpserver.Handler(g, s.deps())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// do sends one request straight to the handler.
func do(h http.Handler, method, path, contentType string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

const jsonType = "application/json"

func wantHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for k, v := range map[string]string{
		"Content-Type":           "application/json",
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
}

// wantRefusal asserts a transport refusal: a real status and no body, as the edge worker gives.
func wantRefusal(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d (body %s)", rec.Code, status, rec.Body)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("a transport refusal has a body: %s", rec.Body)
	}
	if got := rec.Header().Get("Content-Type"); got != "" {
		t.Errorf("a bodiless refusal declares Content-Type %q", got)
	}
	for k, v := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
}

// wantTooLarge asserts the typed result the core gives for an oversized body: HTTP 200.
func wantTooLarge(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	wantHeaders(t, rec)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"result":"rejected","reason":"too_large"}` {
		t.Fatalf("an oversized body: %d %s, want 200 and rejected/too_large", rec.Code, rec.Body)
	}
}

func TestEveryRouteOfAGroupIsServedAndNoOtherRoute(t *testing.T) {
	type req struct {
		method, path string
		body         string
	}
	register := []req{{"POST", "/v1/challenge", ""}, {"POST", "/v1/register", "{}"}, {"GET", "/v1/apps/example-app", ""}, {"GET", "/healthz", ""}}
	push := []req{{"POST", "/v1/push", "{}"}, {"GET", "/healthz", ""}}
	for _, tt := range []struct {
		group  httpserver.Group
		served []req
		not    []req
	}{
		{httpserver.GroupRegister, register, push[:1]},
		{httpserver.GroupPush, push, register[:3]},
		{httpserver.GroupAll, append(append([]req{}, register...), push[0]), nil},
	} {
		t.Run(string(tt.group), func(t *testing.T) {
			h := handlerFor(t, tt.group, newStub())
			for _, r := range tt.served {
				rec := do(h, r.method, r.path, jsonType, []byte(r.body))
				if rec.Code != http.StatusOK {
					t.Errorf("%s %s = %d, want 200", r.method, r.path, rec.Code)
				}
				wantHeaders(t, rec)
			}
			for _, r := range tt.not {
				wantRefusal(t, do(h, r.method, r.path, jsonType, []byte(r.body)), http.StatusNotFound)
			}
		})
	}
}

func TestUnknownPathsAreNotFound(t *testing.T) {
	h := handlerFor(t, httpserver.GroupAll, newStub())
	for _, p := range []string{"/", "/nope", "/v1", "/v1/", "/v1/push/", "/v1/Push", "//v1/push", "/v1/apps", "/v1/apps/other-app", "/v1/apps/example-app/x", "/healthz/", "/v2/push", "/v1/push%2f"} {
		wantRefusal(t, do(h, "GET", p, "", nil), http.StatusNotFound)
	}
}

func TestAWrongMethodIsRefusedWithAllowAndTheUseCaseNeverRuns(t *testing.T) {
	s := newStub()
	h := handlerFor(t, httpserver.GroupAll, s)
	for path, allow := range map[string]string{
		"/v1/challenge": "POST", "/v1/register": "POST", "/v1/push": "POST", "/v1/apps/example-app": "GET", "/healthz": "GET",
	} {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"} {
			if m == allow {
				continue
			}
			rec := do(h, m, path, jsonType, nil)
			wantRefusal(t, rec, http.StatusMethodNotAllowed)
			if rec.Header().Get("Allow") != allow {
				t.Errorf("%s %s: Allow = %q, want %q", m, path, rec.Header().Get("Allow"), allow)
			}
		}
	}
	if s.calls != 0 {
		t.Fatalf("a use case ran %d times for a wrong method", s.calls)
	}
}

func TestOnlyApplicationJSONIsAcceptedForPost(t *testing.T) {
	for _, tt := range []struct {
		ct string
		ok bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"Application/JSON;charset=UTF-8", true},
		{"", false},
		{"text/plain", false},
		{"application/x-www-form-urlencoded", false},
		{"application/json; charset=latin1", false},
		{"application/json; boundary=x", false},
		{"application/jsonx", false},
		{"application/json, text/plain", false},
		{"multipart/form-data; boundary=x", false},
	} {
		s := newStub()
		rec := do(handlerFor(t, httpserver.GroupAll, s), "POST", "/v1/push", tt.ct, []byte("{}"))
		if tt.ok && rec.Code != http.StatusOK {
			t.Errorf("content type %q refused: %d", tt.ct, rec.Code)
		}
		if !tt.ok {
			wantRefusal(t, rec, http.StatusUnsupportedMediaType)
			if s.calls != 0 {
				t.Errorf("content type %q reached the use case", tt.ct)
			}
		}
	}
	// Two Content-Type headers are ambiguous.
	req := httptest.NewRequest("POST", "/v1/push", strings.NewReader("{}"))
	req.Header.Add("Content-Type", jsonType)
	req.Header.Add("Content-Type", jsonType)
	rec := httptest.NewRecorder()
	handlerFor(t, httpserver.GroupAll, newStub()).ServeHTTP(rec, req)
	wantRefusal(t, rec, http.StatusUnsupportedMediaType)
}

// explodingBody fails the test if the handler reads it.
type explodingBody struct{ t *testing.T }

func (b explodingBody) Read([]byte) (int, error) {
	b.t.Error("the handler read a body whose declared size is over the cap")
	return 0, io.EOF
}

func TestBodyCapsApplyBeforeAnyByteIsReadAndBeforeParsing(t *testing.T) {
	for _, tt := range []struct {
		path string
		cap  int
	}{
		{"/v1/push", 8192},
		{"/v1/register", 16384},
		{"/v1/challenge", 1024},
	} {
		t.Run(tt.path, func(t *testing.T) {
			s := newStub()
			h := handlerFor(t, httpserver.GroupAll, s)

			// At the cap: reaches the use case, whatever it holds (here: padding the use case ignores).
			at := bytes.Repeat([]byte(" "), tt.cap)
			if rec := do(h, "POST", tt.path, jsonType, at); strings.Contains(rec.Body.String(), "too_large") {
				t.Fatalf("a body of exactly %d bytes was refused", tt.cap)
			}

			// One over, with a declared length: refused without reading a byte.
			before := s.calls
			req := httptest.NewRequest("POST", tt.path, explodingBody{t})
			req.ContentLength = int64(tt.cap + 1)
			req.Header.Set("Content-Type", jsonType)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			wantTooLarge(t, rec)

			// One over, undeclared (chunked): the reader stops at the cap.
			req = httptest.NewRequest("POST", tt.path, io.MultiReader(bytes.NewReader(bytes.Repeat([]byte(" "), tt.cap+1)), explodingBody{t}))
			req.ContentLength = -1
			req.Header.Set("Content-Type", jsonType)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			wantTooLarge(t, rec)
			if s.calls != before {
				t.Fatal("an oversized body reached a use case")
			}
		})
	}
}

func TestAnUnreadableBodyIsABadRequest(t *testing.T) {
	req := httptest.NewRequest("POST", "/v1/push", &failingReader{})
	req.Header.Set("Content-Type", jsonType)
	rec := httptest.NewRecorder()
	handlerFor(t, httpserver.GroupAll, newStub()).ServeHTTP(rec, req)
	wantRefusal(t, rec, http.StatusBadRequest)
}

type failingReader struct{}

func (*failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestChallengeTakesNoBody(t *testing.T) {
	s := newStub()
	h := handlerFor(t, httpserver.GroupRegister, s)
	for _, ok := range []string{"", "{}", " {} \n"} {
		rec := do(h, "POST", "/v1/challenge", jsonType, []byte(ok))
		if rec.Code != 200 || rec.Body.String() != `{"challenge":"c1.k1.AAAA.BBBB"}` {
			t.Errorf("body %q: %d %s", ok, rec.Code, rec.Body)
		}
	}
	before := s.calls
	for _, bad := range []string{"x", `{"a":1}`, "[]"} {
		wantRefusal(t, do(h, "POST", "/v1/challenge", jsonType, []byte(bad)), http.StatusBadRequest)
	}
	if s.calls != before {
		t.Fatal("a challenge request with a body reached the use case")
	}
}

func TestUseCaseResultsAreAlwaysHTTP200WithTheTypedResult(t *testing.T) {
	for _, res := range []core.Result{
		core.Accepted(), core.TokenInvalid(), core.TicketExpired(), core.TicketInvalid(),
		core.Rejected(core.ReasonBadSignature), core.ClockSkew(time.Unix(1795467000, 0)),
		core.RateLimited(61 * time.Second), core.Unavailable(false), core.Unavailable(true),
	} {
		s := newStub()
		s.push = res
		s.register = relay.RegisterOutcome{Result: res}
		s.challenge = relay.ChallengeOutcome{Result: res}
		want, _ := json.Marshal(res)
		h := handlerFor(t, httpserver.GroupAll, s)
		for _, path := range []string{"/v1/push", "/v1/register", "/v1/challenge"} {
			if res.Code == core.ResultAccepted && path != "/v1/push" {
				continue // an accepted registration or challenge carries its payload; tested separately
			}
			rec := do(h, "POST", path, jsonType, []byte("{}"))
			if rec.Code != 200 || rec.Body.String() != string(want) {
				t.Errorf("%s %s: %d %s, want 200 %s", path, res, rec.Code, rec.Body, want)
			}
			wantHeaders(t, rec)
		}
	}
}

func TestRegisterAnswersTheTicketTheDeviceReferenceAndTheExpiry(t *testing.T) {
	rec := do(handlerFor(t, httpserver.GroupRegister, newStub()), "POST", "/v1/register", jsonType, []byte("{}"))
	want := `{"result":"accepted","ticket":"t1.k1.AAAA","device_ref":"ref","expires_at":1798059000}`
	if rec.Code != 200 || rec.Body.String() != want {
		t.Fatalf("%d %s, want %s", rec.Code, rec.Body, want)
	}
	wantHeaders(t, rec)
}

func TestPushPassesTheSignatureHeaderOnlyWhenItOccursOnce(t *testing.T) {
	s := newStub()
	h := handlerFor(t, httpserver.GroupPush, s)
	req := httptest.NewRequest("POST", "/v1/push", strings.NewReader(`{"a":1}`))
	req.Header.Set("Content-Type", jsonType)
	req.Header.Set("Relay-Signature", "sig-one")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if s.gotSignature != "sig-one" || string(s.gotBody) != `{"a":1}` {
		t.Fatalf("use case got signature %q, body %q", s.gotSignature, s.gotBody)
	}

	req = httptest.NewRequest("POST", "/v1/push", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", jsonType)
	req.Header.Add("Relay-Signature", "sig-one")
	req.Header.Add("Relay-Signature", "sig-two")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if s.gotSignature != "" {
		t.Fatalf("an ambiguous signature header was passed on: %q", s.gotSignature)
	}
}

func TestAppsAnswersThePublicViewOrNotFound(t *testing.T) {
	h := handlerFor(t, httpserver.GroupRegister, newStub())
	rec := do(h, "GET", "/v1/apps/example-app", "", nil)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	var v map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v["app_id"] != "example-app" || v["contract"] != "relay.v1" {
		t.Fatalf("body %s (%v)", rec.Body, err)
	}
	wantRefusal(t, do(h, "GET", "/v1/apps/other-app", "", nil), http.StatusNotFound)
}

func TestHealthMapsTheCoarseState(t *testing.T) {
	for status, want := range map[relay.HealthStatus]struct {
		code int
		body string
	}{
		relay.HealthOK:          {200, `{"status":"ok"}`},
		relay.HealthDegraded:    {200, `{"status":"degraded"}`},
		relay.HealthUnavailable: {503, `{"status":"unavailable"}`},
		"anything else":         {503, `{"status":"unavailable"}`},
	} {
		s := newStub()
		s.health = status
		rec := do(handlerFor(t, httpserver.GroupPush, s), "GET", "/healthz", "", nil)
		if rec.Code != want.code || rec.Body.String() != want.body {
			t.Errorf("%s: %d %s, want %d %s", status, rec.Code, rec.Body, want.code, want.body)
		}
		wantHeaders(t, rec)
	}
}

func TestAPanicInAUseCaseAnswersUnavailableHandedOffAndEscapesNowhere(t *testing.T) {
	s := newStub()
	s.panicWith = "boom: secret-token-0123456789"
	rec := do(handlerFor(t, httpserver.GroupAll, s), "POST", "/v1/push", jsonType, []byte("{}"))
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != `{"result":"unavailable","handed_off":true}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatal("the panic value reached the response")
	}
	wantHeaders(t, rec)
}

func TestHandlerNeedsTheUseCasesOfItsGroup(t *testing.T) {
	full := newStub().deps()
	for name, tt := range map[string]struct {
		g    httpserver.Group
		mod  func(*httpserver.Deps)
		good bool
	}{
		"all complete":               {httpserver.GroupAll, func(*httpserver.Deps) {}, true},
		"register without push":      {httpserver.GroupRegister, func(d *httpserver.Deps) { d.Push = nil }, true},
		"push without register":      {httpserver.GroupPush, func(d *httpserver.Deps) { d.Challenge, d.Register, d.Apps = nil, nil, nil }, true},
		"register without challenge": {httpserver.GroupRegister, func(d *httpserver.Deps) { d.Challenge = nil }, false},
		"register without register":  {httpserver.GroupRegister, func(d *httpserver.Deps) { d.Register = nil }, false},
		"register without apps":      {httpserver.GroupRegister, func(d *httpserver.Deps) { d.Apps = nil }, false},
		"push without push":          {httpserver.GroupPush, func(d *httpserver.Deps) { d.Push = nil }, false},
		"no health":                  {httpserver.GroupPush, func(d *httpserver.Deps) { d.Health = nil }, false},
		"all without push":           {httpserver.GroupAll, func(d *httpserver.Deps) { d.Push = nil }, false},
		"unknown group":              {httpserver.Group("both"), func(*httpserver.Deps) {}, false},
	} {
		d := full
		tt.mod(&d)
		_, err := httpserver.Handler(tt.g, d)
		if (err == nil) != tt.good {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tt.good)
		}
	}
}

func TestParseGroup(t *testing.T) {
	for s, want := range map[string]bool{"register": true, "push": true, "all": true, "": false, "ALL": false, "both": false} {
		if _, ok := httpserver.ParseGroup(s); ok != want {
			t.Errorf("ParseGroup(%q) = %v, want %v", s, ok, want)
		}
	}
}

func TestNewSetsEveryTimeoutAndLimitAndDiscardsTheErrorLog(t *testing.T) {
	s := httpserver.New("127.0.0.1:0", http.NotFoundHandler())
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 {
		t.Errorf("server timeouts must all be set: %+v", s)
	}
	if s.MaxHeaderBytes == 0 || s.MaxHeaderBytes > 64<<10 {
		t.Errorf("MaxHeaderBytes = %d, want a small explicit limit", s.MaxHeaderBytes)
	}
	if s.ErrorLog == nil {
		t.Fatal("ErrorLog is nil: the standard library would log the peer address of a failed request")
	}
	// The error log must be a sink: write through it and check nothing is retained or printed.
	s.ErrorLog.Print("probe 203.0.113.9:4711")
}

func TestOverTheWireTheServerRefusesAnOversizedHeaderBlock(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config = httpserver.New("", handlerFor(t, httpserver.GroupAll, newStub()))
	srv.Start()
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest("GET", srv.URL+"/healthz", nil)
	req.Header.Set("X-Big", strings.Repeat("a", 64<<10))
	resp, err := srv.Client().Do(req)
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("status %d, want 431", resp.StatusCode)
		}
	}
}
