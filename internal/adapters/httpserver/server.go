// Package httpserver is the plain net/http adapter: it exposes the use cases of
// internal/relay over HTTP and knows nothing about any push provider, cloud runtime
// or app.
//
// Rules this package keeps, each pinned by a test (docs/privacy-claims.md):
//
//   - it never reads a client-identifying header or the peer address, and the host a
//     push is verified against comes from configuration, never from the request;
//   - it logs nothing, not even through the server's error log;
//   - it stores nothing: a request leaves no state behind;
//   - a body is read only through http.MaxBytesReader with the cap of its route.
//
// Status mapping, the same split the edge worker uses (contract README, section 7.3).
// A decision the relay's core would make, an oversized body included, is HTTP 200 with the
// typed result: `rejected` with the reason `too_large`. A request that is not a call of the
// contract at all (unknown route, wrong method, wrong content type, a body that cannot be
// read) gets a real HTTP status and no body, because the contract has no result for it.
package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/relay"
)

// Group selects which routes an instance serves. Production runs two functions from
// one binary, so a flood of challenges cannot starve pushes (ADR 0001, section 8).
type Group string

// The route groups.
const (
	// GroupRegister serves challenge, register, apps and healthz.
	GroupRegister Group = "register"
	// GroupPush serves push and healthz.
	GroupPush Group = "push"
	// GroupAll serves every route.
	GroupAll Group = "all"
)

// ParseGroup returns the Group named s.
func ParseGroup(s string) (Group, bool) {
	switch g := Group(s); g {
	case GroupRegister, GroupPush, GroupAll:
		return g, true
	}
	return "", false
}

// Body caps per route, enforced before a byte is read.
const (
	// MaxChallengeBytes bounds the body of POST /v1/challenge, which has none to speak of.
	MaxChallengeBytes = 1024
	// MaxRegisterBytes bounds POST /v1/register: the wrapper holds the registration (at most
	// 4096 bytes), an attestation object of a few kilobytes and their base64 overhead.
	MaxRegisterBytes = core.MaxRegisterBytes
	// MaxPushBytes bounds POST /v1/push: the envelope limit of the contract.
	MaxPushBytes = core.MaxEnvelopeBytes
)

// Timeouts and limits of the server.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 20 * time.Second
	idleTimeout       = 60 * time.Second
	// maxHeaderBytes bounds the request line and headers; the largest legitimate request
	// has a signature header of 86 characters and a few standard headers.
	maxHeaderBytes = 16 << 10
	// requestTimeout bounds one request inside the handler, a gateway call included.
	requestTimeout = 15 * time.Second
)

// Use-case interfaces the handler needs. The types of internal/relay satisfy them.
type (
	// Challenger issues challenges.
	Challenger interface {
		Issue(ctx context.Context) relay.ChallengeOutcome
	}
	// Registrar registers devices and renews tickets.
	Registrar interface {
		Run(ctx context.Context, body []byte) relay.RegisterOutcome
	}
	// Pusher handles envelopes.
	Pusher interface {
		Run(ctx context.Context, signature string, body []byte) core.Result
	}
	// AppLookup describes the app of the instance.
	AppLookup interface {
		Get(appID string) (relay.AppInfoView, bool)
	}
	// HealthChecker reports the coarse state of the instance.
	HealthChecker interface {
		Check(ctx context.Context) relay.HealthStatus
	}
)

// Deps are the use cases behind the routes. A group needs only its own: Challenge,
// Register and Apps for GroupRegister, Push for GroupPush, Health for every group.
type Deps struct {
	Challenge Challenger
	Register  Registrar
	Push      Pusher
	Apps      AppLookup
	Health    HealthChecker
}

// ErrMissingDependency means a group was asked for whose use cases are not all there.
var ErrMissingDependency = errors.New("httpserver: a use case of the served route group is missing")

// route is one entry of the routing table.
type route struct {
	method   string
	maxBody  int64
	groups   []Group
	needBody bool
	serve    func(h *handler, w http.ResponseWriter, r *http.Request, body []byte)
}

func (rt route) servedBy(g Group) bool {
	if g == GroupAll {
		return true
	}
	for _, v := range rt.groups {
		if v == g {
			return true
		}
	}
	return false
}

var routes = map[string]route{
	"/v1/challenge": {http.MethodPost, MaxChallengeBytes, []Group{GroupRegister}, true, (*handler).challenge},
	"/v1/register":  {http.MethodPost, MaxRegisterBytes, []Group{GroupRegister}, true, (*handler).register},
	"/v1/push":      {http.MethodPost, MaxPushBytes, []Group{GroupPush}, true, (*handler).push},
	"/healthz":      {http.MethodGet, 0, []Group{GroupRegister, GroupPush}, false, (*handler).health},
}

const appsPrefix = "/v1/apps/"

// appsRoute is the route of GET /v1/apps/{app_id}, matched by prefix.
var appsRoute = route{http.MethodGet, 0, []Group{GroupRegister}, false, (*handler).app}

type handler struct {
	group Group
	deps  Deps
}

// Handler returns the routes of the relay for the group, or ErrMissingDependency when
// the group's use cases were not supplied.
func Handler(group Group, deps Deps) (http.Handler, error) {
	if _, ok := ParseGroup(string(group)); !ok {
		return nil, errors.New("httpserver: unknown route group")
	}
	register := (group == GroupRegister || group == GroupAll) && (deps.Challenge == nil || deps.Register == nil || deps.Apps == nil)
	push := (group == GroupPush || group == GroupAll) && deps.Push == nil
	if register || push || deps.Health == nil {
		return nil, ErrMissingDependency
	}
	return &handler{group: group, deps: deps}, nil
}

// New returns a server for addr with every timeout and limit set, so a slow or greedy
// client cannot hold a connection or memory. Its error log is discarded: the standard
// library would otherwise write the remote address of a client into it.
func New(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

// ServeHTTP routes one request.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")

	// A panic after a gateway call began could mean the push is on its way, so the
	// answer says handed_off true: the safe reading for an alert (README, section 7.2).
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler { // net/http compares the sentinel by identity too
				panic(rec)
			}
			writeResult(w, http.StatusInternalServerError, core.Unavailable(true))
		}
	}()

	rt, ok := h.match(r.URL.Path)
	if !ok {
		refuse(w, http.StatusNotFound)
		return
	}
	if r.Method != rt.method {
		hd.Set("Allow", rt.method)
		refuse(w, http.StatusMethodNotAllowed)
		return
	}
	var body []byte
	if rt.needBody {
		if !isJSON(r.Header.Values("Content-Type")) {
			refuse(w, http.StatusUnsupportedMediaType)
			return
		}
		// A body over its cap is the typed result the core gives for it. Nothing has been read
		// when the declared length already exceeds the cap; otherwise the reader stops at the cap.
		if r.ContentLength > rt.maxBody {
			writeResult(w, http.StatusOK, core.Rejected(core.ReasonTooLarge))
			return
		}
		var outcome readOutcome
		body, outcome = readCapped(w, r, rt.maxBody)
		switch outcome {
		case readTooLarge:
			writeResult(w, http.StatusOK, core.Rejected(core.ReasonTooLarge))
			return
		case readFailed:
			refuse(w, http.StatusBadRequest)
			return
		case readOK:
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	rt.serve(h, w, r.WithContext(ctx), body)
}

// match finds the route of a path that this instance's group serves.
func (h *handler) match(path string) (route, bool) {
	rt, ok := routes[path]
	if !ok && strings.HasPrefix(path, appsPrefix) {
		rt, ok = appsRoute, true
	}
	if !ok || !rt.servedBy(h.group) {
		return route{}, false
	}
	return rt, true
}

// isJSON reports whether the Content-Type headers are exactly one application/json,
// with no parameter other than charset=utf-8.
func isJSON(values []string) bool {
	if len(values) != 1 {
		return false
	}
	mt, params, err := mime.ParseMediaType(values[0])
	if err != nil || mt != "application/json" {
		return false
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return false
		}
	}
	return true
}

// readOutcome says how reading a capped body ended.
type readOutcome int

const (
	readOK readOutcome = iota
	readTooLarge
	readFailed
)

// readCapped reads the whole body through http.MaxBytesReader.
func readCapped(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, readOutcome) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err == nil {
		return body, readOK
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, readTooLarge
	}
	return nil, readFailed
}

func (h *handler) challenge(w http.ResponseWriter, r *http.Request, body []byte) {
	if trimmed := strings.TrimSpace(string(body)); trimmed != "" && trimmed != "{}" {
		refuse(w, http.StatusBadRequest)
		return
	}
	out := h.deps.Challenge.Issue(r.Context())
	if out.Result.Code != core.ResultAccepted {
		writeResult(w, http.StatusOK, out.Result)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Challenge string `json:"challenge"`
	}{out.Challenge})
}

func (h *handler) register(w http.ResponseWriter, r *http.Request, body []byte) {
	out := h.deps.Register.Run(r.Context(), body)
	if out.Result.Code != core.ResultAccepted || out.Issued == nil {
		writeResult(w, http.StatusOK, out.Result)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Result    string `json:"result"`
		Ticket    string `json:"ticket"`
		DeviceRef string `json:"device_ref"`
		ExpiresAt int64  `json:"expires_at"`
	}{core.Accepted().String(), out.Issued.Ticket, out.Issued.DeviceRef, out.Issued.ExpiresAt.Unix()})
}

// push hands the body and the signature header to the use case. The signature header
// must occur exactly once; the host is not read here at all, the use case holds the
// configured one.
func (h *handler) push(w http.ResponseWriter, r *http.Request, body []byte) {
	signature := ""
	if values := r.Header.Values("Relay-Signature"); len(values) == 1 {
		signature = values[0]
	}
	writeResult(w, http.StatusOK, h.deps.Push.Run(r.Context(), signature, body))
}

func (h *handler) app(w http.ResponseWriter, r *http.Request, _ []byte) {
	view, ok := h.deps.Apps.Get(strings.TrimPrefix(r.URL.Path, appsPrefix))
	if !ok {
		refuse(w, http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// health answers 200 for ok and degraded (the instance still serves) and 503 otherwise.
func (h *handler) health(w http.ResponseWriter, r *http.Request, _ []byte) {
	status := h.deps.Health.Check(r.Context())
	code := http.StatusOK
	if status != relay.HealthOK && status != relay.HealthDegraded {
		code = http.StatusServiceUnavailable
		status = relay.HealthUnavailable
	}
	writeJSON(w, code, struct {
		Status relay.HealthStatus `json:"status"`
	}{status})
}

// refuse writes a transport refusal: a real status and no body. The request is not a call
// of the contract, and the contract has no typed result for it.
func refuse(w http.ResponseWriter, status int) {
	w.Header().Del("Content-Type")
	w.WriteHeader(status)
}

// writeResult writes a typed result with the given HTTP status.
func writeResult(w http.ResponseWriter, status int, res core.Result) {
	writeJSON(w, status, res)
}

// writeJSON writes v as the JSON body. A value that cannot be encoded is a bug; the
// fallback is an unavailable result that claims nothing was handed off only when no
// push is involved, so it says true, the safe reading.
func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		b = []byte(`{"result":"unavailable","handed_off":true}`)
	}
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
