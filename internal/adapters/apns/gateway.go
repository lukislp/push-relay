package apns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync/atomic"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// maxResponseBytes bounds how much of an error answer is read. The provider's error body is
// a small JSON object.
const maxResponseBytes = 4096

// envState is everything the gateway holds for one environment: its own HTTP
// client (one long-lived connection pool), its provider token and the time of
// its last use. It holds nothing about a request.
type envState struct {
	host       string
	client     atomic.Pointer[http.Client]
	makeClient func() *http.Client
	tokens     *tokenCache
	lastUse    atomic.Int64 // unix nanoseconds of the injected clock, 0 before the first use
}

// newConnections makes the next request dial a fresh connection. It swaps in a
// new client (a new connection pool) and closes the idle connections of the old
// one. Closing alone would not be enough: a connection whose last stream has
// only just finished may not yet count as idle, and would be reused. Requests in
// flight keep the client they started with.
func (s *envState) newConnections() {
	s.client.Swap(s.makeClient()).CloseIdleConnections()
}

// Gateway delivers pushes to the provider. It is safe for concurrent use.
type Gateway struct {
	cfg   Config
	clock Clock
	envs  map[core.Environment]*envState
}

// New returns a Gateway for cfg. It opens no connection; the first Deliver does.
func New(cfg Config, keys KeySource, clock Clock, opts Options) (*Gateway, error) {
	cfg, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	if keys == nil || clock == nil {
		return nil, configErr("a key source and a clock are required")
	}
	g := &Gateway{cfg: cfg, clock: clock, envs: map[core.Environment]*envState{}}
	for _, env := range cfg.Environments {
		host := ProductionEndpoint
		keyType := KeyTypeProduction
		if env == core.EnvDevelopment {
			host = DevelopmentEndpoint
			keyType = KeyTypeDevelopment
		}
		if h, ok := opts.Endpoints[env]; ok {
			host = h
		}
		st := &envState{host: host}
		st.makeClient = func() *http.Client { return newClient(cfg.Timeouts, opts) }
		st.client.Store(st.makeClient())
		st.tokens = &tokenCache{
			keyType: keyType, teamID: cfg.TeamID, keys: keys, clock: clock, renew: cfg.TokenRenewAfter,
			onKeyChange: st.newConnections,
		}
		g.envs[env] = st
	}
	return g, nil
}

// KeyTypes returns the key types the gateway asks its key source for: one per environment it
// serves. The wiring checks them against the key types a function is allowed to read.
func (g *Gateway) KeyTypes() []string {
	var out []string
	for _, env := range g.cfg.Environments {
		if env == core.EnvDevelopment {
			out = append(out, KeyTypeDevelopment)
		} else {
			out = append(out, KeyTypeProduction)
		}
	}
	slices.Sort(out)
	return out
}

// Ready reports whether the gateway can sign for every environment it serves: it obtains a
// provider token for each (the key is read, parsed and used to sign), which calls no
// provider and sends nothing. A non-nil error means "not ready"; it names nothing secret.
func (g *Gateway) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Timeouts.Overall)
	defer cancel()
	for _, env := range g.cfg.Environments {
		if _, err := g.envs[env].tokens.current(ctx); err != nil {
			return err
		}
	}
	return nil
}

// newClient builds the HTTP client of one environment.
//
// HTTP/2 only (ALPN offers h2 and nothing else), TLS 1.2 or later, the system
// roots unless a test injects some, no proxy, no redirect.
func newClient(t Timeouts, opts Options) *http.Client {
	rt := opts.Transport
	if rt == nil {
		dialer := &net.Dialer{Timeout: t.Dial, KeepAlive: 30 * time.Second}
		tr := &http.Transport{
			Proxy:       nil,
			DialContext: dialer.DialContext,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"h2"},
				RootCAs:    opts.RootCAs,
			},
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   t.TLSHandshake,
			ResponseHeaderTimeout: t.ResponseHeader,
			IdleConnTimeout:       t.IdleConn,
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   4,
			DisableCompression:    true,
			HTTP2: &http.HTTP2Config{
				SendPingTimeout: t.SendPing,
				PingTimeout:     t.Ping,
			},
		}
		rt = tr
	}
	return &http.Client{
		Transport: rt,
		// A redirect is never followed: the answer is classified as it is, and a Location
		// header can never move the request, and the token in its path, to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Deliver sends p to the provider and reports the provider's verdict.
//
// When the gateway cannot obtain a provider token (the key source failed or the key is
// unusable) nothing has been written yet, so the answer is unavailable with handed_off
// false and a nil error (ports.PushGateway: nothing sent is a verdict, not an error).
// The reason is not lost: Ready reports the same failure, and its error never contains
// key material. The error of Deliver is nil on every path; it stays in the signature
// for the port.
func (g *Gateway) Deliver(ctx context.Context, p core.Push) (core.Result, error) {
	st, ok := g.envs[p.Environment]
	if !ok {
		return core.Rejected(core.ReasonBadEnvironment), nil
	}
	now := g.clock.Now()
	req, bad := g.cfg.prepare(p, now)
	if bad != nil {
		return bad.Result, nil
	}

	ctx, cancel := context.WithTimeout(ctx, g.cfg.Timeouts.Overall)
	defer cancel()

	st.freshenConnections(now, g.cfg.Timeouts.FreshConnectionAfter)
	defer func() { st.lastUse.Store(g.clock.Now().UnixNano()) }()

	tok, err := st.tokens.current(ctx)
	if err != nil {
		return core.Unavailable(false), nil // nothing was written yet
	}
	for attempt := 0; ; attempt++ {
		out := st.send(ctx, req, tok.value)
		if out.transportFailure {
			return core.Unavailable(out.handedOff), nil
		}
		res, fault := classify(out.status, out.reason, g.cfg.RateLimitRetryAfter)
		if fault == tokenFine || attempt > 0 {
			return res, nil
		}
		// The provider refused the token, not the push: nothing was accepted, so one retry
		// with the same apns-id is safe.
		switch fault {
		case tokenRenew:
			if tok, err = st.tokens.replace(ctx, tok.value); err != nil {
				// The first request did reach the provider (it refused the token), so this is
					// not a "nothing sent" case: the safe reading, as before this rule existed.
					return core.Unavailable(true), nil
			}
		case tokenReconnect:
			st.newConnections()
		}
	}
}

// freshenConnections replaces the connections when the environment was last used
// longer ago than limit. The gap is measured with the injected clock, which is a
// wall clock: it keeps counting while a process is frozen, which a monotonic
// timer does not. A connection that sat idle across a freeze may be dead, and
// the transport cannot be asked about it before a request is written; a fresh
// connection costs one handshake and removes the doubt.
func (s *envState) freshenConnections(now time.Time, limit time.Duration) {
	last := s.lastUse.Load()
	if last == 0 || limit <= 0 {
		return
	}
	if gap := now.Sub(time.Unix(0, last)); gap > limit || gap < 0 {
		s.newConnections()
	}
}

// outcome is what one attempt on the wire produced.
type outcome struct {
	// transportFailure: no HTTP answer arrived.
	transportFailure bool
	// handedOff: on a transport failure, whether the request may have reached the provider.
	handedOff bool
	status    int
	reason    string
}

// send writes one request and reads the answer.
//
// handedOff on a transport failure is false only when the transport never began
// to write the request (no connection could be made: dial, TLS; or the request
// failed before its headers were encoded). As soon as the transport starts
// writing the headers, or finishes the request, the push may be on its way and
// handedOff is true. This is read from httptrace; the HTTP/2 transport reports
// a header write even when it fails midway, which errs on the safe side.
func (s *envState) send(ctx context.Context, r prepared, token string) outcome {
	var wrote atomic.Bool
	trace := &httptrace.ClientTrace{
		WroteHeaders: func() { wrote.Store(true) },
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(true) },
	}
	ctx = httptrace.WithClientTrace(ctx, trace)

	u := "https://" + s.host + r.path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(r.payload))
	if err != nil {
		return outcome{transportFailure: true} // nothing was sent
	}
	h := req.Header
	h.Set("Authorization", "bearer "+token)
	h.Set("Apns-Push-Type", r.pushType)
	h.Set("Apns-Id", r.apnsID)
	h.Set("Apns-Expiration", r.expiration)
	h.Set("Apns-Priority", r.priority)
	h.Set("Apns-Topic", r.topic)
	h.Set("Apns-Collapse-Id", r.collapseID)
	h["User-Agent"] = nil // none: the transport then sends no default one

	resp, err := s.client.Load().Do(req)
	if err != nil {
		return outcome{transportFailure: true, handedOff: wrote.Load()}
	}
	// The body is read to its end (bounded) before it is closed, so the stream finishes
	// normally and the connection counts as idle again at once.
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	_ = resp.Body.Close()

	out := outcome{status: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		var parsed struct {
			Reason string `json:"reason"`
		}
		if readErr == nil && json.Unmarshal(body, &parsed) == nil && len(parsed.Reason) <= 64 {
			out.reason = parsed.Reason
		}
	}
	return out
}
