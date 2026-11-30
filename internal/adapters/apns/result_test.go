package apns

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

func TestEveryProviderAnswerMapsToItsTypedResultAndHandedOff(t *testing.T) {
	retry := DefaultRateLimitRetryAfter
	tests := []struct {
		status int
		reason string
		want   core.Result
	}{
		{200, "", core.Accepted()},

		{400, "BadDeviceToken", core.TokenInvalid()},
		{400, "DeviceTokenNotForTopic", core.TokenInvalid()},
		{400, "BadCollapseId", core.Rejected(core.ReasonBadDelivery)},
		{400, "BadExpirationDate", core.Rejected(core.ReasonBadDelivery)},
		{400, "BadPriority", core.Rejected(core.ReasonBadDelivery)},
		{400, "PayloadEmpty", core.Rejected(core.ReasonBadBody)},
		{400, "MissingDeviceToken", core.Rejected(core.ReasonBadToken)},
		{400, "BadTopic", core.Unavailable(false)},
		{400, "MissingTopic", core.Unavailable(false)},
		{400, "TopicDisallowed", core.Unavailable(false)},
		{400, "InvalidPushType", core.Unavailable(false)},
		{400, "BadMessageId", core.Unavailable(false)},
		{400, "DuplicateHeaders", core.Unavailable(false)},
		{400, "IdleTimeout", core.Unavailable(true)},
		{400, "ReasonFromTheFuture", core.Unavailable(true)},
		{400, "", core.Unavailable(true)},

		{403, "BadCertificate", core.Unavailable(false)},
		{403, "BadCertificateEnvironment", core.Unavailable(false)},
		{403, "ExpiredProviderToken", core.Unavailable(false)}, // after the one retry
		{403, "Forbidden", core.Unavailable(false)},
		{403, "InvalidProviderToken", core.Unavailable(false)}, // after the one retry
		{403, "MissingProviderToken", core.Unavailable(false)},
		{403, "UnrelatedKeyIdInToken", core.Unavailable(false)}, // after the one retry
		{403, "BadEnvironmentKeyIdInToken", core.Unavailable(false)},
		{403, "", core.Unavailable(false)},

		{404, "BadPath", core.Rejected(core.ReasonBadToken)},
		{404, "", core.Unavailable(true)},
		{405, "MethodNotAllowed", core.Unavailable(false)},
		{405, "", core.Unavailable(true)},

		{410, "Unregistered", core.TokenInvalid()},
		{410, "ExpiredToken", core.TokenInvalid()},
		{410, "", core.TokenInvalid()},

		{413, "PayloadTooLarge", core.Rejected(core.ReasonTooLarge)},

		{429, "TooManyRequests", core.RateLimited(retry)},
		{429, "", core.RateLimited(retry)},
		{429, "TooManyProviderTokenUpdates", core.Unavailable(false)},

		{500, "InternalServerError", core.Unavailable(true)},
		{500, "", core.Unavailable(true)},
		{502, "", core.Unavailable(true)},
		{503, "ServiceUnavailable", core.Unavailable(false)},
		{503, "Shutdown", core.Unavailable(false)},
		{503, "", core.Unavailable(false)},
		{504, "", core.Unavailable(true)},

		{204, "", core.Unavailable(true)},
		{302, "", core.Unavailable(true)},
		{418, "", core.Unavailable(true)},
	}
	for _, tt := range tests {
		name := strings.TrimSpace(http.StatusText(tt.status)) + "/" + tt.reason
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.prod.script = status(tt.status, tt.reason)
			if got := h.deliver(alertPush()); got != tt.want {
				t.Errorf("%d %q: got %+v, want %+v", tt.status, tt.reason, got, tt.want)
			}
		})
	}
}

func TestTheRateLimitRetryTimeComesFromTheConfiguration(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.RateLimitRetryAfter = 5 * time.Minute })
	h.prod.script = status(429, "TooManyRequests")
	if got := h.deliver(alertPush()); got != core.RateLimited(5*time.Minute) {
		t.Errorf("got %+v", got)
	}
}

func TestTheProvidersWordsNeverReachTheResult(t *testing.T) {
	h := newHarness(t)
	h.prod.script = func(int, seen) answer { return answer{status: 400, reason: "BadDeviceToken"} }
	res := h.deliver(alertPush())
	if res.Reason != "" {
		t.Errorf("reason %q", res.Reason)
	}
}

// Transport failures ---------------------------------------------------------------

func TestHandedOffForEachFailureOfTheTransport(t *testing.T) {
	t.Run("connection refused: not handed off", func(t *testing.T) {
		h := newHarness(t)
		h.prod.srv.Close()
		if got := h.deliver(alertPush()); got != core.Unavailable(false) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("tls failure, the certificate is not trusted: not handed off", func(t *testing.T) {
		prov := newProvider(t, nil)
		keys := &fakeKeys{}
		keys.set(KeyTypeProduction, testKID, newTestKey(t).pem)
		gw, err := New(baseConfig(), keys, &fakeClock{t: testNow}, Options{Endpoints: map[core.Environment]string{core.EnvProduction: prov.addr()}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := gw.Deliver(t.Context(), alertPush())
		if err != nil || got != core.Unavailable(false) {
			t.Errorf("got %+v, %v", got, err)
		}
		if len(prov.requests()) != 0 {
			t.Error("the provider saw a request over an unverified connection")
		}
	})
	t.Run("connection closed during the handshake: not handed off", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		h := newHarness(t)
		gw := rebuild(t, h, map[core.Environment]string{core.EnvProduction: ln.Addr().String()}, nil)
		got, _ := gw.Deliver(t.Context(), alertPush())
		if got != core.Unavailable(false) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("caller context already cancelled: not handed off", func(t *testing.T) {
		h := newHarness(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got, _ := h.gw.Deliver(ctx, alertPush())
		if got != core.Unavailable(false) {
			t.Errorf("got %+v", got)
		}
		if len(h.prod.requests()) != 0 {
			t.Error("a request was sent")
		}
	})
	t.Run("no response before the header timeout: handed off", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.Timeouts.ResponseHeader = 150 * time.Millisecond })
		h.prod.script = func(int, seen) answer { return answer{status: 200, timeout: 3 * time.Second} }
		if got := h.deliver(alertPush()); got != core.Unavailable(true) {
			t.Errorf("got %+v", got)
		}
		if len(h.prod.requests()) != 1 {
			t.Error("the provider did not see the request")
		}
	})
	t.Run("overall timeout while waiting for the answer: handed off", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.Timeouts.Overall = 150 * time.Millisecond })
		h.prod.script = func(int, seen) answer { return answer{status: 200, timeout: 3 * time.Second} }
		if got := h.deliver(alertPush()); got != core.Unavailable(true) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("connection dropped after the request was read: handed off", func(t *testing.T) {
		h := newHarness(t)
		h.prod.script = func(int, seen) answer { return answer{drop: true} }
		if got := h.deliver(alertPush()); got != core.Unavailable(true) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("connection reset before the answer, while the stream is open: handed off", func(t *testing.T) {
		h := newHarness(t)
		h.prod.script = func(i int, _ seen) answer {
			if i == 0 {
				return answer{drop: true}
			}
			return answer{status: 200}
		}
		first := h.deliver(alertPush())
		if first != core.Unavailable(true) {
			t.Errorf("first: %+v", first)
		}
		// The next push dials a new connection and works.
		if got := h.deliver(alertPush()); got.Code != core.ResultAccepted {
			t.Errorf("after the drop: %+v", got)
		}
	})
}

// roundTripFunc injects a transport that fails in a chosen way.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHandedOffFollowsWhatTheTransportReportedAsWritten(t *testing.T) {
	tests := []struct {
		name string
		rt   roundTripFunc
		want core.Result
	}{
		{"failed before any write", func(*http.Request) (*http.Response, error) { return nil, errors.New("no route") }, core.Unavailable(false)},
		{"headers written, then failure", func(r *http.Request) (*http.Response, error) {
			httptrace.ContextClientTrace(r.Context()).WroteHeaders()
			return nil, errors.New("reset")
		}, core.Unavailable(true)},
		{"request written, then failure", func(r *http.Request) (*http.Response, error) {
			httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
			return nil, errors.New("eof")
		}, core.Unavailable(true)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := &fakeKeys{}
			keys.set(KeyTypeProduction, testKID, newTestKey(t).pem)
			gw, err := New(baseConfig(), keys, &fakeClock{t: testNow}, Options{Transport: tt.rt})
			if err != nil {
				t.Fatal(err)
			}
			got, err := gw.Deliver(t.Context(), alertPush())
			if err != nil || got != tt.want {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	}
}

func TestARedirectIsNeverFollowed(t *testing.T) {
	target := newProvider(t, nil)
	h := newHarness(t)
	h.prod.script = func(int, seen) answer {
		return answer{status: 307, location: "https://" + target.addr() + "/3/device/" + testToken}
	}
	got := h.deliver(alertPush())
	if got != core.Unavailable(true) {
		t.Errorf("got %+v", got)
	}
	if len(target.requests()) != 0 {
		t.Error("the redirect was followed")
	}
	if n := len(h.prod.requests()); n != 1 {
		t.Errorf("%d requests", n)
	}
}

// rebuild returns a gateway like the harness's with other endpoints or transport.
func rebuild(t *testing.T, h *harness, eps map[core.Environment]string, tr http.RoundTripper) *Gateway {
	t.Helper()
	pool := h.prod.pool
	gw, err := New(baseConfig(), h.keys, h.clock, Options{RootCAs: pool, Endpoints: eps, Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	return gw
}

// Connection health ------------------------------------------------------------------

func connCount(p *provider) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

func TestConnectionsAreReusedAndSpeakHTTP2OverTLS12OrLater(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 6; i++ {
		h.deliver(alertPush())
	}
	if n := connCount(h.prod); n != 1 {
		t.Errorf("%d connections for six pushes, want 1", n)
	}
	for _, r := range h.prod.requests() {
		if r.ALPN != "h2" || r.TLSVersion < tls.VersionTLS12 {
			t.Errorf("alpn %q tls %x", r.ALPN, r.TLSVersion)
		}
	}
}

func TestAnIdleGapBeyondTheLimitMeasuredByTheClockOpensAFreshConnection(t *testing.T) {
	h := newHarness(t)
	h.deliver(alertPush())
	h.clock.Advance(10 * time.Second)
	h.deliver(alertPush())
	if n := connCount(h.prod); n != 1 {
		t.Fatalf("%d connections after a short gap, want 1", n)
	}
	h.clock.Advance(DefaultFreshConnectionAfter + time.Second) // the process was frozen
	h.deliver(alertPush())
	if n := connCount(h.prod); n != 2 {
		t.Errorf("%d connections after a long gap, want 2", n)
	}
}

func TestTheTransportIsConfiguredForConnectionHealthAndStrictTLS(t *testing.T) {
	h := newHarness(t)
	tr, ok := h.gw.envs[core.EnvProduction].client.Load().Transport.(*http.Transport)
	if !ok {
		t.Fatal("not an *http.Transport")
	}
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Error("tls configuration is not strict")
	}
	if len(tr.TLSClientConfig.NextProtos) != 1 || tr.TLSClientConfig.NextProtos[0] != "h2" {
		t.Errorf("ALPN = %v", tr.TLSClientConfig.NextProtos)
	}
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout != DefaultSendPingTimeout || tr.HTTP2.PingTimeout != DefaultPingTimeout {
		t.Error("HTTP/2 health check is not configured")
	}
	if tr.IdleConnTimeout != DefaultIdleConnTimeout || tr.TLSHandshakeTimeout != DefaultTLSHandshakeTimeout ||
		tr.ResponseHeaderTimeout != DefaultResponseHeaderTimeout || !tr.ForceAttemptHTTP2 || tr.Proxy != nil {
		t.Error("transport timeouts or flags differ from the documented defaults")
	}
	if h.gw.envs[core.EnvProduction].client.Load() == h.gw.envs[core.EnvDevelopment].client.Load() {
		t.Error("the environments share one client")
	}
}

// blackhole is a TCP proxy that can be frozen: when frozen it keeps every connection open
// and swallows what passes, the way a connection behaves after the machine behind a NAT
// stopped answering.
type blackhole struct {
	ln     net.Listener
	frozen atomic.Bool
	mu     sync.Mutex
	conns  []net.Conn
}

func newBlackhole(t *testing.T, upstream string) *blackhole {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &blackhole{ln: ln}
	t.Cleanup(func() {
		_ = ln.Close()
		b.mu.Lock()
		for _, c := range b.conns {
			_ = c.Close()
		}
		b.mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = c.Close()
				continue
			}
			b.mu.Lock()
			b.conns = append(b.conns, c, u)
			b.mu.Unlock()
			go b.pipe(c, u)
			go b.pipe(u, c)
		}
	}()
	return b
}

func (b *blackhole) pipe(dst, src net.Conn) {
	buf := make([]byte, 4096)
	for {
		n, err := src.Read(buf)
		if n > 0 && !b.frozen.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func TestADeadConnectionIsDetectedByTheHTTP2HealthCheckBeforeTheNextPush(t *testing.T) {
	h := newHarness(t)
	bh := newBlackhole(t, h.prod.addr())
	cfg := baseConfig()
	// FreshConnectionAfter is set far out so only the transport's own health check is under test.
	cfg.Timeouts = Timeouts{SendPing: 100 * time.Millisecond, Ping: 100 * time.Millisecond, ResponseHeader: 400 * time.Millisecond, FreshConnectionAfter: 48 * time.Hour}
	gw, err := New(cfg, h.keys, h.clock, Options{RootCAs: h.prod.pool, Endpoints: map[core.Environment]string{core.EnvProduction: bh.ln.Addr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := gw.Deliver(t.Context(), alertPush()); res.Code != core.ResultAccepted {
		t.Fatalf("first push: %+v", res)
	}
	bh.frozen.Store(true)
	time.Sleep(700 * time.Millisecond) // ping at 100 ms, no answer within 100 ms: the transport closes the connection
	bh.frozen.Store(false)
	res, _ := gw.Deliver(t.Context(), alertPush())
	if res.Code != core.ResultAccepted {
		t.Errorf("the push after the freeze: %+v (it was written on a dead connection)", res)
	}
}
