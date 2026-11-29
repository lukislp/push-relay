package apns

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

func laAlertPush(event core.LiveActivityEvent) core.Push {
	p := liveActivityPush(event)
	p.LiveActivity.Alert = &core.LiveActivityAlert{Key: "done", Args: []json.Number{"25", "3.5"}}
	return p
}

func TestRequestBytesAndHeadersPerPushType(t *testing.T) {
	const alertDefault = `{"aps":{"alert":{"title-loc-key":"push.fallback.title","loc-key":"push.fallback.body"},"sound":"default","thread-id":"R1JPVVA","interruption-level":"active","mutable-content":1},"e":"QUJDREVGRw","kid":"k1"}`
	const alertTS = `{"aps":{"alert":{"title-loc-key":"push.fallback.title","loc-key":"push.fallback.body"},"sound":"default","thread-id":"R1JPVVA","interruption-level":"time-sensitive","mutable-content":1},"e":"QUJDREVGRw","kid":"k1"}`
	const alertCritical = `{"aps":{"alert":{"title-loc-key":"push.fallback.title","loc-key":"push.fallback.body"},"sound":{"critical":1,"name":"default","volume":1},"thread-id":"R1JPVVA","interruption-level":"critical","mutable-content":1},"e":"QUJDREVGRw","kid":"k1"}`
	const state = `{"phase":"work","left":1500}`
	const laAlert = `"alert":{"title":{"loc-key":"done.title","loc-args":["25","3.5"]},"body":{"loc-key":"done.body","loc-args":["25","3.5"]},"sound":"chime.aiff"}`

	withUrgency := func(p core.Push, u core.Urgency) core.Push { p.Urgency = u; return p }
	endPush := laAlertPush(core.EventEnd)
	endPush.LiveActivity.StaleAt = time.Unix(1795470000, 0)
	endPush.LiveActivity.DismissAt = time.Unix(1795480000, 0)
	startPush := laAlertPush(core.EventStart)
	startPush.LiveActivity.Attributes = []byte(`{"title":"Focus"}`)
	noTTL := backgroundPush()
	noTTL.TTL = 0

	tests := []struct {
		name         string
		push         core.Push
		pushType     string
		topic        string
		priority     string
		expiration   string
		wantBody     string
		wantPathTail string
	}{
		{"alert normal", alertPush(), "alert", testBundle, "10", "1795470600", alertDefault, testToken},
		{"alert time sensitive", withUrgency(alertPush(), core.UrgencyTimeSensitive), "alert", testBundle, "10", "1795470600", alertTS, testToken},
		{"alert critical", withUrgency(alertPush(), core.UrgencyCritical), "alert", testBundle, "10", "1795470600", alertCritical, testToken},
		{"background", backgroundPush(), "background", testBundle, "5", "1795470600", `{"aps":{"content-available":1}}`, testToken},
		{"background with ttl zero", noTTL, "background", testBundle, "5", "0", `{"aps":{"content-available":1}}`, testToken},
		{"background never uses 10", withUrgency(backgroundPush(), core.UrgencyCritical), "background", testBundle, "5", "1795470600", `{"aps":{"content-available":1}}`, testToken},
		{"live activity update", liveActivityPush(core.EventUpdate), "liveactivity", testBundle + ".push-type.liveactivity", "5", "1795470600",
			`{"aps":{"timestamp":1795467000,"event":"update","content-state":` + state + `}}`, strings.Repeat("ab", 32)},
		{"live activity update urgent", withUrgency(liveActivityPush(core.EventUpdate), core.UrgencyTimeSensitive), "liveactivity", testBundle + ".push-type.liveactivity", "10", "1795470600",
			`{"aps":{"timestamp":1795467000,"event":"update","content-state":` + state + `}}`, strings.Repeat("ab", 32)},
		{"live activity end with dates and alert", endPush, "liveactivity", testBundle + ".push-type.liveactivity", "5", "1795470600",
			`{"aps":{"timestamp":1795467000,"event":"end","content-state":` + state + `,"stale-date":1795470000,"dismissal-date":1795480000,` + laAlert + `}}`, strings.Repeat("ab", 32)},
		{"live activity start", startPush, "liveactivity", testBundle + ".push-type.liveactivity", "5", "1795470600",
			`{"aps":{"timestamp":1795467000,"event":"start","content-state":` + state + `,"attributes-type":"SessionAttributes","attributes":{"title":"Focus"},` + laAlert + `}}`, strings.Repeat("ab", 32)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			if res := h.deliver(tt.push); res.Code != core.ResultAccepted {
				t.Fatalf("result = %v", res)
			}
			reqs := h.prod.requests()
			if len(reqs) != 1 {
				t.Fatalf("provider saw %d requests", len(reqs))
			}
			r := reqs[0]
			if r.Method != "POST" || r.Proto != "HTTP/2.0" || r.Path != "/3/device/"+tt.wantPathTail {
				t.Errorf("method/proto/path = %s %s %s", r.Method, r.Proto, r.Path)
			}
			want := map[string]string{
				"Apns-Push-Type":   tt.pushType,
				"Apns-Topic":       tt.topic,
				"Apns-Priority":    tt.priority,
				"Apns-Expiration":  tt.expiration,
				"Apns-Id":          testUUID,
				"Apns-Collapse-Id": testID,
			}
			for k, v := range want {
				if got := r.Header.Get(k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
			if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "bearer ") || strings.Count(got, ".") != 2 {
				t.Errorf("authorization header is not a bearer JWT")
			}
			if r.Header.Get("User-Agent") != "" {
				t.Errorf("a User-Agent was sent: %q", r.Header.Get("User-Agent"))
			}
			if string(r.Body) != tt.wantBody {
				t.Errorf("payload bytes differ\n got: %s\nwant: %s", r.Body, tt.wantBody)
			}
			// The header set is exactly this one: nothing else reaches the provider.
			allowed := map[string]bool{"Authorization": true, "Apns-Push-Type": true, "Apns-Topic": true, "Apns-Priority": true,
				"Apns-Expiration": true, "Apns-Id": true, "Apns-Collapse-Id": true, "Content-Length": true, "Accept-Encoding": true}
			for k := range r.Header {
				if !allowed[k] {
					t.Errorf("unexpected header %q", k)
				}
			}
		})
	}
}

func TestAnAlertIsNeverDeliveredWithThePowerSavingPriority(t *testing.T) {
	for _, u := range []core.Urgency{core.UrgencyNormal, core.UrgencyTimeSensitive, core.UrgencyCritical} {
		h := newHarness(t)
		p := alertPush()
		p.Urgency = u
		if res := h.deliver(p); res.Code != core.ResultAccepted {
			t.Fatalf("%s: %v", u, res)
		}
		if got := h.prod.requests()[0].Header.Get("Apns-Priority"); got != "10" {
			t.Errorf("alert with urgency %s: apns-priority %q, want 10", u, got)
		}
	}
	// A background push is the opposite: never 10.
	h := newHarness(t)
	p := backgroundPush()
	p.Urgency = core.UrgencyCritical
	h.deliver(p)
	if got := h.prod.requests()[0].Header.Get("Apns-Priority"); got != "5" {
		t.Errorf("background: apns-priority %q, want 5", got)
	}
}

func TestPayloadsAreDeterministic(t *testing.T) {
	cfg, err := baseConfig().normalized()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []core.Push{alertPush(), backgroundPush(), laAlertPush(core.EventUpdate)} {
		first, bad := cfg.buildPayload(p, testNow)
		if bad != nil {
			t.Fatal(bad)
		}
		for i := 0; i < 50; i++ {
			again, _ := cfg.buildPayload(p, testNow)
			if string(again) != string(first) {
				t.Fatalf("payload differs between builds of one push")
			}
		}
	}
}

func TestLiveActivityStateIsEmbeddedAsGivenNotReEncoded(t *testing.T) {
	cfg, _ := baseConfig().normalized()
	p := liveActivityPush(core.EventUpdate)
	// HTML-significant characters, a number's spelling and the key order must survive byte
	// for byte. (The standard encoder writes U+2028 and U+2029 inside a string in their
	// escaped form, which is the same JSON value; the state below leaves them out.)
	p.LiveActivity.State = []byte(`{"z":"a<b>&c","n":1.50,"a":[1e2,true]}`)
	out, bad := cfg.buildPayload(p, testNow)
	if bad != nil {
		t.Fatal(bad)
	}
	if !strings.Contains(string(out), string(p.LiveActivity.State)) {
		t.Errorf("state was re-encoded: %s", out)
	}
}

func TestEndpointIsChosenByEnvironment(t *testing.T) {
	h := newHarness(t)
	dev := alertPush()
	dev.Environment = core.EnvDevelopment
	h.deliver(alertPush())
	h.deliver(dev)
	h.deliver(dev)
	if n := len(h.prod.requests()); n != 1 {
		t.Errorf("production provider saw %d requests, want 1", n)
	}
	if n := len(h.dev.requests()); n != 2 {
		t.Errorf("development provider saw %d requests, want 2", n)
	}
}

func TestAnEnvironmentTheGatewayDoesNotServeIsRejectedBeforeAnythingIsSent(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Environments = []core.Environment{core.EnvProduction} })
	p := alertPush()
	p.Environment = core.EnvDevelopment
	res := h.deliver(p)
	if res.Code != core.ResultRejected || res.Reason != core.ReasonBadEnvironment {
		t.Errorf("result = %v", res)
	}
	if len(h.dev.requests())+len(h.prod.requests()) != 0 {
		t.Error("a request was sent")
	}
}

func TestExpirationFollowsTTLAndTheInjectedClock(t *testing.T) {
	h := newHarness(t)
	p := alertPush()
	for _, ttl := range []time.Duration{time.Second, 90 * time.Second, core.MaxTTL} {
		p.TTL = ttl
		h.clock.Advance(7 * time.Second)
		h.deliver(p)
		reqs := h.prod.requests()
		got := reqs[len(reqs)-1].Header.Get("Apns-Expiration")
		if want := strconv.FormatInt(h.clock.Now().Add(ttl).Unix(), 10); got != want {
			t.Errorf("ttl %v: expiration %s, want %s", ttl, got, want)
		}
	}
}

func TestApnsIDIsTheEnvelopeIDAndStableAcrossARetry(t *testing.T) {
	h := newHarness(t)
	h.prod.script = func(i int, _ seen) answer {
		if i == 0 {
			return answer{status: 403, reason: "ExpiredProviderToken"}
		}
		return answer{status: 200}
	}
	if res := h.deliver(alertPush()); res.Code != core.ResultAccepted {
		t.Fatalf("result = %v", res)
	}
	reqs := h.prod.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests, want 2", len(reqs))
	}
	for i, r := range reqs {
		if r.Header.Get("Apns-Id") != testUUID {
			t.Errorf("request %d: apns-id %q", i, r.Header.Get("Apns-Id"))
		}
	}
	if reqs[0].Header.Get("Apns-Expiration") != reqs[1].Header.Get("Apns-Expiration") || string(reqs[0].Body) != string(reqs[1].Body) {
		t.Error("the retry differs from the first request in expiration or payload")
	}
}

func TestCollapseBoundsOfTheCoreAlwaysFitTheProviderLimit(t *testing.T) {
	// The core allows 1..32 bytes, written in base64url without padding: at most 43 characters.
	const coreMaxChars = (32*4 + 2) / 3
	if coreMaxChars != 43 || coreMaxChars > maxCollapseIDBytes {
		t.Fatalf("core maximum %d does not fit the provider limit %d", coreMaxChars, maxCollapseIDBytes)
	}
	cfg, _ := baseConfig().normalized()
	p := alertPush()
	p.Collapse = strings.Repeat("A", coreMaxChars)
	r, bad := cfg.prepare(p, testNow)
	if bad != nil || r.collapseID != p.Collapse {
		t.Fatalf("the largest core collapse value was not passed through whole: %v", bad)
	}
}

func TestACollapseValueBeyondTheProviderLimitIsRefusedNotTruncated(t *testing.T) {
	cfg, _ := baseConfig().normalized()
	p := alertPush()
	p.Collapse = strings.Repeat("A", maxCollapseIDBytes+1)
	_, bad := cfg.prepare(p, testNow)
	if bad == nil || bad.Result.Code != core.ResultRejected || bad.Result.Reason != core.ReasonBadDelivery {
		t.Errorf("result = %v", bad)
	}
	p.Collapse = strings.Repeat("A", maxCollapseIDBytes)
	if _, bad = cfg.prepare(p, testNow); bad != nil {
		t.Errorf("a value of exactly the limit was refused: %v", bad)
	}
}

func TestLiveActivityStartNeedsAnAlertAndTheConfiguredAttributesType(t *testing.T) {
	cfg, _ := baseConfig().normalized()
	noAlert := liveActivityPush(core.EventStart)
	noAlert.LiveActivity.Attributes = []byte(`{"a":1}`)
	if _, bad := cfg.buildPayload(noAlert, testNow); bad == nil || bad.Result.Reason != core.ReasonBadBody {
		t.Errorf("start without alert: %v", bad)
	}
	cfg.LiveActivity.AttributesType = ""
	p := laAlertPush(core.EventStart)
	p.LiveActivity.Attributes = []byte(`{"a":1}`)
	if _, bad := cfg.buildPayload(p, testNow); bad == nil || bad.Result.Reason != core.ReasonEventNotAllowed {
		t.Errorf("start without configured attributes type: %v", bad)
	}
}

func TestAnAlertWithoutBodyAndATypeThatIsNotKnownAreRejected(t *testing.T) {
	cfg, _ := baseConfig().normalized()
	p := alertPush()
	p.Alert = nil
	if _, bad := cfg.prepare(p, testNow); bad == nil || bad.Result.Reason != core.ReasonBadBody {
		t.Errorf("alert without body: %v", bad)
	}
	p = alertPush()
	p.Type = "voip"
	if _, bad := cfg.prepare(p, testNow); bad == nil || bad.Result.Reason != core.ReasonTypeNotAllowed {
		t.Errorf("unknown type: %v", bad)
	}
	p = alertPush()
	p.Platform = "android"
	if _, bad := cfg.prepare(p, testNow); bad == nil || bad.Result.Reason != core.ReasonBadPlatform {
		t.Errorf("unknown platform: %v", bad)
	}
}

func TestConfigurationIsValidated(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.TeamID = "short" },
		func(c *Config) { c.BundleID = "bad bundle" },
		func(c *Config) { c.Environments = nil },
		func(c *Config) { c.Environments = []core.Environment{"staging"} },
		func(c *Config) { c.Fallback.BodyKey = "" },
		func(c *Config) { c.Fallback.BodyKey = strings.Repeat("a", 65) },
		func(c *Config) { c.LiveActivity.BodyKeySuffix = c.LiveActivity.TitleKeySuffix },
		func(c *Config) { c.LiveActivity.AttributesType = "1Bad" },
		func(c *Config) { c.TokenRenewAfter = 10 * time.Minute },
		func(c *Config) { c.TokenRenewAfter = 59 * time.Minute },
		func(c *Config) { c.Timeouts.Dial = -time.Second },
	}
	for i, mod := range bad {
		c := baseConfig()
		mod(&c)
		if _, err := New(c, &fakeKeys{}, &fakeClock{t: testNow}, Options{}); err == nil {
			t.Errorf("case %d: configuration was accepted", i)
		}
	}
	if _, err := New(baseConfig(), nil, &fakeClock{t: testNow}, Options{}); err == nil {
		t.Error("nil key source accepted")
	}
}
