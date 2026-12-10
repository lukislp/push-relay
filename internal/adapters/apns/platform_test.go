package apns

import (
	"errors"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

func onMacOS(p core.Push) core.Push {
	p.Platform = core.PlatformMacOS
	return p
}

// TestAMacOSGatewaySendsTheExactRequestOfTheIOSGateway: Catalyst uses the app's own App ID
// and the production provider environment, so the macOS request has the topic of the iOS
// request and the same bytes. Only the platform the gateway accepts differs.
func TestAMacOSGatewaySendsTheExactRequestOfTheIOSGateway(t *testing.T) {
	const alertDefault = `{"aps":{"alert":{"title-loc-key":"push.fallback.title","loc-key":"push.fallback.body"},"sound":"default","thread-id":"R1JPVVA","interruption-level":"active","mutable-content":1},"e":"QUJDREVGRw","kid":"k1"}`
	for name, push := range map[string]core.Push{"alert": alertPush(), "background": backgroundPush()} {
		t.Run(name, func(t *testing.T) {
			ios := newHarness(t)
			if res := ios.deliver(push); res.Code != core.ResultAccepted {
				t.Fatalf("ios: %v", res)
			}
			mac := newHarness(t, func(c *Config) { c.Platform = core.PlatformMacOS })
			if res := mac.deliver(onMacOS(push)); res.Code != core.ResultAccepted {
				t.Fatalf("macos: %v", res)
			}
			want, got := ios.prod.requests(), mac.prod.requests()
			if len(want) != 1 || len(got) != 1 || len(mac.dev.requests()) != 0 {
				t.Fatalf("requests: ios %d, macos %d (development %d)", len(want), len(got), len(mac.dev.requests()))
			}
			for _, k := range []string{"Apns-Topic", "Apns-Push-Type", "Apns-Priority", "Apns-Expiration", "Apns-Id", "Apns-Collapse-Id"} {
				if got[0].Header.Get(k) != want[0].Header.Get(k) {
					t.Errorf("%s: macos %q, ios %q", k, got[0].Header.Get(k), want[0].Header.Get(k))
				}
			}
			if got[0].Header.Get("Apns-Topic") != testBundle {
				t.Errorf("topic = %q, want the bundle id %q", got[0].Header.Get("Apns-Topic"), testBundle)
			}
			if got[0].Path != want[0].Path || string(got[0].Body) != string(want[0].Body) {
				t.Errorf("path or payload differ:\n macos %s %s\n ios   %s %s", got[0].Path, got[0].Body, want[0].Path, want[0].Body)
			}
			if name == "alert" && string(got[0].Body) != alertDefault {
				t.Errorf("payload = %s", got[0].Body)
			}
		})
	}
}

func TestAGatewayRefusesAPushForAnotherPlatformBeforeSendingAnything(t *testing.T) {
	for name, tc := range map[string]struct {
		gateway core.Platform
		push    core.Push
	}{
		"ios gateway, macos push": {core.PlatformIOS, onMacOS(alertPush())},
		"macos gateway, ios push": {core.PlatformMacOS, alertPush()},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(c *Config) { c.Platform = tc.gateway })
			res := h.deliver(tc.push)
			if res.Code != core.ResultRejected || res.Reason != core.ReasonBadPlatform {
				t.Errorf("result = %v", res)
			}
			if len(h.prod.requests())+len(h.dev.requests()) != 0 {
				t.Error("a request was sent")
			}
		})
	}
}

func TestAConfigurationNeedsAKnownPlatform(t *testing.T) {
	for _, platform := range []core.Platform{"", "android"} {
		c := baseConfig()
		c.Platform = platform
		if _, err := New(c, &fakeKeys{}, &fakeClock{t: testNow}, Options{}); !errors.Is(err, ErrConfig) {
			t.Errorf("platform %q: err = %v", platform, err)
		}
	}
}

func TestConfigFromProfileDerivesTheConfigOfTheNamedPlatform(t *testing.T) {
	p, err := profileWith(t, func(m map[string]any) {
		mac := map[string]any{}
		for k, v := range iosOf(m) {
			mac[k] = v
		}
		mac["team_id"] = "ZYXWV98765"
		mac["environments"] = []any{"production"}
		m["platforms"].(map[string]any)["macos"] = mac
	})
	if err != nil {
		t.Fatal(err)
	}
	ios, err := ConfigFromProfile(p, core.PlatformIOS)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := ConfigFromProfile(p, core.PlatformMacOS)
	if err != nil {
		t.Fatal(err)
	}
	if ios.Platform != core.PlatformIOS || mac.Platform != core.PlatformMacOS {
		t.Errorf("platforms: %q, %q", ios.Platform, mac.Platform)
	}
	if mac.TeamID != "ZYXWV98765" || len(mac.Environments) != 1 || mac.Environments[0] != core.EnvProduction {
		t.Errorf("the macos entry was not used: %+v", mac)
	}
	if ios.TeamID != "ABCDE12345" || len(ios.Environments) != 2 {
		t.Errorf("the ios entry changed: %+v", ios)
	}
	if mac.Fallback != ios.Fallback || mac.LiveActivity != ios.LiveActivity {
		t.Errorf("delivery settings differ although the entries have the same: %+v / %+v", mac, ios)
	}
}

func TestConfigFromProfileRefusesAPlatformTheProfileDoesNotName(t *testing.T) {
	p, err := profileWith(t, func(map[string]any) {})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ConfigFromProfile(p, core.PlatformMacOS)
	if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "macos") {
		t.Errorf("err = %v", err)
	}
}
