package apns

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

const exampleProfileFile = "../../../contract/relay.v1/example-profile.json"

// profileWith parses the example profile after mod changed its decoded form.
func profileWith(t *testing.T, mod func(m map[string]any)) (*core.Profile, error) {
	t.Helper()
	raw, err := os.ReadFile(exampleProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	mod(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return core.ParseProfile(out)
}

func iosOf(m map[string]any) map[string]any {
	return m["platforms"].(map[string]any)["ios"].(map[string]any)
}

func settingsOf(m map[string]any) map[string]any {
	return iosOf(m)["delivery_settings"].(map[string]any)
}

func TestConfigFromProfileReadsIdentityAndDeliverySettings(t *testing.T) {
	p, err := profileWith(t, func(map[string]any) {})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ConfigFromProfile(p, core.PlatformIOS)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TeamID != "ABCDE12345" || cfg.BundleID != "org.example.app" ||
		!slices.Equal(cfg.Environments, []core.Environment{core.EnvProduction, core.EnvDevelopment}) {
		t.Errorf("identity: %+v", cfg)
	}
	if cfg.Fallback != (Fallback{TitleKey: "push.fallback.title", BodyKey: "push.fallback.body"}) {
		t.Errorf("fallback: %+v", cfg.Fallback)
	}
	want := LiveActivityConfig{
		AttributesType: "ExampleActivityAttributes",
		TitleKeyPrefix: "activity.", TitleKeySuffix: ".title", BodyKeyPrefix: "activity.", BodyKeySuffix: ".body",
		AlertSound: "alert.caf",
	}
	if cfg.LiveActivity != want {
		t.Errorf("live activity: %+v", cfg.LiveActivity)
	}
	if _, err := New(cfg, &fakeKeys{}, &fakeClock{t: testNow}, Options{}); err != nil {
		t.Errorf("the gateway cannot be built from the derived configuration: %v", err)
	}
}

func TestConfigFromProfileRefusesWhatTheGatewayCannotWorkWith(t *testing.T) {
	tests := map[string]struct {
		mod  func(m map[string]any)
		want string // a fragment of the error
	}{
		"unknown setting": {func(m map[string]any) { settingsOf(m)["fallback_colour"] = "red" }, `"fallback_colour" is not known`},
		"no settings at all": {func(m map[string]any) {
			delete(iosOf(m), "delivery_settings")
		}, `"fallback_body_key" is required`},
		"no fallback body": {func(m map[string]any) { delete(settingsOf(m), "fallback_body_key") }, `"fallback_body_key" is required`},
		"push to start without a type": {func(m map[string]any) {
			delete(settingsOf(m), "activity_attributes_type")
		}, `"activity_attributes_type" is required`},
		"alert keys without a naming rule": {func(m map[string]any) {
			s := settingsOf(m)
			for _, k := range []string{"activity_title_key_prefix", "activity_title_key_suffix", "activity_body_key_prefix", "activity_body_key_suffix"} {
				delete(s, k)
			}
		}, "naming rule"},
		"title and body keys equal": {func(m map[string]any) {
			settingsOf(m)["activity_title_key_suffix"] = ".body"
		}, "naming rule"},
		"bad fallback key": {func(m map[string]any) { settingsOf(m)["fallback_body_key"] = "bad/key!" }, "Fallback keys"},
		"bad sound":        {func(m map[string]any) { settingsOf(m)["activity_alert_sound"] = "a/b.caf" }, "sound"},
		"attributes type without push to start": {func(m map[string]any) {
			la := m["liveactivity"].(map[string]any)
			la["push_to_start"] = false
			delete(la, "attributes")
			la["free_text_fields"] = []string{"label"}
		}, "does not let a server start"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			p, err := profileWith(t, tt.mod)
			if err != nil {
				t.Fatalf("the test profile is invalid for the core: %v", err)
			}
			_, err = ConfigFromProfile(p, core.PlatformIOS)
			if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want ErrConfig mentioning %q", err, tt.want)
			}
		})
	}
}

func TestConfigFromProfileListsEveryProblemAndQuotesNoValue(t *testing.T) {
	p, err := profileWith(t, func(m map[string]any) {
		s := settingsOf(m)
		s["unknown_one"] = "SECRETVALUE1"
		s["unknown_two"] = "SECRETVALUE2"
		delete(s, "fallback_body_key")
		delete(s, "activity_attributes_type")
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ConfigFromProfile(p, core.PlatformIOS)
	if err == nil {
		t.Fatal("an invalid configuration was accepted")
	}
	for _, want := range []string{"unknown_one", "unknown_two", "fallback_body_key", "activity_attributes_type"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not mention %s:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "SECRETVALUE") {
		t.Errorf("the error quotes a setting value:\n%v", err)
	}
}

func TestAProfileWithoutLiveActivitiesNeedsNoActivitySettings(t *testing.T) {
	p, err := profileWith(t, func(m map[string]any) {
		m["types"] = []string{"alert", "background"}
		delete(m, "liveactivity")
		s := settingsOf(m)
		for _, k := range []string{"activity_attributes_type", "activity_title_key_prefix", "activity_title_key_suffix", "activity_body_key_prefix", "activity_body_key_suffix", "activity_alert_sound"} {
			delete(s, k)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigFromProfile(p, core.PlatformIOS); err != nil {
		t.Fatalf("an alert-only profile with a fallback is complete: %v", err)
	}
	// An activity setting in such a profile is a mistake worth refusing.
	p, err = profileWith(t, func(m map[string]any) {
		m["types"] = []string{"alert", "background"}
		delete(m, "liveactivity")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigFromProfile(p, core.PlatformIOS); err == nil || !strings.Contains(err.Error(), "does not allow live activities") {
		t.Errorf("activity settings without live activities: %v", err)
	}
}

func TestTheGatewayNamesItsKeyTypesAndIsReadyOnlyWithItsKeys(t *testing.T) {
	h := newHarness(t)
	if got := h.gw.KeyTypes(); !slices.Equal(got, []string{KeyTypeDevelopment, KeyTypeProduction}) {
		t.Errorf("key types = %v", got)
	}
	if err := h.gw.Ready(context.Background()); err != nil {
		t.Errorf("a gateway with both keys is not ready: %v", err)
	}
	if n := len(h.prod.requests()) + len(h.dev.requests()); n != 0 {
		t.Errorf("readiness called the provider %d times", n)
	}

	h = newHarness(t)
	h.keys.mu.Lock()
	delete(h.keys.keys, KeyTypeDevelopment)
	h.keys.mu.Unlock()
	if err := h.gw.Ready(context.Background()); !errors.Is(err, ErrKeysUnavailable) && !errors.Is(err, ErrNoKey) {
		t.Errorf("a gateway without the development key is ready or fails oddly: %v", err)
	}
}
