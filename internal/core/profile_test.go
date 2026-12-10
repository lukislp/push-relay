package core

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// mutateProfile parses the example profile, applies mod and returns the JSON.
func mutateProfile(t *testing.T, mod func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(readContract(t, "example-profile.json"), &m); err != nil {
		t.Fatal(err)
	}
	mod(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sub(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		m = m[k].(map[string]any)
	}
	return m
}

func TestParseProfileReadsTheExampleProfile(t *testing.T) {
	p := exampleProfile(t)
	if p.AppID() != "example-app" {
		t.Errorf("app id %q", p.AppID())
	}
	ios, ok := p.Platform(PlatformIOS)
	if !ok || ios.TeamID != "ABCDE12345" || ios.BundleID != "org.example.app" || ios.AttestEnvironment != EnvProduction ||
		!reflect.DeepEqual(ios.Environments, []Environment{EnvProduction, EnvDevelopment}) {
		t.Errorf("ios platform: %+v", ios)
	}
	if !p.AllowsEnvironment(PlatformIOS, EnvDevelopment) || p.AllowsEnvironment("android", EnvProduction) {
		t.Error("AllowsEnvironment is wrong")
	}
	if !p.AllowsType(TypeLiveActivity) || p.AllowsType("sms") || !p.AllowsUrgency(UrgencyCritical) || p.AllowsUrgency("high") {
		t.Error("type or urgency allowance is wrong")
	}
	if l, ok := p.Limit(UrgencyCritical); !ok || l != (Limit{Requests: 10, Window: time.Minute}) {
		t.Errorf("critical limit: %+v", l)
	}
	la := p.LiveActivity()
	if la == nil || !la.PushToStart() || la.State().Len() != 5 || la.Attributes().Len() != 2 {
		t.Fatalf("live activity: %+v", la)
	}
	if !reflect.DeepEqual(la.FreeTextFields(), []string{"label", "title"}) || !reflect.DeepEqual(la.AlertKeys(), []string{"progress.milestone", "task.done"}) {
		t.Error("free text fields or alert keys differ")
	}
	if n, ok := la.AlertArgCount("progress.milestone"); !ok || n != 1 {
		t.Error("alert arg count")
	}
	if _, ok := la.AlertArgCount("other"); ok {
		t.Error("an unlisted alert key must not be known")
	}
}

func TestParseProfileReadsTheRestrictedProfile(t *testing.T) {
	p := loadProfile(t, "vectors/profiles/restricted-profile.json")
	if p.AllowsUrgency(UrgencyCritical) || p.LiveActivity().PushToStart() || p.LiveActivity().Attributes().Len() != 0 {
		t.Error("the restricted profile must be restricted")
	}
}

func TestProfileAccessorsHandOutCopies(t *testing.T) {
	p := exampleProfile(t)
	p.Types()[0] = "sms"
	p.Urgencies()[0] = "high"
	ios, _ := p.Platform(PlatformIOS)
	ios.Environments[0] = "staging"
	la := p.LiveActivity()
	la.FreeTextFields()[0] = "x"
	la.AlertKeys()[0] = "x"
	la.State().Fields()[0].Name = "x"
	la.State().Fields()[1].Values[0] = "x"
	if !p.AllowsType(TypeAlert) || !p.AllowsUrgency(UrgencyNormal) || !p.AllowsEnvironment(PlatformIOS, EnvProduction) ||
		la.FreeTextFields()[0] != "label" || la.State().Fields()[0].Name != "progress" || la.State().Fields()[1].Values[0] != "idle" {
		t.Error("changing a returned value changed the profile")
	}
}

func TestParseProfileRejectsEveryInconsistency(t *testing.T) {
	la := func(m map[string]any) map[string]any { return sub(m, "liveactivity") }
	tests := map[string]func(m map[string]any){
		"unknown top-level member":   func(m map[string]any) { m["extra"] = 1 },
		"bad app id":                 func(m map[string]any) { m["app_id"] = "Example App" },
		"app id with a leading dash": func(m map[string]any) { m["app_id"] = "-x" },
		"missing platforms":          func(m map[string]any) { delete(m, "platforms") },
		"unknown platform":           func(m map[string]any) { sub(m, "platforms")["android"] = map[string]any{} },
		"empty platforms":            func(m map[string]any) { m["platforms"] = map[string]any{} },
		"bad team id":                func(m map[string]any) { sub(m, "platforms", "ios")["team_id"] = "abc" },
		"bad bundle id":              func(m map[string]any) { sub(m, "platforms", "ios")["bundle_id"] = "a b" },
		"no environments":            func(m map[string]any) { sub(m, "platforms", "ios")["environments"] = []string{} },
		"unknown environment":        func(m map[string]any) { sub(m, "platforms", "ios")["environments"] = []string{"staging"} },
		"duplicate environment": func(m map[string]any) {
			sub(m, "platforms", "ios")["environments"] = []string{"production", "production"}
		},
		"bad attest environment":             func(m map[string]any) { sub(m, "platforms", "ios")["attest_environment"] = "x" },
		"no types":                           func(m map[string]any) { m["types"] = []string{} },
		"unknown type":                       func(m map[string]any) { m["types"] = []string{"sms"} },
		"no urgency":                         func(m map[string]any) { m["urgency"] = []string{} },
		"unknown urgency":                    func(m map[string]any) { m["urgency"] = []string{"high"} },
		"missing limits":                     func(m map[string]any) { delete(m, "limits") },
		"limit for an allowed urgency lacks": func(m map[string]any) { delete(sub(m, "limits"), "critical") },
		"limit for a disallowed urgency": func(m map[string]any) {
			m["urgency"] = []string{"normal"}
		},
		"zero requests":              func(m map[string]any) { sub(m, "limits", "normal")["requests"] = 0 },
		"window over a day":          func(m map[string]any) { sub(m, "limits", "normal")["window_seconds"] = 86401 },
		"liveactivity without type":  func(m map[string]any) { m["types"] = []string{"alert"} },
		"liveactivity type unconfig": func(m map[string]any) { delete(m, "liveactivity") },
		"state missing":              func(m map[string]any) { delete(la(m), "state") },
		"push_to_start not boolean":  func(m map[string]any) { la(m)["push_to_start"] = "yes" },
		"push_to_start no attrs":     func(m map[string]any) { delete(la(m), "attributes") },
		"attributes without start": func(m map[string]any) {
			la(m)["push_to_start"] = false
		},
		"free text not named": func(m map[string]any) { la(m)["free_text_fields"] = []string{"label"} },
		"free text name is no free text field": func(m map[string]any) {
			la(m)["free_text_fields"] = []string{"label", "title", "progress"}
		},
		"free text names duplicates": func(m map[string]any) { la(m)["free_text_fields"] = []string{"label", "label", "title"} },
		"alert key with a space":     func(m map[string]any) { la(m)["alert_keys"] = map[string]any{"a b": 0} },
		"alert key with 9 args":      func(m map[string]any) { la(m)["alert_keys"] = map[string]any{"a": 9} },
		"alert key args as string":   func(m map[string]any) { la(m)["alert_keys"] = map[string]any{"a": "1"} },
		"unknown liveactivity member": func(m map[string]any) {
			la(m)["schema"] = map[string]any{}
		},
	}
	for name, mod := range tests {
		_, err := ParseProfile(mutateProfile(t, mod))
		if !errors.Is(err, ErrProfile) {
			t.Errorf("%s: got %v, want ErrProfile", name, err)
		}
	}
}

func TestParseProfileRejectsMalformedDocuments(t *testing.T) {
	good := string(readContract(t, "example-profile.json"))
	tests := map[string]string{
		"empty":                "",
		"array":                "[]",
		"duplicate key":        strings.Replace(good, `"app_id": "example-app",`, `"app_id": "example-app", "app_id": "x",`, 1),
		"duplicate nested key": strings.Replace(good, `"requests": 60,`, `"requests": 60, "requests": 1,`, 1),
		"member name case":     strings.Replace(good, `"app_id"`, `"App_Id"`, 1),
		"trailing data":        good + "{}",
		"too large":            good + strings.Repeat(" ", maxProfileBytes),
	}
	for name, doc := range tests {
		if _, err := ParseProfile([]byte(doc)); !errors.Is(err, ErrProfile) {
			t.Errorf("%s: got %v, want ErrProfile", name, err)
		}
	}
}

func TestProfileWithoutLiveActivityHasNone(t *testing.T) {
	data := mutateProfile(t, func(m map[string]any) {
		m["types"] = []string{"alert"}
		delete(m, "liveactivity")
	})
	p, err := ParseProfile(data)
	if err != nil || p.LiveActivity() != nil {
		t.Errorf("got %v, %v", p, err)
	}
}

func TestParseProfileErrorsNameMembersButNoSecrets(t *testing.T) {
	_, err := ParseProfile(mutateProfile(t, func(m map[string]any) { m["app_id"] = "Bad Id" }))
	if err == nil || !strings.Contains(err.Error(), "app_id") {
		t.Errorf("the error should name the member: %v", err)
	}
}

func TestProfileNamesMacOSAsAPlatform(t *testing.T) {
	p := macosProfile(t)
	for _, pl := range Platforms() {
		if _, ok := p.Platform(pl); !ok {
			t.Errorf("the macos vector profile lacks %s", pl)
		}
	}
	// A profile may serve macos alone.
	macOnly := mutateProfile(t, func(m map[string]any) {
		ios := m["platforms"].(map[string]any)["ios"]
		m["platforms"] = map[string]any{"macos": ios}
	})
	if _, err := ParseProfile(macOnly); err != nil {
		t.Errorf("macos alone: %v", err)
	}
	// An unknown platform name is still refused.
	other := mutateProfile(t, func(m map[string]any) {
		pl := m["platforms"].(map[string]any)
		pl["android"] = pl["ios"]
	})
	if _, err := ParseProfile(other); err == nil {
		t.Error("an unknown platform must be refused")
	}
}
