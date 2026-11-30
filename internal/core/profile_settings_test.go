package core

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func iosEntry(m map[string]any) map[string]any { return sub(m, "platforms", "ios") }

func TestTheCoreCarriesDeliverySettingsWithoutReadingThem(t *testing.T) {
	p := exampleProfile(t)
	ios, _ := p.Platform(PlatformIOS)
	if len(ios.DeliverySettings) != 8 || ios.DeliverySettings["fallback_body_key"] != "push.fallback.body" {
		t.Fatalf("settings: %v", ios.DeliverySettings)
	}
	ios.DeliverySettings["fallback_body_key"] = "changed"
	again, _ := p.Platform(PlatformIOS)
	if again.DeliverySettings["fallback_body_key"] != "push.fallback.body" {
		t.Error("changing the returned map changed the profile")
	}
}

func TestAProfileMayOmitDeliverySettings(t *testing.T) {
	p, err := ParseProfile(mutateProfile(t, func(m map[string]any) { delete(iosEntry(m), "delivery_settings") }))
	if err != nil {
		t.Fatal(err)
	}
	if ios, _ := p.Platform(PlatformIOS); len(ios.DeliverySettings) != 0 {
		t.Errorf("settings: %v", ios.DeliverySettings)
	}
}

func TestDeliverySettingsAreValidatedForShapeAndSizeOnly(t *testing.T) {
	tooMany := map[string]any{}
	for i := range MaxDeliverySettings + 1 {
		tooMany[fmt.Sprintf("name_%d", i)] = "v"
	}
	tests := map[string]any{
		"not an object":             "x",
		"an array":                  []string{"a"},
		"too many entries":          tooMany,
		"empty name":                map[string]any{"": "v"},
		"upper-case name":           map[string]any{"Name": "v"},
		"name starting with digit":  map[string]any{"1name": "v"},
		"name with a hyphen":        map[string]any{"a-b": "v"},
		"name too long":             map[string]any{strings.Repeat("a", MaxDeliverySettingKeyChars+1): "v"},
		"empty value":               map[string]any{"a": ""},
		"value with a space":        map[string]any{"a": "x y"},
		"value with a control char": map[string]any{"a": "x\ty"},
		"value with a line feed":    map[string]any{"a": "x\ny"},
		"value not ASCII":           map[string]any{"a": "größe"},
		"value too long":            map[string]any{"a": strings.Repeat("v", MaxDeliverySettingValueChars+1)},
		"number value":              map[string]any{"a": 1},
		"boolean value":             map[string]any{"a": true},
		"nested value":              map[string]any{"a": map[string]any{"b": "c"}},
		"null value":                map[string]any{"a": nil},
	}
	for name, settings := range tests {
		_, err := ParseProfile(mutateProfile(t, func(m map[string]any) { iosEntry(m)["delivery_settings"] = settings }))
		if !errors.Is(err, ErrProfile) {
			t.Errorf("%s: got %v, want ErrProfile", name, err)
		}
	}
	// The boundaries themselves are fine, and the core does not care what a name means.
	ok := map[string]any{
		strings.Repeat("a", MaxDeliverySettingKeyChars): strings.Repeat("v", MaxDeliverySettingValueChars),
		"a_1":                        "!~",
		"anything_the_core_doesnt_k": "x",
	}
	if _, err := ParseProfile(mutateProfile(t, func(m map[string]any) { iosEntry(m)["delivery_settings"] = ok })); err != nil {
		t.Errorf("a valid map was refused: %v", err)
	}
}

func TestDeliverySettingErrorsQuoteNoValue(t *testing.T) {
	_, err := ParseProfile(mutateProfile(t, func(m map[string]any) {
		iosEntry(m)["delivery_settings"] = map[string]any{"a": "secret value with spaces"}
	}))
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("error = %v", err)
	}
}

func TestDuplicateDeliverySettingIsRefused(t *testing.T) {
	good := string(readContract(t, "example-profile.json"))
	dup := strings.Replace(good, `"fallback_body_key": "push.fallback.body",`, `"fallback_body_key": "push.fallback.body", "fallback_body_key": "x",`, 1)
	if dup == good {
		t.Fatal("test bug: the example profile changed")
	}
	if _, err := ParseProfile([]byte(dup)); !errors.Is(err, ErrProfile) {
		t.Errorf("a repeated setting was accepted: %v", err)
	}
}

// TestTheSkeletonOfTheProfilesReadmeParsesOnceItsPlaceholdersAreFilled keeps the documented
// shape of a real profile (profiles/README.md) valid.
func TestTheSkeletonOfTheProfilesReadmeParsesOnceItsPlaceholdersAreFilled(t *testing.T) {
	raw, err := os.ReadFile("../../profiles/README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(raw), "```json\n")
	block, _, ok2 := strings.Cut(after, "```")
	if !ok || !ok2 {
		t.Fatal("the skeleton is gone")
	}
	block = strings.ReplaceAll(block, "<10 characters>", "ABCDE12345")
	block = strings.ReplaceAll(block, "<key of the app's string table>", "push.fallback.body")
	p, err := ParseProfile([]byte(block))
	if err != nil {
		t.Fatalf("the skeleton does not parse: %v", err)
	}
	if p.LiveActivity() == nil || p.LiveActivity().PushToStart() || len(p.LiveActivity().FreeTextFields()) != 0 || p.LiveActivity().State().Len() != 7 {
		t.Errorf("the skeleton says something else than the README text")
	}
}
