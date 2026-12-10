package core

import (
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// regBody returns a valid registration body with mod applied.
func regBody(t *testing.T, mod func(map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"app": "example-app", "platform": "ios", "env": "production", "token": testToken,
		"types": []string{"alert", "background"}, "server_id": testRegistration(1).ServerID,
	}
	if mod != nil {
		mod(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRegistrationAcceptsAValidBody(t *testing.T) {
	reg, err := ParseRegistration(exampleProfile(t), regBody(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Registration{App: "example-app", Platform: PlatformIOS, Environment: EnvProduction, Token: testToken,
		Types: []PushType{TypeAlert, TypeBackground}, ServerID: testRegistration(1).ServerID}
	if !reflect.DeepEqual(reg, want) {
		t.Errorf("got %+v, want %+v", reg, want)
	}
	if reg.IsRenewal() {
		t.Error("a registration without a ticket is not a renewal")
	}
}

func TestParseRegistrationMarksARenewal(t *testing.T) {
	reg, err := ParseRegistration(exampleProfile(t), regBody(t, func(m map[string]any) { m["ticket"] = "t1.k1.AAAA" }))
	if err != nil || !reg.IsRenewal() {
		t.Errorf("got %v, %v", reg, err)
	}
}

func TestParseRegistrationRejectsWithAReasonAndNeverEchoesInput(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	tests := []struct {
		name string
		mod  func(map[string]any)
		want Reason
	}{
		{"other app", func(m map[string]any) { m["app"] = "other-app" }, ReasonAppMismatch},
		{"unknown platform", func(m map[string]any) { m["platform"] = "android" }, ReasonBadPlatform},
		{"unknown environment", func(m map[string]any) { m["env"] = "staging" }, ReasonBadEnvironment},
		{"odd token", func(m map[string]any) { m["token"] = secret[:63] }, ReasonBadToken},
		{"non-hex token", func(m map[string]any) { m["token"] = strings.Repeat("zz", 32) }, ReasonBadToken},
		{"token as number", func(m map[string]any) { m["token"] = 5 }, ReasonMalformed},
		{"no types", func(m map[string]any) { m["types"] = []string{} }, ReasonTypeNotAllowed},
		{"unknown type", func(m map[string]any) { m["types"] = []string{"sms"} }, ReasonTypeNotAllowed},
		{"duplicate type", func(m map[string]any) { m["types"] = []string{"alert", "alert"} }, ReasonTypeNotAllowed},
		{"four types", func(m map[string]any) { m["types"] = []string{"alert", "background", "liveactivity", "x"} }, ReasonTypeNotAllowed},
		{"bad server id", func(m map[string]any) { m["server_id"] = "short" }, ReasonBadServerID},
		{"ticket without tag", func(m map[string]any) { m["ticket"] = secret }, ReasonBadTicket},
		{"ticket not a string", func(m map[string]any) { m["ticket"] = 1 }, ReasonBadTicket},
		{"unknown member", func(m map[string]any) { m["extra"] = 1 }, ReasonUnknownField},
		{"missing token", func(m map[string]any) { delete(m, "token") }, ReasonMalformed},
		{"missing types", func(m map[string]any) { delete(m, "types") }, ReasonMalformed},
	}
	for _, tt := range tests {
		_, err := ParseRegistration(exampleProfile(t), regBody(t, tt.mod))
		f := failureOf(err)
		if f == nil || f.Result != Rejected(tt.want) {
			t.Errorf("%s: got %v, want rejected %s", tt.name, err, tt.want)
			continue
		}
		if strings.Contains(err.Error(), secret[:20]) {
			t.Errorf("%s: the error repeats the input", tt.name)
		}
	}
}

func TestParseRegistrationChecksTheProfile(t *testing.T) {
	restricted := loadProfile(t, "vectors/profiles/restricted-profile.json")
	_, err := ParseRegistration(restricted, regBody(t, func(m map[string]any) { m["env"] = "development" }))
	wantFailure(t, err, Rejected(ReasonBadEnvironment))
}

func TestParseRegistrationRejectsStructuralProblems(t *testing.T) {
	good := string(regBody(t, nil))
	tests := map[string]struct {
		body string
		want Reason
	}{
		"duplicate member": {strings.Replace(good, `"token":`, `"token":"00","token":`, 1), ReasonDuplicateKey},
		"member name case": {strings.Replace(good, `"app"`, `"App"`, 1), ReasonUnknownField},
		"null member":      {strings.Replace(good, `"env":"production"`, `"env":null`, 1), ReasonMalformed},
		"array":            {`[]`, ReasonMalformed},
		"empty":            {``, ReasonMalformed},
		"trailing data":    {good + `{}`, ReasonMalformed},
		"too large":        {good + strings.Repeat(" ", MaxRegistrationBytes), ReasonTooLarge},
	}
	for name, tt := range tests {
		_, err := ParseRegistration(exampleProfile(t), []byte(tt.body))
		if f := failureOf(err); f == nil || f.Result != Rejected(tt.want) {
			t.Errorf("%s: got %v, want %s", name, err, tt.want)
		}
	}
}

func TestParseRegistrationCanonicalisesTheTokenToLowerCase(t *testing.T) {
	reg, err := ParseRegistration(exampleProfile(t), regBody(t, func(m map[string]any) { m["token"] = strings.ToUpper(testToken) }))
	if err != nil || reg.Token != testToken {
		t.Errorf("got %q, %v", reg.Token.Reveal(), err)
	}
}

func TestAttestationHashIsSHA256OfChallengeLineFeedAndTheExactBody(t *testing.T) {
	const challenge = "c1.k1.AAAA.BBBB"
	body := []byte(`{"a": 1}` + "\n")
	got := AttestationHash(challenge, body)
	want := sha256.Sum256([]byte(challenge + "\n" + string(body)))
	if got != want {
		t.Error("hash is not SHA-256(challenge || 0x0A || body)")
	}
}

func TestAttestationHashIsNotComputedOverACanonicalForm(t *testing.T) {
	compact := []byte(`{"a":1}`)
	spaced := []byte(`{ "a" : 1 }`) // the same JSON value, other bytes
	if AttestationHash("c", compact) == AttestationHash("c", spaced) {
		t.Error("two byte sequences of one JSON value must hash differently: nothing is re-serialised")
	}
	if AttestationHash("c", compact) == AttestationHash("d", compact) {
		t.Error("the challenge is part of the hash")
	}
	if AttestationHash("c\n", []byte("x")) == AttestationHash("c", []byte("\nx")) {
		// Documented property: the single 0x0A separator does not delimit, but the challenge never contains 0x0A.
		t.Log("a challenge containing a line feed would be ambiguous; challenges are base64url and dots only")
	}
}

func TestParsePlatform(t *testing.T) {
	for name, want := range map[string]Platform{"ios": PlatformIOS, "macos": PlatformMacOS} {
		if got, ok := ParsePlatform(name); !ok || got != want {
			t.Errorf("%s: got %q, %v", name, got, ok)
		}
	}
	for _, name := range []string{"", "iOS", "MacOS", "mac", "android", "ios ", "macos\n"} {
		if got, ok := ParsePlatform(name); ok || got != "" {
			t.Errorf("%q must not be a platform, got %q", name, got)
		}
	}
}

func TestMacOSTokenRule(t *testing.T) {
	hex := func(bytes int) string { return strings.Repeat("ab", bytes) }
	for _, tt := range []struct {
		name  string
		token string
		ok    bool
	}{
		{"16 bytes", hex(16), true},
		{"100 bytes", hex(100), true},
		{"15 bytes", hex(15), false},
		{"101 bytes", hex(101), false},
		{"odd length", hex(16) + "a", false},
		{"not hex", strings.Repeat("zz", 16), false},
	} {
		if _, ok := canonicalToken(PlatformMacOS, tt.token); ok != tt.ok {
			t.Errorf("%s: got %v, want %v", tt.name, ok, tt.ok)
		}
	}
	if got, ok := canonicalToken(PlatformMacOS, strings.ToUpper(hex(16))); !ok || got != hex(16) {
		t.Error("a macos token is canonicalised to lower case")
	}
	if _, ok := canonicalActivityToken(PlatformMacOS, hex(16)); ok {
		t.Error("macos has no activity token rule: no activity token is valid")
	}
	if _, ok := canonicalActivityToken(PlatformIOS, hex(16)); !ok {
		t.Error("ios keeps its activity token rule")
	}
}

func macosProfile(t testing.TB) *Profile {
	return loadProfile(t, "vectors/profiles/macos-profile.json")
}

func macosBody(t *testing.T, mod func(map[string]any)) []byte {
	return regBody(t, func(m map[string]any) {
		m["platform"] = "macos"
		if mod != nil {
			mod(m)
		}
	})
}

func TestParseRegistrationAcceptsAMacOSDevice(t *testing.T) {
	reg, err := ParseRegistration(macosProfile(t), macosBody(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if reg.Platform != PlatformMacOS || reg.Environment != EnvProduction || reg.Token != testToken {
		t.Errorf("got %+v", reg)
	}
}

func TestParseRegistrationRejectsLiveActivityOnAPlatformWithoutIt(t *testing.T) {
	withLive := func(m map[string]any) { m["types"] = []string{"alert", "liveactivity"} }
	_, err := ParseRegistration(macosProfile(t), macosBody(t, withLive))
	wantFailure(t, err, Rejected(ReasonTypeNotAllowed))
	// The same profile still allows it on ios.
	reg, err := ParseRegistration(macosProfile(t), regBody(t, withLive))
	if err != nil || reg.Platform != PlatformIOS {
		t.Errorf("ios must keep liveactivity: %v, %v", reg, err)
	}
}

func TestParseRegistrationRejectsAPlatformTheProfileDoesNotServe(t *testing.T) {
	_, err := ParseRegistration(exampleProfile(t), macosBody(t, nil))
	wantFailure(t, err, Rejected(ReasonBadPlatform))
}

func TestMacOSProfileEnvironmentsAreCheckedPerPlatform(t *testing.T) {
	// The macos entry of the profile accepts production only; ios accepts both.
	_, err := ParseRegistration(macosProfile(t), macosBody(t, func(m map[string]any) { m["env"] = "development" }))
	wantFailure(t, err, Rejected(ReasonBadEnvironment))
	if _, err := ParseRegistration(macosProfile(t), regBody(t, func(m map[string]any) { m["env"] = "development" })); err != nil {
		t.Errorf("ios development: %v", err)
	}
}
