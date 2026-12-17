package core

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestTicketRoundTripKeepsEveryField(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	want := testTicket(t, 1, nil)
	s, err := SealTicket(ring, want, &seqReader{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "t1.k1.") || strings.Count(s, ".") != 2 {
		t.Errorf("ticket has the wrong shape")
	}
	got, err := OpenTicket(ring, testNow, s)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip changed the ticket:\n got %+v\nwant %+v", got, want)
	}
}

func TestNewTicketHasTheThirtyDayLifetime(t *testing.T) {
	tk := testTicket(t, 1, nil)
	if tk.ExpiresAt.Sub(tk.IssuedAt) != TicketLifetime || TicketLifetime != 30*24*time.Hour {
		t.Errorf("lifetime = %v", tk.ExpiresAt.Sub(tk.IssuedAt))
	}
	if _, err := NewTicket(testRegistration(1), make([]byte, 5), testNow); err == nil {
		t.Error("a 5-byte attested key must be refused")
	}
	if _, err := NewTicket(testRegistration(1), make([]byte, 300), testNow); err == nil {
		t.Error("a 300-byte attested key must be refused")
	}
}

func TestOpenTicketReturnsAnExpiredTicketForTheRenewalRule(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	tk := testTicket(t, 1, nil)
	s, _ := SealTicket(ring, tk, &seqReader{})
	tests := []struct {
		name      string
		now       time.Time
		wantErr   error
		renewable bool
	}{
		{"valid", tk.ExpiresAt.Add(-time.Second), nil, true},
		{"expired at its expiry second", tk.ExpiresAt, ErrTicketExpired, true},
		{"expired 59 days", tk.ExpiresAt.Add(59 * 24 * time.Hour), ErrTicketExpired, true},
		{"expired one second short of 60 days", tk.ExpiresAt.Add(TicketRenewalGrace - time.Second), ErrTicketExpired, true},
		{"expired exactly 60 days", tk.ExpiresAt.Add(TicketRenewalGrace), ErrTicketExpired, false},
		{"expired 61 days", tk.ExpiresAt.Add(61 * 24 * time.Hour), ErrTicketExpired, false},
	}
	for _, tt := range tests {
		got, err := OpenTicket(ring, tt.now, s)
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.wantErr)
			continue
		}
		if !reflect.DeepEqual(got, tk) {
			t.Errorf("%s: the expired ticket was not returned intact", tt.name)
		}
		if got.Renewable(tt.now) != tt.renewable {
			t.Errorf("%s: Renewable = %v, want %v", tt.name, got.Renewable(tt.now), tt.renewable)
		}
	}
}

func TestOpenTicketFailuresReturnNoTicket(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	good, _ := SealTicket(ring, testTicket(t, 1, nil), &seqReader{})
	parts := strings.Split(good, ".")
	tests := []struct {
		name   string
		ticket string
		want   error
	}{
		{"empty", "", ErrTicketMalformed},
		{"wrong tag", "t2." + parts[1] + "." + parts[2], ErrTicketMalformed},
		{"two parts", "t1.k1", ErrTicketMalformed},
		{"four parts", good + ".x", ErrTicketMalformed},
		{"blob not base64url", "t1.k1.!!!", ErrTicketMalformed},
		{"blob padded", good + "=", ErrTicketMalformed},
		{"blob shorter than nonce and tag", "t1.k1." + encodeB64(make([]byte, 27)), ErrTicketMalformed},
		{"too long for any ticket", good + repeat("A", maxTicketChars), ErrTicketMalformed},
		{"unknown kid", "t1.k9." + parts[2], ErrTicketUnknownKey},
		{"kid swapped for another of the ring", "t1.k0." + parts[2], ErrTicketInvalid},
		{"garbage blob", "t1.k1." + encodeB64(make([]byte, 64)), ErrTicketInvalid},
	}
	for _, tt := range tests {
		got, err := OpenTicket(ring, testNow, tt.ticket)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
		}
		if !reflect.DeepEqual(got, Ticket{}) {
			t.Errorf("%s: a failure must return the zero ticket", tt.name)
		}
	}
}

func TestEveryChangedCharacterOfATicketIsRejected(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	good, _ := SealTicket(ring, testTicket(t, 1, nil), &seqReader{})
	for i := 0; i < len(good); i++ {
		if good[i] == '.' {
			continue
		}
		repl := byte('A')
		if good[i] == 'A' {
			repl = 'B'
		}
		mutated := good[:i] + string(repl) + good[i+1:]
		if _, err := OpenTicket(ring, testNow, mutated); err == nil {
			t.Fatalf("changing character %d still opens the ticket", i)
		}
	}
}

func TestTicketNonceComesFromTheInjectedReaderAndNeverRepeats(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	tk := testTicket(t, 1, nil)
	same1, _ := SealTicket(ring, tk, &seqReader{})
	same2, _ := SealTicket(ring, tk, &seqReader{})
	if same1 != same2 {
		t.Error("the same reader must reproduce the same ticket (vectors depend on it)")
	}
	r := &seqReader{}
	a, _ := SealTicket(ring, tk, r)
	b, _ := SealTicket(ring, tk, r) // the reader moved on
	if a == b {
		t.Error("two seals from one advancing reader must differ")
	}
}

func TestSealTicketFailsOnAShortOrFailingReader(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	tk := testTicket(t, 1, nil)
	if s, err := SealTicket(ring, tk, iotest.OneByteReader(strings.NewReader("12345"))); err == nil || s != "" {
		t.Errorf("a short read produced %q, %v", s, err)
	}
	if _, err := SealTicket(ring, tk, iotest.ErrReader(errors.New("boom"))); err == nil {
		t.Error("a failing reader must fail the seal")
	}
}

func TestSealTicketRefusesAnInvalidTicket(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	tests := map[string]func(*Ticket){
		"bad app":             func(tk *Ticket) { tk.App = "Bad App" },
		"unknown platform":    func(tk *Ticket) { tk.Platform = "android" },
		"unknown environment": func(tk *Ticket) { tk.Environment = "staging" },
		"upper-case token":    func(tk *Ticket) { tk.Token = DeviceToken(strings.ToUpper(testToken)) },
		"short token":         func(tk *Ticket) { tk.Token = "abcd" },
		"no types":            func(tk *Ticket) { tk.Types = nil },
		"duplicate type":      func(tk *Ticket) { tk.Types = []PushType{TypeAlert, TypeAlert} },
		"unknown type":        func(tk *Ticket) { tk.Types = []PushType{"sms"} },
		"bad server id":       func(tk *Ticket) { tk.ServerID = "x" },
		"short key":           func(tk *Ticket) { tk.AttestedKey = PublicKey{1, 2} },
		"expiry before issue": func(tk *Ticket) { tk.ExpiresAt = tk.IssuedAt },
		"issued before 1970":  func(tk *Ticket) { tk.IssuedAt = time.Unix(-5, 0) },
	}
	for name, mod := range tests {
		if _, err := SealTicket(ring, testTicket(t, 1, mod), &seqReader{}); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
}

func TestTicketAllowsOnlyTheTypesItHolds(t *testing.T) {
	tk := testTicket(t, 1, func(tk *Ticket) { tk.Types = []PushType{TypeAlert} })
	if !tk.Allows(TypeAlert) || tk.Allows(TypeBackground) || tk.Allows("") {
		t.Error("Allows is wrong")
	}
}

func TestTicketPayloadParserIsStrict(t *testing.T) {
	good := `{"v":1,"app":"example-app","platform":"ios","env":"production","token":"` + testToken + `","types":["alert"],"server_id":"` +
		ServerID([]byte("x")) + `","key":"` + encodeB64(make([]byte, 65)) + `","iat":100,"exp":200}`
	if _, err := parseTicketPayload([]byte(good)); err != nil {
		t.Fatalf("the reference payload is refused: %v", err)
	}
	tests := map[string]string{
		"unknown member":    strings.Replace(good, `"v":1,`, `"v":1,"x":1,`, 1),
		"duplicate member":  strings.Replace(good, `"v":1,`, `"v":1,"v":1,`, 1),
		"version 2":         strings.Replace(good, `"v":1`, `"v":2`, 1),
		"member name case":  strings.Replace(good, `"app"`, `"App"`, 1),
		"null member":       strings.Replace(good, `"iat":100`, `"iat":null`, 1),
		"fractional time":   strings.Replace(good, `"exp":200`, `"exp":200.5`, 1),
		"types not strings": strings.Replace(good, `["alert"]`, `[1]`, 1),
		"not an object":     `[]`,
	}
	for name, payload := range tests {
		if _, err := parseTicketPayload([]byte(payload)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDeviceRefIsStablePerServerTokenAndKeyAndDiffersWhenAnyChanges(t *testing.T) {
	ring := testRing(t, PurposeDeviceRef, 0x40)
	otherRing := testRing(t, PurposeDeviceRef, 0x44)
	sidA, sidB := testRegistration(1).ServerID, testRegistration(2).ServerID
	a, err := DeviceRef(ring, testNow, PlatformIOS, sidA, testToken)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := DeviceRef(ring, testNow, PlatformIOS, sidA, testToken)
	otherToken, _ := DeviceRef(ring, testNow, PlatformIOS, sidA, DeviceToken(strings.Repeat("ab", 32)))
	otherServer, _ := DeviceRef(ring, testNow, PlatformIOS, sidB, testToken)
	otherKey, _ := DeviceRef(otherRing, testNow, PlatformIOS, sidA, testToken)
	if a != again || len(a) != 43 {
		t.Errorf("not stable: %q %q", a, again)
	}
	for name, other := range map[string]string{"another token": otherToken, "another server": otherServer, "another key": otherKey} {
		if other == a {
			t.Errorf("%s gives the same reference", name)
		}
	}
	if _, err := DeviceRef(ring, testNow, PlatformIOS, sidA, "ABCD"); err == nil {
		t.Error("a non-canonical token must be refused")
	}
	if _, err := DeviceRef(ring, testNow, PlatformIOS, "short", testToken); err == nil {
		t.Error("an invalid server id must be refused")
	}
	if _, err := DeviceRef(ring, testNow, "other-platform", sidA, testToken); err == nil {
		t.Error("a platform without a token rule must be refused")
	}
}

func TestAPlatformWithoutATokenRuleHasNoValidToken(t *testing.T) {
	if _, ok := canonicalToken("other-platform", testToken); ok {
		t.Error("an unknown platform must not validate a token")
	}
	if _, ok := canonicalActivityToken("other-platform", testToken); ok {
		t.Error("an unknown platform must not validate an activity token")
	}
	if got, ok := canonicalToken(PlatformIOS, strings.ToUpper(testToken)); !ok || got != testToken {
		t.Error("the ios rule is hexadecimal and canonicalises to lower case")
	}
	tk := testTicket(t, 1, func(tk *Ticket) { tk.Platform = "other-platform" })
	if err := tk.validate(); err == nil {
		t.Error("a ticket of a platform without a rule must be invalid")
	}
}

func TestMacOSTicketRoundTripKeepsThePlatform(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	for _, platform := range Platforms() {
		want := testTicket(t, 1, func(tk *Ticket) {
			tk.Platform = platform
			if platform == PlatformMacOS {
				tk.Types = []PushType{TypeAlert, TypeBackground}
			}
		})
		s, err := SealTicket(ring, want, &seqReader{})
		if err != nil {
			t.Fatalf("%s: %v", platform, err)
		}
		got, err := OpenTicket(ring, testNow, s)
		if err != nil {
			t.Fatalf("%s: %v", platform, err)
		}
		if !reflect.DeepEqual(got, want) || got.Platform != platform {
			t.Errorf("%s: round trip changed the ticket:\n got %+v\nwant %+v", platform, got, want)
		}
	}
}

func TestATicketOfAPlatformWithoutLiveActivitiesCannotHoldThatType(t *testing.T) {
	tk := testTicket(t, 1, func(tk *Ticket) { tk.Platform = PlatformMacOS })
	if err := tk.validate(); err == nil {
		t.Error("a macos ticket with the liveactivity type must be invalid")
	}
}

func TestDeviceRefOfAMacOSTokenIsStableAndDiffersFromAnotherDeviceOfAnotherPlatform(t *testing.T) {
	ring := testRing(t, PurposeDeviceRef, 0x40)
	sid := testRegistration(1).ServerID
	iosToken := DeviceToken(testToken)
	macToken := DeviceToken(strings.Repeat("cd", 32))
	ios, err := DeviceRef(ring, testNow, PlatformIOS, sid, iosToken)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := DeviceRef(ring, testNow, PlatformMacOS, sid, macToken)
	if err != nil {
		t.Fatal(err)
	}
	macAgain, _ := DeviceRef(ring, testNow, PlatformMacOS, sid, macToken)
	if mac != macAgain || len(mac) != 43 {
		t.Errorf("a macos reference is not stable: %q %q", mac, macAgain)
	}
	if mac == ios {
		t.Error("the devices of two platforms must get different references")
	}
	// The reference is derived from the server id and the canonical token only (contract
	// section "Device reference"), so the platform never changes it: one token string means
	// one device, because provider tokens do not repeat across platforms.
	same, _ := DeviceRef(ring, testNow, PlatformMacOS, sid, iosToken)
	if same != ios {
		t.Error("the platform is not an input of the reference")
	}
}
