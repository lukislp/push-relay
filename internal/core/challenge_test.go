package core

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestChallengeRoundTrip(t *testing.T) {
	ring := testRing(t, PurposeChallenge, 0x20)
	c, err := IssueChallenge(ring, testNow, &seqReader{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c, "c1.k1.") || strings.Count(c, ".") != 3 {
		t.Errorf("challenge %q has the wrong shape", c)
	}
	if err := VerifyChallenge(ring, testNow.Add(time.Second), c); err != nil {
		t.Errorf("fresh challenge: %v", err)
	}
}

func TestChallengeExpiresAtItsExpirySecond(t *testing.T) {
	ring := testRing(t, PurposeChallenge, 0x20)
	c, _ := IssueChallenge(ring, testNow, &seqReader{})
	expiry := testNow.Add(ChallengeLifetime)
	tests := []struct {
		name string
		now  time.Time
		want error
	}{
		{"issue time", testNow, nil},
		{"one second before the expiry", expiry.Add(-time.Second), nil},
		{"at the expiry", expiry, ErrChallengeExpired},
		{"after the expiry", expiry.Add(time.Hour), ErrChallengeExpired},
	}
	for _, tt := range tests {
		if got := VerifyChallenge(ring, tt.now, c); !errors.Is(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestChallengeFailuresAreDistinguishedAndOrdered(t *testing.T) {
	ring := testRing(t, PurposeChallenge, 0x20)
	good, _ := IssueChallenge(ring, testNow, &seqReader{})
	parts := strings.Split(good, ".")
	tests := []struct {
		name      string
		challenge string
		want      error
	}{
		{"empty", "", ErrChallengeMalformed},
		{"wrong tag", "c2." + strings.Join(parts[1:], "."), ErrChallengeMalformed},
		{"three parts", strings.Join(parts[:3], "."), ErrChallengeMalformed},
		{"five parts", good + ".x", ErrChallengeMalformed},
		{"empty kid", strings.Join([]string{"c1", "", parts[2], parts[3]}, "."), ErrChallengeMalformed},
		{"payload not base64url", strings.Join([]string{"c1", "k1", "!!!", parts[3]}, "."), ErrChallengeMalformed},
		{"payload padded", strings.Join([]string{"c1", "k1", parts[2] + "=", parts[3]}, "."), ErrChallengeMalformed},
		{"payload too short", strings.Join([]string{"c1", "k1", encodeB64(make([]byte, 23)), parts[3]}, "."), ErrChallengeMalformed},
		{"mac too short", strings.Join([]string{"c1", "k1", parts[2], encodeB64(make([]byte, 31))}, "."), ErrChallengeMalformed},
		{"too long for any challenge", good + repeat("A", 300), ErrChallengeMalformed},
		{"unknown kid", strings.Join([]string{"c1", "k9", parts[2], parts[3]}, "."), ErrChallengeUnknownKey},
		{"other known kid, same MAC", strings.Join([]string{"c1", "k0", parts[2], parts[3]}, "."), ErrChallengeBadMAC},
		{"payload changed", strings.Join([]string{"c1", "k1", encodeB64(make([]byte, 24)), parts[3]}, "."), ErrChallengeBadMAC},
		{"mac zeroed", strings.Join([]string{"c1", "k1", parts[2], encodeB64(make([]byte, 32))}, "."), ErrChallengeBadMAC},
	}
	for _, tt := range tests {
		if got := VerifyChallenge(ring, testNow, tt.challenge); !errors.Is(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
	// A forged expiry must fail the MAC before the expiry is even looked at.
	if got := VerifyChallenge(ring, testNow.Add(24*time.Hour), strings.Join([]string{"c1", "k1", encodeB64(make([]byte, 24)), parts[3]}, ".")); !errors.Is(got, ErrChallengeBadMAC) {
		t.Errorf("a forged expired challenge reports %v, want the MAC failure", got)
	}
}

func TestChallengeOfAnotherRingDoesNotVerify(t *testing.T) {
	a := testRing(t, PurposeChallenge, 0x20)
	b := testRing(t, PurposeChallenge, 0x30) // same kids, other keys
	c, _ := IssueChallenge(a, testNow, &seqReader{})
	if err := VerifyChallenge(b, testNow, c); !errors.Is(err, ErrChallengeBadMAC) {
		t.Errorf("got %v, want a MAC failure", err)
	}
}

func TestChallengeSignedWithThePreviousKeyStillVerifiesDuringRotation(t *testing.T) {
	old, _ := NewKeyRing(PurposeChallenge, "k0", map[string][]byte{"k0": testKey(0x21)})
	rotated, err := NewKeyRing(PurposeChallenge, "k1", map[string][]byte{"k0": testKey(0x21), "k1": testKey(0x20)})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := IssueChallenge(old, testNow, &seqReader{})
	if err := VerifyChallenge(rotated, testNow, c); err != nil {
		t.Errorf("a challenge of the previous key: %v", err)
	}
	fresh, _ := IssueChallenge(rotated, testNow, &seqReader{})
	if !strings.HasPrefix(fresh, "c1.k1.") {
		t.Error("new challenges use the current key")
	}
}

func TestChallengeNonceComesFromTheInjectedReader(t *testing.T) {
	ring := testRing(t, PurposeChallenge, 0x20)
	a, _ := IssueChallenge(ring, testNow, &seqReader{})
	b, _ := IssueChallenge(ring, testNow, &seqReader{})
	if a != b {
		t.Error("the same reader and time must give the same challenge")
	}
	c, _ := IssueChallenge(ring, testNow, &seqReader{n: 100})
	if a == c {
		t.Error("another nonce must give another challenge")
	}
}

func TestChallengeIssueFailsOnAShortRead(t *testing.T) {
	ring := testRing(t, PurposeChallenge, 0x20)
	short := iotest.OneByteReader(strings.NewReader("abc")) // 3 bytes, then EOF
	if c, err := IssueChallenge(ring, testNow, short); err == nil || c != "" {
		t.Errorf("a short read produced %q, %v", c, err)
	}
	if _, err := IssueChallenge(ring, testNow, iotest.ErrReader(errors.New("boom"))); err == nil {
		t.Error("a failing reader must fail the issue")
	}
}

func TestChallengeBeforeTheEpochIsRefused(t *testing.T) {
	ring := testRing(t, PurposeChallenge, 0x20)
	if _, err := IssueChallenge(ring, time.Unix(-1000, 0), &seqReader{}); err == nil {
		t.Error("an expiry before 1970 must be refused")
	}
}
