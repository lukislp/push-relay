package core

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func utc(y int, m time.Month, d, h, min int) time.Time {
	return time.Date(y, m, d, h, min, 0, 0, time.UTC)
}

func TestParseKID(t *testing.T) {
	tests := []struct {
		name    string
		kid     string
		want    time.Time
		wantErr bool
	}{
		{"hour form", "2026120514-1", utc(2026, 12, 5, 14, 0), false},
		{"hour form, midnight", "2026120500-3", utc(2026, 12, 5, 0, 0), false},
		{"day form, the first key set", "20261130-1", utc(2026, 11, 30, 0, 0), false},
		{"leap day", "20280229-1", utc(2028, 2, 29, 0, 0), false},
		{"no date: a test kid", "k1", time.Time{}, false},
		{"no date: letters", "abc-1", time.Time{}, false},
		{"digits only, no counter", "20261130", time.Time{}, false},
		{"digit run of another length", "2026113-1", time.Time{}, false},
		{"digit run of 9", "202611301-1", time.Time{}, false},
		{"digit run of 12", "202611301415-1", time.Time{}, false},
		{"digits then a letter", "20261130a-1", time.Time{}, false},
		{"month 13", "20261340-1", time.Time{}, true},
		{"day 32", "20261232-1", time.Time{}, true},
		{"hour 24", "2026113024-1", time.Time{}, true},
		{"day 30 of February", "20260230-1", time.Time{}, true},
		{"29 February in a common year", "20270229-1", time.Time{}, true},
		{"all zero day", "00000000-1", time.Time{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseKID(tt.kid)
			if tt.wantErr {
				if !errors.Is(err, ErrKeyRing) {
					t.Fatalf("ParseKID(%q) error = %v, want ErrKeyRing", tt.kid, err)
				}
				return
			}
			if err != nil || !got.Equal(tt.want) {
				t.Fatalf("ParseKID(%q) = %v, %v; want %v", tt.kid, got, err, tt.want)
			}
		})
	}
}

func TestSelectKID(t *testing.T) {
	at := func(kids ...string) map[string]time.Time {
		m := map[string]time.Time{}
		for _, k := range kids {
			from, err := ParseKID(k)
			if err != nil {
				t.Fatal(err)
			}
			m[k] = from
		}
		return m
	}
	tests := []struct {
		name string
		kids map[string]time.Time
		now  time.Time
		want string
	}{
		{"one legacy kid", at("k1"), testNow, "k1"},
		{"the first key set counts as active", at("20261130-1"), utc(2026, 11, 30, 0, 0), "20261130-1"},
		{"a kid in the future is loaded but does not sign",
			at("20261130-1", "2026120612-1"), utc(2026, 12, 6, 11, 59), "20261130-1"},
		{"activation boundary: one minute before", at("20261130-1", "2026120612-1"), utc(2026, 12, 6, 11, 59), "20261130-1"},
		{"activation boundary: exactly at the hour", at("20261130-1", "2026120612-1"), utc(2026, 12, 6, 12, 0), "2026120612-1"},
		{"activation boundary: after the hour", at("20261130-1", "2026120612-1"), utc(2026, 12, 6, 12, 1), "2026120612-1"},
		{"several active kids: the highest signs",
			at("20261130-1", "2026120612-1", "2026120912-1"), utc(2026, 12, 10, 0, 0), "2026120912-1"},
		{"several active, a staged one still waits",
			at("20261130-1", "2026120612-1", "2026120912-1"), utc(2026, 12, 7, 0, 0), "2026120612-1"},
		{"the counter breaks a tie within one hour", at("2026120612-1", "2026120612-2"), utc(2026, 12, 6, 13, 0), "2026120612-2"},
		{"the hour form of a day sorts after the day form", at("20261206-9", "2026120600-1"), utc(2026, 12, 6, 0, 0), "2026120600-1"},
		{"byte order, not numeric order", at("2026120612-2", "2026120612-10"), utc(2026, 12, 6, 13, 0), "2026120612-2"},
		{"legacy kid beside dated kids is active at once and sorts by bytes", at("k1", "20261130-1"), utc(2026, 12, 1, 0, 0), "k1"},
		{"none active yet: the lowest kid", at("2026120612-1", "2026120912-1"), utc(2026, 12, 1, 0, 0), "2026120612-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := SelectKID(tt.kids, tt.now)
			if !ok || got != tt.want {
				t.Fatalf("SelectKID = %q, %v; want %q", got, ok, tt.want)
			}
		})
	}
	if _, ok := SelectKID(nil, testNow); ok {
		t.Fatal("an empty set has no kid")
	}
}

// The ring decides at issue time, so a kid that was loaded early starts to sign without
// the ring being rebuilt, and a kid that is still in the future never signs.
func TestKeyRingSignsWithTheKidThatIsActiveAtIssueTime(t *testing.T) {
	keys := map[string][]byte{"20261130-1": testKey(1), "2026120612-1": testKey(2)}
	for _, p := range []Purpose{PurposeTicket, PurposeChallenge, PurposeDeviceRef} {
		ring, err := NewKeyRing(p, keys)
		if err != nil {
			t.Fatal(err)
		}
		before, after := utc(2026, 12, 6, 11, 59), utc(2026, 12, 6, 12, 0)
		if got := ring.CurrentKID(before); got != "20261130-1" {
			t.Errorf("%s: before the activation hour the current kid is %q", p, got)
		}
		if got := ring.CurrentKID(after); got != "2026120612-1" {
			t.Errorf("%s: from the activation hour the current kid is %q", p, got)
		}
		if !ring.HasKey("2026120612-1") {
			t.Errorf("%s: a kid in the future must be loaded", p)
		}
	}
}

func TestIssueUsesTheKidActiveAtTheTimeOfIssue(t *testing.T) {
	keys := map[string][]byte{"20261130-1": testKey(1), "2026120612-1": testKey(2)}
	ch, err := NewKeyRing(PurposeChallenge, keys)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := NewKeyRing(PurposeTicket, keys)
	if err != nil {
		t.Fatal(err)
	}
	early, late := utc(2026, 12, 6, 11, 59), utc(2026, 12, 6, 12, 0)
	for _, tc := range []struct {
		now  time.Time
		want string
	}{{early, "20261130-1"}, {late, "2026120612-1"}} {
		c, err := IssueChallenge(ch, tc.now, &seqReader{})
		if err != nil || !hasKIDSegment(c, tc.want) {
			t.Errorf("challenge at %v: %q, %v; want kid %s", tc.now, c, err, tc.want)
		}
		ticket := testTicket(t, 1, func(x *Ticket) { x.IssuedAt = tc.now; x.ExpiresAt = tc.now.Add(TicketLifetime) })
		s, err := SealTicket(tk, ticket, &seqReader{})
		if err != nil || !hasKIDSegment(s, tc.want) {
			t.Errorf("ticket at %v: %q, %v; want kid %s", tc.now, s, err, tc.want)
		}
	}
}

// A token signed with an old kid still verifies while the ring holds that kid.
func TestAnOldKidStillVerifiesWhileItIsInTheRing(t *testing.T) {
	old := map[string][]byte{"20261130-1": testKey(1)}
	both := map[string][]byte{"20261130-1": testKey(1), "2026120612-1": testKey(2)}
	oldRing, _ := NewKeyRing(PurposeChallenge, old)
	bothRing, _ := NewKeyRing(PurposeChallenge, both)
	signedAt := utc(2026, 12, 5, 10, 0)
	c, err := IssueChallenge(oldRing, signedAt, &seqReader{})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChallenge(bothRing, signedAt.Add(time.Minute), c); err != nil {
		t.Fatalf("a challenge of the previous kid must verify during the overlap: %v", err)
	}
	// Once the rotator has deleted the kid, it is unknown.
	gone, _ := NewKeyRing(PurposeChallenge, map[string][]byte{"2026120612-1": testKey(2)})
	if err := VerifyChallenge(gone, signedAt.Add(time.Minute), c); !errors.Is(err, ErrChallengeUnknownKey) {
		t.Fatalf("after the kid is retired the challenge is unknown: %v", err)
	}
}

func hasKIDSegment(token, kid string) bool {
	parts := strings.Split(token, ".")
	return len(parts) > 1 && parts[1] == kid
}
