package core

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestNewKeyRingValidatesItsInput(t *testing.T) {
	good := map[string][]byte{"k1": testKey(1)}
	tests := []struct {
		name    string
		purpose Purpose
		current string
		keys    map[string][]byte
	}{
		{"unknown purpose", "other", "k1", good},
		{"no keys", PurposeTicket, "k1", nil},
		{"current kid not in the ring", PurposeTicket, "k2", good},
		{"kid with a dot", PurposeTicket, "a.b", map[string][]byte{"a.b": testKey(1)}},
		{"empty kid", PurposeTicket, "", map[string][]byte{"": testKey(1)}},
		{"kid too long", PurposeTicket, repeat("a", 17), map[string][]byte{repeat("a", 17): testKey(1)}},
		{"non-ASCII kid", PurposeTicket, "ké", map[string][]byte{"ké": testKey(1)}},
		{"key of 31 bytes", PurposeTicket, "k1", map[string][]byte{"k1": testKey(1)[:31]}},
		{"key of 33 bytes", PurposeTicket, "k1", map[string][]byte{"k1": append(testKey(1), 0)}},
		{"empty key", PurposeTicket, "k1", map[string][]byte{"k1": nil}},
	}
	for _, tt := range tests {
		if _, err := NewKeyRing(tt.purpose, tt.current, tt.keys); !errors.Is(err, ErrKeyRing) {
			t.Errorf("%s: got %v, want ErrKeyRing", tt.name, err)
		}
	}
}

func TestKeyRingCopiesItsKeys(t *testing.T) {
	key := testKey(5)
	ring, err := NewKeyRing(PurposeChallenge, "k1", map[string][]byte{"k1": key})
	if err != nil {
		t.Fatal(err)
	}
	key[0] ^= 0xff // the caller reuses its buffer
	got, _ := ring.key("k1")
	if got[0] != 5 {
		t.Error("the ring shares memory with the caller's key")
	}
}

func TestKeyRingAccessors(t *testing.T) {
	ring := testRing(t, PurposeDeviceRef, 3)
	if ring.Purpose() != PurposeDeviceRef || ring.CurrentKID() != "k1" {
		t.Errorf("purpose %q, current %q", ring.Purpose(), ring.CurrentKID())
	}
	if !ring.HasKey("k0") || ring.HasKey("k9") {
		t.Error("HasKey is wrong")
	}
	if got := ring.KIDs(); !reflect.DeepEqual(got, []string{"k0", "k1"}) {
		t.Errorf("KIDs = %v, want sorted", got)
	}
}

func TestRingsOfOtherPurposesAreRefused(t *testing.T) {
	ticket := testRing(t, PurposeTicket, 1)
	challenge := testRing(t, PurposeChallenge, 2)
	ref := testRing(t, PurposeDeviceRef, 3)
	var nilRing *KeyRing
	if _, err := IssueChallenge(ticket, testNow, &seqReader{}); !errors.Is(err, ErrWrongPurpose) {
		t.Errorf("IssueChallenge with a ticket ring: %v", err)
	}
	if err := VerifyChallenge(nilRing, testNow, "c1.a.b.c"); !errors.Is(err, ErrWrongPurpose) {
		t.Errorf("VerifyChallenge with a nil ring: %v", err)
	}
	if _, err := SealTicket(challenge, testTicket(t, 1, nil), &seqReader{}); !errors.Is(err, ErrWrongPurpose) {
		t.Errorf("SealTicket with a challenge ring: %v", err)
	}
	if _, err := OpenTicket(ref, testNow, "t1.k1.AAAA"); !errors.Is(err, ErrWrongPurpose) {
		t.Errorf("OpenTicket with a reference ring: %v", err)
	}
	if _, err := DeviceRef(ticket, PlatformIOS, testRegistration(1).ServerID, testToken); !errors.Is(err, ErrWrongPurpose) {
		t.Errorf("DeviceRef with a ticket ring: %v", err)
	}
	if _, err := NewVerifier(exampleProfile(t), challenge); !errors.Is(err, ErrWrongPurpose) {
		t.Errorf("NewVerifier with a challenge ring: %v", err)
	}
}

func TestKeyRingDescriptionNamesNoKeyBytes(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0xAB)
	s := ring.String()
	if !strings.Contains(s, "purpose=ticket") || !strings.Contains(s, "k1") {
		t.Errorf("description %q lacks the purpose or the kids", s)
	}
	if strings.Contains(strings.ToLower(s), "abab") || strings.Contains(s, string(testKey(0xAB))) {
		t.Errorf("description %q looks like it holds key bytes", s)
	}
	var nilRing *KeyRing
	if nilRing.String() == "" {
		t.Error("a nil ring has no description")
	}
}
