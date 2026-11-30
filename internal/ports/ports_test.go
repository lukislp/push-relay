package ports

import (
	"strings"
	"testing"
)

func TestValidKeyType(t *testing.T) {
	for s, want := range map[string]bool{
		"ticket":                true,
		"challenge":             true,
		"device-ref":            true,
		"apns-production":       true,
		"a1":                    true,
		strings.Repeat("a", 64): true,
		"":                      false,
		"Ticket":                false,
		"-ticket":               false,
		"ticket-":               false,
		"device--ref":           false,
		"device_ref":            false,
		"../ticket":             false,
		"ticket/x":              false,
		"ticket x":              false,
		"tick\x00et":            false,
		strings.Repeat("a", 65): false,
	} {
		if got := ValidKeyType(s); got != want {
			t.Errorf("ValidKeyType(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestTheRunbookNamesAreTheKeyTypeConstants(t *testing.T) {
	// docs/ops/aws-setup.md, section 4, and infra/README.md name these types.
	for name, want := range map[string]string{KeyTypeTicket: "ticket", KeyTypeChallenge: "challenge", KeyTypeDeviceRef: "device-ref"} {
		if name != want || !ValidKeyType(name) {
			t.Errorf("key type %q is not %q or not valid", name, want)
		}
	}
}
