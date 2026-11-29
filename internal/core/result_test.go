package core

import "testing"

func TestDeliveryResultString(t *testing.T) {
	tests := []struct {
		result DeliveryResult
		want   string
	}{
		{ResultUnknown, "unknown"},
		{ResultAccepted, "accepted"},
		{ResultTokenInvalid, "token_invalid"},
		{ResultTicketExpired, "ticket_expired"},
		{ResultTicketInvalid, "ticket_invalid"},
		{ResultRejected, "rejected"},
		{ResultClockSkew, "clock_skew"},
		{ResultRateLimited, "rate_limited"},
		{ResultUnavailable, "unavailable"},
		{DeliveryResult(-1), "unknown"},
		{DeliveryResult(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.result.String(); got != tt.want {
			t.Errorf("DeliveryResult(%d).String() = %q, want %q", int(tt.result), got, tt.want)
		}
	}
}

func TestParseDeliveryResultRoundTrip(t *testing.T) {
	for r := ResultAccepted; r <= ResultUnavailable; r++ {
		got, ok := ParseDeliveryResult(r.String())
		if !ok || got != r {
			t.Errorf("ParseDeliveryResult(%q) = %v, %v; want %v, true", r.String(), got, ok, r)
		}
	}
}

func TestParseDeliveryResultRejectsUnknownNames(t *testing.T) {
	for _, name := range []string{"", "unknown", "Accepted", "nope"} {
		if got, ok := ParseDeliveryResult(name); ok || got != ResultUnknown {
			t.Errorf("ParseDeliveryResult(%q) = %v, %v; want unknown, false", name, got, ok)
		}
	}
}
