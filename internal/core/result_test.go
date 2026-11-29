package core

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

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

func TestResultJSONHasTheStableWireForm(t *testing.T) {
	tests := []struct {
		name string
		r    Result
		want string
	}{
		{"accepted", Accepted(), `{"result":"accepted"}`},
		{"token_invalid", TokenInvalid(), `{"result":"token_invalid"}`},
		{"ticket_expired", TicketExpired(), `{"result":"ticket_expired"}`},
		{"ticket_invalid", TicketInvalid(), `{"result":"ticket_invalid"}`},
		{"rejected carries the reason", Rejected(ReasonBadBody), `{"result":"rejected","reason":"bad_body"}`},
		{"clock_skew carries the relay time", ClockSkew(time.Unix(1795467000, 0)), `{"result":"clock_skew","relay_time":1795467000}`},
		{"rate_limited carries whole seconds", RateLimited(30 * time.Second), `{"result":"rate_limited","retry_after":30}`},
		{"rate_limited rounds up, never early", RateLimited(1500 * time.Millisecond), `{"result":"rate_limited","retry_after":2}`},
		{"unavailable not handed off", Unavailable(false), `{"result":"unavailable","handed_off":false}`},
		{"unavailable handed off", Unavailable(true), `{"result":"unavailable","handed_off":true}`},
	}
	for _, tt := range tests {
		got, err := json.Marshal(tt.r)
		if err != nil || string(got) != tt.want {
			t.Errorf("%s: got %s, %v; want %s", tt.name, got, err, tt.want)
		}
	}
}

func TestResultJSONWritesOnlyTheMembersOfItsCode(t *testing.T) {
	stray := Result{
		Code: ResultAccepted, Reason: ReasonBadBody, RetryAfter: time.Minute,
		RelayTime: time.Unix(5, 0), HandedOff: true,
	}
	got, err := json.Marshal(stray)
	if err != nil || string(got) != `{"result":"accepted"}` {
		t.Errorf("got %s, %v", got, err)
	}
}

func TestResultJSONRefusesAResultWithoutACode(t *testing.T) {
	for _, r := range []Result{{}, {Code: DeliveryResult(99)}, {Code: -1}} {
		if _, err := json.Marshal(r); err == nil {
			t.Errorf("Marshal(%v) succeeded", r)
		}
	}
}

func TestFailureErrorTextHasOnlyTheCodeAndTheReason(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{reject(ReasonBadSignature), "relay: rejected (bad_signature)"},
		{fail(TicketExpired()), "relay: ticket_expired"},
		{fail(ClockSkew(time.Unix(1, 0))), "relay: clock_skew"},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

func TestReasonIsAnErrorThatMapsThroughErrorsAs(t *testing.T) {
	wrapped := errors.Join(errors.New("x"), ReasonDuplicateKey)
	if got := reasonOf(wrapped); got != ReasonDuplicateKey {
		t.Errorf("reasonOf = %q", got)
	}
	if got := reasonOf(errors.New("other")); got != ReasonMalformed {
		t.Errorf("reasonOf(other) = %q, want malformed", got)
	}
}
