// Package core is the domain of the relay. It does no I/O and imports only
// the standard library; the architecture guards in CI enforce both (see
// docs/architecture.md).
//
// The core reads neither the clock nor a random source: time arrives as a
// time.Time argument and randomness as an io.Reader argument, so every
// function here is deterministic and testable. Everything that differs per
// app lives in the Profile, which is data, never code.
//
// The wire formats implemented here are specified in contract/relay.v1/README.md
// and checked by the language-neutral vectors next to it.
package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// DeliveryResult is the typed outcome code of a push or a registration: the
// result table of ADR 0001, section 6. The zero value is ResultUnknown, so a
// forgotten assignment is never mistaken for success.
type DeliveryResult int

// The possible outcomes.
const (
	// ResultUnknown is the zero value and never a valid outcome.
	ResultUnknown DeliveryResult = iota
	// ResultAccepted means the provider accepted the push.
	ResultAccepted
	// ResultTokenInvalid means the provider no longer knows the device token.
	ResultTokenInvalid
	// ResultTicketExpired means the ticket is past its lifetime.
	ResultTicketExpired
	// ResultTicketInvalid means the ticket cannot be read or does not match.
	ResultTicketInvalid
	// ResultRejected means the envelope is malformed or not allowed.
	ResultRejected
	// ResultClockSkew means the timestamp is outside the accepted window.
	ResultClockSkew
	// ResultRateLimited means a limit was reached.
	ResultRateLimited
	// ResultUnavailable means the provider or the relay could not take the push.
	ResultUnavailable
)

var resultNames = [...]string{
	ResultUnknown:       "unknown",
	ResultAccepted:      "accepted",
	ResultTokenInvalid:  "token_invalid",
	ResultTicketExpired: "ticket_expired",
	ResultTicketInvalid: "ticket_invalid",
	ResultRejected:      "rejected",
	ResultClockSkew:     "clock_skew",
	ResultRateLimited:   "rate_limited",
	ResultUnavailable:   "unavailable",
}

// String returns the stable lower-case name of the result. A value outside
// the defined set reads as "unknown".
func (r DeliveryResult) String() string {
	if r < 0 || int(r) >= len(resultNames) {
		return resultNames[ResultUnknown]
	}
	return resultNames[r]
}

// ParseDeliveryResult is the inverse of String. It reports false for a name
// that is not defined, and for "unknown", which is not a valid outcome.
func ParseDeliveryResult(name string) (DeliveryResult, bool) {
	for r := ResultAccepted; int(r) < len(resultNames); r++ {
		if resultNames[r] == name {
			return r, true
		}
	}
	return ResultUnknown, false
}

// Reason is the machine-readable cause of a rejection. The values are a fixed
// vocabulary: a Reason never contains, quotes or hints at any part of the
// input that caused it, so it is safe to return to a caller and to log.
//
// Reason is also an error, so the low-level parsers can return it directly and
// the callers can map it with errors.Is.
type Reason string

// Error returns the reason code.
func (r Reason) Error() string { return string(r) }

// The reasons of a rejected request.
const (
	// ReasonTooLarge: the body exceeds the size limit.
	ReasonTooLarge Reason = "too_large"
	// ReasonMalformed: the body is not valid JSON, or a field has the wrong JSON type.
	ReasonMalformed Reason = "malformed"
	// ReasonDuplicateKey: a JSON object repeats a key.
	ReasonDuplicateKey Reason = "duplicate_key"
	// ReasonUnknownField: a JSON object carries a field the contract does not define.
	ReasonUnknownField Reason = "unknown_field"
	// ReasonBadPublicKey: the public key is missing or not an Ed25519 key.
	ReasonBadPublicKey Reason = "bad_public_key"
	// ReasonBadSignature: the signature header is missing, malformed or wrong.
	ReasonBadSignature Reason = "bad_signature"
	// ReasonUnsupportedVersion: the envelope version is not 1.
	ReasonUnsupportedVersion Reason = "unsupported_version"
	// ReasonAppMismatch: the envelope names another app than this instance serves.
	ReasonAppMismatch Reason = "app_mismatch"
	// ReasonTypeNotAllowed: the push type is not allowed by the ticket and the profile.
	ReasonTypeNotAllowed Reason = "type_not_allowed"
	// ReasonUrgencyNotAllowed: the urgency is not allowed by the profile.
	ReasonUrgencyNotAllowed Reason = "urgency_not_allowed"
	// ReasonBadID: the envelope id is not 16 bytes in base64url.
	ReasonBadID Reason = "bad_id"
	// ReasonBadDelivery: the delivery options are out of range or malformed.
	ReasonBadDelivery Reason = "bad_delivery"
	// ReasonBadBody: the typed body is malformed for the push type.
	ReasonBadBody Reason = "bad_body"
	// ReasonBadState: a Live Activity state or attributes violate the profile's field specification.
	ReasonBadState Reason = "bad_state"
	// ReasonEventNotAllowed: the Live Activity event is not allowed by the profile.
	ReasonEventNotAllowed Reason = "event_not_allowed"
	// ReasonBadPlatform: the platform is unknown or not served by the profile.
	ReasonBadPlatform Reason = "bad_platform"
	// ReasonBadEnvironment: the environment is unknown or not accepted for the platform.
	ReasonBadEnvironment Reason = "bad_environment"
	// ReasonBadToken: the push token is malformed.
	ReasonBadToken Reason = "bad_token"
	// ReasonBadServerID: the server id is not the base64url SHA-256 of a public key.
	ReasonBadServerID Reason = "bad_server_id"
	// ReasonBadTicket: the ticket in a registration request is not a ticket string.
	ReasonBadTicket Reason = "bad_ticket"
	// ReasonBadChallenge: the challenge of a registration is malformed, unknown or not authentic.
	ReasonBadChallenge Reason = "bad_challenge"
	// ReasonChallengeExpired: the challenge is authentic but past its lifetime; ask for a new one.
	ReasonChallengeExpired Reason = "challenge_expired"
	// ReasonBadAttestation: the attestation of a first registration does not verify.
	ReasonBadAttestation Reason = "bad_attestation"
	// ReasonBadAssertion: the assertion of a renewal does not verify.
	ReasonBadAssertion Reason = "bad_assertion"
)

// Result is a typed answer of the relay: a code plus the optional data that
// code carries. Build one with the constructors below; its JSON form is
// stable and defined in contract/relay.v1/.
type Result struct {
	// Code is the outcome.
	Code DeliveryResult
	// Reason is set for ResultRejected only.
	Reason Reason
	// RetryAfter is set for ResultRateLimited. The JSON form has whole seconds.
	RetryAfter time.Duration
	// RelayTime is set for ResultClockSkew: the relay's clock when it judged.
	RelayTime time.Time
	// HandedOff is set for ResultUnavailable: whether the push may already be with the provider.
	HandedOff bool
}

// Accepted is the result of a push the provider took.
func Accepted() Result { return Result{Code: ResultAccepted} }

// TokenInvalid is the result of a push whose device token the provider no longer knows.
func TokenInvalid() Result { return Result{Code: ResultTokenInvalid} }

// TicketExpired is the result for a ticket past its lifetime.
func TicketExpired() Result { return Result{Code: ResultTicketExpired} }

// TicketInvalid is the result for a ticket that cannot be read or does not match.
func TicketInvalid() Result { return Result{Code: ResultTicketInvalid} }

// Rejected is the result for a malformed or disallowed request.
func Rejected(reason Reason) Result { return Result{Code: ResultRejected, Reason: reason} }

// ClockSkew is the result for a timestamp outside the window; relayTime is the relay's clock.
func ClockSkew(relayTime time.Time) Result {
	return Result{Code: ResultClockSkew, RelayTime: relayTime}
}

// RateLimited is the result for a reached limit; retryAfter says when to try again.
func RateLimited(retryAfter time.Duration) Result {
	return Result{Code: ResultRateLimited, RetryAfter: retryAfter}
}

// Unavailable is the result when the provider or the relay could not take the push.
func Unavailable(handedOff bool) Result {
	return Result{Code: ResultUnavailable, HandedOff: handedOff}
}

// wireResult is the JSON form of Result. Pointers distinguish "absent" from zero.
type wireResult struct {
	Result     string `json:"result"`
	Reason     string `json:"reason,omitempty"`
	RetryAfter *int64 `json:"retry_after,omitempty"`
	RelayTime  *int64 `json:"relay_time,omitempty"`
	HandedOff  *bool  `json:"handed_off,omitempty"`
}

// MarshalJSON writes the stable wire form. Only the members that belong to the
// code are written, so a stray field on the struct cannot leak into the answer.
func (r Result) MarshalJSON() ([]byte, error) {
	if r.Code <= ResultUnknown || int(r.Code) >= len(resultNames) {
		return nil, errors.New("core: result has no valid code")
	}
	w := wireResult{Result: r.Code.String()}
	switch r.Code {
	case ResultRejected:
		w.Reason = string(r.Reason)
	case ResultRateLimited:
		secs := int64((r.RetryAfter + time.Second - 1) / time.Second) // round up: never retry early
		w.RetryAfter = &secs
	case ResultClockSkew:
		t := r.RelayTime.Unix()
		w.RelayTime = &t
	case ResultUnavailable:
		w.HandedOff = &r.HandedOff
	}
	return json.Marshal(w)
}

// String names the result without any request data.
func (r Result) String() string {
	if r.Code == ResultRejected && r.Reason != "" {
		return fmt.Sprintf("%s (%s)", r.Code, r.Reason)
	}
	return r.Code.String()
}

// Failure is a Result that stopped a request, as an error. Its text is the
// result code and the reason only, never request data.
type Failure struct {
	// Result is the typed answer to give the caller.
	Result Result
}

// Error returns the result code and reason.
func (f *Failure) Error() string { return "relay: " + f.Result.String() }

// fail wraps a Result as a *Failure.
func fail(r Result) *Failure { return &Failure{Result: r} }

// reject is shorthand for failing with a rejection.
func reject(reason Reason) *Failure { return fail(Rejected(reason)) }
