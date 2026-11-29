// Package core is the domain of the relay. It does no I/O and imports only
// the standard library; the architecture guards in CI enforce both (see
// docs/architecture.md).
package core

// DeliveryResult is the neutral outcome of handing one push to a gateway.
//
// The set of values is provisional until the relay.v1 contract is frozen
// (docs/adr/0001-relay-architecture-and-contract.md). The zero value is
// ResultUnknown, so a forgotten assignment is never mistaken for success.
type DeliveryResult int

// The possible outcomes of a delivery.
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
