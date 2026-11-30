package apns

import (
	"net/http"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// Provider reasons the adapter reacts to besides mapping them.
const (
	reasonExpiredProviderToken = "ExpiredProviderToken"
	reasonInvalidProviderToken = "InvalidProviderToken"
	reasonUnrelatedKeyID       = "UnrelatedKeyIdInToken"
)

// tokenFault tells what to do when the provider refuses the request on account of
// the provider token.
type tokenFault int

const (
	// tokenFine: the answer says nothing about the token.
	tokenFine tokenFault = iota
	// tokenRenew: the provider says the token is expired or invalid; renew it and retry once.
	tokenRenew
	// tokenReconnect: the provider ties the connection to another key; open a new connection and retry once.
	tokenReconnect
)

// classify maps the provider's answer to the relay's typed result.
//
// handed_off is false only for answers that say the push was not accepted and
// carry no chance that it is on its way: a 4xx refusal, and a 503, which the
// provider documents as "shutting down / unavailable". A 500 and every unknown
// status, reason or body may come from a provider that already took the push,
// so they report handed_off true: an alert is then never retried by a server.
func classify(status int, reason string, retryAfter time.Duration) (core.Result, tokenFault) {
	switch status {
	case http.StatusOK:
		return core.Accepted(), tokenFine
	case http.StatusBadRequest:
		return classify400(reason), tokenFine
	case http.StatusForbidden:
		// Every 403 is a fault of the relay's own credentials or key; none of them took the push.
		switch reason {
		case reasonExpiredProviderToken, reasonInvalidProviderToken:
			return core.Unavailable(false), tokenRenew
		case reasonUnrelatedKeyID:
			return core.Unavailable(false), tokenReconnect
		}
		return core.Unavailable(false), tokenFine
	case http.StatusNotFound:
		if reason == "BadPath" {
			return core.Rejected(core.ReasonBadToken), tokenFine
		}
	case http.StatusMethodNotAllowed:
		if reason == "MethodNotAllowed" {
			return core.Unavailable(false), tokenFine
		}
	case http.StatusGone:
		// Unregistered and ExpiredToken; the status alone says the token is no longer active.
		return core.TokenInvalid(), tokenFine
	case http.StatusRequestEntityTooLarge:
		return core.Rejected(core.ReasonTooLarge), tokenFine
	case http.StatusTooManyRequests:
		if reason == "TooManyProviderTokenUpdates" {
			return core.Unavailable(false), tokenFine // our own renewal rate; nothing was accepted
		}
		return core.RateLimited(retryAfter), tokenFine
	case http.StatusServiceUnavailable:
		return core.Unavailable(false), tokenFine
	}
	return core.Unavailable(true), tokenFine
}

func classify400(reason string) core.Result {
	switch reason {
	case "BadDeviceToken", "DeviceTokenNotForTopic":
		// The token is unknown, or belongs to another environment or topic.
		return core.TokenInvalid()
	case "BadCollapseId", "BadExpirationDate", "BadPriority":
		return core.Rejected(core.ReasonBadDelivery)
	case "PayloadEmpty":
		return core.Rejected(core.ReasonBadBody)
	case "MissingDeviceToken":
		return core.Rejected(core.ReasonBadToken)
	case "BadTopic", "MissingTopic", "TopicDisallowed", "InvalidPushType", "BadMessageId", "DuplicateHeaders":
		// Headers the adapter derives from its own configuration: a fault of the relay, not of
		// the envelope, so the server is not told to give up on the envelope.
		return core.Unavailable(false)
	}
	// IdleTimeout and anything unknown.
	return core.Unavailable(true)
}
