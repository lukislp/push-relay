// Package ports declares the interfaces the application layer (internal/relay) and
// the adapters meet at, and the plain types those interfaces use. It holds nothing
// else: no behaviour, no I/O, and no import beyond the standard library and the core.
//
// An adapter implements a port; the application layer calls it; neither imports
// the other. Randomness is not a port: it is an io.Reader handed to the code that
// needs it (crypto/rand.Reader in production), so a test can supply a fixed one.
package ports

import (
	"context"
	"errors"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// Key type names. They are the names of docs/ops/aws-setup.md, section 4, and of
// infra/README.md: a key source addresses one kind of key by its type name, and
// the infrastructure grants a function access by the same names. Provider key
// types ("apns-production" and so on) are named by the gateway adapter that asks
// for them; the application layer never does.
const (
	// KeyTypeTicket is the AES-256-GCM key that seals tickets.
	KeyTypeTicket = "ticket"
	// KeyTypeChallenge is the HMAC-SHA-256 key that authenticates challenges.
	KeyTypeChallenge = "challenge"
	// KeyTypeDeviceRef is the HMAC-SHA-256 key that derives device references.
	KeyTypeDeviceRef = "device-ref"
)

// ValidKeyType reports whether s is a well-formed key type name: 1..64 characters of
// lower-case letters, digits and single hyphens between them. Key sources check it
// before they use a name in an environment variable or a path.
func ValidKeyType(s string) bool {
	if len(s) == 0 || len(s) > 64 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && s[i-1] != '-':
		default:
			return false
		}
	}
	return true
}

// Clock is the only source of time for the application layer, so tests can fix it.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
}

// ErrNoKeys is returned (possibly wrapped) by a KeySource that holds no key of the
// requested type. It is a different failure from "the store could not be reached".
var ErrNoKeys = errors.New("ports: no keys of this type")

// KeySource hands out the key material of one key type.
//
// Keys returns every key of the type as a map from key id (kid) to the key bytes.
// For the symmetric types above each value is exactly core.KeyLen bytes; for a
// provider key type the bytes are whatever the provider's key file holds. The
// caller owns the returned bytes. An implementation:
//
//   - validates what it returns and never includes key bytes in an error;
//   - never logs key material or key ids;
//   - returns an error wrapping ErrNoKeys when it holds no key of the type, and
//     an empty map is never a successful answer;
//   - is safe for concurrent use.
//
// Which kid signs is not the source's business: the application layer picks the
// highest activated kid (a kid carries its activation date, see core.ParseKID; one
// that is not yet active is accepted but does not sign) and accepts all of them.
// The provider key types are the exception: the gateway picks the highest kid in
// byte order.
type KeySource interface {
	// Keys returns the keys of keyType.
	Keys(ctx context.Context, keyType string) (map[string][]byte, error)
}

// PushGateway delivers one validated push to a push provider. One gateway serves
// one platform; the application layer selects it by core.Push.Platform.
//
// Deliver returns the provider's verdict as a typed core.Result. The results a
// gateway may return are:
//
//   - core.Accepted(): the provider took the push;
//   - core.TokenInvalid(): the provider no longer knows the token;
//   - core.RateLimited(d) with d >= 0: the provider asked the relay to slow down;
//   - core.Unavailable(handedOff): the provider could not take the push;
//   - core.Rejected(reason) with one of the reasons of GatewayRefusals.
//
// A gateway's rejected is always "not delivered": either the gateway refused the push
// before it sent anything (its own check of the push found a defect), or the provider
// answered that it did not take the push because of a defect of the push. It is never a
// verdict on the ticket, the signature, the clock or a registration. The reasons are
// those that describe the push as it was handed over: too_large, malformed, bad_body,
// bad_state, event_not_allowed, bad_delivery, bad_id, bad_token, bad_platform,
// bad_environment, type_not_allowed and urgency_not_allowed. The caller passes them on
// unchanged, so a server sees which part of its push to fix.
//
// Any other result, a zero Result included, and any other reason is treated by the
// caller as core.Unavailable(true): a gateway must not invent a ticket or clock
// verdict, and a result outside this list means the gateway misbehaved, so the push may
// be on its way.
//
// The handed_off guarantee. core.Unavailable(handedOff) tells the server whether it
// may retry. An implementation MUST set handedOff to true as soon as any byte of the
// request to the provider may have been sent: after the connection was established
// and the request started, on a timeout, on a reset, on any answer that is not a
// definite refusal. It may set it to false only when it can prove that nothing
// reached the provider (it never dialled, the dial failed, the provider's own
// throttling refused the call before it was processed). A server that sees false
// retries an alert, so a wrong false can show one notification twice.
//
// Nothing sent is a verdict, not an error. A gateway that knows nothing was sent (it
// could not obtain the credentials it signs with, or refused the push before it began
// to write the request) returns core.Unavailable(false) with a nil error. A non-nil
// error means the gateway cannot say what happened (a bug, a state it cannot account
// for); the caller then answers core.Unavailable(true), the safe reading, whatever
// result came with the error. The push holds the device token: a gateway reveals it
// only to the provider and never writes it to a log or an error.
type PushGateway interface {
	// Deliver sends the push.
	Deliver(ctx context.Context, push core.Push) (core.Result, error)
}

// GatewayRefusals returns the reasons with which a PushGateway may return a rejected
// result (see PushGateway). It is the one place the list exists in code: the
// application layer enforces it and the adapters are tested against it.
func GatewayRefusals() []core.Reason {
	return []core.Reason{
		core.ReasonTooLarge,
		core.ReasonMalformed,
		core.ReasonBadBody,
		core.ReasonBadState,
		core.ReasonEventNotAllowed,
		core.ReasonBadDelivery,
		core.ReasonBadID,
		core.ReasonBadToken,
		core.ReasonBadPlatform,
		core.ReasonBadEnvironment,
		core.ReasonTypeNotAllowed,
		core.ReasonUrgencyNotAllowed,
	}
}

// AppIdentity is what a device proof is checked against: the identity of the app
// as the profile states it, in neutral terms.
type AppIdentity struct {
	// TeamID is the publisher's team identifier (the profile's team_id).
	TeamID string
	// BundleID is the app's bundle identifier (the profile's bundle_id).
	BundleID string
	// Environment is the proof environment the relay accepts (the profile's
	// attest_environment).
	Environment core.Environment
}

// ErrProofInvalid is returned (possibly wrapped) by an AttestationVerifier when the
// proof does not verify: wrong signature, chain, hash, identity or environment. Any
// other error means the verifier could not decide (a trust anchor or a network
// resource was unavailable); the caller then answers core.Unavailable(false).
var ErrProofInvalid = errors.New("ports: proof does not verify")

// AttestationVerifier checks proof that a registration comes from a genuine
// instance of the app. One verifier serves one platform.
//
// hash is core.AttestationHash(challenge, exact registration bytes): the value the
// device's proof must cover. The relay has already checked the challenge and parsed
// the registration; the verifier checks the proof only. An implementation never
// logs or returns the proof, the hash or a key in an error.
type AttestationVerifier interface {
	// VerifyAttestation checks the attestation of a first registration and returns the
	// public key it attests, raw bytes, 16 to 256 of them. A proof that does not verify
	// yields an error wrapping ErrProofInvalid.
	VerifyAttestation(ctx context.Context, attestation []byte, hash [32]byte, app AppIdentity) (publicKey []byte, err error)

	// VerifyAssertion checks the assertion of a renewal against the public key the
	// device attested earlier (taken from its previous ticket). A proof that does not
	// verify yields an error wrapping ErrProofInvalid.
	VerifyAssertion(ctx context.Context, assertion []byte, hash [32]byte, publicKey []byte, app AppIdentity) error
}
