package relay

import (
	"context"
	"errors"
	"io"
	"maps"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// Verifiers maps a platform to the verifier of its device proofs. A second platform is one more entry.
type Verifiers map[core.Platform]ports.AttestationVerifier

// Register is the use case behind POST /v1/register: a first registration and a
// renewal in one. It issues a ticket only after a verifier accepted the proof; there
// is no path around that call.
type Register struct {
	profile   *core.Profile
	rings     *KeyRings
	clock     ports.Clock
	rnd       io.Reader
	verifiers Verifiers
}

// NewRegister returns the use case. The verifiers map is copied.
func NewRegister(profile *core.Profile, rings *KeyRings, clock ports.Clock, rnd io.Reader, verifiers Verifiers) *Register {
	return &Register{profile: profile, rings: rings, clock: clock, rnd: rnd, verifiers: maps.Clone(verifiers)}
}

// Issued is a successful registration: the sealed ticket and the device reference.
type Issued struct {
	// Ticket is the sealed ticket string.
	Ticket string
	// DeviceRef is the device reference for the ticket's server and token.
	DeviceRef string
	// ExpiresAt is when the ticket expires.
	ExpiresAt time.Time
}

// RegisterOutcome is the answer of Run. Issued is set exactly when Result is accepted.
type RegisterOutcome struct {
	// Issued is the new ticket on success, else nil.
	Issued *Issued
	// Result is core.Accepted() on success, else the typed refusal.
	Result core.Result
}

func refused(r core.Result) RegisterOutcome { return RegisterOutcome{Result: r} }

// Run registers a device or renews its ticket. body is the exact body of POST
// /v1/register (core.ParseRegisterRequest describes the wrapper). The steps run in
// this order and the first failure is the answer:
//
//  1. the wrapper: size, JSON syntax, members (rejected: too_large, malformed,
//     duplicate_key, unknown_field);
//  2. the challenge (rejected: bad_challenge, or challenge_expired for an authentic one);
//  3. the registration inside the wrapper against the profile (rejected, with the
//     reasons of core.ParseRegistration; the proof must match it: a registration with a
//     previous ticket needs an assertion, one without needs an attestation, else malformed);
//  4. the proof. First registration: the verifier attests a public key (rejected:
//     bad_attestation). Renewal: the previous ticket must open, be renewable and be for the
//     same app, platform and environment (ticket_invalid), and the verifier checks the
//     assertion against the key inside it (rejected: bad_assertion);
//  5. the new ticket is sealed with the same attested key. The token and the server
//     of a renewal may differ from the old ticket's.
//
// A key ring that cannot be loaded, a platform without a verifier, and a verifier that
// cannot decide (any error but ports.ErrProofInvalid) all end as unavailable with
// handed_off false; nothing is issued.
func (r *Register) Run(ctx context.Context, body []byte) RegisterOutcome {
	req, err := core.ParseRegisterRequest(body)
	if err != nil {
		return refused(resultOf(err))
	}

	challengeRing, err := r.rings.Ring(ctx, core.PurposeChallenge)
	if err != nil {
		return refused(core.Unavailable(false))
	}
	now := r.clock.Now()
	switch err := core.VerifyChallenge(challengeRing, now, req.Challenge); {
	case err == nil:
	case errors.Is(err, core.ErrChallengeExpired):
		return refused(core.Rejected(core.ReasonChallengeExpired))
	default:
		return refused(core.Rejected(core.ReasonBadChallenge))
	}

	reg, err := core.ParseRegistration(r.profile, req.Request)
	if err != nil {
		return refused(resultOf(err))
	}
	if reg.IsRenewal() != req.IsRenewal() {
		return refused(core.Rejected(core.ReasonMalformed))
	}

	ticketRing, err := r.rings.Ring(ctx, core.PurposeTicket)
	if err != nil {
		return refused(core.Unavailable(false))
	}
	refRing, err := r.rings.Ring(ctx, core.PurposeDeviceRef)
	if err != nil {
		return refused(core.Unavailable(false))
	}

	// Only the proof differs between the two paths; everything after it is common.
	var (
		key []byte
		res core.Result
	)
	if req.IsRenewal() {
		key, res = r.proveRenewal(ctx, ticketRing, reg, req, now)
	} else {
		key, res = r.proveFirst(ctx, reg, req)
	}
	if res.Code != core.ResultAccepted {
		return refused(res)
	}

	ticket, err := core.NewTicket(reg, key, now)
	if err != nil { // a verifier returned a key of an impossible length
		return refused(core.Unavailable(false))
	}
	sealed, err := core.SealTicket(ticketRing, ticket, r.rnd)
	if err != nil {
		return refused(core.Unavailable(false))
	}
	ref, err := core.DeviceRef(refRing, now, reg.Platform, reg.ServerID, reg.Token)
	if err != nil {
		return refused(core.Unavailable(false))
	}
	return RegisterOutcome{
		Issued: &Issued{Ticket: sealed, DeviceRef: ref, ExpiresAt: ticket.ExpiresAt},
		Result: core.Accepted(),
	}
}

// identityOf builds the identity a proof is checked against from the profile.
func (r *Register) identityOf(platform core.Platform) (ports.AppIdentity, bool) {
	pp, ok := r.profile.Platform(platform)
	if !ok {
		return ports.AppIdentity{}, false
	}
	return ports.AppIdentity{TeamID: pp.TeamID, BundleID: pp.BundleID, Environment: pp.AttestEnvironment}, true
}

// proveFirst verifies the attestation of a first registration and returns the attested key.
func (r *Register) proveFirst(ctx context.Context, reg core.Registration, req core.RegisterRequest) ([]byte, core.Result) {
	v, app, res := r.verifierFor(reg.Platform)
	if v == nil {
		return nil, res
	}
	key, err := v.VerifyAttestation(ctx, req.Attestation, core.AttestationHash(req.Challenge, req.Request), app)
	if err != nil {
		return nil, proofFailure(err, core.ReasonBadAttestation)
	}
	return key, core.Accepted()
}

// proveRenewal opens the previous ticket, checks it may be renewed for this request and
// verifies the assertion against the key inside it. It returns that key.
func (r *Register) proveRenewal(ctx context.Context, ring *core.KeyRing, reg core.Registration, req core.RegisterRequest, now time.Time) ([]byte, core.Result) {
	old, err := core.OpenTicket(ring, now, reg.Ticket)
	if err != nil && !errors.Is(err, core.ErrTicketExpired) {
		return nil, core.TicketInvalid()
	}
	// An expired ticket is authentic: it is renewable for a while after its expiry.
	if !old.Renewable(now) || old.App != reg.App || old.Platform != reg.Platform || old.Environment != reg.Environment {
		return nil, core.TicketInvalid()
	}
	v, app, res := r.verifierFor(reg.Platform)
	if v == nil {
		return nil, res
	}
	if err := v.VerifyAssertion(ctx, req.Assertion, core.AttestationHash(req.Challenge, req.Request), old.AttestedKey, app); err != nil {
		return nil, proofFailure(err, core.ReasonBadAssertion)
	}
	return old.AttestedKey, core.Accepted()
}

// verifierFor returns the verifier and the identity for a platform, or the refusal to give.
func (r *Register) verifierFor(platform core.Platform) (ports.AttestationVerifier, ports.AppIdentity, core.Result) {
	app, ok := r.identityOf(platform)
	v := r.verifiers[platform]
	if !ok || v == nil {
		return nil, ports.AppIdentity{}, core.Unavailable(false)
	}
	return v, app, core.Accepted()
}

// proofFailure maps the error of a verifier: a proof that does not verify is a
// refusal of the request, anything else means no verdict was possible.
func proofFailure(err error, reason core.Reason) core.Result {
	if errors.Is(err, ports.ErrProofInvalid) {
		return core.Rejected(reason)
	}
	return core.Unavailable(false)
}

// resultOf returns the typed result inside a *core.Failure. Any other error cannot
// come from the core's parsers; it reads as unavailable, with nothing handed off.
func resultOf(err error) core.Result {
	var f *core.Failure
	if errors.As(err, &f) {
		return f.Result
	}
	return core.Unavailable(false)
}
