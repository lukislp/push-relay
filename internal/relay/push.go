package relay

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// Gateways maps a platform to the gateway that delivers its pushes. A second platform is one more entry.
type Gateways map[core.Platform]ports.PushGateway

// ErrBadHost means the configured public host cannot be part of a signed message.
var ErrBadHost = errors.New("relay: the public host is not a valid host name")

// Push is the use case behind POST /v1/push.
type Push struct {
	profile  *core.Profile
	rings    *KeyRings
	clock    ports.Clock
	host     string
	gateways Gateways
}

// NewPush returns the use case. host is the public host name of this instance, the
// value the servers sign (README, section 6.1). It comes from configuration and is
// the only host the use case ever verifies against: a request can name no other.
// The gateways map is copied.
func NewPush(profile *core.Profile, rings *KeyRings, clock ports.Clock, host string, gateways Gateways) (*Push, error) {
	if !core.ValidHost(host) {
		return nil, ErrBadHost
	}
	return &Push{profile: profile, rings: rings, clock: clock, host: host, gateways: maps.Clone(gateways)}, nil
}

// Run verifies one envelope and hands the resulting push to the gateway of its
// platform. signature is the value of the Relay-Signature header and body the exact
// request body. The answer is always a typed result:
//
//   - whatever core.Verifier.Verify refuses, as it refuses it;
//   - unavailable with handed_off false when the ticket ring cannot be loaded or no
//     gateway is registered for the platform: nothing reached a provider;
//   - the gateway's verdict, when it is one a gateway may give (ports.PushGateway);
//   - unavailable with handed_off true when the gateway returns an error (it cannot say
//     what happened) or a result it may not give: the push may be on its way, and an
//     alert must not be retried. A gateway that knows nothing was sent returns
//     unavailable with handed_off false and a nil error, and that passes through.
func (p *Push) Run(ctx context.Context, signature string, body []byte) core.Result {
	ring, err := p.rings.Ring(ctx, core.PurposeTicket)
	if err != nil {
		return core.Unavailable(false)
	}
	verifier, err := core.NewVerifier(p.profile, ring)
	if err != nil {
		return core.Unavailable(false)
	}
	push, err := verifier.Verify(core.EnvelopeRequest{Host: p.host, Signature: signature, Body: body}, p.clock.Now())
	if err != nil {
		return resultOf(err)
	}
	gw := p.gateways[push.Platform]
	if gw == nil {
		return core.Unavailable(false)
	}
	res, err := gw.Deliver(ctx, push)
	if err != nil || !GatewayMayReturn(res) {
		return core.Unavailable(true)
	}
	return res
}

// GatewayMayReturn reports whether res is a verdict a gateway is allowed to give: the
// list of ports.PushGateway, enforced here and nowhere else. A rejected result is
// allowed only with a reason of ports.GatewayRefusals and always means "not delivered".
func GatewayMayReturn(res core.Result) bool {
	switch res.Code {
	case core.ResultAccepted, core.ResultTokenInvalid, core.ResultUnavailable:
		return true
	case core.ResultRateLimited:
		return res.RetryAfter >= 0
	case core.ResultRejected:
		return slices.Contains(ports.GatewayRefusals(), res.Reason)
	default:
		return false
	}
}
