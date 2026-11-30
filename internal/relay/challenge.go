package relay

import (
	"context"
	"io"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// Challenge is the use case behind POST /v1/challenge.
type Challenge struct {
	rings *KeyRings
	clock ports.Clock
	rnd   io.Reader
}

// NewChallenge returns the use case. rnd is the source of the challenge nonce.
func NewChallenge(rings *KeyRings, clock ports.Clock, rnd io.Reader) *Challenge {
	return &Challenge{rings: rings, clock: clock, rnd: rnd}
}

// ChallengeOutcome is the answer of Issue. Challenge is set exactly when Result is accepted.
type ChallengeOutcome struct {
	// Challenge is the stateless challenge string.
	Challenge string
	// Result is core.Accepted() on success, else the typed refusal.
	Result core.Result
}

// Issue returns a fresh challenge signed with the current challenge key. Nothing is
// stored. If the key ring or the randomness is not there, the answer is
// unavailable with handed_off false: nothing reached any provider.
func (c *Challenge) Issue(ctx context.Context) ChallengeOutcome {
	ring, err := c.rings.Ring(ctx, core.PurposeChallenge)
	if err != nil {
		return ChallengeOutcome{Result: core.Unavailable(false)}
	}
	s, err := core.IssueChallenge(ring, c.clock.Now(), c.rnd)
	if err != nil {
		return ChallengeOutcome{Result: core.Unavailable(false)}
	}
	return ChallengeOutcome{Challenge: s, Result: core.Accepted()}
}
