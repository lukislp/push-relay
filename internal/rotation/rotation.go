// Package rotation is the pure planner of the key rotation tool (ADR 0002). It turns
// what a run observed (the relay key ids per region, the edge credential's keys and the
// edge's health) and the time into a plan, and it judges the results of the steps the
// executor takes. It reads no clock, does no I/O, holds no key value and keeps no state:
// the same observation and time always give the same plan, which is what makes a run
// safe to repeat.
//
// It imports the standard library and internal/core (the kid rules) and nothing else,
// and it names no provider: the adapters behind internal/rotationports do. Both rules
// are enforced in CI (docs/architecture.md).
package rotation

import (
	"errors"
	"fmt"
	"time"
)

// KeyType is one of the three relay key types the tool rotates. The push provider
// keys are not among them on purpose (ADR 0002: they stay manual).
type KeyType string

// The relay key types, named as in the key store's path.
const (
	Ticket    KeyType = "ticket"
	Challenge KeyType = "challenge"
	DeviceRef KeyType = "device-ref"
)

// KeyTypes lists the rotated key types in a fixed order.
var KeyTypes = []KeyType{Ticket, Challenge, DeviceRef}

// scheduled reports whether a key type rotates on the cadence. The device reference
// key rotates only on demand (ADR 0002, decision 1).
func scheduled(t KeyType) bool { return t == Ticket || t == Challenge }

// Force asks a run to rotate one thing now, regardless of the cadence.
type Force string

// The values of Force.
const (
	ForceNone      Force = "none"
	ForceEdge      Force = "edge"
	ForceTicket    Force = Force(Ticket)
	ForceChallenge Force = Force(Challenge)
	ForceDeviceRef Force = Force(DeviceRef)
)

// ParseForce reads the force input of a run.
func ParseForce(s string) (Force, error) {
	switch f := Force(s); f {
	case ForceNone, ForceEdge, ForceTicket, ForceChallenge, ForceDeviceRef:
		return f, nil
	case "":
		return ForceNone, nil
	}
	return "", errors.New("force must be one of none, edge, ticket, challenge, device-ref")
}

// Policy holds the times of ADR 0002. DefaultPolicy returns the accepted values; only
// the lead differs between scheduled runs (72 hours) and manual ones (at least 1 hour).
type Policy struct {
	// Cadence is how old the signing key of a scheduled type, and the edge key in use,
	// may get before it is replaced (decision 2: 90 days).
	Cadence time.Duration
	// Lead is how far ahead of its activation a new relay kid is staged.
	Lead time.Duration
	// RepairWindow: a kid that exists in one region only is deleted and staged afresh
	// when its activation is more than this far away; otherwise the run alerts.
	RepairWindow time.Duration
	// Retire is how long after its successor activated an old kid stays (section 3.2).
	Retire map[KeyType]time.Duration
	// Soak is how long a new edge key is in use before the old one is retired.
	Soak time.Duration
	// LastUseSlack is how long after the new edge key's creation the old key may still
	// have been used (phase B, step 1).
	LastUseSlack time.Duration
	// StaleGrace: a run fails when the edge key in use is older than Cadence plus this
	// (section 6, a schedule that came back late).
	StaleGrace time.Duration
	// TokenWarning: a run warns when the edge API token expires within this time.
	TokenWarning time.Duration
	// TokenAlert: a run fails with an alert when the edge API token expires within this
	// time (owner decision 2026-12-02), so the failure mail reaches a person. The token
	// still works then, so the rotation itself is not held.
	TokenAlert time.Duration
	// AbandonFloor: a newer edge key that is not in use is treated as left behind by an
	// interrupted phase A only when it is at least this old. A younger one may belong to
	// a run that is still proving it, and is never deleted.
	AbandonFloor time.Duration
	// LockStale: a run lock older than this belongs to a run that was killed; it is
	// reported with the command to remove it by hand, never taken over.
	LockStale time.Duration
}

// MinLead is the smallest lead a run accepts (a manual run). It is above the repair
// window, so a kid that a manual run wrote to one region only can still be repaired by
// the next run instead of blocking its key type.
const MinLead = 2 * time.Hour

// ScheduledLead is the lead of a scheduled run.
const ScheduledLead = 72 * time.Hour

const day = 24 * time.Hour

// DefaultPolicy returns the values of ADR 0002 with the scheduled lead.
func DefaultPolicy() Policy {
	return Policy{
		Cadence:      90 * day,
		Lead:         ScheduledLead,
		RepairWindow: time.Hour,
		Retire: map[KeyType]time.Duration{
			Ticket:    97 * day,
			Challenge: day,
			DeviceRef: day,
		},
		Soak:         day,
		LastUseSlack: time.Hour,
		StaleGrace:   14 * day,
		TokenWarning: 30 * day,
		TokenAlert:   14 * day,
		AbandonFloor: time.Hour,
		LockStale:    2 * time.Hour,
	}
}

// Validate refuses a policy that would break an invariant of the ADR.
func (p Policy) Validate() error {
	switch {
	case p.Lead < MinLead:
		return fmt.Errorf("the lead must be at least %s", MinLead)
	case p.Cadence <= p.Lead:
		return errors.New("the cadence must be longer than the lead")
	case p.Lead <= p.RepairWindow:
		return errors.New("the lead must be longer than the repair window")
	case p.RepairWindow <= 0 || p.Soak <= 0 || p.LastUseSlack < 0 || p.StaleGrace < 0 || p.TokenWarning < 0 ||
		p.AbandonFloor <= 0 || p.LockStale <= 0:
		return errors.New("the policy has a non-positive window")
	case p.TokenAlert <= 0 || p.TokenAlert >= p.TokenWarning:
		return errors.New("the token alert window must be positive and shorter than the token warning window")
	}
	for _, t := range KeyTypes {
		if p.Retire[t] <= 0 {
			return fmt.Errorf("the retire time of %s must be positive", t)
		}
	}
	return nil
}

// Severity grades a finding.
type Severity int

// The severities. An Alert fails the run, so a person looks at it (section 6).
const (
	Info Severity = iota + 1
	Warning
	Alert
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	case Alert:
		return "alert"
	}
	return "unknown"
}

// Finding is one line of a plan or a run. Its text names kids, times and fingerprints
// only, which are public; never a key value or an access key id.
type Finding struct {
	Severity Severity
	Text     string
}

func info(format string, a ...any) Finding {
	return Finding{Severity: Info, Text: fmt.Sprintf(format, a...)}
}

func warn(format string, a ...any) Finding {
	return Finding{Severity: Warning, Text: fmt.Sprintf(format, a...)}
}

func alert(format string, a ...any) Finding {
	return Finding{Severity: Alert, Text: fmt.Sprintf(format, a...)}
}

// HasAlert reports whether any finding is an alert.
func HasAlert(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity == Alert {
			return true
		}
	}
	return false
}

// LockVerdict judges the run lock a run observed before it acts.
type LockVerdict int

// The verdicts.
const (
	// LockFree: no lock exists; take it.
	LockFree LockVerdict = iota + 1
	// LockHeld: another run holds it; change nothing.
	LockHeld
	// LockStale: a lock older than Policy.LockStale is left by a run that was killed.
	// It is not taken over (removing and taking are two calls, so two runs could both
	// win): the run changes nothing and a person removes it.
	LockStale
)

// JudgeLock decides on an observed lock. since is when it was written. A lock from the
// future (clock skew) counts as held.
func JudgeLock(exists bool, since, now time.Time, p Policy) LockVerdict {
	switch {
	case !exists:
		return LockFree
	case now.Sub(since) > p.LockStale:
		return LockStale
	}
	return LockHeld
}

// stamp formats a time for a finding.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
