package rotation

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"
	"time"
)

// FingerprintLen is the length of a credential fingerprint.
const FingerprintLen = 8

// Fingerprint is the public name of an edge access key (ADR 0002, section 4.1): the
// first 8 characters of b64(SHA-256(access key id)), b64 being base64url without
// padding as everywhere in the contract. The edge's /healthz shows the fingerprint of
// the key it signs with, so a run can see which key is in use without a secret.
func Fingerprint(accessKeyID string) string {
	sum := sha256.Sum256([]byte(accessKeyID))
	return base64.RawURLEncoding.EncodeToString(sum[:])[:FingerprintLen]
}

// EdgeKey is the metadata of one access key of the edge credential's user. ID is an
// identifier, not a secret, but it is masked in the run's log and never printed: every
// text shows the fingerprint instead.
type EdgeKey struct {
	ID          string
	Fingerprint string
	Active      bool
	Created     time.Time
}

// EdgeHealth is what the edge's /healthz said.
type EdgeHealth struct {
	// Reachable is false when no answer with a readable body came back.
	Reachable bool
	// Status is "ok", "degraded" or "down".
	Status string
	// Credential is the fingerprint of the key the edge signs with; empty when the
	// edge does not report one.
	Credential string
}

// OK reports whether the edge is healthy.
func (h EdgeHealth) OK() bool { return h.Reachable && h.Status == "ok" }

// TokenState is what the edge API token's own check said.
type TokenState struct {
	// Checked is false when the run did not look (no edge scope).
	Checked bool
	// Active is the token's status.
	Active bool
	// Expires is its end date; zero when it has none.
	Expires time.Time
	// RenewHint says how a person replaces the token. The adapter that checked it
	// supplies it (it names the provider and the command); the planner only repeats it
	// in the alert.
	RenewHint string
}

// SecretState says which credential secrets the edge holds (names only).
type SecretState struct {
	// Checked is false when the run did not look.
	Checked bool
	// Combined: the one combined credential secret exists. When it does, the edge
	// signs with it and ignores the legacy pair.
	Combined bool
	// Legacy: at least one secret of the old separate pair still exists.
	Legacy bool
	// DeployedIsLatest: the edge serves one version at 100 %, and it is the latest
	// version, the one Combined and Legacy describe. After a rollback the deployed
	// version can be an older one that still signs with the legacy pair.
	DeployedIsLatest bool
	// LatestHint says how a person makes the intended version the latest one again.
	// The adapter that observed the secrets supplies it (it names the provider and the
	// commands); the planner only repeats it in the alert.
	LatestHint string
}

// EdgeObservation is everything the edge state machine decides on.
type EdgeObservation struct {
	Keys    []EdgeKey
	Health  EdgeHealth
	Token   TokenState
	Secrets SecretState
}

// EdgeDecision is the action of one run (section 4.2).
type EdgeDecision int

// The decisions.
const (
	// EdgeNothing: nothing to do (current, or soaking).
	EdgeNothing EdgeDecision = iota + 1
	// EdgePhaseA: create, prove and swap in a new key.
	EdgePhaseA
	// EdgePhaseB: retire the old key after the soak.
	EdgePhaseB
	// EdgeDeleteAbandoned: a phase A died before the swap; delete the unused newer
	// key, then decide again.
	EdgeDeleteAbandoned
	// EdgeHold: change nothing and alert.
	EdgeHold
)

func (d EdgeDecision) String() string {
	switch d {
	case EdgeNothing:
		return "nothing to do"
	case EdgePhaseA:
		return "phase A: create, prove and swap in a new key"
	case EdgePhaseB:
		return "phase B: retire the old key"
	case EdgeDeleteAbandoned:
		return "delete the newer key left by an interrupted phase A, then decide again"
	case EdgeHold:
		return "change nothing (alert)"
	}
	return "unknown"
}

// EdgePlan is the decision with the keys it concerns.
type EdgePlan struct {
	Decision EdgeDecision
	// InUse is the key the edge signs with (phase A: the key that is replaced).
	InUse EdgeKey
	// Other is the second key: the old one in phase B, the abandoned one for
	// EdgeDeleteAbandoned.
	Other EdgeKey
	// CleanupLegacy: the combined secret is in use and the legacy pair still exists;
	// delete the pair. Set only when nothing else is in flux.
	CleanupLegacy bool
	Findings      []Finding
}

// PlanEdge runs the state machine of section 4.2 on one observation. It is pure.
func PlanEdge(obs EdgeObservation, now time.Time, p Policy, force bool) EdgePlan {
	plan := latestGuard(edgeState(obs, now, p, force), obs.Secrets)
	token := tokenFindings(obs.Token, now, p)
	plan.Findings = append(plan.Findings, token...)
	if !tokenUsable(obs.Token, now) {
		// Without a working token no swap can be made or undone: change nothing. A
		// stale key, by contrast, still gets its phase A, and the run fails anyway. A
		// token that is only close to its end still works, so its alert (below) fails
		// the run without holding the rotation.
		plan.Decision = EdgeHold
	}
	plan.CleanupLegacy, plan.Findings = legacyCleanup(plan, obs, plan.Findings)
	return plan
}

// latestGuard is the check on the deployed version (audit findings F-05, F-06). Storing
// a credential and deleting a secret both build on the latest version and deploy it.
// While the edge serves an older version (a rollback) a swap would therefore bring the
// latest version's code back, unreviewed, and after a rolled-back phase A the latest
// version holds a credential that names a deleted key. So an observed deployment that is
// not the latest raises an alert on every run, and phase A and phase B change nothing
// until a person has made the intended version the latest again. The key deletes that
// follow a failed run, and the relay keys, do not depend on the version and go on.
func latestGuard(plan EdgePlan, s SecretState) EdgePlan {
	if !s.Checked || s.DeployedIsLatest {
		return plan
	}
	text := "edge: the deployed version is not the latest one (a rollback?). A secret change deploys the latest version, " +
		"so a rotation, or any later deploy, would bring that version back, and it may hold a credential that names a deleted key."
	if plan.Decision == EdgePhaseA || plan.Decision == EdgePhaseB {
		plan.Decision = EdgeHold
		text += " Phase A and B change nothing until the intended version is the latest."
	}
	if s.LatestHint != "" {
		text += " " + s.LatestHint
	}
	plan.Findings = append(plan.Findings, alert("%s", text))
	return plan
}

// legacyCleanup decides whether the legacy secret pair may be deleted. Every one of
// these must hold: the run changes nothing else; the edge is ok and signs with the key
// in use (both part of EdgeNothing); the deployed version is a single version at 100 %
// and is the latest one; and that latest version holds the combined secret. Deleting a
// secret deploys the latest version, so the latest one must be what already serves.
func legacyCleanup(plan EdgePlan, obs EdgeObservation, fs []Finding) (bool, []Finding) {
	s := obs.Secrets
	if plan.Decision != EdgeNothing || !s.Checked || !s.Legacy {
		return false, fs
	}
	switch {
	case !s.Combined:
		return false, append(fs, info("edge: the legacy secret pair is the edge's credential; it stays"))
	case !s.DeployedIsLatest:
		return false, append(fs, info("edge: the legacy secret pair stays: the deployed version is not the latest one (after a rollback?)"))
	case obs.Health.Credential != plan.InUse.Fingerprint || !obs.Health.OK():
		return false, append(fs, info("edge: the legacy secret pair stays: the edge does not report the key in use"))
	}
	return true, append(fs, info("edge: the deployed latest version uses the combined credential; the legacy secret pair is deleted"))
}

func hold(format string, a ...any) EdgePlan {
	return EdgePlan{Decision: EdgeHold, Findings: []Finding{alert(format, a...)}}
}

func edgeState(obs EdgeObservation, now time.Time, p Policy, force bool) EdgePlan {
	h := obs.Health
	switch {
	case !h.Reachable:
		return hold("edge: /healthz did not answer")
	case h.Status != "ok":
		return hold("edge: /healthz status is %q, not ok", h.Status)
	case h.Credential == "":
		return hold("edge: /healthz reports no credential fingerprint (the edge does not carry the combined credential secret yet)")
	}
	keys := append([]EdgeKey(nil), obs.Keys...)
	sort.Slice(keys, func(i, j int) bool { return keys[i].Created.Before(keys[j].Created) })
	for _, k := range keys {
		if k.Fingerprint == "" || k.Fingerprint != Fingerprint(k.ID) {
			return hold("edge: a key's fingerprint does not match its id")
		}
	}

	switch len(keys) {
	case 0:
		return hold("edge: the edge user has no access key")
	case 1:
		k := keys[0]
		switch {
		case k.Fingerprint != h.Credential:
			return hold("edge: the edge signs with %s, which is not the user's key %s", h.Credential, k.Fingerprint)
		case !k.Active:
			return hold("edge: the key in use, %s, is inactive", k.Fingerprint)
		}
		plan := EdgePlan{InUse: k}
		age := now.Sub(k.Created)
		if f, stale := staleness(k, age, p); stale {
			plan.Findings = append(plan.Findings, f)
		}
		if force || age >= p.Cadence {
			plan.Decision = EdgePhaseA
			plan.Findings = append(plan.Findings, info("edge: key %s is %s old; it is replaced", k.Fingerprint, days(age)))
			return plan
		}
		plan.Decision = EdgeNothing
		plan.Findings = append(plan.Findings, info("edge: key %s in use, %s old, due at %s", k.Fingerprint, days(age), stamp(k.Created.Add(p.Cadence))))
		return plan
	case 2:
		older, newer := keys[0], keys[1]
		if !older.Created.Before(newer.Created) {
			return hold("edge: the two keys have the same creation time")
		}
		oldInUse := older.Fingerprint == h.Credential
		newInUse := newer.Fingerprint == h.Credential
		switch {
		case oldInUse && newInUse:
			return hold("edge: both keys have the fingerprint %s", h.Credential)
		case newInUse:
			if !newer.Active {
				return hold("edge: the key in use, %s, is inactive", newer.Fingerprint)
			}
			plan := EdgePlan{InUse: newer, Other: older}
			age := now.Sub(newer.Created)
			if f, stale := staleness(newer, age, p); stale {
				plan.Findings = append(plan.Findings, f)
			}
			if age >= p.Soak {
				plan.Decision = EdgePhaseB
				plan.Findings = append(plan.Findings, info("edge: key %s in use for %s; the old key %s is retired", newer.Fingerprint, days(age), older.Fingerprint))
				return plan
			}
			plan.Decision = EdgeNothing
			plan.Findings = append(plan.Findings, info("edge: key %s soaking until %s; the old key %s stays active", newer.Fingerprint, stamp(newer.Created.Add(p.Soak)), older.Fingerprint))
			return plan
		case oldInUse:
			if !older.Active {
				return hold("edge: the key in use, %s, is inactive", older.Fingerprint)
			}
			if age := now.Sub(newer.Created); age < p.AbandonFloor {
				// It may belong to a run that is proving it right now; deleting it
				// would pull the key from under that run's swap.
				return hold("edge: key %s was created %s ago and is not in use; another run may be swapping it in, so nothing is changed",
					newer.Fingerprint, days(age))
			}
			return EdgePlan{Decision: EdgeDeleteAbandoned, InUse: older, Other: newer, Findings: []Finding{
				info("edge: key %s was created %s ago and never swapped in; it is deleted if it was never used", newer.Fingerprint, days(now.Sub(newer.Created))),
			}}
		}
		return hold("edge: the edge signs with %s, which matches neither key", h.Credential)
	}
	return hold("edge: the edge user has %d access keys", len(keys))
}

func staleness(k EdgeKey, age time.Duration, p Policy) (Finding, bool) {
	if age > p.Cadence+p.StaleGrace {
		return alert("edge: the key in use, %s, is %s old: more than the cadence plus %s; check the schedule", k.Fingerprint, days(age), days(p.StaleGrace)), true
	}
	return Finding{}, false
}

// tokenUsable reports whether the token can still make calls: it is active and has not
// reached its end date. A token that was not checked is not judged here.
func tokenUsable(t TokenState, now time.Time) bool {
	if !t.Checked {
		return true
	}
	return t.Active && (t.Expires.IsZero() || t.Expires.After(now))
}

// tokenFindings grades the API token. Within TokenAlert of its end it is an alert: the
// run fails so a person creates a new token, but the token still works, so the rotation
// is not held (see PlanEdge). Within TokenWarning it is a warning.
func tokenFindings(t TokenState, now time.Time, p Policy) []Finding {
	switch {
	case !t.Checked:
		return nil
	case !t.Active:
		return []Finding{alert("edge: the API token is not active")}
	case t.Expires.IsZero():
		return nil
	case !t.Expires.After(now):
		return []Finding{alert("edge: the API token expired at %s and the rotation cannot run.%s", stamp(t.Expires), renewHint(t))}
	case !t.Expires.After(now.Add(p.TokenAlert)):
		return []Finding{alert("edge: the API token expires at %s and the rotation stops working then.%s", stamp(t.Expires), renewHint(t))}
	case !t.Expires.After(now.Add(p.TokenWarning)):
		return []Finding{warn("edge: the API token expires at %s; create a new one", stamp(t.Expires))}
	}
	return nil
}

// renewHint is the adapter's text on replacing the token, ready to follow a sentence.
func renewHint(t TokenState) string {
	if t.RenewHint == "" {
		return " Create a new token and replace the old one."
	}
	return " " + t.RenewHint
}

func days(d time.Duration) string {
	if d < 2*day {
		return fmt.Sprintf("%.1f hours", d.Hours())
	}
	return fmt.Sprintf("%d days", int(d/day))
}

// SwapVerdict judges what the edge's /healthz says after the credential was swapped.
type SwapVerdict int

// The verdicts.
const (
	// SwapConfirmed: the edge is healthy and signs with the new key.
	SwapConfirmed SwapVerdict = iota + 1
	// SwapNotApplied: the edge is healthy and still signs with the old key.
	SwapNotApplied
	// SwapUnconfirmed: anything else.
	SwapUnconfirmed
)

// JudgeSwap compares the edge's health with the two fingerprints.
func JudgeSwap(h EdgeHealth, oldFP, newFP string) SwapVerdict {
	switch {
	case h.OK() && h.Credential == newFP:
		return SwapConfirmed
	case h.OK() && h.Credential == oldFP:
		return SwapNotApplied
	}
	return SwapUnconfirmed
}

// ProbeResult is the expected typed result of the probe envelope: its ticket cannot
// be opened, which proves the push endpoint accepted the edge's signature.
const ProbeResult = "ticket_invalid"

// EdgeProof is what the proof through the edge observed (phase A, step 4).
type EdgeProof struct {
	Health EdgeHealth
	// ChallengeOK is true when the edge issued a well-formed challenge.
	ChallengeOK bool
	// ProbeResult is the typed result of the probe envelope; empty when none came.
	ProbeResult string
}

// JudgeProof reports whether the proof through the edge passed for the key with the
// fingerprint want, and why not.
func JudgeProof(p EdgeProof, want string) (bool, string) {
	switch {
	case !p.Health.OK():
		return false, "the edge is not healthy"
	case p.Health.Credential != want:
		return false, "the edge does not sign with the expected key"
	case !p.ChallengeOK:
		return false, "the edge issued no challenge"
	case p.ProbeResult != ProbeResult:
		return false, "the probe envelope did not get " + ProbeResult
	}
	return true, ""
}

// SwapRollback is what phase A does when the proof through the edge fails
// (section 4.5).
type SwapRollback int

// The rollbacks.
const (
	// RollbackDeleteNew: the edge never left the old key; delete the new one.
	RollbackDeleteNew SwapRollback = iota + 1
	// RollbackRedeploy: deploy the edge's previous version, confirm the old key, and
	// only then delete the new one.
	RollbackRedeploy
)

// PhaseARollback decides the rollback of phase A after the swap. putFailed is true
// when the call that stores the new credential failed; verdict is the last health
// judgement. Only when the store call failed and the edge still signs with the old
// key is the new key known to be unused; every other case first deploys the previous
// version.
func PhaseARollback(putFailed bool, verdict SwapVerdict) SwapRollback {
	if putFailed && verdict == SwapNotApplied {
		return RollbackDeleteNew
	}
	return RollbackRedeploy
}

// AbandonCheck is the second fact required before an unused newer key is deleted: the
// credential store says it was never used. A key that signed anything may be in use
// somewhere the run cannot see.
func AbandonCheck(fp string, used bool) Finding {
	if used {
		return alert("edge: key %s is not reported by the edge but was used; nothing is changed", fp)
	}
	return info("edge: key %s was never used", fp)
}

// RetireCheck is phase B, step 1: the old key must not have been used later than the
// new key's creation plus the slack. used is false when the old key was never used.
func RetireCheck(lastUsed time.Time, used bool, newCreated time.Time, p Policy) Finding {
	if used && lastUsed.After(newCreated.Add(p.LastUseSlack)) {
		return alert("edge: the old key was used at %s, after the new key took over; some edge location may still sign with it", stamp(lastUsed))
	}
	return info("edge: the old key was not used after the swap")
}
