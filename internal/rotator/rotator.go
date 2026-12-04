// Package rotator is the application layer of the key rotation tool (ADR 0002). One
// Run observes the relay keys and the edge credential through the ports, asks the pure
// planner (internal/rotation) what to do, reports the plan and, unless it is a dry run,
// carries it out: each mutating step only after the proof before it, each with its
// compensating step.
//
// It keeps no state between runs. Everything it decides on is observed again at the
// start of the next run, so a run that died anywhere is completed or undone by the next
// one, and two runs in a row give the same actions or none.
//
// It imports the standard library, internal/rotation and internal/rotationports and
// nothing else, and it names no provider (docs/architecture.md).
package rotator

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// Scope selects what a run looks at.
type Scope string

// The scopes.
const (
	ScopeEdge  Scope = "edge"
	ScopeRelay Scope = "relay"
	ScopeAll   Scope = "all"
)

// ParseScope reads the scope input of a run.
func ParseScope(s string) (Scope, error) {
	switch sc := Scope(s); sc {
	case ScopeEdge, ScopeRelay, ScopeAll:
		return sc, nil
	}
	return "", errors.New("scope must be one of edge, relay, all")
}

func (s Scope) relay() bool { return s == ScopeRelay || s == ScopeAll }
func (s Scope) edge() bool  { return s == ScopeEdge || s == ScopeAll }

// Options are the inputs of a run.
type Options struct {
	Scope   Scope
	Force   rotation.Force
	DryRun  bool
	Policy  rotation.Policy
	Regions []string
	// Holder names the run in the lock marker (for example the workflow run id). It
	// is public.
	Holder string
}

// Timing holds the waits of the steps (ADR 0002, section 4.2).
type Timing struct {
	// ProveFor bounds the direct proof of a new key; the credential store is
	// eventually consistent, so a refusal is retried until then.
	ProveFor   time.Duration
	ProveEvery time.Duration
	// ConfirmFor bounds the wait for the edge to report the expected key.
	ConfirmFor   time.Duration
	ConfirmEvery time.Duration
	// DeactivateWait is the pause after the old key is deactivated (phase B).
	DeactivateWait time.Duration
	// Attempts and RetryEvery bound the retries of a write and of a compensating step.
	Attempts   int
	RetryEvery time.Duration
	// Grace bounds, in real time, how long the work after the point of no return
	// (phase A from the swap on) goes on once the run has been told to stop. The CI
	// runner follows a cancel with a hard kill about ten seconds later, and a killed
	// tool never releases the run lock, so the work must end, and the lock be given
	// back, before that (audit finding F-07). Zero means no bound.
	Grace time.Duration
}

// DefaultTiming returns the waits of the ADR.
func DefaultTiming() Timing {
	return Timing{
		ProveFor:       2 * time.Minute,
		ProveEvery:     10 * time.Second,
		ConfirmFor:     5 * time.Minute,
		ConfirmEvery:   15 * time.Second,
		DeactivateWait: 2 * time.Minute,
		Attempts:       3,
		RetryEvery:     5 * time.Second,
		Grace:          5 * time.Second,
	}
}

// shield returns a context that ignores the cancellation of parent for at most
// t.Grace, in real time. Work that must not be cut short by a stop (the confirmation or
// the rollback after the swap) runs on it; once the grace is over it ends too, so the
// run can give back its lock before a hard kill. With no grace it ignores the
// cancellation entirely.
func (r *Rotator) shield(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	if r.t.Grace <= 0 {
		return ctx, cancel
	}
	var (
		mu    sync.Mutex
		timer *time.Timer
	)
	stop := context.AfterFunc(parent, func() {
		mu.Lock()
		defer mu.Unlock()
		timer = time.AfterFunc(r.t.Grace, cancel)
	})
	return ctx, func() {
		stop()
		mu.Lock()
		if timer != nil {
			timer.Stop()
		}
		mu.Unlock()
		cancel()
	}
}

// Deps are the ports of a run. Random is the source of key material (crypto/rand in
// production). The edge ports are needed for the edge scope; the relay scope needs the
// key ports and Edge (for the check through the edge).
type Deps struct {
	Clock    rotationports.Clock
	Random   io.Reader
	Reporter rotationports.Reporter
	Masker   rotationports.Masker

	KeyMetadata rotationports.KeyMetadata
	KeyWriter   rotationports.KeyWriter

	AccessKeys      rotationports.AccessKeys
	AccessKeyWriter rotationports.AccessKeyWriter
	Endpoints       rotationports.Endpoints
	Prober          rotationports.DirectProber
	EdgeConfig      rotationports.EdgeConfig
	EdgeWriter      rotationports.EdgeConfigWriter
	Edge            rotationports.Edge

	// Lock is taken by every acting run before it observes anything, and released at
	// its end. A dry run does not take it: it changes nothing.
	Lock rotationports.RunLock
}

// Rotator runs one rotation.
type Rotator struct {
	d      Deps
	o      Options
	t      Timing
	holder string
	failed bool
}

// New checks the options and that every port the scope needs is there.
func New(d Deps, o Options, t Timing) (*Rotator, error) {
	if _, err := ParseScope(string(o.Scope)); err != nil {
		return nil, err
	}
	if _, err := rotation.ParseForce(string(o.Force)); err != nil {
		return nil, err
	}
	if err := o.Policy.Validate(); err != nil {
		return nil, err
	}
	if d.Clock == nil || d.Reporter == nil || d.Masker == nil || d.Edge == nil {
		return nil, errors.New("rotator: the clock, reporter, masker and edge ports are required")
	}
	if t.Attempts < 1 {
		return nil, errors.New("rotator: at least one attempt is required")
	}
	holder := o.Holder
	if !o.DryRun {
		if d.Lock == nil || d.Random == nil {
			return nil, errors.New("rotator: an acting run needs the run lock and randomness")
		}
		// A random suffix makes the holder unique, so a run recognises its own lock
		// after a take with an unknown outcome even when two runs share a name.
		nonce := make([]byte, 4)
		if _, err := io.ReadFull(d.Random, nonce); err != nil {
			return nil, errors.New("rotator: the randomness source failed")
		}
		holder = fmt.Sprintf("%s #%x", o.Holder, nonce)
	}
	if o.Scope.relay() {
		if err := rotation.ValidateRegions(o.Regions); err != nil {
			return nil, err
		}
		if d.KeyMetadata == nil || d.KeyWriter == nil || d.Random == nil {
			return nil, errors.New("rotator: the relay scope needs the key metadata, key writer and randomness")
		}
	}
	if o.Scope.edge() && (d.AccessKeys == nil || d.AccessKeyWriter == nil || d.Endpoints == nil || d.Prober == nil || d.EdgeConfig == nil || d.EdgeWriter == nil) {
		return nil, errors.New("rotator: the edge scope needs the access key, endpoint, prober and edge config ports")
	}
	return &Rotator{d: d, o: o, t: t, holder: holder}, nil
}

// report forwards a finding and remembers an alert.
func (r *Rotator) report(f rotation.Finding) {
	if f.Severity == rotation.Alert {
		r.failed = true
	}
	r.d.Reporter.Report(f)
}

func (r *Rotator) infof(format string, a ...any) {
	r.report(rotation.Finding{Severity: rotation.Info, Text: fmt.Sprintf(format, a...)})
}

func (r *Rotator) warnf(format string, a ...any) {
	r.report(rotation.Finding{Severity: rotation.Warning, Text: fmt.Sprintf(format, a...)})
}

func (r *Rotator) alertf(format string, a ...any) {
	r.report(rotation.Finding{Severity: rotation.Alert, Text: fmt.Sprintf(format, a...)})
}

// Run observes, plans, reports and, unless it is a dry run, acts. It returns true when
// the run failed: an alert was raised, so the job fails and a person looks (ADR 0002,
// section 6).
func (r *Rotator) Run(ctx context.Context) (failed bool) {
	now := r.d.Clock.Now()
	mode := "acting"
	if r.o.DryRun {
		mode = "dry run: read-only calls only, nothing is changed"
	}
	r.infof("run at %s, scope %s, force %s, lead %s (%s)", now.UTC().Format(time.RFC3339), r.o.Scope, r.o.Force, r.o.Policy.Lead, mode)

	if r.o.DryRun {
		if r.d.Lock != nil {
			r.reportLock(ctx, now)
		}
	} else {
		if !r.takeLock(ctx, now) {
			return r.failed
		}
		defer r.releaseLock(ctx)
	}

	var (
		relayPlan    rotation.RelayPlan
		relayActable bool
		edgePlan     rotation.EdgePlan
		edgeActable  bool
	)
	if r.o.Scope.relay() {
		relayPlan, relayActable = r.planRelay(ctx, now)
	}
	if r.o.Scope.edge() {
		edgePlan, edgeActable = r.planEdge(ctx, now)
	}
	if r.o.DryRun {
		r.infof("dry run: nothing was changed")
		return r.failed
	}
	if relayActable {
		r.executeRelay(ctx, relayPlan)
	}
	if edgeActable {
		if ctx.Err() != nil {
			r.alertf("edge: the run was stopped before the edge step; nothing is changed")
			return r.failed
		}
		r.executeEdge(ctx, edgePlan, true)
	}
	return r.failed
}

// planRelay observes and plans the relay keys, and checks through the edge that the
// expected challenge kid signs. It reports whether the plan may be carried out.
func (r *Rotator) planRelay(ctx context.Context, now time.Time) (rotation.RelayPlan, bool) {
	sets := make([]rotation.KeySet, 0, len(rotation.KeyTypes))
	for _, t := range rotation.KeyTypes {
		set := rotation.KeySet{Type: t, Regions: r.o.Regions, Present: map[string][]string{}}
		for _, region := range r.o.Regions {
			kids, err := r.d.KeyMetadata.Kids(ctx, region, t)
			if err != nil {
				r.alertf("relay: listing the %s kids in %s failed (%s); nothing is changed", t, region, errText(err))
				return rotation.RelayPlan{}, false
			}
			set.Present[region] = kids
		}
		sets = append(sets, set)
	}
	plan := rotation.PlanRelay(sets, now, r.o.Policy, r.o.Force)
	for _, f := range plan.Findings() {
		r.report(f)
	}
	for _, a := range plan.Actions() {
		r.infof("plan: %s", a)
	}

	// Section 3.3, step 4: through the edge, /healthz is ok and a challenge carries the
	// expected kid. A failure changes nothing.
	ok := true
	h, err := r.d.Edge.Health(ctx)
	if err != nil || !h.OK() {
		r.alertf("relay: the edge's /healthz is not ok; nothing is changed")
		ok = false
	}
	kid, err := r.d.Edge.ChallengeKID(ctx)
	f := rotation.ChallengeCheck(plan, kid, err == nil)
	r.report(f)
	if f.Severity == rotation.Alert {
		ok = false
	}
	return plan, ok
}

// planEdge observes and plans the edge credential.
func (r *Rotator) planEdge(ctx context.Context, now time.Time) (rotation.EdgePlan, bool) {
	obs, err := r.observeEdge(ctx)
	if err != nil {
		r.alertf("edge: %s; nothing is changed", err)
		return rotation.EdgePlan{}, false
	}
	plan := rotation.PlanEdge(obs, now, r.o.Policy, r.o.Force == rotation.ForceEdge)
	for _, f := range plan.Findings {
		r.report(f)
	}
	r.infof("plan: edge: %s", plan.Decision)
	if plan.Decision == rotation.EdgePhaseA && !r.phaseAReadable(ctx) {
		return plan, false
	}
	if plan.CleanupLegacy {
		r.infof("plan: edge: delete the legacy secret pair")
	}
	actable := plan.Decision != rotation.EdgeHold && plan.Decision != rotation.EdgeNothing
	return plan, actable || plan.CleanupLegacy
}

// phaseAReadable makes the reads phase A depends on already while planning, so a dry
// run shows a missing permission or a deployment the rollback could not restore before
// any key exists. Phase A reads them again when it acts.
func (r *Rotator) phaseAReadable(ctx context.Context) bool {
	if _, err := r.d.EdgeConfig.CurrentVersion(ctx); err != nil {
		r.alertf("edge: reading the edge's current version failed (%s); phase A cannot roll back, nothing is changed", errText(err))
		return false
	}
	eps, err := r.d.Endpoints.List(ctx)
	if err != nil || len(eps) == 0 {
		r.alertf("edge: listing the function endpoints failed (%s); nothing is changed", errText(err))
		return false
	}
	r.infof("plan: edge: the edge's current version is readable, %d function endpoints to prove", len(eps))
	return true
}

// takeLock takes the run lock (section 6, overlapping runs). A held lock changes
// nothing and alerts. A stale lock is never taken over: removing it and taking it are
// two calls, so two runs could both end up holding it. It means a job was killed; a
// person removes it with the command the alert names.
func (r *Rotator) takeLock(ctx context.Context, now time.Time) bool {
	info, err := r.d.Lock.Observe(ctx)
	if err != nil {
		r.alertf("lock: reading the run lock failed (%s); nothing is changed", errText(err))
		return false
	}
	where := r.d.Lock.Where()
	switch rotation.JudgeLock(info.Exists, info.Since, now, r.o.Policy) {
	case rotation.LockHeld:
		r.alertf("lock: the run lock is held by %q since %s; nothing is changed", info.Holder, info.Since.UTC().Format(time.RFC3339))
		return false
	case rotation.LockStale:
		r.alertf("lock: the run lock %s in %s is stale: held by %q since %s (%s ago), so a run was killed while it acted. "+
			"Nothing is changed. Check that no rotation run is active, then remove it by hand: %s. "+
			"The killed run may have left a relay kid in one region only, or a second edge key: remove the lock within %d hours of the kill, because the next run repairs "+
			"such a kid only while its activation is more than an hour away.",
			where.Name, where.Region, info.Holder, info.Since.UTC().Format(time.RFC3339), now.Sub(info.Since).Round(time.Minute), where.RemoveByHand,
			int((r.o.Policy.Lead - time.Hour).Hours()))
		return false
	}
	err = r.d.Lock.Take(ctx, r.holder)
	switch {
	case err == nil:
		return true
	case errors.Is(err, rotationports.ErrLockHeld):
		r.alertf("lock: another run took the run lock first; nothing is changed")
		return false
	}
	// The outcome is unknown (a timeout, say): the marker may have been written. Look,
	// and if it is ours, give it back; either way this run changes nothing.
	r.alertf("lock: taking the run lock failed (%s); nothing is changed", errText(err))
	rctx := context.WithoutCancel(ctx)
	seen, oerr := r.d.Lock.Observe(rctx)
	switch {
	case oerr != nil:
		r.alertf("lock: the run lock cannot be read after the failed take (%s); if it names %q, remove it by hand: %s", errText(oerr), r.holder, where.RemoveByHand)
	case seen.Exists && seen.Holder == r.holder:
		r.releaseLock(ctx)
		r.infof("lock: the failed take had written the lock after all; it was released")
	}
	return false
}

// reportLock tells what a dry run sees of the lock, without taking it.
func (r *Rotator) reportLock(ctx context.Context, now time.Time) {
	info, err := r.d.Lock.Observe(ctx)
	if err != nil {
		r.warnf("lock: reading the run lock failed (%s)", errText(err))
		return
	}
	switch rotation.JudgeLock(info.Exists, info.Since, now, r.o.Policy) {
	case rotation.LockFree:
		r.infof("lock: free")
	case rotation.LockHeld:
		r.infof("lock: held by %q since %s; an acting run would stop", info.Holder, info.Since.UTC().Format(time.RFC3339))
	case rotation.LockStale:
		r.warnf("lock: stale, held by %q since %s; an acting run would stop until it is removed by hand: %s",
			info.Holder, info.Since.UTC().Format(time.RFC3339), r.d.Lock.Where().RemoveByHand)
	}
}

// releaseLock runs even when the run was stopped.
func (r *Rotator) releaseLock(ctx context.Context) {
	rctx := context.WithoutCancel(ctx)
	if err := r.retry(rctx, func() error { return r.d.Lock.Release(rctx) }); err != nil {
		r.alertf("lock: releasing the run lock failed (%s); the next run after it goes stale removes it", errText(err))
	}
}

func (r *Rotator) observeEdge(ctx context.Context) (rotation.EdgeObservation, error) {
	keys, err := r.d.AccessKeys.List(ctx)
	if err != nil {
		return rotation.EdgeObservation{}, fmt.Errorf("listing the access keys failed (%s)", errText(err))
	}
	for _, k := range keys {
		r.d.Masker.Mask(k.ID)
	}
	h, err := r.d.Edge.Health(ctx)
	if err != nil {
		h = rotation.EdgeHealth{}
	}
	token, err := r.d.EdgeConfig.Token(ctx)
	if err != nil {
		return rotation.EdgeObservation{}, fmt.Errorf("checking the edge API token failed (%s)", errText(err))
	}
	secrets, err := r.d.EdgeConfig.Secrets(ctx)
	if err != nil {
		return rotation.EdgeObservation{}, fmt.Errorf("listing the edge's secret names failed (%s)", errText(err))
	}
	return rotation.EdgeObservation{Keys: keys, Health: h, Token: token, Secrets: secrets}, nil
}

// errText is the text of an error from a port. The adapters' errors name the step and
// a code, never a value.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// retry calls fn up to the configured attempts, pausing between them.
func (r *Rotator) retry(ctx context.Context, fn func() error) error {
	var err error
	for i := 0; i < r.t.Attempts; i++ {
		if i > 0 {
			if serr := r.d.Clock.Sleep(ctx, r.t.RetryEvery); serr != nil {
				return serr
			}
		}
		if err = fn(); err == nil {
			return nil
		}
	}
	return err
}

// --- relay keys ---------------------------------------------------------------

func (r *Rotator) executeRelay(ctx context.Context, plan rotation.RelayPlan) {
	for _, tp := range plan.Types {
		for _, a := range tp.Actions {
			if ctx.Err() != nil {
				// A stop begins no further step; the next run observes and decides again.
				r.alertf("relay: the run was stopped; the remaining steps wait for the next run")
				return
			}
			var err error
			switch a.Kind {
			case rotation.DeleteKid:
				err = r.deleteKid(ctx, a)
			case rotation.StageKid:
				err = r.stageKid(ctx, a)
			}
			if err != nil {
				// The rest of this type waits for the next run, which observes again.
				break
			}
		}
	}
}

func (r *Rotator) deleteKid(ctx context.Context, a rotation.RelayAction) error {
	for _, region := range a.Regions {
		err := r.retry(ctx, func() error { return r.d.KeyWriter.DeleteKey(ctx, region, a.Type, a.Kid) })
		if err != nil {
			r.alertf("relay: deleting %s kid %s in %s failed (%s)", a.Type, a.Kid, region, errText(err))
			return err
		}
	}
	r.infof("done: %s", a)
	return nil
}

// stageKid writes a fresh 32-byte key under the new kid, region by region. If a later
// region fails, the copies already written are deleted again: a partly written kid is
// never left behind knowingly, and never completed.
func (r *Rotator) stageKid(ctx context.Context, a rotation.RelayAction) error {
	value, err := newKeyValue(r.d.Random)
	if err != nil {
		r.alertf("relay: no key material for %s kid %s (%s)", a.Type, a.Kid, errText(err))
		return err
	}
	defer wipe(value)

	var written []string
	for _, region := range a.Regions {
		err := r.d.KeyWriter.PutKey(ctx, region, a.Type, a.Kid, value)
		if err == nil {
			written = append(written, region)
			continue
		}
		if errors.Is(err, rotationports.ErrKeyExists) {
			r.alertf("relay: %s kid %s exists already in %s and is not overwritten", a.Type, a.Kid, region)
		} else {
			r.alertf("relay: writing %s kid %s in %s failed (%s)", a.Type, a.Kid, region, errText(err))
		}
		// The undo must run even when the run was stopped (F-07): a kid left in one
		// region only is what a person would otherwise have to find and clean up.
		rctx := context.WithoutCancel(ctx)
		for _, done := range written {
			if derr := r.retry(rctx, func() error { return r.d.KeyWriter.DeleteKey(rctx, done, a.Type, a.Kid) }); derr != nil {
				r.alertf("relay: undoing %s kid %s in %s failed (%s); the next run deletes it", a.Type, a.Kid, done, errText(derr))
			} else {
				r.infof("undone: %s kid %s in %s", a.Type, a.Kid, done)
			}
		}
		return err
	}
	r.infof("done: %s", a)
	return nil
}

// keyLen is the length of a relay key: 32 bytes (core.KeyLen).
const keyLen = 32

// newKeyValue draws a key and returns it in the stored form: standard base64 of 32
// bytes, 44 characters, the format the relay's key source decodes. The raw bytes are
// wiped; the caller wipes the returned text.
func newKeyValue(rnd io.Reader) ([]byte, error) {
	raw := make([]byte, keyLen)
	defer wipe(raw)
	if _, err := io.ReadFull(rnd, raw); err != nil {
		return nil, errors.New("the randomness source failed")
	}
	out := make([]byte, base64.StdEncoding.EncodedLen(keyLen))
	base64.StdEncoding.Encode(out, raw)
	return out, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// --- edge credential ------------------------------------------------------------

func (r *Rotator) executeEdge(ctx context.Context, plan rotation.EdgePlan, again bool) {
	switch plan.Decision {
	case rotation.EdgePhaseA:
		r.phaseA(ctx, plan.InUse)
	case rotation.EdgePhaseB:
		r.phaseB(ctx, plan.InUse, plan.Other)
	case rotation.EdgeNothing:
		if plan.CleanupLegacy {
			if err := r.retry(ctx, func() error { return r.d.EdgeWriter.DeleteLegacyCredential(ctx) }); err != nil {
				r.warnf("edge: deleting the legacy credential secrets failed (%s); the next run retries", errText(err))
				return
			}
			r.infof("done: edge: deleted the legacy secret pair")
		}
	case rotation.EdgeDeleteAbandoned:
		// The second fact before a delete: the key was never used (the first, its age,
		// is in the plan). A key that signed anything may be live somewhere.
		_, used, err := r.d.AccessKeys.LastUsed(ctx, plan.Other.ID)
		if err != nil {
			r.alertf("edge: reading when key %s was last used failed (%s); nothing is changed", plan.Other.Fingerprint, errText(err))
			return
		}
		if f := rotation.AbandonCheck(plan.Other.Fingerprint, used); f.Severity == rotation.Alert {
			r.report(f)
			return
		}
		if err := r.retry(ctx, func() error { return r.d.AccessKeyWriter.Delete(ctx, plan.Other.ID) }); err != nil {
			r.alertf("edge: deleting the abandoned key %s failed (%s)", plan.Other.Fingerprint, errText(err))
			return
		}
		r.infof("done: edge: deleted the abandoned key %s", plan.Other.Fingerprint)
		if !again {
			return
		}
		// Decide again on a fresh observation (section 4.2), once.
		next, actable := r.planEdge(ctx, r.d.Clock.Now())
		if next.Decision == rotation.EdgeDeleteAbandoned {
			r.alertf("edge: an abandoned key is still observed after its delete; nothing more is changed")
			return
		}
		if actable {
			r.executeEdge(ctx, next, false)
		}
	}
}

// phaseA creates a new key, proves it against every endpoint, swaps it in with one
// call and proves it through the edge. Every failure is rolled back so that the edge
// keeps a working key.
func (r *Rotator) phaseA(ctx context.Context, old rotation.EdgeKey) {
	// Observations the rollback needs come first, before anything changes.
	version, err := r.d.EdgeConfig.CurrentVersion(ctx)
	if err != nil {
		r.alertf("edge: reading the edge's current version failed (%s); nothing is changed", errText(err))
		return
	}
	endpoints, err := r.d.Endpoints.List(ctx)
	if err != nil || len(endpoints) == 0 {
		r.alertf("edge: listing the function endpoints failed (%s); nothing is changed", errText(err))
		return
	}

	// Storing the credential deploys the latest version: it must be the one that serves
	// (F-06), read again here because the plan may be minutes old.
	secrets, err := r.d.EdgeConfig.Secrets(ctx)
	if err != nil {
		r.alertf("edge: reading the edge's secrets failed (%s); nothing is changed", errText(err))
		return
	}
	if secrets.Checked && !secrets.DeployedIsLatest {
		r.alertf("edge: the deployed version is not the latest one; phase A would bring the latest back; nothing is changed")
		return
	}

	key, err := r.d.AccessKeyWriter.Create(ctx)
	if err != nil {
		r.alertf("edge: creating a new key failed (%s); nothing is changed", errText(err))
		return
	}
	r.d.Masker.Mask(key.ID)
	defer key.Wipe()
	newFP := rotation.Fingerprint(key.ID)
	r.infof("done: edge: created key %s", newFP)

	// Step 2: the direct proof.
	for _, ep := range endpoints {
		if err := r.prove(ctx, ep, key); err != nil {
			key.Wipe()
			r.deleteNewKey(ctx, key.ID, newFP)
			r.alertf("edge: the new key %s failed the direct proof at %s %s (%s); the edge was not touched", newFP, ep.Region, ep.Role, errText(err))
			return
		}
	}
	r.infof("done: edge: key %s proven at %d endpoints", newFP, len(endpoints))

	// A run stopped before the swap leaves the edge untouched: undo the key and stop.
	if ctx.Err() != nil {
		key.Wipe()
		r.deleteNewKey(ctx, key.ID, newFP)
		r.alertf("edge: the run was stopped before the swap; the new key %s was deleted, the edge was not touched", newFP)
		return
	}
	// From the swap on, the run finishes what it started even when it is stopped: the
	// confirmation or the rollback must not be cut short, or the edge could be left on
	// an unconfirmed key. It does so only for the grace period (Timing.Grace): after
	// that the run ends, gives back its lock, and the next run decides again on what it
	// observes. A hard kill by the runner would end it anyway, but without the release.
	ctx, endShield := r.shield(ctx)
	defer endShield()

	// Step 3: the swap, one call. The secret is not needed after it.
	putErr := r.d.EdgeWriter.PutCredential(ctx, key)
	key.Wipe()
	if putErr != nil {
		r.warnf("edge: storing the new credential failed (%s); the edge's own report decides", errText(putErr))
	} else {
		r.infof("done: edge: stored key %s as the edge credential", newFP)
	}

	// Step 4: the proof through the edge.
	verdict, h := r.waitForSwap(ctx, old.Fingerprint, newFP)
	if verdict == rotation.SwapConfirmed {
		proof := r.edgeProof(ctx, h)
		if ok, why := rotation.JudgeProof(proof, newFP); ok {
			r.infof("done: edge: phase A complete; the edge signs with %s, the old key %s stays active through the soak", newFP, old.Fingerprint)
			return
		} else {
			r.warnf("edge: the proof through the edge failed: %s", why)
			verdict = rotation.SwapUnconfirmed
		}
	}

	switch rotation.PhaseARollback(putErr != nil, verdict) {
	case rotation.RollbackDeleteNew:
		r.deleteNewKey(ctx, key.ID, newFP)
		r.alertf("edge: the swap to %s did not happen; the edge still signs with %s", newFP, old.Fingerprint)
	case rotation.RollbackRedeploy:
		if err := r.retry(ctx, func() error { return r.d.EdgeWriter.Redeploy(ctx, version) }); err != nil {
			r.alertf("edge: rolling the edge back failed (%s); both keys stay active; follow the manual runbook", errText(err))
			return
		}
		if !r.waitForKey(ctx, old.Fingerprint) {
			r.alertf("edge: after the rollback the edge does not report the old key %s; both keys stay active; follow the manual runbook", old.Fingerprint)
			return
		}
		r.deleteNewKey(ctx, key.ID, newFP)
		r.alertf("edge: phase A was rolled back; the edge signs with %s again. The latest edge version still holds the credential of the deleted key %s: "+
			"do not deploy the edge by hand until a working credential has been put again. The next runs hold with an alert that says how", old.Fingerprint, newFP)
	}
}

// phaseB retires the old key once the new one has soaked.
func (r *Rotator) phaseB(ctx context.Context, current, old rotation.EdgeKey) {
	at, used, err := r.d.AccessKeys.LastUsed(ctx, old.ID)
	if err != nil {
		r.alertf("edge: reading when the old key %s was last used failed (%s); nothing is changed", old.Fingerprint, errText(err))
		return
	}
	f := rotation.RetireCheck(at, used, current.Created, r.o.Policy)
	r.report(f)
	if f.Severity == rotation.Alert {
		return
	}

	if old.Active {
		if err := r.d.AccessKeyWriter.SetActive(ctx, old.ID, false); err != nil {
			r.alertf("edge: deactivating the old key %s failed (%s); nothing else is changed", old.Fingerprint, errText(err))
			return
		}
		r.infof("done: edge: deactivated the old key %s", old.Fingerprint)
		if err := r.d.Clock.Sleep(ctx, r.t.DeactivateWait); err != nil {
			r.reactivate(ctx, old)
			r.alertf("edge: the run was stopped while the old key was inactive; it was reactivated")
			return
		}
	}

	if !r.waitForKey(ctx, current.Fingerprint) {
		r.reactivate(ctx, old)
		r.alertf("edge: with the old key inactive the edge is not healthy on %s; the old key was reactivated", current.Fingerprint)
		return
	}
	h, _ := r.d.Edge.Health(ctx)
	if ok, why := rotation.JudgeProof(r.edgeProof(ctx, h), current.Fingerprint); !ok {
		r.reactivate(ctx, old)
		r.alertf("edge: with the old key inactive the proof through the edge failed (%s); the old key was reactivated", why)
		return
	}

	if err := r.retry(ctx, func() error { return r.d.AccessKeyWriter.Delete(ctx, old.ID) }); err != nil {
		r.alertf("edge: deleting the inactive old key %s failed (%s); the next run retries", old.Fingerprint, errText(err))
		return
	}
	r.infof("done: edge: deleted the old key %s", old.Fingerprint)
	if err := r.retry(ctx, func() error { return r.d.EdgeWriter.DeleteLegacyCredential(ctx) }); err != nil {
		r.warnf("edge: deleting the legacy credential secrets failed (%s)", errText(err))
		return
	}
	r.infof("done: edge: phase B complete")
}

func (r *Rotator) reactivate(ctx context.Context, old rotation.EdgeKey) {
	// The context of a stopped run is over; the reactivation must still be tried.
	rctx := context.WithoutCancel(ctx)
	if err := r.retry(rctx, func() error { return r.d.AccessKeyWriter.SetActive(rctx, old.ID, true) }); err != nil {
		r.alertf("edge: reactivating the old key %s failed (%s); reactivate it by hand now", old.Fingerprint, errText(err))
		return
	}
	r.infof("undone: edge: reactivated the old key %s", old.Fingerprint)
}

func (r *Rotator) deleteNewKey(ctx context.Context, id, fp string) {
	rctx := context.WithoutCancel(ctx)
	if err := r.retry(rctx, func() error { return r.d.AccessKeyWriter.Delete(rctx, id) }); err != nil {
		r.alertf("edge: deleting the new key %s failed (%s); the next run deletes it", fp, errText(err))
		return
	}
	r.infof("undone: edge: deleted the new key %s", fp)
}

// prove retries the direct proof of one endpoint until it passes or ProveFor is over.
func (r *Rotator) prove(ctx context.Context, ep rotationports.Endpoint, key rotationports.NewKey) error {
	deadline := r.d.Clock.Now().Add(r.t.ProveFor)
	for {
		err := r.d.Prober.Prove(ctx, ep, key)
		if err == nil {
			return nil
		}
		if !r.d.Clock.Now().Before(deadline) {
			return err
		}
		if serr := r.d.Clock.Sleep(ctx, r.t.ProveEvery); serr != nil {
			return serr
		}
	}
}

// waitForSwap polls the edge's /healthz until it reports the new key, or ConfirmFor is
// over, and returns the last verdict.
func (r *Rotator) waitForSwap(ctx context.Context, oldFP, newFP string) (rotation.SwapVerdict, rotation.EdgeHealth) {
	deadline := r.d.Clock.Now().Add(r.t.ConfirmFor)
	for {
		h, err := r.d.Edge.Health(ctx)
		if err != nil {
			h = rotation.EdgeHealth{}
		}
		v := rotation.JudgeSwap(h, oldFP, newFP)
		if v == rotation.SwapConfirmed || !r.d.Clock.Now().Before(deadline) {
			return v, h
		}
		if r.d.Clock.Sleep(ctx, r.t.ConfirmEvery) != nil {
			return v, h
		}
	}
}

// waitForKey polls the edge's /healthz until it is ok and reports fp.
func (r *Rotator) waitForKey(ctx context.Context, fp string) bool {
	v, _ := r.waitForSwap(ctx, "", fp)
	return v == rotation.SwapConfirmed
}

// edgeProof runs the challenge and the probe envelope through the edge.
func (r *Rotator) edgeProof(ctx context.Context, h rotation.EdgeHealth) rotation.EdgeProof {
	_, cerr := r.d.Edge.ChallengeKID(ctx)
	result, perr := r.d.Edge.Probe(ctx)
	if perr != nil {
		result = ""
	}
	return rotation.EdgeProof{Health: h, ChallengeOK: cerr == nil, ProbeResult: result}
}
