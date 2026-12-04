package rotator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// The reviewer's interleaving: run A is in phase A between CreateAccessKey and the
// swap (it is proving the new key N) when run B starts. B observes two keys, the old
// one in use, and must not delete N; A then swaps N in and the edge keeps working.
func overlap(t *testing.T, lockFor func(w *world) rotationports.RunLock) (*world, *recorder) {
	t.Helper()
	w, old := agedEdge()
	var bFailed bool
	var bRec *recorder
	w.onProve = func() {
		bFailed, bRec, _ = run(t, w, runOpts{scope: ScopeEdge, lock: lockFor(w)})
	}
	aFailed, aRec, _ := run(t, w, runOpts{scope: ScopeEdge, lock: lockFor(w)})
	if bRec == nil {
		t.Fatal("setup: run B did not start inside run A's proof")
	}
	if aFailed {
		t.Fatalf("run A failed:\n%s", aRec.text())
	}
	if !bFailed {
		t.Fatalf("run B must alert:\n%s", bRec.text())
	}
	if contains(w.calls, "Delete "+rotation.Fingerprint(w.versions[w.current])) {
		t.Fatalf("run B deleted the key run A swapped in: %v", w.calls)
	}
	if len(w.keys) != 2 || w.versions[w.current] == old || !w.edgeWorks() {
		t.Fatalf("after A: keys=%v works=%v", w.keys, w.edgeWorks())
	}
	return w, bRec
}

func TestOverlappingRunsTheLockStopsTheSecond(t *testing.T) {
	w, bRec := overlap(t, func(w *world) rotationports.RunLock { return lock{w} })
	if !strings.Contains(bRec.text(), "the run lock is held by") {
		t.Errorf("B was not stopped by the lock:\n%s", bRec.text())
	}
	if w.lockHeld {
		t.Error("run A did not release the lock")
	}
}

// Without the lock (a run outside it), the planner's own guard holds: a newer key
// younger than the abandon floor is never deleted.
func TestOverlappingRunsTheAbandonFloorStopsTheSecond(t *testing.T) {
	_, bRec := overlap(t, func(*world) rotationports.RunLock { return noLock{} })
	if !strings.Contains(bRec.text(), "another run may be swapping it in") {
		t.Errorf("B was not stopped by the abandon floor:\n%s", bRec.text())
	}
}

func TestAbandonedKeyThatWasUsedIsKept(t *testing.T) {
	w, _ := agedEdge()
	n := w.addKey(true, start.Add(-2*time.Hour), false)
	w.lastUsed[n] = start.Add(-time.Hour)
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || len(w.keys) != 2 || contains(w.calls, "Delete") {
		t.Fatalf("a used key was deleted or not alerted: %v\n%s", w.calls, rec.text())
	}
}

func TestHeldLockChangesNothing(t *testing.T) {
	w, _ := agedEdge()
	w.lockHeld, w.lockSince, w.lockHolder = true, start.Add(-10*time.Minute), "run 7/1 #abcd"
	failed, rec, _ := run(t, w, runOpts{})
	if !failed || w.writes != 0 || !w.lockHeld || !strings.Contains(rec.text(), `held by "run 7/1 #abcd"`) {
		t.Fatalf("failed=%v writes=%d\n%s", failed, w.writes, rec.text())
	}
	// A dry run does not take the lock, and reports it.
	failed, rec, _ = run(t, w, runOpts{dry: true})
	if failed || !strings.Contains(rec.text(), `lock: held by "run 7/1 #abcd"`) || w.takes != 0 {
		t.Fatalf("a dry run must report the lock without taking it (takes=%d):\n%s", w.takes, rec.text())
	}
}

func TestDryRunReportsTheLockState(t *testing.T) {
	w, _ := agedEdge()
	if _, rec, _ := run(t, w, runOpts{dry: true}); !strings.Contains(rec.text(), "lock: free") || w.takes != 0 {
		t.Fatalf("free lock not reported:\n%s", rec.text())
	}
	w.lockHeld, w.lockSince, w.lockHolder = true, start.Add(-3*time.Hour), "run 1/1 #00"
	if _, rec, _ := run(t, w, runOpts{dry: true}); !strings.Contains(rec.text(), "lock: stale") || !strings.Contains(rec.text(), "remove /lock by hand") {
		t.Fatalf("stale lock not reported:\n%s", rec.text())
	}
}

// A stale lock is never taken over: two runs that both see it both stop, and the alert
// names the lock, its age, its holder and the command to remove it.
func TestStaleLockStopsEveryRun(t *testing.T) {
	w, _ := agedEdge()
	w.lockHeld, w.lockSince, w.lockHolder = true, start.Add(-3*time.Hour), "run 41/1 #dead"
	for i := 0; i < 2; i++ {
		failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
		text := rec.text()
		if !failed || w.writes != 0 || len(w.keys) != 1 || !w.lockHeld || w.lockHolder != "run 41/1 #dead" {
			t.Fatalf("run %d acted on a stale lock: writes=%d keys=%d\n%s", i, w.writes, len(w.keys), text)
		}
		for _, want := range []string{"is stale", `"run 41/1 #dead"`, "3h0m0s ago", "/lock", "remove /lock by hand"} {
			if !strings.Contains(text, want) {
				t.Errorf("run %d: the alert lacks %q:\n%s", i, want, text)
			}
		}
	}
	if w.takes != 0 {
		t.Errorf("a run tried to take a stale lock %d times", w.takes)
	}
}

// A take with an unknown outcome that did write the lock: the run finds its own
// holder, releases the lock and changes nothing.
func TestAmbiguousTakeThatIsOursIsReleased(t *testing.T) {
	w, _ := agedEdge()
	w.takeAmbiguous = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || w.lockHeld || w.writes != 0 || len(w.keys) != 1 || !strings.Contains(rec.text(), "released") {
		t.Fatalf("held=%v writes=%d\n%s", w.lockHeld, w.writes, rec.text())
	}
}

// The same unknown outcome, but the lock names another run (it won the race): it is
// left alone.
func TestAmbiguousTakeThatIsNotOursIsKept(t *testing.T) {
	w, _ := agedEdge()
	w.takeAmbiguous = true
	other := lockStealer{lock{w}}
	failed, _, _ := run(t, w, runOpts{scope: ScopeEdge, lock: other})
	if !failed || !w.lockHeld || w.lockHolder != "run 99/1 #beef" || w.writes != 0 {
		t.Fatalf("another run's lock was touched: held=%v holder=%q", w.lockHeld, w.lockHolder)
	}
}

// lockStealer: the take fails with an unknown outcome while another run writes the
// lock in between.
type lockStealer struct{ lock }

func (s lockStealer) Take(context.Context, string) error {
	s.w.mu.Lock()
	defer s.w.mu.Unlock()
	s.w.lockHeld, s.w.lockSince, s.w.lockHolder = true, s.w.now, "run 99/1 #beef"
	return errFake
}

// After a phase A rollback the deployed version is older than the latest one, whose
// combined secret points at a deleted key: the legacy pair must stay.
func TestLegacyPairStaysAfterARollback(t *testing.T) {
	w := healthyWorld()
	w.legacySecrets = true
	w.probeFails = true
	if failed, _, _ := run(t, w, runOpts{scope: ScopeEdge, force: rotation.ForceEdge}); !failed {
		t.Fatal("setup: phase A should have been rolled back")
	}
	w.probeFails = false
	if !w.combinedSecret || !w.legacySecrets {
		t.Fatal("setup: the latest version should hold the combined secret")
	}
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	// The run alerts (F-05): the newest version still names the deleted key.
	if !failed || !w.legacySecrets || contains(w.calls, "DeleteLegacyCredential") || !strings.Contains(rec.text(), "not the latest") {
		t.Fatalf("the legacy pair was touched after a rollback, or no alert was raised:\n%s", rec.text())
	}
	// Once the latest version is the deployed one again, the cleanup happens.
	w.deploy(w.keys[0].ID)
	if failed, rec, _ = run(t, w, runOpts{scope: ScopeEdge}); failed || w.legacySecrets {
		t.Fatalf("the consistent state did not clean up:\n%s", rec.text())
	}
}

// A retire whose delete failed in one region must not jam the key type: the next run
// finishes the retire.
func TestUnfinishedRetireIsCompleted(t *testing.T) {
	w := healthyWorld()
	w.addKid(rotation.Challenge, "20260101-1")
	w.failDelete[r2] = true
	if failed, _, _ := run(t, w, runOpts{scope: ScopeRelay}); !failed {
		t.Fatal("the failed delete was not alerted")
	}
	if len(w.kids(r1, rotation.Challenge)) != 1 || len(w.kids(r2, rotation.Challenge)) != 2 {
		t.Fatalf("setup: r1=%v r2=%v", w.kids(r1, rotation.Challenge), w.kids(r2, rotation.Challenge))
	}
	w.failDelete[r2] = false
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay})
	if failed || len(w.kids(r2, rotation.Challenge)) != 1 {
		t.Fatalf("the leftover was not deleted: %v\n%s", w.kids(r2, rotation.Challenge), rec.text())
	}
}

// SIGTERM after the swap: the rollback still completes on a context-aware fake.
func TestRollbackSurvivesCancellation(t *testing.T) {
	w, old := agedEdge()
	w.ctxAware = true
	w.probeFails = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.onPut = cancel
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge, ctx: ctx})
	if !failed || w.versions[w.current] != old || len(w.keys) != 1 || w.keys[0].ID != old || !w.edgeWorks() {
		t.Fatalf("the rollback did not finish after the cancel: keys=%v\n%s", w.keys, rec.text())
	}
	if w.lockHeld {
		t.Error("the lock was not released after the cancel")
	}
}

// SIGTERM before the swap: the new key is deleted and the edge never touched.
func TestCancelBeforeTheSwapDeletesTheNewKey(t *testing.T) {
	w, old := agedEdge()
	w.ctxAware = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.onProve = cancel
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge, ctx: ctx})
	if !failed || len(w.keys) != 1 || w.keys[0].ID != old || contains(w.calls, "PutCredential") {
		t.Fatalf("keys=%v calls=%v\n%s", w.keys, w.calls, rec.text())
	}
}

func TestLegacyPairIsCleanedUp(t *testing.T) {
	w := healthyWorld()
	w.combinedSecret, w.legacySecrets = true, true
	if failed, _, _ := run(t, w, runOpts{dry: true}); failed || !w.legacySecrets {
		t.Fatal("a dry run deleted the legacy pair")
	}
	w.legacyFails = true
	failed, rec, _ := run(t, w, runOpts{})
	if failed || !w.legacySecrets || !strings.Contains(rec.text(), "the next run retries") {
		t.Fatalf("a failed legacy delete should warn, not fail:\n%s", rec.text())
	}
	w.legacyFails = false
	if failed, rec, _ = run(t, w, runOpts{}); failed || w.legacySecrets {
		t.Fatalf("the next run did not delete the pair:\n%s", rec.text())
	}
	// Without the combined secret the pair is what the edge signs with: kept.
	w.combinedSecret, w.legacySecrets = false, true
	if _, _, _ = run(t, w, runOpts{}); !w.legacySecrets {
		t.Fatal("the legacy pair was deleted while it is the edge's only credential")
	}
}

// rolledBack puts the edge in the state of a Worker rollback: the deployed version is an
// older one than the latest, and both sign with the key in use.
func rolledBack(w *world) {
	first := w.current
	w.deploy(w.versions[first])
	w.current = first
}

// F-05: a rollback leaves the newest version holding a credential that names a deleted
// key. Every later run says so, and the rollback's own alert tells a person not to deploy.
func TestRollbackAlertAndStandingAlert(t *testing.T) {
	w, _ := agedEdge()
	w.probeFails = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || !strings.Contains(rec.text(), "do not deploy the edge by hand") {
		t.Fatalf("the rollback alert does not warn against a manual deploy:\n%s", rec.text())
	}
	w.probeFails = false
	failed, rec, _ = run(t, w, runOpts{scope: ScopeEdge})
	if !failed || !strings.Contains(rec.text(), "not the latest one") {
		t.Fatalf("a run after the rollback does not alert:\n%s", rec.text())
	}
	// A dry run shows it too, and a healthy, latest deployment stays quiet.
	if failed, rec, _ = run(t, w, runOpts{scope: ScopeEdge, dry: true}); !failed || !strings.Contains(rec.text(), "not the latest one") {
		t.Fatalf("a dry run does not show the standing alert:\n%s", rec.text())
	}
	w.deploy(w.keys[0].ID)
	if failed, rec, _ = run(t, w, runOpts{scope: ScopeEdge}); failed {
		t.Fatalf("a consistent deployment alerts:\n%s", rec.text())
	}
}

// F-06: phase A on a rolled-back Worker would deploy the latest version again. It holds.
func TestPhaseAHoldsWhenTheDeployedVersionIsNotTheLatest(t *testing.T) {
	w, old := agedEdge()
	rolledBack(w)
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || !strings.Contains(rec.text(), "not the latest one") || !strings.Contains(rec.text(), "Phase A and B change nothing") {
		t.Fatalf("phase A did not hold:\n%s", rec.text())
	}
	if contains(w.calls, "Create") || contains(w.calls, "PutCredential") || len(w.keys) != 1 || w.keys[0].ID != old {
		t.Fatalf("a held phase A changed something: %v", w.calls)
	}
	// Forced, the same.
	if failed, _, _ = run(t, w, runOpts{scope: ScopeEdge, force: rotation.ForceEdge}); !failed || contains(w.calls, "Create") {
		t.Fatalf("a forced phase A got past the guard: %v", w.calls)
	}
}

// F-06: phase B ends by deleting the legacy pair, which deploys the latest version.
func TestPhaseBHoldsWhenTheDeployedVersionIsNotTheLatest(t *testing.T) {
	w, _ := agedEdge()
	if failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge}); failed {
		t.Fatalf("phase A failed:\n%s", rec.text())
	}
	rolledBack(w)
	w.now = w.now.Add(day)
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || len(w.keys) != 2 || contains(w.calls, "DeleteLegacyCredential") || contains(w.calls, "SetActive "+rotation.Fingerprint(w.keys[0].ID)+" false") {
		t.Fatalf("phase B went on with a rolled-back Worker: keys=%d\n%s", len(w.keys), rec.text())
	}
}

// F-06: the plan may be minutes old. If someone rolls the Worker back between the plan
// and phase A, phase A reads the deployment again and stops before it creates a key.
func TestPhaseAChecksTheVersionAgainWhenItActs(t *testing.T) {
	w, _ := agedEdge()
	w.onSecrets = func(call int) {
		if call == 2 { // the first read is the plan's; the second is phase A's own
			rolledBack(w)
		}
	}
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || contains(w.calls, "Create") || !strings.Contains(rec.text(), "would bring the latest back") {
		t.Fatalf("phase A did not re-check the version:\n%s", rec.text())
	}
	if w.lockHeld {
		t.Error("the lock was not released")
	}
}

// F-07: a stop between the regions of a new relay kid must not leave the kid in one
// region only: the undo runs although the run's context is cancelled.
func TestStopBetweenRegionsUndoesTheFirstCopy(t *testing.T) {
	w := healthyWorld()
	w.ctxAware = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.afterPutKey = cancel
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay, force: rotation.ForceChallenge, ctx: ctx})
	if !failed {
		t.Fatalf("a stopped run must fail:\n%s", rec.text())
	}
	if len(w.kids(r1, rotation.Challenge)) != 1 || len(w.kids(r2, rotation.Challenge)) != 1 {
		t.Fatalf("a half-written kid was left behind: r1=%v r2=%v\n%s", w.kids(r1, rotation.Challenge), w.kids(r2, rotation.Challenge), rec.text())
	}
	if w.lockHeld {
		t.Error("the lock was not released after the stop")
	}
}

// F-07: a stop after one key type began starts no further step, and the lock is released.
func TestStopBeginsNoFurtherRelayStep(t *testing.T) {
	// Two key types are due (the kids are 91 days old): the second must not start.
	w := newWorld(start)
	for _, ty := range rotation.KeyTypes {
		w.addKid(ty, start.Add(-91*day).Format("2006010215")+"-1")
	}
	w.addKey(true, start.Add(-10*day), true)
	w.ctxAware = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.afterPutKey = cancel
	run(t, w, runOpts{scope: ScopeRelay, ctx: ctx})
	types := map[string]bool{}
	for _, c := range w.calls {
		if f := strings.Fields(c); len(f) == 4 && f[0] == "PutKey" {
			types[f[2]] = true
		}
	}
	if len(types) != 1 {
		t.Fatalf("a stopped run went on staging other key types: %v", w.calls)
	}
	if w.lockHeld {
		t.Error("the lock was not released after the stop")
	}
}

// F-07: after the swap the run ignores a stop, but only for the grace period; then its
// work ends too, so the lock can be given back before the runner's hard kill.
func TestShieldEndsAfterTheGrace(t *testing.T) {
	r := &Rotator{t: Timing{Grace: 40 * time.Millisecond}}
	parent, cancel := context.WithCancel(context.Background())
	ctx, end := r.shield(parent)
	defer end()
	cancel()
	if ctx.Err() != nil {
		t.Fatal("the shield followed the stop at once")
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the shield outlived its grace")
	}

	// Without a grace the stop is ignored for good, and ending the shield releases it.
	r = &Rotator{}
	parent, cancel = context.WithCancel(context.Background())
	ctx, end = r.shield(parent)
	cancel()
	select {
	case <-ctx.Done():
		t.Fatal("a shield without a grace followed the stop")
	case <-time.After(60 * time.Millisecond):
	}
	end()
	if ctx.Err() == nil {
		t.Error("ending the shield did not release it")
	}
}

// F-07: the stale-lock alert says the staging may be half done and by when to act.
func TestStaleLockAlertNamesTheRepairWindow(t *testing.T) {
	w := healthyWorld()
	w.lockHeld, w.lockSince, w.lockHolder = true, start.Add(-3*time.Hour), "run 1/1"
	failed, rec, _ := run(t, w, runOpts{})
	if !failed || !strings.Contains(rec.text(), "within 71 hours") || !strings.Contains(rec.text(), "one region only") {
		t.Fatalf("the stale-lock alert lacks the repair window:\n%s", rec.text())
	}
}

func TestDryRunMakesThePhaseAReads(t *testing.T) {
	w, _ := agedEdge()
	if failed, _, _ := run(t, w, runOpts{scope: ScopeEdge, dry: true}); failed || !contains(w.calls, "CurrentVersion") || !contains(w.calls, "Endpoints") {
		t.Fatalf("the dry run skipped the phase A reads: %v", w.calls)
	}
	w.versionFails = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge, dry: true})
	if !failed || !strings.Contains(rec.text(), "current version failed") {
		t.Fatalf("a failing read is not shown by the dry run:\n%s", rec.text())
	}
}
