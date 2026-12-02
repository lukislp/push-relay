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
	if failed || !w.legacySecrets || contains(w.calls, "DeleteLegacyCredential") || !strings.Contains(rec.text(), "not the latest") {
		t.Fatalf("the legacy pair was touched after a rollback:\n%s", rec.text())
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
