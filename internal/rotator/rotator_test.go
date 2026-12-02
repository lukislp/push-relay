package rotator

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

var start = time.Date(2027, 3, 1, 3, 17, 0, 0, time.UTC)

const day = 24 * time.Hour

func fastTiming() Timing {
	return Timing{
		ProveFor: 2 * time.Minute, ProveEvery: 10 * time.Second,
		ConfirmFor: 5 * time.Minute, ConfirmEvery: 15 * time.Second,
		DeactivateWait: 2 * time.Minute, Attempts: 3, RetryEvery: 5 * time.Second,
	}
}

// deps wires every port to the world, with real writers or, for a dry run, a Refusing.
func deps(w *world, rec *recorder, dry bool) (Deps, *Refusing) {
	d := Deps{
		Clock: w, Random: &countingReader{}, Reporter: rec, Masker: rec,
		KeyMetadata: w, KeyWriter: w,
		AccessKeys: w, AccessKeyWriter: w,
		Endpoints: endpoints{w}, Prober: w,
		EdgeConfig: w, EdgeWriter: w, Edge: w,
		Lock: lock{w},
	}
	ref := &Refusing{}
	if dry {
		d.KeyWriter, d.AccessKeyWriter, d.Prober, d.EdgeWriter = ref, ref, ref, ref
	}
	return d, ref
}

type runOpts struct {
	scope Scope
	force rotation.Force
	dry   bool
	lead  time.Duration
	lock  rotationports.RunLock
	ctx   context.Context
}

func run(t *testing.T, w *world, o runOpts) (bool, *recorder, *Refusing) {
	t.Helper()
	if o.scope == "" {
		o.scope = ScopeAll
	}
	if o.force == "" {
		o.force = rotation.ForceNone
	}
	p := rotation.DefaultPolicy()
	if o.lead != 0 {
		p.Lead = o.lead
	}
	rec := &recorder{}
	d, ref := deps(w, rec, o.dry)
	if o.lock != nil {
		d.Lock = o.lock
	}
	if o.ctx == nil {
		o.ctx = context.Background()
	}
	r, err := New(d, Options{Scope: o.scope, Force: o.force, DryRun: o.dry, Policy: p, Regions: w.regions, Holder: "test"}, fastTiming())
	if err != nil {
		t.Fatal(err)
	}
	failed := r.Run(o.ctx)
	assertNoSecrets(t, w, rec)
	return failed, rec, ref
}

// assertNoSecrets: no access key id, no edge secret and no relay key value in any
// finding.
func assertNoSecrets(t *testing.T, w *world, rec *recorder) {
	t.Helper()
	text := rec.text()
	for id, secret := range w.secrets {
		if strings.Contains(text, id) || strings.Contains(text, string(secret)) {
			t.Errorf("a finding carries an access key id or secret:\n%s", text)
		}
	}
	for _, region := range w.store {
		for _, v := range region {
			if len(v) > 4 && strings.Contains(text, string(v)) {
				t.Errorf("a finding carries a relay key value")
			}
		}
	}
}

// healthyWorld: relay keys current and young, one edge key in use, young.
func healthyWorld() *world {
	w := newWorld(start)
	young := start.Add(-10*day).Format("2006010215") + "-1"
	for _, ty := range rotation.KeyTypes {
		w.addKid(ty, young)
	}
	w.addKey(true, start.Add(-10*day), true)
	return w
}

func TestNothingToDo(t *testing.T) {
	w := healthyWorld()
	failed, rec, _ := run(t, w, runOpts{})
	if failed || w.writes != 0 {
		t.Fatalf("failed=%v writes=%d\n%s", failed, w.writes, rec.text())
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	w := newWorld(start)
	for _, ty := range rotation.KeyTypes {
		w.addKid(ty, "20261130-1")
	}
	w.addKid(rotation.Ticket, "2027030404-1", r1) // a partial kid to repair
	w.addKey(true, start.Add(-100*day), true)
	before := len(w.calls)
	failed, rec, ref := run(t, w, runOpts{dry: true, force: rotation.ForceDeviceRef})
	if failed {
		t.Fatalf("dry run failed:\n%s", rec.text())
	}
	var mutating []string
	for _, c := range w.calls[before:] {
		if c != "CurrentVersion" && c != "Endpoints" {
			mutating = append(mutating, c)
		}
	}
	if w.writes != 0 || len(mutating) != 0 || len(ref.Calls()) != 0 {
		t.Fatalf("a dry run wrote: writes=%d calls=%v refused=%v", w.writes, w.calls[before:], ref.Calls())
	}
	for _, want := range []string{"plan: stage ticket kid", "plan: stage challenge kid", "plan: stage device-ref kid", "partly written", "phase A", "dry run: nothing was changed"} {
		if !strings.Contains(rec.text(), want) {
			t.Errorf("the dry run's report lacks %q:\n%s", want, rec.text())
		}
	}
}

func TestRefusingRefusesEverything(t *testing.T) {
	ctx := context.Background()
	r := &Refusing{}
	errs := []error{
		r.PutKey(ctx, r1, rotation.Ticket, "k", nil),
		r.DeleteKey(ctx, r1, rotation.Ticket, "k"),
		r.SetActive(ctx, "id", true),
		r.Delete(ctx, "id"),
		r.PutCredential(ctx, rotationports.NewKey{}),
		r.Redeploy(ctx, "v"),
		r.DeleteLegacyCredential(ctx),
		r.Prove(ctx, rotationports.Endpoint{}, rotationports.NewKey{}),
	}
	if _, err := r.Create(ctx); err != ErrDryRun {
		t.Error("Create is not refused")
	}
	for i, err := range errs {
		if err != ErrDryRun {
			t.Errorf("call %d is not refused: %v", i, err)
		}
	}
	if len(r.Calls()) != 9 {
		t.Errorf("recorded %v", r.Calls())
	}
}

func TestRelayStageAndIdempotence(t *testing.T) {
	w := newWorld(start)
	for _, ty := range rotation.KeyTypes {
		w.addKid(ty, "20261130-1")
	}
	w.addKey(true, start.Add(-10*day), true)
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay})
	if failed {
		t.Fatalf("failed:\n%s", rec.text())
	}
	newKid := "2027030404-1"
	for _, ty := range []rotation.KeyType{rotation.Ticket, rotation.Challenge} {
		for _, r := range w.regions {
			v, ok := w.store[r][string(ty)+"/"+newKid]
			if !ok {
				t.Fatalf("%s %s not staged in %s", ty, newKid, r)
			}
			raw, err := base64.StdEncoding.Strict().DecodeString(string(v))
			if len(v) != 44 || err != nil || len(raw) != 32 {
				t.Fatalf("staged value is not the base64 of 32 bytes")
			}
		}
		if string(w.store[r1][string(ty)+"/"+newKid]) != string(w.store[r2][string(ty)+"/"+newKid]) {
			t.Errorf("the regions hold different values for %s", ty)
		}
	}
	if string(w.store[r1]["ticket/"+newKid]) == string(w.store[r1]["challenge/"+newKid]) {
		t.Error("two key types got the same value")
	}
	if _, ok := w.store[r1]["device-ref/"+newKid]; ok {
		t.Error("the device reference key was staged on the schedule")
	}
	writes := w.writes
	failed, rec, _ = run(t, w, runOpts{scope: ScopeRelay})
	if failed || w.writes != writes {
		t.Fatalf("the second run is not quiet: failed=%v writes %d -> %d\n%s", failed, writes, w.writes, rec.text())
	}
}

func TestRelayStageSecondRegionFails(t *testing.T) {
	w := healthyWorld()
	w.failPut[r2] = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay, force: rotation.ForceChallenge})
	if !failed {
		t.Fatal("a failed second region does not fail the run")
	}
	if kids := w.kids(r1, rotation.Challenge); len(kids) != 1 {
		t.Fatalf("the first region's copy was not undone: %v\n%s", kids, rec.text())
	}
	// The next run, with the region healthy again, stages afresh.
	w.failPut[r2] = false
	failed, rec, _ = run(t, w, runOpts{scope: ScopeRelay, force: rotation.ForceChallenge})
	if failed || len(w.kids(r1, rotation.Challenge)) != 2 || len(w.kids(r2, rotation.Challenge)) != 2 {
		t.Fatalf("the retry did not stage: %v %v\n%s", w.kids(r1, rotation.Challenge), w.kids(r2, rotation.Challenge), rec.text())
	}
}

func TestRelayPartialLeftBehindIsReplaced(t *testing.T) {
	w := healthyWorld()
	w.failPut[r2] = true
	w.failDelete[r1] = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay, force: rotation.ForceTicket})
	if !failed || !strings.Contains(rec.text(), "the next run deletes it") {
		t.Fatalf("an undo failure is not alerted:\n%s", rec.text())
	}
	partial := "2027030404-1"
	if _, ok := w.store[r1]["ticket/"+partial]; !ok {
		t.Fatal("setup: the partial kid should be left")
	}
	w.failPut[r2], w.failDelete[r1] = false, false
	failed, rec, _ = run(t, w, runOpts{scope: ScopeRelay, force: rotation.ForceTicket})
	if failed {
		t.Fatalf("the repair failed:\n%s", rec.text())
	}
	if _, ok := w.store[r1]["ticket/"+partial]; ok {
		t.Error("the partial kid was completed or kept instead of deleted")
	}
	for _, r := range w.regions {
		if _, ok := w.store[r]["ticket/2027030404-2"]; !ok {
			t.Errorf("no fresh kid in %s: %v", r, w.kids(r, rotation.Ticket))
		}
	}
}

func TestRelayPartialNearActivationAlerts(t *testing.T) {
	w := healthyWorld()
	w.addKid(rotation.Ticket, "2027030104-1", r2) // 43 minutes away
	failed, _, _ := run(t, w, runOpts{scope: ScopeRelay})
	if !failed || w.writes != 0 {
		t.Fatalf("failed=%v writes=%d", failed, w.writes)
	}
}

func TestRelayCheckThroughTheEdge(t *testing.T) {
	w := healthyWorld()
	w.addKid(rotation.Ticket, "20260101-1") // due for retirement: would be deleted
	w.challengeKid = "20261130-1"
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay})
	if !failed || w.writes != 0 || !strings.Contains(rec.text(), "expected") {
		t.Fatalf("a wrong challenge kid must alert and change nothing: failed=%v writes=%d\n%s", failed, w.writes, rec.text())
	}

	w = healthyWorld()
	w.addKid(rotation.Ticket, "20260101-1")
	w.edgeDown = true
	failed, _, _ = run(t, w, runOpts{scope: ScopeRelay})
	if !failed || w.writes != 0 {
		t.Fatalf("an unhealthy edge must alert and change nothing")
	}
}

func TestRelayRetire(t *testing.T) {
	w := healthyWorld()
	w.addKid(rotation.Ticket, "20260101-1")
	w.addKid(rotation.Challenge, "20260101-1")
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay})
	if failed {
		t.Fatalf("failed:\n%s", rec.text())
	}
	// The ticket successor activated 10 days ago: the old ticket kid stays 97 days. The
	// challenge kid goes after one day.
	if len(w.kids(r1, rotation.Ticket)) != 2 || len(w.kids(r1, rotation.Challenge)) != 1 || len(w.kids(r2, rotation.Challenge)) != 1 {
		t.Fatalf("retire: ticket %v challenge %v", w.kids(r1, rotation.Ticket), w.kids(r1, rotation.Challenge))
	}
}

func TestRelayDeleteFailureAlerts(t *testing.T) {
	w := healthyWorld()
	w.addKid(rotation.Challenge, "20260101-1")
	w.failDelete[r2] = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeRelay})
	if !failed || !strings.Contains(rec.text(), "deleting challenge kid 20260101-1 in eu-west-1 failed") {
		t.Fatalf("a failed retire must alert:\n%s", rec.text())
	}
}

// --- edge ---

func agedEdge() (*world, string) {
	w := newWorld(start)
	young := start.Add(-10*day).Format("2006010215") + "-1"
	for _, ty := range rotation.KeyTypes {
		w.addKid(ty, young)
	}
	old := w.addKey(true, start.Add(-90*day), true)
	return w, old
}

func TestEdgeFullRotation(t *testing.T) {
	w, old := agedEdge()
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if failed {
		t.Fatalf("phase A failed:\n%s", rec.text())
	}
	if len(w.keys) != 2 || w.versions[w.current] == old {
		t.Fatalf("phase A did not swap: keys=%d", len(w.keys))
	}
	newID := w.versions[w.current]
	if k, _ := w.key(old); !k.Active {
		t.Fatal("the old key must stay active through the soak")
	}
	if !contains(rec.masked, newID) || !contains(rec.masked, old) {
		t.Error("the access key ids were not masked")
	}

	// Same day: soaking, nothing changes.
	writes := w.writes
	if failed, rec, _ = run(t, w, runOpts{scope: ScopeEdge}); failed || w.writes != writes {
		t.Fatalf("the soak run changed something:\n%s", rec.text())
	}

	// A day later: phase B.
	w.now = w.now.Add(day)
	if failed, rec, _ = run(t, w, runOpts{scope: ScopeEdge}); failed {
		t.Fatalf("phase B failed:\n%s", rec.text())
	}
	if len(w.keys) != 1 || w.keys[0].ID != newID || !w.edgeWorks() {
		t.Fatalf("phase B did not retire the old key: %v", w.keys)
	}
	if !contains(w.calls, "DeleteLegacyCredential") {
		t.Error("the legacy secrets were not deleted")
	}

	// And then quiet.
	writes = w.writes
	if failed, _, _ = run(t, w, runOpts{scope: ScopeEdge}); failed || w.writes != writes {
		t.Fatal("the run after phase B is not quiet")
	}
}

func TestEdgeProofRetriesWhileTheKeyPropagates(t *testing.T) {
	w, _ := agedEdge()
	w.proveForbidden = 5 // refused for 50 seconds, inside the 2 minutes
	if failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge}); failed {
		t.Fatalf("a propagating key failed the proof:\n%s", rec.text())
	}
}

func TestEdgeDirectProofFails(t *testing.T) {
	w, old := agedEdge()
	w.proveFails = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || len(w.keys) != 1 || w.keys[0].ID != old || w.versions[w.current] != old {
		t.Fatalf("a failed direct proof must delete the new key and leave the edge: keys=%v\n%s", w.keys, rec.text())
	}
	if contains(w.calls, "PutCredential") {
		t.Error("the edge was touched after a failed direct proof")
	}
}

func TestEdgeCreateFails(t *testing.T) {
	w, _ := agedEdge()
	w.createFails = true
	failed, _, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || len(w.keys) != 1 || contains(w.calls, "PutCredential") {
		t.Fatal("a failed create must alert and change nothing")
	}
}

func TestEdgePutFailsKeepsOldKey(t *testing.T) {
	w, old := agedEdge()
	w.putSecretFails = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || len(w.keys) != 1 || w.keys[0].ID != old || !w.edgeWorks() {
		t.Fatalf("keys=%v\n%s", w.keys, rec.text())
	}
	if contains(w.calls, "Redeploy") {
		t.Error("a failed store with the edge on the old key needs no redeploy")
	}
}

func TestEdgeSwapNotPickedUpIsRolledBack(t *testing.T) {
	w, old := agedEdge()
	w.putSecretSilent = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || !contains(w.calls, "Redeploy") || len(w.keys) != 1 || w.keys[0].ID != old || !w.edgeWorks() {
		t.Fatalf("calls=%v keys=%v\n%s", w.calls, w.keys, rec.text())
	}
}

func TestEdgeProbeFailsIsRolledBack(t *testing.T) {
	w, old := agedEdge()
	w.probeFails = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || w.versions[w.current] != old || len(w.keys) != 1 || w.keys[0].ID != old {
		t.Fatalf("a failed edge proof must roll back to the old key: keys=%v\n%s", w.keys, rec.text())
	}
	if !strings.Contains(rec.text(), "rolled back") {
		t.Errorf("no rollback reported:\n%s", rec.text())
	}
}

// TestEdgeUnversionedSecretsKeepBothKeys covers the unverified point of section 4.5:
// when a redeploy does not restore the old secret, the new key must not be deleted.
func TestEdgeUnversionedSecretsKeepBothKeys(t *testing.T) {
	w, _ := agedEdge()
	w.probeFails = true
	w.secretsUnversioned = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || len(w.keys) != 2 || !w.edgeWorks() {
		t.Fatalf("both keys must stay and the edge keep working: keys=%d works=%v\n%s", len(w.keys), w.edgeWorks(), rec.text())
	}
	if !strings.Contains(rec.text(), "both keys stay active") {
		t.Errorf("no hand-over to the owner:\n%s", rec.text())
	}
}

func TestEdgeRedeployFailsKeepsBothKeys(t *testing.T) {
	w, _ := agedEdge()
	w.probeFails = true
	w.redeployFails = true
	failed, _, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || len(w.keys) != 2 {
		t.Fatal("a failed redeploy must keep both keys")
	}
}

func phaseBWorld() (*world, string, string) {
	w, old := agedEdge()
	w.now = start.Add(-day)
	newID := w.addKey(true, w.now, true)
	w.now = start
	return w, old, newID
}

func TestPhaseBLastUsedTooLate(t *testing.T) {
	w, old, newID := phaseBWorld()
	k, _ := w.key(newID)
	w.lastUsed[old] = k.Created.Add(2 * time.Hour)
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || w.writes != 0 || !strings.Contains(rec.text(), "may still sign") {
		t.Fatalf("a late use of the old key must alert and change nothing:\n%s", rec.text())
	}
}

func TestPhaseBProofFailsReactivates(t *testing.T) {
	w, old, _ := phaseBWorld()
	w.probeFails = true
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	k, ok := w.key(old)
	if !failed || !ok || !k.Active || len(w.keys) != 2 {
		t.Fatalf("the old key must be reactivated: %v\n%s", w.keys, rec.text())
	}
}

func TestPhaseBDeactivateFails(t *testing.T) {
	w, old, _ := phaseBWorld()
	w.setActiveFails = true
	failed, _, _ := run(t, w, runOpts{scope: ScopeEdge})
	if k, _ := w.key(old); !failed || !k.Active || len(w.keys) != 2 {
		t.Fatal("a failed deactivation must leave both keys")
	}
}

func TestPhaseBAfterDeactivatedOldKey(t *testing.T) {
	w, old, newID := phaseBWorld()
	k, _ := w.key(old)
	k.Active = false // a phase B that died after the deactivation
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if failed || len(w.keys) != 1 || w.keys[0].ID != newID {
		t.Fatalf("the interrupted phase B was not completed: %v\n%s", w.keys, rec.text())
	}
}

func TestAbandonedKeyIsDeletedThenDecidedAgain(t *testing.T) {
	w, old := agedEdge()
	w.addKey(true, start.Add(-time.Hour), false) // created, never swapped in
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if failed {
		t.Fatalf("failed:\n%s", rec.text())
	}
	// The abandoned key was deleted, then the aged old key got its phase A in the same run.
	if len(w.keys) != 2 || w.versions[w.current] == old || !strings.Contains(rec.text(), "abandoned") {
		t.Fatalf("keys=%v\n%s", w.keys, rec.text())
	}
}

func TestTokenInactiveHolds(t *testing.T) {
	w, _ := agedEdge()
	w.tokenInactive = true
	failed, _, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || w.writes != 0 {
		t.Fatal("an inactive token must hold")
	}
}

// TestTokenExpiringSoonStillRotatesThenFails: within the 14-day alert window the token
// still works, so the planned rotation runs to its end and the run then exits failed.
func TestTokenExpiringSoonStillRotatesThenFails(t *testing.T) {
	w, old := agedEdge()
	w.tokenExpires = w.now.Add(14 * day)
	failed, rec, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed {
		t.Fatalf("a token that expires in 14 days must fail the run:\n%s", rec.text())
	}
	if len(w.keys) != 2 || w.versions[w.current] == old || !w.edgeWorks() {
		t.Fatalf("the rotation did not run: keys=%d\n%s", len(w.keys), rec.text())
	}
	if !strings.Contains(rec.text(), "gh secret set CLOUDFLARE_API_TOKEN") {
		t.Errorf("the alert does not say how to replace the token:\n%s", rec.text())
	}
}

func TestTokenExpiredHolds(t *testing.T) {
	w, _ := agedEdge()
	w.tokenExpires = w.now
	failed, _, _ := run(t, w, runOpts{scope: ScopeEdge})
	if !failed || w.writes != 0 {
		t.Fatal("an expired token must hold")
	}
}

func TestAllScopeDoesBoth(t *testing.T) {
	w, _ := agedEdge()
	w.addKid(rotation.Challenge, "20260101-1")
	failed, rec, _ := run(t, w, runOpts{force: rotation.ForceTicket})
	if failed || len(w.keys) != 2 || len(w.kids(r1, rotation.Ticket)) != 2 || len(w.kids(r1, rotation.Challenge)) != 1 {
		t.Fatalf("scope all: keys=%d ticket=%v challenge=%v\n%s", len(w.keys), w.kids(r1, rotation.Ticket), w.kids(r1, rotation.Challenge), rec.text())
	}
}

func TestNewValidates(t *testing.T) {
	w := healthyWorld()
	good, _ := deps(w, &recorder{}, false)
	opts := Options{Scope: ScopeAll, Force: rotation.ForceNone, Policy: rotation.DefaultPolicy(), Regions: w.regions}
	if _, err := New(good, opts, fastTiming()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Deps, *Options, *Timing){
		"bad scope":        func(_ *Deps, o *Options, _ *Timing) { o.Scope = "everything" },
		"bad force":        func(_ *Deps, o *Options, _ *Timing) { o.Force = "provider" },
		"short lead":       func(_ *Deps, o *Options, _ *Timing) { o.Policy.Lead = time.Minute },
		"no regions":       func(_ *Deps, o *Options, _ *Timing) { o.Regions = nil },
		"no clock":         func(d *Deps, _ *Options, _ *Timing) { d.Clock = nil },
		"no randomness":    func(d *Deps, _ *Options, _ *Timing) { d.Random = nil },
		"no edge config":   func(d *Deps, _ *Options, _ *Timing) { d.EdgeConfig = nil },
		"no attempts":      func(_ *Deps, _ *Options, t *Timing) { t.Attempts = 0 },
		"no key metadata":  func(d *Deps, _ *Options, _ *Timing) { d.KeyMetadata = nil },
		"no access writer": func(d *Deps, _ *Options, _ *Timing) { d.AccessKeyWriter = nil },
		"no lock":          func(d *Deps, _ *Options, _ *Timing) { d.Lock = nil },
	} {
		d, o, ti := good, opts, fastTiming()
		mutate(&d, &o, &ti)
		if _, err := New(d, o, ti); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, s := range []string{"edge", "relay", "all"} {
		if _, err := ParseScope(s); err != nil {
			t.Error(err)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s || strings.HasPrefix(x, s+" ") {
			return true
		}
	}
	return false
}
