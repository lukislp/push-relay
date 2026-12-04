package rotation

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestFingerprintSharedVectors pins the fingerprint to the vectors of the edge's own
// implementation (edge/test/credentials.test.ts, made with Node's
// createHash("sha256").update(id).digest("base64url").slice(0, 8)), so the tool and the
// Worker name a key the same way.
func TestFingerprintSharedVectors(t *testing.T) {
	for id, want := range map[string]string{
		"AKIDEXAMPLE0000000":   "tU2Px6jm",
		"AKIDEXAMPLE0000001":   "WzHEYozi",
		"AKIAIOSFODNN7EXAMPLE": "Gl1Eotyh",
	} {
		if got := Fingerprint(id); got != want {
			t.Errorf("Fingerprint(%q) = %q, want %q", id, got, want)
		}
	}
}

func key(id string, active bool, created time.Time) EdgeKey {
	return EdgeKey{ID: id, Fingerprint: Fingerprint(id), Active: active, Created: created}
}

func healthy(id string) EdgeHealth {
	return EdgeHealth{Reachable: true, Status: "ok", Credential: Fingerprint(id)}
}

func TestPlanEdge(t *testing.T) {
	p := DefaultPolicy()
	const oldID, newID = "AKIDEXAMPLE0000000", "AKIDEXAMPLE0000001"
	young := key(oldID, true, now.Add(-30*day))
	aged := key(oldID, true, now.Add(-90*day))
	stale := key(oldID, true, now.Add(-105*day))
	token := TokenState{Checked: true, Active: true, Expires: now.Add(200 * day)}

	tests := []struct {
		name      string
		obs       EdgeObservation
		force     bool
		want      EdgeDecision
		inUse     string
		other     string
		wantAlert bool
		wantWarn  bool
	}{
		{"one key in use, young: nothing", EdgeObservation{Keys: []EdgeKey{young}, Health: healthy(oldID), Token: token}, false, EdgeNothing, oldID, "", false, false},
		{"one key in use, at the cadence: phase A", EdgeObservation{Keys: []EdgeKey{aged}, Health: healthy(oldID), Token: token}, false, EdgePhaseA, oldID, "", false, false},
		{"one key in use, a second short of the cadence: nothing", EdgeObservation{Keys: []EdgeKey{key(oldID, true, now.Add(-90*day+time.Second))}, Health: healthy(oldID), Token: token}, false, EdgeNothing, oldID, "", false, false},
		{"one key in use, young, forced: phase A", EdgeObservation{Keys: []EdgeKey{young}, Health: healthy(oldID), Token: token}, true, EdgePhaseA, oldID, "", false, false},
		{"one key, stale: phase A and an alert", EdgeObservation{Keys: []EdgeKey{stale}, Health: healthy(oldID), Token: token}, false, EdgePhaseA, oldID, "", true, false},
		{"one key, the edge signs with another: hold", EdgeObservation{Keys: []EdgeKey{young}, Health: healthy(newID), Token: token}, false, EdgeHold, "", "", true, false},
		{"one key in use but inactive: hold", EdgeObservation{Keys: []EdgeKey{key(oldID, false, now.Add(-10*day))}, Health: healthy(oldID), Token: token}, false, EdgeHold, "", "", true, false},
		{
			"two keys, the newer in use for 24 hours: phase B",
			EdgeObservation{Keys: []EdgeKey{key(newID, true, now.Add(-24*time.Hour)), aged}, Health: healthy(newID), Token: token},
			false, EdgePhaseB, newID, oldID, false, false,
		},
		{
			"two keys, the newer in use for 23 hours: soak",
			EdgeObservation{Keys: []EdgeKey{aged, key(newID, true, now.Add(-23*time.Hour))}, Health: healthy(newID), Token: token},
			false, EdgeNothing, newID, oldID, false, false,
		},
		{
			"two keys, the newer in use, the older already inactive (phase B died before the delete): phase B",
			EdgeObservation{Keys: []EdgeKey{key(oldID, false, now.Add(-91*day)), key(newID, true, now.Add(-2*day))}, Health: healthy(newID), Token: token},
			false, EdgePhaseB, newID, oldID, false, false,
		},
		{
			"two keys, the newer in use but inactive: hold",
			EdgeObservation{Keys: []EdgeKey{aged, key(newID, false, now.Add(-2*day))}, Health: healthy(newID), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{
			"two keys, the older in use (phase A died before the swap): delete the newer",
			EdgeObservation{Keys: []EdgeKey{aged, key(newID, true, now.Add(-time.Hour))}, Health: healthy(oldID), Token: token},
			false, EdgeDeleteAbandoned, oldID, newID, false, false,
		},
		{
			"two keys, the older in use, the newer younger than the abandon floor (another run may be proving it): hold",
			EdgeObservation{Keys: []EdgeKey{aged, key(newID, true, now.Add(-time.Hour+time.Second))}, Health: healthy(oldID), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{
			"two keys, the older in use, the newer created this second: hold",
			EdgeObservation{Keys: []EdgeKey{aged, key(newID, true, now)}, Health: healthy(oldID), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{
			"two keys, the older in use but inactive: hold",
			EdgeObservation{Keys: []EdgeKey{key(oldID, false, now.Add(-91*day)), key(newID, true, now.Add(-time.Hour))}, Health: healthy(oldID), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{
			"two keys, the edge signs with neither: hold",
			EdgeObservation{Keys: []EdgeKey{aged, key(newID, true, now.Add(-time.Hour))}, Health: healthy("AKIAIOSFODNN7EXAMPLE"), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{
			"two keys with the same creation time: hold",
			EdgeObservation{Keys: []EdgeKey{aged, key(newID, true, aged.Created)}, Health: healthy(newID), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{"no key: hold", EdgeObservation{Health: healthy(oldID), Token: token}, false, EdgeHold, "", "", true, false},
		{
			"three keys: hold",
			EdgeObservation{Keys: []EdgeKey{aged, young, key("AKIAIOSFODNN7EXAMPLE", true, now)}, Health: healthy(oldID), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{"/healthz unreachable: hold", EdgeObservation{Keys: []EdgeKey{aged}, Token: token}, false, EdgeHold, "", "", true, false},
		{"/healthz degraded: hold", EdgeObservation{Keys: []EdgeKey{aged}, Health: EdgeHealth{Reachable: true, Status: "degraded", Credential: Fingerprint(oldID)}, Token: token}, false, EdgeHold, "", "", true, false},
		{"/healthz without a fingerprint (edge PR 2 not deployed): hold", EdgeObservation{Keys: []EdgeKey{aged}, Health: EdgeHealth{Reachable: true, Status: "ok"}, Token: token}, false, EdgeHold, "", "", true, false},
		{
			"a key whose fingerprint does not match its id: hold",
			EdgeObservation{Keys: []EdgeKey{{ID: oldID, Fingerprint: "AAAAAAAA", Active: true, Created: now.Add(-day)}}, Health: healthy(oldID), Token: token},
			false, EdgeHold, "", "", true, false,
		},
		{
			"the token expires within 30 days: warn, still act",
			EdgeObservation{Keys: []EdgeKey{aged}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: true, Expires: now.Add(30 * day)}},
			false, EdgePhaseA, oldID, "", false, true,
		},
		{
			"the token expires in 31 days: no warning",
			EdgeObservation{Keys: []EdgeKey{young}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: true, Expires: now.Add(31 * day)}},
			false, EdgeNothing, oldID, "", false, false,
		},
		{
			"the token expires in 15 days: warn, still act, no alert",
			EdgeObservation{Keys: []EdgeKey{aged}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: true, Expires: now.Add(15 * day)}},
			false, EdgePhaseA, oldID, "", false, true,
		},
		{
			"the token expires in 14 days: alert, still act",
			EdgeObservation{Keys: []EdgeKey{aged}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: true, Expires: now.Add(14 * day)}},
			false, EdgePhaseA, oldID, "", true, false,
		},
		{
			"the token expires in 1 day: alert, still act",
			EdgeObservation{Keys: []EdgeKey{aged}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: true, Expires: now.Add(day)}},
			false, EdgePhaseA, oldID, "", true, false,
		},
		{
			"the token expires in 1 day and nothing is due: alert, nothing to do",
			EdgeObservation{Keys: []EdgeKey{young}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: true, Expires: now.Add(day)}},
			false, EdgeNothing, oldID, "", true, false,
		},
		{
			"the token has expired: alert and hold",
			EdgeObservation{Keys: []EdgeKey{aged}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: true, Expires: now}},
			false, EdgeHold, oldID, "", true, false,
		},
		{
			"the token is not active: hold, even when a phase is due",
			EdgeObservation{Keys: []EdgeKey{aged}, Health: healthy(oldID), Token: TokenState{Checked: true, Active: false}},
			false, EdgeHold, oldID, "", true, false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PlanEdge(tt.obs, now, p, tt.force)
			if got.Decision != tt.want {
				t.Fatalf("decision = %v, want %v (%v)", got.Decision, tt.want, got.Findings)
			}
			if tt.inUse != "" && got.InUse.ID != tt.inUse {
				t.Errorf("in use = %q, want %q", got.InUse.ID, tt.inUse)
			}
			if tt.other != "" && got.Other.ID != tt.other {
				t.Errorf("other = %q, want %q", got.Other.ID, tt.other)
			}
			if HasAlert(got.Findings) != tt.wantAlert {
				t.Errorf("alert = %v, want %v (%v)", HasAlert(got.Findings), tt.wantAlert, got.Findings)
			}
			warned := false
			for _, f := range got.Findings {
				warned = warned || f.Severity == Warning
				for _, id := range []string{oldID, newID} {
					if strings.Contains(f.Text, id) {
						t.Errorf("a finding names an access key id: %q", f.Text)
					}
				}
			}
			if warned != tt.wantWarn {
				t.Errorf("warning = %v, want %v", warned, tt.wantWarn)
			}
			if again := PlanEdge(tt.obs, now, p, tt.force); !reflect.DeepEqual(again, got) {
				t.Errorf("a second plan differs")
			}
		})
	}
}

func TestTokenAlertText(t *testing.T) {
	p := DefaultPolicy()
	expires := now.Add(10 * day)
	got := tokenFindings(TokenState{Checked: true, Active: true, Expires: expires, RenewHint: "Make a new token, then run: set-it-here"}, now, p)
	if len(got) != 1 || got[0].Severity != Alert {
		t.Fatalf("findings = %v, want one alert", got)
	}
	for _, want := range []string{"2027-03-11 03:17 UTC", "Make a new token, then run: set-it-here"} {
		if !strings.Contains(got[0].Text, want) {
			t.Errorf("alert text lacks %q: %s", want, got[0].Text)
		}
	}
	// Without an adapter hint the alert still says what to do.
	got = tokenFindings(TokenState{Checked: true, Active: true, Expires: expires}, now, p)
	if len(got) != 1 || !strings.Contains(got[0].Text, "Create a new token") {
		t.Errorf("alert without a hint: %v", got)
	}
}

func TestLegacyCleanup(t *testing.T) {
	p := DefaultPolicy()
	const id = "AKIDEXAMPLE0000000"
	tok := TokenState{Checked: true, Active: true}
	young := []EdgeKey{key(id, true, now.Add(-10*day))}
	for _, tt := range []struct {
		name    string
		keys    []EdgeKey
		secrets SecretState
		want    bool
	}{
		{"everything consistent: clean up", young, SecretState{Checked: true, Combined: true, Legacy: true, DeployedIsLatest: true}, true},
		{"rolled back, the latest version is not deployed: keep", young, SecretState{Checked: true, Combined: true, Legacy: true}, false},
		{"no combined secret: the pair is the credential, keep it", young, SecretState{Checked: true, Legacy: true, DeployedIsLatest: true}, false},
		{"nothing left over", young, SecretState{Checked: true, Combined: true, DeployedIsLatest: true}, false},
		{"not observed", young, SecretState{Combined: true, Legacy: true, DeployedIsLatest: true}, false},
		{"phase A due: not while in flux", []EdgeKey{key(id, true, now.Add(-90*day))}, SecretState{Checked: true, Combined: true, Legacy: true, DeployedIsLatest: true}, false},
	} {
		got := PlanEdge(EdgeObservation{Keys: tt.keys, Health: healthy(id), Token: tok, Secrets: tt.secrets}, now, p, false)
		if got.CleanupLegacy != tt.want {
			t.Errorf("%s: CleanupLegacy = %v", tt.name, got.CleanupLegacy)
		}
	}
}

// TestEdgeCycle walks the state machine through one rotation as the observations
// change: due -> phase A -> soak -> phase B -> one key, not due.
func TestEdgeCycle(t *testing.T) {
	p := DefaultPolicy()
	const oldID, newID = "AKIDEXAMPLE0000000", "AKIDEXAMPLE0000001"
	tok := TokenState{Checked: true, Active: true}
	old := key(oldID, true, now.Add(-90*day))
	steps := []struct {
		at   time.Time
		obs  EdgeObservation
		want EdgeDecision
	}{
		{now, EdgeObservation{Keys: []EdgeKey{old}, Health: healthy(oldID), Token: tok}, EdgePhaseA},
		// Phase A succeeded: two keys, the newer in use.
		{now.Add(time.Hour), EdgeObservation{Keys: []EdgeKey{old, key(newID, true, now)}, Health: healthy(newID), Token: tok}, EdgeNothing},
		{now.Add(day), EdgeObservation{Keys: []EdgeKey{old, key(newID, true, now)}, Health: healthy(newID), Token: tok}, EdgePhaseB},
		// Phase B done: one key.
		{now.Add(2 * day), EdgeObservation{Keys: []EdgeKey{key(newID, true, now)}, Health: healthy(newID), Token: tok}, EdgeNothing},
		{now.Add(90 * day), EdgeObservation{Keys: []EdgeKey{key(newID, true, now)}, Health: healthy(newID), Token: tok}, EdgePhaseA},
	}
	for i, s := range steps {
		if got := PlanEdge(s.obs, s.at, p, false).Decision; got != s.want {
			t.Errorf("step %d: %v, want %v", i, got, s.want)
		}
	}
}

func TestJudgements(t *testing.T) {
	const oldFP, newFP = "oldoldol", "newnewne"
	ok := func(fp string) EdgeHealth { return EdgeHealth{Reachable: true, Status: "ok", Credential: fp} }

	for _, tt := range []struct {
		h    EdgeHealth
		want SwapVerdict
	}{
		{ok(newFP), SwapConfirmed},
		{ok(oldFP), SwapNotApplied},
		{EdgeHealth{Reachable: true, Status: "degraded", Credential: newFP}, SwapUnconfirmed},
		{EdgeHealth{}, SwapUnconfirmed},
		{ok("otherfp1"), SwapUnconfirmed},
	} {
		if got := JudgeSwap(tt.h, oldFP, newFP); got != tt.want {
			t.Errorf("JudgeSwap(%v) = %v, want %v", tt.h, got, tt.want)
		}
	}

	// Rollback decisions of section 4.5.
	for _, tt := range []struct {
		putFailed bool
		verdict   SwapVerdict
		want      SwapRollback
	}{
		{true, SwapNotApplied, RollbackDeleteNew},  // the API call failed and the edge kept the old key
		{true, SwapUnconfirmed, RollbackRedeploy},  // the call failed but the edge is in an unknown state
		{false, SwapNotApplied, RollbackRedeploy},  // stored, yet the edge still reports the old key
		{false, SwapUnconfirmed, RollbackRedeploy}, // stored, edge unhealthy or proof failed
		{false, SwapConfirmed, RollbackRedeploy},   // confirmed but the challenge or probe failed
	} {
		if got := PhaseARollback(tt.putFailed, tt.verdict); got != tt.want {
			t.Errorf("PhaseARollback(%v, %v) = %v, want %v", tt.putFailed, tt.verdict, got, tt.want)
		}
	}

	if AbandonCheck(newFP, false).Severity != Info || AbandonCheck(newFP, true).Severity != Alert {
		t.Error("AbandonCheck: a key that was ever used must not be deleted")
	}

	p0 := DefaultPolicy()
	for _, tt := range []struct {
		exists bool
		since  time.Time
		want   LockVerdict
	}{
		{false, time.Time{}, LockFree},
		{true, now.Add(-10 * time.Minute), LockHeld},
		{true, now.Add(-2 * time.Hour), LockHeld},
		{true, now.Add(-2*time.Hour - time.Second), LockStale},
		{true, now.Add(time.Hour), LockHeld},
	} {
		if got := JudgeLock(tt.exists, tt.since, now, p0); got != tt.want {
			t.Errorf("JudgeLock(%v, %v) = %v, want %v", tt.exists, tt.since, got, tt.want)
		}
	}

	for _, tt := range []struct {
		name string
		p    EdgeProof
		pass bool
	}{
		{"all good", EdgeProof{Health: ok(newFP), ChallengeOK: true, ProbeResult: ProbeResult}, true},
		{"wrong key", EdgeProof{Health: ok(oldFP), ChallengeOK: true, ProbeResult: ProbeResult}, false},
		{"no challenge", EdgeProof{Health: ok(newFP), ProbeResult: ProbeResult}, false},
		{"probe unavailable", EdgeProof{Health: ok(newFP), ChallengeOK: true, ProbeResult: "unavailable"}, false},
		{"unhealthy", EdgeProof{Health: EdgeHealth{Reachable: true, Status: "degraded", Credential: newFP}, ChallengeOK: true, ProbeResult: ProbeResult}, false},
	} {
		if got, why := JudgeProof(tt.p, newFP); got != tt.pass || (!got && why == "") {
			t.Errorf("%s: JudgeProof = %v %q", tt.name, got, why)
		}
	}

	p := DefaultPolicy()
	created := now.Add(-2 * day)
	for _, tt := range []struct {
		name  string
		last  time.Time
		used  bool
		alert bool
	}{
		{"never used", time.Time{}, false, false},
		{"used before the swap", created.Add(-time.Hour), true, false},
		{"used exactly one hour after the new key's creation", created.Add(time.Hour), true, false},
		{"used later", created.Add(time.Hour + time.Second), true, true},
	} {
		if got := RetireCheck(tt.last, tt.used, created, p); (got.Severity == Alert) != tt.alert {
			t.Errorf("%s: %v", tt.name, got)
		}
	}
}

func TestDecisionStrings(t *testing.T) {
	for _, d := range []EdgeDecision{EdgeNothing, EdgePhaseA, EdgePhaseB, EdgeDeleteAbandoned, EdgeHold, 0} {
		if d.String() == "" {
			t.Errorf("empty text for %d", d)
		}
	}
	for _, s := range []Severity{Info, Warning, Alert, 0} {
		if s.String() == "" {
			t.Errorf("empty text for %d", s)
		}
	}
}

// TestLatestGuard pins audit findings F-05 and F-06: a deployment that is not the latest
// version raises an alert in every state, and holds phase A and B, which deploy the
// latest version. An unobserved deployment (Checked false) is not judged.
func TestLatestGuard(t *testing.T) {
	p := DefaultPolicy()
	const oldID, newID = "AKIDEXAMPLE0000000", "AKIDEXAMPLE0000001"
	token := TokenState{Checked: true, Active: true, Expires: now.Add(200 * day)}
	aged := key(oldID, true, now.Add(-90*day))
	young := key(oldID, true, now.Add(-30*day))
	notLatest := SecretState{Checked: true, DeployedIsLatest: false, LatestHint: "Make it the latest: do-this"}
	latest := SecretState{Checked: true, DeployedIsLatest: true}

	tests := []struct {
		name      string
		keys      []EdgeKey
		health    EdgeHealth
		secrets   SecretState
		force     bool
		want      EdgeDecision
		wantAlert bool
	}{
		{"phase A due, deployed is the latest", []EdgeKey{aged}, healthy(oldID), latest, false, EdgePhaseA, false},
		{"phase A due, not the latest: hold", []EdgeKey{aged}, healthy(oldID), notLatest, false, EdgeHold, true},
		{"phase A forced, not the latest: hold", []EdgeKey{young}, healthy(oldID), notLatest, true, EdgeHold, true},
		{"phase A due, deployment not observed: judged by the other rules", []EdgeKey{aged}, healthy(oldID), SecretState{}, false, EdgePhaseA, false},
		{"nothing due, not the latest: still an alert", []EdgeKey{young}, healthy(oldID), notLatest, false, EdgeNothing, true},
		{
			"phase B due, not the latest: hold",
			[]EdgeKey{aged, key(newID, true, now.Add(-24*time.Hour))}, healthy(newID), notLatest, false, EdgeHold, true,
		},
		{
			"phase B due, the latest: go on",
			[]EdgeKey{aged, key(newID, true, now.Add(-24*time.Hour))}, healthy(newID), latest, false, EdgePhaseB, false,
		},
	}
	for _, tt := range tests {
		plan := PlanEdge(EdgeObservation{Keys: tt.keys, Health: tt.health, Token: token, Secrets: tt.secrets}, now, p, tt.force)
		if plan.Decision != tt.want {
			t.Errorf("%s: decision %v, want %v", tt.name, plan.Decision, tt.want)
		}
		var alerts []string
		for _, f := range plan.Findings {
			if f.Severity == Alert {
				alerts = append(alerts, f.Text)
			}
		}
		if (len(alerts) > 0) != tt.wantAlert {
			t.Errorf("%s: alerts %v, want alert %v", tt.name, alerts, tt.wantAlert)
		}
		if tt.wantAlert && !strings.Contains(strings.Join(alerts, "\n"), "do-this") {
			t.Errorf("%s: the adapter's hint is missing from %v", tt.name, alerts)
		}
	}
	if plan := PlanEdge(EdgeObservation{Keys: []EdgeKey{young}, Health: healthy(oldID), Token: token, Secrets: notLatest}, now, p, false); plan.CleanupLegacy {
		t.Error("the legacy pair may not be deleted while the deployment is not the latest")
	}
}
