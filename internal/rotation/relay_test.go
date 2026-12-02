package rotation

import (
	"math/rand/v2"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

var (
	regions = []string{"eu-central-1", "eu-west-1"}
	// now is a scheduled run: 2027-03-01 03:17 UTC.
	now = time.Date(2027, 3, 1, 3, 17, 0, 0, time.UTC)
)

// both puts every kid in both regions.
func both(t KeyType, kids ...string) KeySet {
	return KeySet{Type: t, Regions: regions, Present: map[string][]string{regions[0]: kids, regions[1]: kids}}
}

// with adds kids to one region of a set.
func (s KeySet) with(region string, kids ...string) KeySet {
	p := map[string][]string{}
	for r, k := range s.Present {
		p[r] = append([]string(nil), k...)
	}
	p[region] = append(p[region], kids...)
	s.Present = p
	return s
}

// kidAt names a kid of the hour of at.
func kidAt(at time.Time, n string) string { return at.UTC().Format("2006010215") + "-" + n }

func actionStrings(as []RelayAction) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

func TestPlanKeyType(t *testing.T) {
	p := DefaultPolicy()
	young := kidAt(now.Add(-10*day), "1")                  // active 10 days
	due := kidAt(now.Add(-88*day), "1")                    // 88 days: due with the 72-hour lead
	notDue := kidAt(now.Add(-86*day-time.Hour), "1")       // 86 days and an hour: not due yet
	stageAt := time.Date(2027, 3, 4, 4, 0, 0, 0, time.UTC) // ceil(now + 72 h)
	newKid := kidAt(stageAt, "1")
	staged := kidAt(now.Add(48*time.Hour), "1")

	tests := []struct {
		name        string
		set         KeySet
		force       bool
		policy      *Policy
		wantActions []string
		wantCurrent string
		wantAlert   bool
		wantText    string
	}{
		{
			name:        "current kid, not due: nothing",
			set:         both(Ticket, young),
			wantCurrent: young,
			wantText:    "not due",
		},
		{
			name:        "current kid just short of due: nothing",
			set:         both(Ticket, notDue),
			wantCurrent: notDue,
		},
		{
			name:        "current kid due: stage the next one 72 hours ahead, at a full hour",
			set:         both(Ticket, due),
			wantCurrent: due,
			wantActions: []string{"stage ticket kid " + newKid + ", active from 2027-03-04 04:00 UTC, in eu-central-1, eu-west-1"},
		},
		{
			name:        "the legacy day form is due on its day",
			set:         both(Challenge, "20261130-1"),
			wantCurrent: "20261130-1",
			wantActions: []string{"stage challenge kid " + newKid + ", active from 2027-03-04 04:00 UTC, in eu-central-1, eu-west-1"},
		},
		{
			name:        "force stages a young type",
			set:         both(Challenge, young),
			force:       true,
			wantCurrent: young,
			wantActions: []string{"stage challenge kid " + newKid + ", active from 2027-03-04 04:00 UTC, in eu-central-1, eu-west-1"},
		},
		{
			name:        "force with a kid already staged stages nothing more",
			set:         both(Ticket, young, staged),
			force:       true,
			wantCurrent: young,
			wantText:    "already staged",
		},
		{
			name:        "due with a kid already staged stages nothing more",
			set:         both(Ticket, due, staged),
			wantCurrent: due,
			wantText:    "already staged",
		},
		{
			name:        "the device reference key is never due on the schedule",
			set:         both(DeviceRef, "20261130-1"),
			wantCurrent: "20261130-1",
			wantText:    "not due",
		},
		{
			name:        "the device reference key rotates on force",
			set:         both(DeviceRef, "20261130-1"),
			force:       true,
			wantCurrent: "20261130-1",
			wantActions: []string{"stage device-ref kid " + newKid + ", active from 2027-03-04 04:00 UTC, in eu-central-1, eu-west-1"},
		},
		{
			name:  "a manual run with the 2-hour minimum lead stages at the next full hour after now plus 2 hours",
			set:   both(Challenge, young),
			force: true,
			policy: func() *Policy {
				q := DefaultPolicy()
				q.Lead = MinLead
				return &q
			}(),
			wantCurrent: young,
			wantActions: []string{"stage challenge kid 2027030106-1, active from 2027-03-01 06:00 UTC, in eu-central-1, eu-west-1"},
		},
		{
			name:        "a partly written kid far from its activation is deleted and a fresh one staged under the next serial",
			set:         both(Ticket, due).with(regions[0], newKid),
			wantCurrent: due,
			wantActions: []string{
				"delete ticket kid " + newKid + " (partly written) in eu-central-1",
				"stage ticket kid " + kidAt(stageAt, "2") + ", active from 2027-03-04 04:00 UTC, in eu-central-1, eu-west-1",
			},
		},
		{
			name:        "a partly written kid is deleted even when no stage is due",
			set:         both(Ticket, young).with(regions[1], staged),
			wantCurrent: young,
			wantActions: []string{"delete ticket kid " + staged + " (partly written) in eu-west-1"},
		},
		{
			name:      "a partly written kid less than an hour from activation: change nothing, alert",
			set:       both(Ticket, due).with(regions[0], kidAt(now.Add(30*time.Minute), "1")),
			wantAlert: true,
			wantText:  "exists only in eu-central-1",
		},
		{
			name:      "a partly written kid that is already active: change nothing, alert",
			set:       both(Ticket, young).with(regions[1], kidAt(now.Add(-time.Hour), "1")),
			wantAlert: true,
		},
		{
			name:      "a partly written kid of the next full hour (43 minutes away) is not repaired",
			set:       both(Ticket, young).with(regions[0], "2027030104-1"), // 04:00 is 43 minutes away
			wantAlert: true,
		},
		{
			name:        "a retire whose delete failed in one region is finished, not alerted",
			set:         both(Challenge, kidAt(now.Add(-2*day), "1")).with(regions[1], kidAt(now.Add(-30*day), "1")),
			wantCurrent: kidAt(now.Add(-2*day), "1"),
			wantActions: []string{"delete challenge kid " + kidAt(now.Add(-30*day), "1") + " (retired) in eu-west-1"},
		},
		{
			name:        "a retire left behind on exactly its retire time is finished",
			set:         both(Challenge, kidAt(now.Add(-day), "1")).with(regions[0], kidAt(now.Add(-30*day), "1")),
			wantCurrent: kidAt(now.Add(-day), "1"),
			wantActions: []string{"delete challenge kid " + kidAt(now.Add(-30*day), "1") + " (retired) in eu-central-1"},
		},
		{
			name:      "an old kid in one region whose successor is not yet past the retire time: alert",
			set:       both(Ticket, kidAt(now.Add(-10*day), "1")).with(regions[0], kidAt(now.Add(-200*day), "1")),
			wantAlert: true,
			wantText:  "exists only in eu-central-1",
		},
		{
			name:      "an active kid in one region above the current one is no retire: alert",
			set:       both(Challenge, kidAt(now.Add(-30*day), "1")).with(regions[0], kidAt(now.Add(-2*day), "1")),
			wantAlert: true,
		},
		{
			name:        "a ticket kid is retired 97 days after its successor activated",
			set:         both(Ticket, kidAt(now.Add(-200*day), "1"), kidAt(now.Add(-97*day), "1")),
			wantCurrent: kidAt(now.Add(-97*day), "1"),
			wantActions: []string{
				"stage ticket kid " + newKid + ", active from 2027-03-04 04:00 UTC, in eu-central-1, eu-west-1",
				"delete ticket kid " + kidAt(now.Add(-200*day), "1") + " (retired) in eu-central-1, eu-west-1",
			},
		},
		{
			name:        "a ticket kid stays until the 97 days are over",
			set:         both(Ticket, kidAt(now.Add(-100*day), "1"), kidAt(now.Add(-96*day), "1")),
			wantCurrent: kidAt(now.Add(-96*day), "1"),
			wantActions: []string{"stage ticket kid " + newKid + ", active from 2027-03-04 04:00 UTC, in eu-central-1, eu-west-1"},
			wantText:    "retires at",
		},
		{
			name:        "a challenge kid is retired one day after its successor activated",
			set:         both(Challenge, kidAt(now.Add(-30*day), "1"), kidAt(now.Add(-day), "1")),
			wantCurrent: kidAt(now.Add(-day), "1"),
			wantActions: []string{"delete challenge kid " + kidAt(now.Add(-30*day), "1") + " (retired) in eu-central-1, eu-west-1"},
		},
		{
			name:        "a challenge kid stays for the day after its successor activated",
			set:         both(Challenge, kidAt(now.Add(-30*day), "1"), kidAt(now.Add(-23*time.Hour), "1")),
			wantCurrent: kidAt(now.Add(-23*time.Hour), "1"),
			wantText:    "retires at",
		},
		{
			name:        "a device reference kid is retired one day after its successor activated",
			set:         both(DeviceRef, "20261130-1", kidAt(now.Add(-2*day), "1")),
			wantCurrent: kidAt(now.Add(-2*day), "1"),
			wantActions: []string{"delete device-ref kid 20261130-1 (retired) in eu-central-1, eu-west-1"},
		},
		{
			name:        "three old kids: each retires by its own successor",
			set:         both(Challenge, kidAt(now.Add(-9*day), "1"), kidAt(now.Add(-8*day), "1"), kidAt(now.Add(-12*time.Hour), "1")),
			wantCurrent: kidAt(now.Add(-12*time.Hour), "1"),
			wantActions: []string{"delete challenge kid " + kidAt(now.Add(-9*day), "1") + " (retired) in eu-central-1, eu-west-1"},
		},
		{
			name:        "a kid that activates exactly now is current",
			set:         both(Challenge, kidAt(now.Add(-5*day), "1"), now.Truncate(time.Hour).Format("2006010215")+"-1"),
			wantCurrent: now.Truncate(time.Hour).Format("2006010215") + "-1",
		},
		{
			name:      "a kid shaped like a date that is no date: alert, change nothing",
			set:       both(Ticket, due, "2027023099-1"),
			wantAlert: true,
			wantText:  "not a UTC day or hour",
		},
		{
			name:      "no kid in every region: alert",
			set:       KeySet{Type: Ticket, Regions: regions, Present: map[string][]string{}},
			wantAlert: true,
			wantText:  "by hand",
		},
		{
			name:        "only a future kid: alert",
			set:         both(Ticket, staged),
			wantCurrent: staged,
			wantAlert:   true,
			wantText:    "no kid is active",
		},
		{
			name:        "a staged kid that sorts below the current one: alert",
			set:         both(Ticket, "k9", "2099010100-1"),
			wantCurrent: "k9",
			wantAlert:   true,
			wantText:    "would never sign",
		},
		{
			name:        "a kid without a date that sorts above any new kid: alert instead of a stage that never signs",
			set:         both(Ticket, "k1"),
			wantCurrent: "k1",
			wantAlert:   true,
			wantText:    "would not sort above",
		},
		{
			name:      "no regions: alert",
			set:       KeySet{Type: Ticket},
			wantAlert: true,
		},
		{
			name:        "a kid listed twice in one region counts once",
			set:         KeySet{Type: Ticket, Regions: regions, Present: map[string][]string{regions[0]: {young, young}, regions[1]: {young}}},
			wantCurrent: young,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol := p
			if tt.policy != nil {
				pol = *tt.policy
			}
			got := PlanKeyType(tt.set, now, pol, tt.force)
			if g := actionStrings(got.Actions); !reflect.DeepEqual(g, tt.wantActions) && (len(g) != 0 || len(tt.wantActions) != 0) {
				t.Errorf("actions:\n got %q\nwant %q", g, tt.wantActions)
			}
			if got.Current != tt.wantCurrent {
				t.Errorf("current = %q, want %q", got.Current, tt.wantCurrent)
			}
			if got.Blocked() != tt.wantAlert {
				t.Errorf("alert = %v, want %v (%v)", got.Blocked(), tt.wantAlert, got.Findings)
			}
			if tt.wantAlert && len(got.Actions) != 0 {
				t.Errorf("an alerting plan has actions: %v", got.Actions)
			}
			if tt.wantText != "" && !findingsContain(got.Findings, tt.wantText) {
				t.Errorf("no finding contains %q: %v", tt.wantText, got.Findings)
			}
			// Idempotence: the same observation and time give the same plan.
			if again := PlanKeyType(tt.set, now, pol, tt.force); !reflect.DeepEqual(again, got) {
				t.Errorf("a second plan differs:\n%v\n%v", again, got)
			}
		})
	}
}

func findingsContain(fs []Finding, s string) bool {
	for _, f := range fs {
		if strings.Contains(f.Text, s) {
			return true
		}
	}
	return false
}

// apply carries out a plan on a set, as a successful run would.
func apply(set KeySet, actions []RelayAction) KeySet {
	present := map[string][]string{}
	for r, k := range set.Present {
		present[r] = append([]string(nil), k...)
	}
	for _, a := range actions {
		for _, r := range a.Regions {
			switch a.Kind {
			case StageKid:
				present[r] = append(present[r], a.Kid)
			case DeleteKid:
				var keep []string
				for _, k := range present[r] {
					if k != a.Kid {
						keep = append(keep, k)
					}
				}
				present[r] = keep
			}
		}
	}
	set.Present = present
	return set
}

// TestPlanAfterApplyIsQuiet: once a run carried out its plan, the next run at the same
// time plans nothing more (the state is re-entrant and converges).
func TestPlanAfterApplyIsQuiet(t *testing.T) {
	p := DefaultPolicy()
	for _, set := range []KeySet{
		both(Ticket, kidAt(now.Add(-200*day), "1"), kidAt(now.Add(-98*day), "1")),
		both(Ticket, kidAt(now.Add(-88*day), "1")).with(regions[0], "2027030404-1"),
		both(Challenge, kidAt(now.Add(-30*day), "1"), kidAt(now.Add(-2*day), "1")),
	} {
		first := PlanKeyType(set, now, p, true)
		if first.Blocked() || len(first.Actions) == 0 {
			t.Fatalf("setup: %v", first)
		}
		second := PlanKeyType(apply(set, first.Actions), now, p, true)
		if len(second.Actions) != 0 || second.Blocked() {
			t.Errorf("after applying %v the next plan still acts: %v %v", actionStrings(first.Actions), actionStrings(second.Actions), second.Findings)
		}
	}
}

// TestFullCycle walks one ticket rotation day by day: stage at day 87, activate at day
// 90, retire 97 days later. At no point is the current kid deleted, and every day's
// plan is re-entrant.
func TestFullCycle(t *testing.T) {
	p := DefaultPolicy()
	start := time.Date(2027, 1, 1, 3, 17, 0, 0, time.UTC)
	set := both(Ticket, "2027010100-1")
	var staged, retired []string
	for d := 0; d < 400; d++ {
		at := start.Add(time.Duration(d) * day)
		plan := PlanKeyType(set, at, p, false)
		if plan.Blocked() {
			t.Fatalf("day %d: %v", d, plan.Findings)
		}
		for _, a := range plan.Actions {
			if a.Kind == DeleteKid && a.Kid == plan.Current {
				t.Fatalf("day %d: deletes the current kid", d)
			}
			if a.Kind == StageKid {
				staged = append(staged, at.Format("2006-01-02"))
			} else {
				retired = append(retired, at.Format("2006-01-02"))
			}
		}
		set = apply(set, plan.Actions)
	}
	// The activation is rounded up to a full hour after the run's time, so each cycle
	// starts a day later than a plain 90-day step: a key signs for at most 91 days.
	wantStaged := []string{"2027-03-29", "2027-06-28", "2027-09-27", "2027-12-27"}
	if !reflect.DeepEqual(staged, wantStaged) {
		t.Errorf("staged on %v, want %v", staged, wantStaged)
	}
	// The first kid's successor activates 2027-04-01 04:00; 97 days later is 2027-07-07 04:00.
	if len(retired) == 0 || retired[0] != "2027-07-08" {
		t.Errorf("first retire on %v, want 2027-07-08 first", retired)
	}
	for _, r := range set.Present {
		if len(r) > 3 {
			t.Errorf("the ring grew to %d kids", len(r))
		}
	}
}

// TestInvariantsHoldOnRandomStates checks the invariants of PlanKeyType on many
// generated states: it never deletes the current kid, a staged kid or the last
// active one, never stages an existing kid, and a staged kid sorts above every kid.
func TestInvariantsHoldOnRandomStates(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a seeded generator of test states, reproducible on purpose
	p := DefaultPolicy()
	for i := 0; i < 5000; i++ {
		set := KeySet{Type: KeyTypes[rng.IntN(3)], Regions: regions, Present: map[string][]string{}}
		n := rng.IntN(5)
		for j := 0; j < n; j++ {
			kid := kidAt(now.Add(time.Duration(rng.IntN(400*24)-300*24)*time.Hour), "1")
			switch rng.IntN(5) {
			case 0:
				set.Present[regions[0]] = append(set.Present[regions[0]], kid)
			case 1:
				set.Present[regions[1]] = append(set.Present[regions[1]], kid)
			default:
				set.Present[regions[0]] = append(set.Present[regions[0]], kid)
				set.Present[regions[1]] = append(set.Present[regions[1]], kid)
			}
		}
		plan := PlanKeyType(set, now, p, rng.IntN(2) == 0)
		complete := map[string]time.Time{}
		all := map[string]bool{}
		for _, k := range set.Present[regions[0]] {
			all[k] = true
			for _, k2 := range set.Present[regions[1]] {
				if k == k2 {
					at, _ := core.ParseKID(k)
					complete[k] = at
				}
			}
		}
		for _, k := range set.Present[regions[1]] {
			all[k] = true
		}
		current, _ := core.SelectKID(complete, now)
		deleted := map[string]bool{}
		for _, a := range plan.Actions {
			switch a.Kind {
			case DeleteKid:
				deleted[a.Kid] = true
				if a.Kid == current && a.Reason == Retired {
					t.Fatalf("deletes the current kid %s: %v", current, set)
				}
				if at, ok := complete[a.Kid]; ok && at.After(now) {
					t.Fatalf("deletes the staged kid %s", a.Kid)
				}
			case StageKid:
				if all[a.Kid] {
					t.Fatalf("stages the existing kid %s", a.Kid)
				}
				// Partly written kids deleted by the same plan (before the stage) need not
				// sort below it; every kid that stays must.
				for k := range all {
					if a.Kid <= k && !deleted[k] {
						t.Fatalf("stages %s, which does not sort above %s", a.Kid, k)
					}
				}
				if a.ActiveFrom.Sub(now) < p.Lead {
					t.Fatalf("stages %s less than the lead ahead", a.Kid)
				}
			}
		}
		active := 0
		for k, at := range complete {
			if !at.After(now) && !deleted[k] {
				active++
			}
		}
		if len(complete) > 0 && !plan.Blocked() && active == 0 {
			t.Fatalf("no active kid would remain: %v -> %v", set, actionStrings(plan.Actions))
		}
	}
}

func TestPlanRelayAndChallengeCheck(t *testing.T) {
	p := DefaultPolicy()
	cur := kidAt(now.Add(-5*day), "1")
	plan := PlanRelay([]KeySet{both(Ticket, cur), both(Challenge, cur), both(DeviceRef, cur)}, now, p, ForceChallenge)
	acts := plan.Actions()
	if len(acts) != 1 || acts[0].Type != Challenge || acts[0].Kind != StageKid {
		t.Fatalf("force challenge: %v", actionStrings(acts))
	}
	if HasAlert(plan.Findings()) {
		t.Fatalf("unexpected alert: %v", plan.Findings())
	}
	for _, tt := range []struct {
		observed string
		ok       bool
		alert    bool
	}{
		{cur, true, false},
		{"20261130-1", true, true},
		{"", false, true},
	} {
		if got := ChallengeCheck(plan, tt.observed, tt.ok); (got.Severity == Alert) != tt.alert {
			t.Errorf("ChallengeCheck(%q, %v) = %v", tt.observed, tt.ok, got)
		}
	}
	if got := ChallengeCheck(RelayPlan{}, "x", true); got.Severity != Info {
		t.Errorf("no expectation: %v", got)
	}
}

func TestCeilHour(t *testing.T) {
	for in, want := range map[string]string{
		"2027-03-01T03:00:00Z": "2027-03-01T03:00:00Z",
		"2027-03-01T03:00:01Z": "2027-03-01T04:00:00Z",
		"2027-03-01T23:59:59Z": "2027-03-02T00:00:00Z",
	} {
		at, _ := time.Parse(time.RFC3339, in)
		if got := ceilHour(at).Format(time.RFC3339); got != want {
			t.Errorf("ceilHour(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestNewKidSerial(t *testing.T) {
	p := DefaultPolicy()
	cur := kidAt(now.Add(-89*day), "1")
	// Two partial kids of the target hour, far from activation: both deleted, the new
	// kid takes the serial above both.
	set := both(Ticket, cur).with(regions[0], "2027030404-1").with(regions[1], "2027030404-3")
	plan := PlanKeyType(set, now, p, false)
	var stage RelayAction
	for _, a := range plan.Actions {
		if a.Kind == StageKid {
			stage = a
		}
	}
	if stage.Kid != "2027030404-4" {
		t.Errorf("new kid %q, want 2027030404-4 (%v)", stage.Kid, actionStrings(plan.Actions))
	}
	kids := []string{stage.Kid, cur}
	sort.Strings(kids)
	if kids[1] != stage.Kid {
		t.Errorf("the new kid does not sort last")
	}
}

func TestPolicyAndInputs(t *testing.T) {
	if err := DefaultPolicy().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := DefaultPolicy()
	bad.Lead = 59 * time.Minute
	if bad.Validate() == nil {
		t.Error("a lead under one hour is accepted")
	}
	bad.Lead = time.Hour
	if bad.Validate() == nil {
		t.Error("a 1-hour lead, which leaves no repair window, is accepted")
	}
	bad = DefaultPolicy()
	bad.Lead, bad.RepairWindow = 3*time.Hour, 3*time.Hour
	if bad.Validate() == nil {
		t.Error("a lead no longer than the repair window is accepted")
	}
	bad = DefaultPolicy()
	bad.Retire = map[KeyType]time.Duration{Ticket: day}
	if bad.Validate() == nil {
		t.Error("a missing retire time is accepted")
	}
	bad = DefaultPolicy()
	bad.Cadence = bad.Lead
	if bad.Validate() == nil {
		t.Error("a cadence no longer than the lead is accepted")
	}
	for _, alertWindow := range []time.Duration{0, 30 * day, 31 * day} {
		bad = DefaultPolicy()
		bad.TokenAlert = alertWindow
		if bad.Validate() == nil {
			t.Errorf("a token alert window of %s is accepted", alertWindow)
		}
	}
	for _, s := range []string{"", "none", "edge", "ticket", "challenge", "device-ref"} {
		if _, err := ParseForce(s); err != nil {
			t.Errorf("ParseForce(%q): %v", s, err)
		}
	}
	if _, err := ParseForce("provider-production"); err == nil {
		t.Error("a push provider key type is accepted as force")
	}
	if ValidateRegions(nil) == nil || ValidateRegions([]string{"a", "a"}) == nil || ValidateRegions([]string{"a", "b"}) != nil {
		t.Error("ValidateRegions")
	}
	if p := DefaultPolicy(); p.Retire[Ticket] != 97*day || p.Retire[Challenge] != day || p.Retire[DeviceRef] != day || p.Cadence != 90*day || p.Lead != 72*time.Hour {
		t.Error("the default policy is not the ADR's")
	}
}
