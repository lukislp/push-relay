package rotation

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// KeySet is what a run observed of one key type: the kids present in each region of
// the key store, from metadata only (names; never a value). Regions is the order in
// which keys are written, primary first; every region the relay runs in is listed.
type KeySet struct {
	Type    KeyType
	Regions []string
	Present map[string][]string
}

// RelayActionKind says what a relay action does.
type RelayActionKind int

// The relay actions.
const (
	// StageKid writes a fresh key under a new kid, in every region, region by region.
	StageKid RelayActionKind = iota + 1
	// DeleteKid deletes a kid in the listed regions. A kid already gone counts as deleted.
	DeleteKid
)

// DeleteReason says why a kid is deleted.
type DeleteReason int

// The reasons for a delete.
const (
	// Retired: the kid is past its use (section 3.2).
	Retired DeleteReason = iota + 1
	// Partial: the kid exists in only some regions and is far enough from its
	// activation to be replaced (section 3.3). It is never completed.
	Partial
)

// RelayAction is one step of a relay plan.
type RelayAction struct {
	Kind    RelayActionKind
	Type    KeyType
	Kid     string
	Regions []string
	// ActiveFrom is the activation time of a staged kid.
	ActiveFrom time.Time
	// Reason is set for DeleteKid.
	Reason DeleteReason
}

// String describes the action with public facts only.
func (a RelayAction) String() string {
	switch a.Kind {
	case StageKid:
		return fmt.Sprintf("stage %s kid %s, active from %s, in %s", a.Type, a.Kid, stamp(a.ActiveFrom), strings.Join(a.Regions, ", "))
	case DeleteKid:
		why := "retired"
		if a.Reason == Partial {
			why = "partly written"
		}
		return fmt.Sprintf("delete %s kid %s (%s) in %s", a.Type, a.Kid, why, strings.Join(a.Regions, ", "))
	}
	return "unknown action"
}

// TypePlan is the plan for one key type.
type TypePlan struct {
	Type    KeyType
	Actions []RelayAction
	// Current is the kid that signs at the time of the plan, among the kids present
	// in every region; empty when there is none.
	Current  string
	Findings []Finding
}

// Blocked reports whether the plan for the type must change nothing (an alert).
func (p TypePlan) Blocked() bool { return HasAlert(p.Findings) }

// PlanKeyType plans one key type at now. It is pure. force is true when the run was
// asked to rotate this type now. The invariants it keeps, each with a test:
//
//   - it never deletes the current kid, a staged kid, or the last active kid;
//   - it never writes to an existing kid, and never completes a partly written one;
//   - a partly written kid is deleted and replaced only while its activation is more
//     than the repair window away; otherwise the type changes nothing and alerts;
//   - the exception is the leftover of a retire whose delete failed halfway (below the
//     current kid, its successor active for the retire time): its copies are deleted;
//   - a new kid sorts above every kid present, so it is the one that signs from its
//     activation hour on;
//   - at most one kid is staged at a time.
func PlanKeyType(set KeySet, now time.Time, p Policy, force bool) TypePlan {
	plan := TypePlan{Type: set.Type}
	if len(set.Regions) == 0 {
		plan.Findings = append(plan.Findings, alert("%s: no region is configured", set.Type))
		return plan
	}

	// Every kid seen anywhere, with the regions that hold it.
	where := map[string][]string{}
	for _, region := range set.Regions {
		seen := map[string]bool{}
		for _, kid := range set.Present[region] {
			if seen[kid] {
				continue
			}
			seen[kid] = true
			where[kid] = append(where[kid], region)
		}
	}
	activeFrom := make(map[string]time.Time, len(where))
	for kid := range where {
		at, err := core.ParseKID(kid)
		if err != nil {
			// The relay refuses the whole set while this kid exists: a person must look.
			plan.Findings = append(plan.Findings, alert("%s: kid %s starts like a date but is not a UTC day or hour", set.Type, kid))
			continue
		}
		activeFrom[kid] = at
	}
	if plan.Blocked() {
		return plan
	}

	complete := map[string]time.Time{}
	var partial []string
	for kid, regions := range where {
		if len(regions) == len(set.Regions) {
			complete[kid] = activeFrom[kid]
		} else {
			partial = append(partial, kid)
		}
	}
	sort.Strings(partial)

	// Partial kids first: finish a retire, repair, or stop.
	var repairs []RelayAction
	for _, kid := range partial {
		if unfinishedRetire(kid, activeFrom[kid], complete, now, p.Retire[set.Type]) {
			// A retire whose delete failed in some region: the copies left are past their
			// use, below the current kid; finish deleting them.
			repairs = append(repairs, RelayAction{Kind: DeleteKid, Type: set.Type, Kid: kid, Regions: where[kid], Reason: Retired})
			continue
		}
		if activeFrom[kid].Sub(now) > p.RepairWindow {
			repairs = append(repairs, RelayAction{Kind: DeleteKid, Type: set.Type, Kid: kid, Regions: where[kid], Reason: Partial})
			continue
		}
		plan.Findings = append(plan.Findings, alert(
			"%s: kid %s exists only in %s and activates at %s, less than %s away or already past; nothing is changed",
			set.Type, kid, strings.Join(where[kid], ", "), stamp(activeFrom[kid]), p.RepairWindow))
	}
	if plan.Blocked() {
		return plan
	}
	plan.Actions = append(plan.Actions, repairs...)

	if len(complete) == 0 {
		plan.Findings = append(plan.Findings, alert("%s: no kid exists in every region; the first key set is put in place by hand", set.Type))
		plan.Actions = nil
		return plan
	}
	current, _ := core.SelectKID(complete, now)
	plan.Current = current
	if complete[current].After(now) {
		plan.Findings = append(plan.Findings, alert("%s: no kid is active yet (the lowest, %s, activates at %s)", set.Type, current, stamp(complete[current])))
		plan.Actions = nil
		return plan
	}

	sorted := make([]string, 0, len(complete))
	for kid := range complete {
		sorted = append(sorted, kid)
	}
	sort.Strings(sorted)
	var staged, active []string
	for _, kid := range sorted {
		if complete[kid].After(now) {
			staged = append(staged, kid)
		} else {
			active = append(active, kid)
		}
	}
	for _, kid := range staged {
		if kid < current {
			plan.Findings = append(plan.Findings, alert("%s: staged kid %s sorts below the current kid %s and would never sign", set.Type, kid, current))
		}
	}
	if plan.Blocked() {
		plan.Actions = nil
		return plan
	}

	// Stage.
	due := force || (scheduled(set.Type) && !now.Add(p.Lead).Before(complete[current].Add(p.Cadence)))
	switch {
	case due && len(staged) > 0:
		plan.Findings = append(plan.Findings, info("%s: kid %s is already staged and activates at %s", set.Type, staged[len(staged)-1], stamp(complete[staged[len(staged)-1]])))
	case due:
		stage, finding := newKid(set, where, sorted, now, p.Lead)
		if finding != nil {
			plan.Findings = append(plan.Findings, *finding)
			plan.Actions = nil
			return plan
		}
		plan.Actions = append(plan.Actions, stage)
	case len(staged) == 0:
		plan.Findings = append(plan.Findings, info("%s: current kid %s, not due", set.Type, current))
	default:
		plan.Findings = append(plan.Findings, info("%s: current kid %s, kid %s staged for %s", set.Type, current, staged[len(staged)-1], stamp(complete[staged[len(staged)-1]])))
	}

	// Retire: each active kid below the current one, once its successor has been
	// active for the retire time. The current kid is the highest active one, so it is
	// never a candidate, and neither is a staged kid.
	for i, kid := range active {
		if kid == current || i+1 >= len(active) {
			continue
		}
		succ := active[i+1]
		at := complete[succ].Add(p.Retire[set.Type])
		if now.Before(at) {
			plan.Findings = append(plan.Findings, info("%s: kid %s retires at %s", set.Type, kid, stamp(at)))
			continue
		}
		plan.Actions = append(plan.Actions, RelayAction{Kind: DeleteKid, Type: set.Type, Kid: kid, Regions: append([]string(nil), set.Regions...), Reason: Retired})
	}
	return plan
}

// unfinishedRetire reports whether a kid that exists in only some regions is what a
// retire left behind when its delete failed halfway: it is active, it sorts below the
// kid that signs among the complete ones, and its successor (the next active complete
// kid above it) has been active for the retire time. Such a kid is deleted, never
// alerted on, so one failed delete does not block its key type for good.
func unfinishedRetire(kid string, at time.Time, complete map[string]time.Time, now time.Time, retire time.Duration) bool {
	if at.After(now) || len(complete) == 0 {
		return false
	}
	current, _ := core.SelectKID(complete, now)
	if complete[current].After(now) || kid >= current {
		return false
	}
	succ := ""
	for k, a := range complete {
		if k > kid && !a.After(now) && (succ == "" || k < succ) {
			succ = k
		}
	}
	return succ != "" && !now.Before(complete[succ].Add(retire))
}

// newKid names the kid to stage: the first full UTC hour at least lead ahead, with a
// serial one above any kid of that hour seen anywhere (a partial one included, so a
// deleted name is never reused). It must sort above every kid present.
func newKid(set KeySet, where map[string][]string, sorted []string, now time.Time, lead time.Duration) (RelayAction, *Finding) {
	at := ceilHour(now.Add(lead))
	prefix := at.Format("2006010215") + "-"
	n := 1
	for kid := range where {
		if rest, ok := strings.CutPrefix(kid, prefix); ok {
			if v, err := strconv.Atoi(rest); err == nil && v >= n {
				n = v + 1
			}
		}
	}
	kid := prefix + strconv.Itoa(n)
	if len(kid) > maxKidLen {
		f := alert("%s: no free kid for the hour %s", set.Type, stamp(at))
		return RelayAction{}, &f
	}
	if highest := sorted[len(sorted)-1]; kid <= highest {
		f := alert("%s: the new kid %s would not sort above the existing kid %s and would never sign", set.Type, kid, highest)
		return RelayAction{}, &f
	}
	return RelayAction{Kind: StageKid, Type: set.Type, Kid: kid, Regions: append([]string(nil), set.Regions...), ActiveFrom: at}, nil
}

// maxKidLen is the kid length limit of the contract (1 to 16 characters).
const maxKidLen = 16

// ceilHour returns t rounded up to a full UTC hour.
func ceilHour(t time.Time) time.Time {
	t = t.UTC()
	h := t.Truncate(time.Hour)
	if h.Before(t) {
		h = h.Add(time.Hour)
	}
	return h
}

// RelayPlan is the plan for every key type of a run.
type RelayPlan struct {
	Types []TypePlan
}

// Actions lists the actions of every type, in type order.
func (p RelayPlan) Actions() []RelayAction {
	var out []RelayAction
	for _, t := range p.Types {
		out = append(out, t.Actions...)
	}
	return out
}

// Findings lists the findings of every type.
func (p RelayPlan) Findings() []Finding {
	var out []Finding
	for _, t := range p.Types {
		out = append(out, t.Findings...)
	}
	return out
}

// Current returns the kid that signs for a type, if the plan found one.
func (p RelayPlan) Current(t KeyType) (string, bool) {
	for _, tp := range p.Types {
		if tp.Type == t && tp.Current != "" {
			return tp.Current, true
		}
	}
	return "", false
}

// PlanRelay plans every observed key type. force names the one type to rotate now,
// if any.
func PlanRelay(sets []KeySet, now time.Time, p Policy, force Force) RelayPlan {
	var plan RelayPlan
	for _, set := range sets {
		plan.Types = append(plan.Types, PlanKeyType(set, now, p, force == Force(set.Type)))
	}
	return plan
}

// ChallengeCheck judges the check of section 3.3, step 4: the challenge the edge
// issued must carry the kid the plan expects to sign. observed is the kid of that
// challenge; ok is false when no challenge could be obtained.
func ChallengeCheck(plan RelayPlan, observed string, ok bool) Finding {
	want, known := plan.Current(Challenge)
	switch {
	case !known:
		return info("challenge: no expected kid to check against")
	case !ok:
		return alert("challenge: the edge issued no challenge")
	case observed != want:
		return alert("challenge: the edge issued kid %s, expected %s", observed, want)
	}
	return info("challenge: the edge issues kid %s, as expected", want)
}

// ErrNoRegions is returned by ValidateRegions for an empty list.
var ErrNoRegions = errors.New("at least one region is required")

// ValidateRegions checks the region list of a run: at least one, no duplicates.
func ValidateRegions(regions []string) error {
	if len(regions) == 0 {
		return ErrNoRegions
	}
	seen := map[string]bool{}
	for _, r := range regions {
		if r == "" || seen[r] {
			return errors.New("the regions must be distinct and not empty")
		}
		seen[r] = true
	}
	return nil
}
