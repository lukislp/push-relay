package core

import (
	"fmt"
	"time"
)

// The activation time of a key id (ADR 0002, section 3.1). A kid may start with the
// UTC time from which the key signs:
//
//	YYYYMMDDHH "-" n   written by the rotator: active from that full UTC hour
//	YYYYMMDD   "-" n   the first key set and the older form: active from 00:00 UTC of that day
//
// Any other kid (a test kid such as "k1", or one from the env and file sources) has
// no activation time and is active at once. The syntax of a kid does not change; only
// the meaning of its prefix does. The rules here are pure: they read no clock and do no I/O.
const (
	kidDayDigits  = 8
	kidHourDigits = 10
)

// ParseKID returns the time from which the key named kid signs. A kid without a date
// prefix is active from the zero time, which is before every instant. A kid that
// has the shape of a date prefix (8 or 10 digits followed by '-') but names no real
// UTC day or hour, such as "20261340-1" or "2026113024-1", is an error: it would
// otherwise sign at once although its writer meant something else.
func ParseKID(kid string) (time.Time, error) {
	digits := 0
	for digits < len(kid) && kid[digits] >= '0' && kid[digits] <= '9' {
		digits++
	}
	if digits >= len(kid) || kid[digits] != '-' || (digits != kidDayDigits && digits != kidHourDigits) {
		return time.Time{}, nil
	}
	layout := "20060102"
	if digits == kidHourDigits {
		layout = "2006010215"
	}
	at, err := time.ParseInLocation(layout, kid[:digits], time.UTC)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: a key id starts like a date but is not a UTC day or hour", ErrKeyRing)
	}
	return at, nil
}

// SelectKID returns the kid that signs at now among kids with their activation
// times: the highest kid in byte order among those whose activation time is not after
// now. When none is active yet, it returns the lowest kid, so a fresh install with
// only a future kid still works (the rotator never creates this case). Byte order
// sorts correctly: the hour form of a day sorts after the day form ('0'..'9' sorts
// after '-'), and a later time sorts higher. The rule is byte order, not numeric
// order: "20261201-10" sorts before "20261201-2". An empty map has no kid.
func SelectKID(activeFrom map[string]time.Time, now time.Time) (string, bool) {
	var best, lowest string
	found, haveActive := false, false
	for kid, from := range activeFrom {
		if !found || kid < lowest {
			lowest, found = kid, true
		}
		if from.After(now) {
			continue
		}
		if !haveActive || kid > best {
			best, haveActive = kid, true
		}
	}
	if haveActive {
		return best, true
	}
	return lowest, found
}
