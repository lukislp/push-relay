package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"
)

// ErrProfile means a profile document is invalid. The wrapped text names the
// offending member; a profile is configuration, never user data.
var ErrProfile = errors.New("core: invalid profile")

func profileErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProfile, fmt.Sprintf(format, args...))
}

// maxProfileBytes bounds a profile document.
const maxProfileBytes = 64 << 10

// Limits inside a profile.
const (
	maxAlertKeys     = 64
	maxAlertKeyChars = 64
	maxAlertArgs     = 8
	maxLimitRequests = 1_000_000
	maxLimitWindow   = 24 * time.Hour
)

// PlatformProfile is what a profile says about one platform.
type PlatformProfile struct {
	// TeamID is the publisher's team identifier.
	TeamID string
	// BundleID is the app's bundle identifier.
	BundleID string
	// Environments lists the provider environments tokens may belong to.
	Environments []Environment
	// AttestEnvironment is the device-attestation environment the relay accepts.
	AttestEnvironment Environment
	// DeliverySettings are settings for the adapter that delivers pushes of this platform.
	// The core validates their shape (count, size, characters) and carries them; it does
	// not know what any key means. Accessors hand out copies.
	DeliverySettings map[string]string
}

// Bounds of PlatformProfile.DeliverySettings.
const (
	// MaxDeliverySettings is the largest number of delivery settings of one platform.
	MaxDeliverySettings = 16
	// MaxDeliverySettingKeyChars is the longest delivery setting name.
	MaxDeliverySettingKeyChars = 32
	// MaxDeliverySettingValueChars is the longest delivery setting value.
	MaxDeliverySettingValueChars = 128
)

// Limit is a request budget: Requests per Window, per server, for one urgency.
// The core does not count; the edge and the adapters enforce it.
type Limit struct {
	// Requests is the number of requests allowed per Window.
	Requests int
	// Window is the length of the counting window.
	Window time.Duration
}

// LiveActivityProfile is the Live Activity part of a profile.
type LiveActivityProfile struct {
	state       FieldSpec
	freeText    []string
	pushToStart bool
	attributes  FieldSpec
	alertKeys   map[string]int
}

// State returns the field specification of a Live Activity content state.
func (l *LiveActivityProfile) State() FieldSpec { return l.state }

// Attributes returns the field specification of push-to-start attributes. It is
// empty unless PushToStart is true.
func (l *LiveActivityProfile) Attributes() FieldSpec { return l.attributes }

// PushToStart reports whether a server may start an activity by push.
func (l *LiveActivityProfile) PushToStart() bool { return l.pushToStart }

// FreeTextFields returns the names of the fields that may carry free text.
func (l *LiveActivityProfile) FreeTextFields() []string {
	return append([]string(nil), l.freeText...)
}

// AlertKeys returns the permitted localisation keys in sorted order.
func (l *LiveActivityProfile) AlertKeys() []string {
	keys := make([]string, 0, len(l.alertKeys))
	for k := range l.alertKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// AlertArgCount returns the number of numeric arguments the key takes.
func (l *LiveActivityProfile) AlertArgCount(key string) (int, bool) {
	n, ok := l.alertKeys[key]
	return n, ok
}

// Profile is the per-app configuration of a relay instance (ADR 0001, section
// 3): reviewed, deployed with the instance, free of user data. A Profile is
// immutable after ParseProfile and safe for concurrent use; its accessors hand
// out copies.
type Profile struct {
	appID     string
	platforms map[Platform]PlatformProfile
	types     []PushType
	urgencies []Urgency
	limits    map[Urgency]Limit
	live      *LiveActivityProfile
}

// AppID returns the app this profile configures.
func (p *Profile) AppID() string { return p.appID }

// Platform returns the platform's settings.
func (p *Profile) Platform(pl Platform) (PlatformProfile, bool) {
	v, ok := p.platforms[pl]
	v.Environments = append([]Environment(nil), v.Environments...)
	v.DeliverySettings = maps.Clone(v.DeliverySettings)
	return v, ok
}

// AllowsEnvironment reports whether tokens of env are accepted on the platform.
func (p *Profile) AllowsEnvironment(pl Platform, env Environment) bool {
	v, ok := p.platforms[pl]
	if !ok {
		return false
	}
	for _, e := range v.Environments {
		if e == env {
			return true
		}
	}
	return false
}

// AllowsType reports whether the push type is allowed.
func (p *Profile) AllowsType(t PushType) bool {
	for _, v := range p.types {
		if v == t {
			return true
		}
	}
	return false
}

// Types returns the allowed push types in profile order.
func (p *Profile) Types() []PushType { return append([]PushType(nil), p.types...) }

// AllowsUrgency reports whether the urgency level is allowed.
func (p *Profile) AllowsUrgency(u Urgency) bool {
	for _, v := range p.urgencies {
		if v == u {
			return true
		}
	}
	return false
}

// Urgencies returns the allowed urgency levels in profile order.
func (p *Profile) Urgencies() []Urgency { return append([]Urgency(nil), p.urgencies...) }

// Limit returns the request budget for an urgency level.
func (p *Profile) Limit(u Urgency) (Limit, bool) {
	l, ok := p.limits[u]
	return l, ok
}

// LiveActivity returns the Live Activity settings, or nil when the profile does
// not allow the liveactivity push type.
func (p *Profile) LiveActivity() *LiveActivityProfile { return p.live }

// ParseProfile parses and validates a profile document. It is strict: duplicate
// keys, unknown members and any inconsistency are errors wrapping ErrProfile.
func ParseProfile(data []byte) (*Profile, error) {
	if len(data) > maxProfileBytes {
		return nil, profileErr("document larger than %d bytes", maxProfileBytes)
	}
	if err := checkStrictJSON(data); err != nil {
		return nil, profileErr("not strict JSON (%v)", err)
	}
	top, err := decodeObject(data, "app_id", "platforms", "types", "urgency", "limits", "liveactivity")
	if err != nil {
		return nil, profileErr("top level (%v)", err)
	}
	p := &Profile{platforms: map[Platform]PlatformProfile{}, limits: map[Urgency]Limit{}}

	id, present, ok := top.str("app_id")
	if !present || !ok || !isAppID(id) {
		return nil, profileErr("app_id missing or not 1..63 characters of a-z, 0-9, '-'")
	}
	p.appID = id

	if err := p.parsePlatforms(top["platforms"]); err != nil {
		return nil, err
	}
	if err := p.parseTypes(top["types"], top["urgency"]); err != nil {
		return nil, err
	}
	if err := p.parseLimits(top["limits"]); err != nil {
		return nil, err
	}
	if err := p.parseLiveActivity(top["liveactivity"]); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Profile) parsePlatforms(raw json.RawMessage) error {
	if raw == nil {
		return profileErr("platforms missing")
	}
	pls, err := decodeObject(raw, string(PlatformIOS))
	if err != nil || len(pls) == 0 {
		return profileErr("platforms must be an object naming at least one known platform")
	}
	for name, body := range pls {
		pl, _ := ParsePlatform(name)
		o, err := decodeObject(body, "team_id", "bundle_id", "environments", "attest_environment", "delivery_settings")
		if err != nil {
			return profileErr("platforms.%s (%v)", name, err)
		}
		var pp PlatformProfile
		team, present, ok := o.str("team_id")
		if !present || !ok || !isTeamID(team) {
			return profileErr("platforms.%s.team_id must be 10 upper-case letters or digits", name)
		}
		bundle, present, ok := o.str("bundle_id")
		if !present || !ok || !isBundleID(bundle) {
			return profileErr("platforms.%s.bundle_id is not a bundle identifier", name)
		}
		pp.TeamID, pp.BundleID = team, bundle
		envNames, err := stringList(o["environments"])
		if err != nil || len(envNames) == 0 {
			return profileErr("platforms.%s.environments must be a non-empty list of strings", name)
		}
		for _, n := range envNames {
			env, ok := ParseEnvironment(n)
			if !ok {
				return profileErr("platforms.%s.environments has an unknown environment", name)
			}
			pp.Environments = append(pp.Environments, env)
		}
		attest, present, ok := o.str("attest_environment")
		attestEnv, known := ParseEnvironment(attest)
		if !present || !ok || !known {
			return profileErr("platforms.%s.attest_environment must be production or development", name)
		}
		pp.AttestEnvironment = attestEnv
		if o["delivery_settings"] != nil {
			settings, err := parseDeliverySettings(o["delivery_settings"])
			if err != nil {
				return profileErr("platforms.%s.delivery_settings %v", name, err)
			}
			pp.DeliverySettings = settings
		}
		p.platforms[pl] = pp
	}
	return nil
}

// parseDeliverySettings reads the flat string map of a platform entry. Names are 1 to 32
// characters of a-z, 0-9 and '_', starting with a letter; values are 1 to 128 printable
// ASCII characters without a space. The core does not interpret either: the adapter that
// receives the map does, and refuses a key it does not know.
func parseDeliverySettings(raw json.RawMessage) (map[string]string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return nil, errors.New("must be an object")
	}
	if len(members) > MaxDeliverySettings {
		return nil, fmt.Errorf("has more than %d entries", MaxDeliverySettings)
	}
	out := make(map[string]string, len(members))
	for name, value := range members {
		if !validSettingName(name) {
			return nil, errors.New("has a name that is not 1 to 32 characters of a-z, 0-9, '_' starting with a letter")
		}
		var s string
		if err := json.Unmarshal(value, &s); err != nil || !validSettingValue(s) {
			return nil, errors.New("has a value that is not 1 to 128 printable ASCII characters without a space")
		}
		out[name] = s
	}
	return out, nil
}

func validSettingName(s string) bool {
	if len(s) == 0 || len(s) > MaxDeliverySettingKeyChars || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && !isDigit(c) && c != '_' {
			return false
		}
	}
	return true
}

func validSettingValue(s string) bool {
	if len(s) == 0 || len(s) > MaxDeliverySettingValueChars {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func (p *Profile) parseTypes(typesRaw, urgencyRaw json.RawMessage) error {
	typeNames, err := stringList(typesRaw)
	if err != nil || len(typeNames) == 0 {
		return profileErr("types must be a non-empty list of strings")
	}
	for _, n := range typeNames {
		t, ok := ParsePushType(n)
		if !ok {
			return profileErr("types has an unknown push type")
		}
		p.types = append(p.types, t)
	}
	urgencyNames, err := stringList(urgencyRaw)
	if err != nil || len(urgencyNames) == 0 {
		return profileErr("urgency must be a non-empty list of strings")
	}
	for _, n := range urgencyNames {
		u, ok := ParseUrgency(n)
		if !ok {
			return profileErr("urgency has an unknown level")
		}
		p.urgencies = append(p.urgencies, u)
	}
	return nil
}

// stringList reads a JSON array of unique strings.
func stringList(raw json.RawMessage) ([]string, error) {
	if raw == nil {
		return nil, errors.New("missing")
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, s := range list {
		if seen[s] {
			return nil, errors.New("duplicate entry")
		}
		seen[s] = true
	}
	return list, nil
}

func (p *Profile) parseLimits(raw json.RawMessage) error {
	if raw == nil {
		return profileErr("limits missing")
	}
	o, err := decodeObject(raw, string(UrgencyNormal), string(UrgencyTimeSensitive), string(UrgencyCritical))
	if err != nil {
		return profileErr("limits (%v)", err)
	}
	for _, u := range p.urgencies {
		body, ok := o[string(u)]
		if !ok {
			return profileErr("limits has no entry for the allowed urgency %s", u)
		}
		lo, err := decodeObject(body, "requests", "window_seconds")
		if err != nil {
			return profileErr("limits.%s (%v)", u, err)
		}
		req, present, ok := lo.integer("requests")
		win, present2, ok2 := lo.integer("window_seconds")
		if !present || !present2 || !ok || !ok2 || req < 1 || req > maxLimitRequests ||
			win < 1 || time.Duration(win)*time.Second > maxLimitWindow {
			return profileErr("limits.%s needs requests 1..%d and window_seconds 1..%d", u, maxLimitRequests, int(maxLimitWindow/time.Second))
		}
		p.limits[u] = Limit{Requests: int(req), Window: time.Duration(win) * time.Second}
	}
	for name := range o {
		if u, _ := ParseUrgency(name); !p.AllowsUrgency(u) {
			return profileErr("limits has an entry for the urgency %s, which the profile does not allow", name)
		}
	}
	return nil
}

func (p *Profile) parseLiveActivity(raw json.RawMessage) error {
	if !p.AllowsType(TypeLiveActivity) {
		if raw != nil {
			return profileErr("liveactivity is configured but the push type is not allowed")
		}
		return nil
	}
	if raw == nil {
		return profileErr("liveactivity is allowed as a push type but not configured")
	}
	o, err := decodeObject(raw, "state", "free_text_fields", "push_to_start", "attributes", "alert_keys")
	if err != nil {
		return profileErr("liveactivity (%v)", err)
	}
	la := &LiveActivityProfile{alertKeys: map[string]int{}}
	if o["state"] == nil {
		return profileErr("liveactivity.state missing")
	}
	if la.state, err = parseFieldSpec(o["state"], "liveactivity.state"); err != nil {
		return err
	}
	start, _, ok := o.boolean("push_to_start")
	if !ok {
		return profileErr("liveactivity.push_to_start must be a boolean")
	}
	la.pushToStart = start
	switch {
	case start && o["attributes"] == nil:
		return profileErr("liveactivity.attributes is required when push_to_start is true")
	case !start && o["attributes"] != nil:
		return profileErr("liveactivity.attributes is allowed only when push_to_start is true")
	case start:
		if la.attributes, err = parseFieldSpec(o["attributes"], "liveactivity.attributes"); err != nil {
			return err
		}
	}
	if o["free_text_fields"] != nil {
		if la.freeText, err = stringList(o["free_text_fields"]); err != nil {
			return profileErr("liveactivity.free_text_fields must be a list of unique strings")
		}
	}
	if err := la.checkFreeText(); err != nil {
		return err
	}
	if o["alert_keys"] != nil {
		if err := la.parseAlertKeys(o["alert_keys"]); err != nil {
			return err
		}
	}
	p.live = la
	return nil
}

// checkFreeText enforces that free text is opt-in by name, both ways: every
// free_text field must be listed, and every listed name must be a free_text field.
func (l *LiveActivityProfile) checkFreeText() error {
	isFreeText := map[string]bool{}
	for _, spec := range []FieldSpec{l.state, l.attributes} {
		for _, f := range spec.fields {
			if f.Kind == KindFreeText {
				isFreeText[f.Name] = true
				if !contains(l.freeText, f.Name) {
					return profileErr("field %q is free_text but not named in free_text_fields", f.Name)
				}
			}
		}
	}
	for _, name := range l.freeText {
		if !isFreeText[name] {
			return profileErr("free_text_fields names %q, which is not a free_text field", name)
		}
	}
	return nil
}

func (l *LiveActivityProfile) parseAlertKeys(raw json.RawMessage) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil || len(keys) > maxAlertKeys {
		return profileErr("liveactivity.alert_keys must be an object of at most %d keys", maxAlertKeys)
	}
	for k, v := range keys {
		n, ok := parseIntegral(v)
		if !isAlertKey(k) || !ok || n < 0 || n > maxAlertArgs {
			return profileErr("liveactivity.alert_keys: a key or its argument count (0..%d) is invalid", maxAlertArgs)
		}
		l.alertKeys[k] = int(n)
	}
	return nil
}

func isAlertKey(s string) bool {
	if len(s) == 0 || len(s) > maxAlertKeyChars {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLetter(c) && !isDigit(c) && strings.IndexByte("._-", c) < 0 {
			return false
		}
	}
	return true
}

func isTeamID(s string) bool {
	if len(s) != 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < 'A' || s[i] > 'Z') && !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func isBundleID(s string) bool {
	if len(s) == 0 || len(s) > 155 || s[0] == '.' || s[len(s)-1] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLetter(c) && !isDigit(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}
