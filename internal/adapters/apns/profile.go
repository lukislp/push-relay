package apns

import (
	"fmt"
	"sort"
	"strings"

	"github.com/lukislp/push-relay/internal/core"
)

// The delivery settings this adapter knows, as named in the platform entry of a profile
// (contract README, section 8). The core carries them as an opaque map of strings; this
// file is the only place that gives them a meaning.
const (
	// SettingFallbackBodyKey is the string-table key of the neutral alert body (required).
	SettingFallbackBodyKey = "fallback_body_key"
	// SettingFallbackTitleKey is the optional string-table key of the neutral alert title.
	SettingFallbackTitleKey = "fallback_title_key"
	// SettingActivityAttributesType is the name of the app's Live Activity attributes type;
	// required when the profile lets a server start an activity by push.
	SettingActivityAttributesType = "activity_attributes_type"
	// SettingActivityTitleKeyPrefix and the three settings after it are the naming rule that
	// turns an alert key of the profile into the title and body keys of a Live Activity
	// alert. They are required, with title and body differing, when the profile lists alert keys.
	SettingActivityTitleKeyPrefix = "activity_title_key_prefix"
	SettingActivityTitleKeySuffix = "activity_title_key_suffix"
	SettingActivityBodyKeyPrefix  = "activity_body_key_prefix"
	SettingActivityBodyKeySuffix  = "activity_body_key_suffix"
	// SettingActivityAlertSound is the optional sound file name of a Live Activity alert.
	SettingActivityAlertSound = "activity_alert_sound"
)

var knownSettings = map[string]bool{
	SettingFallbackBodyKey:        true,
	SettingFallbackTitleKey:       true,
	SettingActivityAttributesType: true,
	SettingActivityTitleKeyPrefix: true,
	SettingActivityTitleKeySuffix: true,
	SettingActivityBodyKeyPrefix:  true,
	SettingActivityBodyKeySuffix:  true,
	SettingActivityAlertSound:     true,
}

// ConfigFromProfile derives the gateway configuration of one Apple platform from a profile:
// team, bundle id and environments from the platform entry, everything else from its
// delivery settings. Timeouts and the other operational fields keep their defaults; the
// caller may set them on the result.
//
// It refuses, with one error that lists every problem, a setting this adapter does not
// know, a required setting that is missing, and a combination the profile makes
// impossible (starting an activity by push without an attributes type, alerts without a
// naming rule that tells title from body, an activity setting in a profile without Live
// Activities). The error names settings, never their values.
func ConfigFromProfile(p *core.Profile, platform core.Platform) (Config, error) {
	pp, ok := p.Platform(platform)
	if !ok {
		return Config{}, fmt.Errorf("%w: the profile has no %s platform", ErrConfig, platform)
	}
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	var unknown []string
	for name := range pp.DeliverySettings {
		if !knownSettings[name] {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	for _, name := range unknown {
		bad("delivery setting %q is not known to this gateway", name)
	}

	s := pp.DeliverySettings
	cfg := Config{
		Platform:     platform,
		TeamID:       pp.TeamID,
		BundleID:     pp.BundleID,
		Environments: pp.Environments,
		Fallback:     Fallback{TitleKey: s[SettingFallbackTitleKey], BodyKey: s[SettingFallbackBodyKey]},
		LiveActivity: LiveActivityConfig{
			AttributesType: s[SettingActivityAttributesType],
			TitleKeyPrefix: s[SettingActivityTitleKeyPrefix],
			TitleKeySuffix: s[SettingActivityTitleKeySuffix],
			BodyKeyPrefix:  s[SettingActivityBodyKeyPrefix],
			BodyKeySuffix:  s[SettingActivityBodyKeySuffix],
			AlertSound:     s[SettingActivityAlertSound],
		},
	}

	if cfg.Fallback.BodyKey == "" {
		bad("delivery setting %q is required", SettingFallbackBodyKey)
	}
	la := p.LiveActivity()
	activitySettings := []string{
		SettingActivityAttributesType, SettingActivityTitleKeyPrefix, SettingActivityTitleKeySuffix,
		SettingActivityBodyKeyPrefix, SettingActivityBodyKeySuffix, SettingActivityAlertSound,
	}
	if la == nil {
		for _, name := range activitySettings {
			if s[name] != "" {
				bad("delivery setting %q is given but the profile does not allow live activities", name)
			}
		}
	} else {
		if la.PushToStart() && cfg.LiveActivity.AttributesType == "" {
			bad("delivery setting %q is required: the profile lets a server start an activity by push", SettingActivityAttributesType)
		}
		if !la.PushToStart() && cfg.LiveActivity.AttributesType != "" {
			bad("delivery setting %q is given but the profile does not let a server start an activity by push", SettingActivityAttributesType)
		}
		if len(la.AlertKeys()) > 0 && !cfg.LiveActivity.namesDiffer() {
			bad("the profile lists alert keys: the naming rule (%s) must give a title key that differs from the body key",
				strings.Join(activitySettings[1:5], ", "))
		}
	}

	if len(problems) > 0 {
		return Config{}, fmt.Errorf("%w: %s", ErrConfig, strings.Join(problems, "; "))
	}
	// The value rules (lengths, characters) are those of Config.normalized, which New applies.
	if _, err := cfg.normalized(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
