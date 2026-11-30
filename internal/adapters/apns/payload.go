package apns

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// The payload is built from explicit structs, so the member order is fixed by
// the declaration and the output bytes are deterministic. No value of a Push is
// ever used as a member name; values go through the JSON encoder.

// Sound values of an alert, by interruption level. An alert without a sound key
// is delivered silently, so every level names one: the system default sound
// for active and time-sensitive alerts and, for a critical alert, the sound
// dictionary the provider documents for critical alerts (critical flag,
// default sound, full volume). A critical alert needs an approved entitlement
// in the app; without it the system decides what to do with the flag.
const (
	soundDefault  = `"default"`
	soundCritical = `{"critical":1,"name":"default","volume":1}`
)

type alertDoc struct {
	APS alertAPS `json:"aps"`
	// E and KID are the end-to-end encrypted content and the name of its key, as the
	// notification extension reads them. The relay never decrypts E.
	E   string `json:"e"`
	KID string `json:"kid"`
}

type alertAPS struct {
	Alert             alertText       `json:"alert"`
	Sound             json.RawMessage `json:"sound"`
	ThreadID          string          `json:"thread-id,omitempty"`
	InterruptionLevel string          `json:"interruption-level"`
	MutableContent    int             `json:"mutable-content"`
}

type alertText struct {
	TitleLocKey string `json:"title-loc-key,omitempty"`
	LocKey      string `json:"loc-key"`
}

type backgroundDoc struct {
	APS struct {
		ContentAvailable int `json:"content-available"`
	} `json:"aps"`
}

type liveActivityDoc struct {
	APS liveActivityAPS `json:"aps"`
}

type liveActivityAPS struct {
	Timestamp      int64             `json:"timestamp"`
	Event          string            `json:"event"`
	ContentState   json.RawMessage   `json:"content-state"`
	StaleDate      *int64            `json:"stale-date,omitempty"`
	DismissalDate  *int64            `json:"dismissal-date,omitempty"`
	AttributesType string            `json:"attributes-type,omitempty"`
	Attributes     json.RawMessage   `json:"attributes,omitempty"`
	Alert          *liveActivityText `json:"alert,omitempty"`
}

type liveActivityText struct {
	Title localised `json:"title"`
	Body  localised `json:"body"`
	Sound string    `json:"sound,omitempty"`
}

type localised struct {
	LocKey  string   `json:"loc-key"`
	LocArgs []string `json:"loc-args,omitempty"`
}

// marshal encodes v compactly without HTML escaping, so raw members (the content
// state, the attributes) keep their bytes. A raw member that is not one valid JSON
// value makes the encoder fail.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func refuse(r core.Reason) *core.Failure { return &core.Failure{Result: core.Rejected(r)} }

// interruptionLevel and soundFor map the urgency of an alert.
func interruptionLevel(u core.Urgency) (level string, sound json.RawMessage, ok bool) {
	switch u {
	case core.UrgencyNormal:
		return "active", json.RawMessage(soundDefault), true
	case core.UrgencyTimeSensitive:
		return "time-sensitive", json.RawMessage(soundDefault), true
	case core.UrgencyCritical:
		return "critical", json.RawMessage(soundCritical), true
	}
	return "", nil, false
}

// buildPayload returns the provider payload for p and enforces the provider's size limit.
func (c *Config) buildPayload(p core.Push, now time.Time) ([]byte, *core.Failure) {
	var (
		out []byte
		err error
		bad *core.Failure
	)
	switch p.Type {
	case core.TypeAlert:
		out, bad = c.alertPayload(p)
	case core.TypeBackground:
		out, err = marshal(backgroundDocOf())
		if err != nil {
			return nil, refuse(core.ReasonMalformed)
		}
	case core.TypeLiveActivity:
		out, bad = c.liveActivityPayload(p, now)
	default:
		return nil, refuse(core.ReasonTypeNotAllowed)
	}
	if bad != nil {
		return nil, bad
	}
	if len(out) > core.ProviderPayloadLimit {
		// No existing reason names "the provider's payload limit"; too_large is the nearest.
		return nil, refuse(core.ReasonTooLarge)
	}
	return out, nil
}

func backgroundDocOf() backgroundDoc {
	var d backgroundDoc
	d.APS.ContentAvailable = 1
	return d
}

func (c *Config) alertPayload(p core.Push) ([]byte, *core.Failure) {
	a := p.Alert
	if a == nil || !isIdentChars(a.KID, 32) || !isB64URL(a.E, 1, 4096) || (a.Group != "" && !isB64URL(a.Group, 1, 43)) {
		return nil, refuse(core.ReasonBadBody)
	}
	level, sound, ok := interruptionLevel(p.Urgency)
	if !ok {
		return nil, refuse(core.ReasonUrgencyNotAllowed)
	}
	doc := alertDoc{
		APS: alertAPS{
			Alert:             alertText{TitleLocKey: c.Fallback.TitleKey, LocKey: c.Fallback.BodyKey},
			Sound:             sound,
			ThreadID:          a.Group,
			InterruptionLevel: level,
			MutableContent:    1,
		},
		E:   a.E,
		KID: a.KID,
	}
	out, err := marshal(doc)
	if err != nil {
		return nil, refuse(core.ReasonMalformed)
	}
	return out, nil
}

func (c *Config) liveActivityPayload(p core.Push, now time.Time) ([]byte, *core.Failure) {
	la := p.LiveActivity
	if la == nil {
		return nil, refuse(core.ReasonBadBody)
	}
	switch la.Event {
	case core.EventUpdate, core.EventEnd, core.EventStart:
	default:
		return nil, refuse(core.ReasonBadBody)
	}
	if !isJSONObject(la.State) {
		return nil, refuse(core.ReasonBadState)
	}
	aps := liveActivityAPS{
		Timestamp:    now.Unix(),
		Event:        string(la.Event),
		ContentState: json.RawMessage(la.State),
	}
	if !la.StaleAt.IsZero() {
		v := la.StaleAt.Unix()
		aps.StaleDate = &v
	}
	if !la.DismissAt.IsZero() {
		v := la.DismissAt.Unix()
		aps.DismissalDate = &v
	}
	if la.Alert != nil {
		alert, bad := c.liveActivityAlert(la.Alert)
		if bad != nil {
			return nil, bad
		}
		aps.Alert = alert
	}
	if la.Event == core.EventStart {
		// The provider requires an alert, the attributes type and the attributes to start.
		if c.LiveActivity.AttributesType == "" {
			return nil, refuse(core.ReasonEventNotAllowed)
		}
		if aps.Alert == nil || !isJSONObject(la.Attributes) {
			return nil, refuse(core.ReasonBadBody)
		}
		aps.AttributesType = c.LiveActivity.AttributesType
		aps.Attributes = json.RawMessage(la.Attributes)
	} else if len(la.Attributes) != 0 {
		return nil, refuse(core.ReasonBadBody)
	}
	out, err := marshal(liveActivityDoc{APS: aps})
	if err != nil {
		return nil, refuse(core.ReasonBadState)
	}
	return out, nil
}

// liveActivityAlert builds the alert from a profile key and numeric arguments.
// The title and body keys derive from the key by the configured naming rule;
// the arguments are sent as strings, which is what the provider documents for
// loc-args, and only numeric tokens are accepted.
func (c *Config) liveActivityAlert(a *core.LiveActivityAlert) (*liveActivityText, *core.Failure) {
	cfg := c.LiveActivity
	if !validLocKey(a.Key, 64) || len(a.Args) > 8 || !cfg.namesDiffer() {
		return nil, refuse(core.ReasonBadBody)
	}
	args := make([]string, 0, len(a.Args))
	for _, n := range a.Args {
		s := string(n)
		if !isNumberToken(s) {
			return nil, refuse(core.ReasonBadBody)
		}
		args = append(args, s)
	}
	return &liveActivityText{
		Title: localised{LocKey: cfg.TitleKeyPrefix + a.Key + cfg.TitleKeySuffix, LocArgs: args},
		Body:  localised{LocKey: cfg.BodyKeyPrefix + a.Key + cfg.BodyKeySuffix, LocArgs: args},
		Sound: cfg.AlertSound,
	}, nil
}

func isJSONObject(b []byte) bool {
	return len(b) >= 2 && b[0] == '{' && b[len(b)-1] == '}' && json.Valid(b)
}

// isNumberToken accepts a JSON number written the way the core validates it.
func isNumberToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && c != '-' && c != '+' && c != '.' && c != 'e' && c != 'E' {
			return false
		}
	}
	_, err := json.Number(s).Float64()
	return err == nil && json.Valid([]byte(s))
}

func isB64URL(s string, min, max int) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isIdentChars(s string, max int) bool { return isB64URL(s, 1, max) }
