package apns

import (
	"encoding/base64"
	"strconv"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

const (
	// maxCollapseIDBytes is the provider's limit for apns-collapse-id.
	maxCollapseIDBytes = 64
	// liveActivityTopicSuffix is appended to the bundle id for Live Activity pushes.
	liveActivityTopicSuffix = ".push-type.liveactivity"
	pathPrefix              = "/3/device/"
)

// prepared is one provider request, fully derived from a Push and the
// configuration. Nothing in it is chosen by a server except the validated
// values of the Push.
type prepared struct {
	env        core.Environment
	path       string
	pushType   string
	apnsID     string
	expiration string
	priority   string
	topic      string
	collapseID string
	payload    []byte
}

// prepare validates p again (the core's guarantees are not assumed) and derives
// the request. Any failure is a typed rejection; none echoes a value of p.
func (c *Config) prepare(p core.Push, now time.Time) (prepared, *core.Failure) {
	var r prepared
	if p.Platform != core.PlatformIOS {
		return r, refuse(core.ReasonBadPlatform)
	}
	if !c.servesEnvironment(p.Environment) {
		return r, refuse(core.ReasonBadEnvironment)
	}
	r.env = p.Environment

	token := p.Token.Reveal()
	if !validHexToken(token) {
		return r, refuse(core.ReasonBadToken)
	}
	r.path = pathPrefix + token

	id, ok := apnsID(p.ID)
	if !ok {
		return r, refuse(core.ReasonBadID)
	}
	r.apnsID = id

	if p.TTL < 0 || p.TTL > core.MaxTTL {
		return r, refuse(core.ReasonBadDelivery)
	}
	if p.TTL == 0 {
		r.expiration = "0" // try once, do not store
	} else {
		r.expiration = strconv.FormatInt(now.Add(p.TTL).Unix(), 10)
	}

	// The core bounds a collapse value to 43 characters (32 bytes in base64url); the
	// provider takes 64. A longer or odd value is refused, never cut.
	if len(p.Collapse) == 0 || len(p.Collapse) > maxCollapseIDBytes || !isB64URL(p.Collapse, 1, maxCollapseIDBytes) {
		return r, refuse(core.ReasonBadDelivery)
	}
	r.collapseID = p.Collapse

	switch p.Type {
	case core.TypeAlert, core.TypeBackground, core.TypeLiveActivity:
		r.pushType = string(p.Type)
	default:
		return r, refuse(core.ReasonTypeNotAllowed)
	}
	r.topic = c.BundleID
	if p.Type == core.TypeLiveActivity {
		r.topic += liveActivityTopicSuffix
	}
	prio, ok := priorityFor(p.Type, p.Urgency)
	if !ok {
		return r, refuse(core.ReasonUrgencyNotAllowed)
	}
	r.priority = prio

	payload, bad := c.buildPayload(p, now)
	if bad != nil {
		return r, bad
	}
	r.payload = payload
	return r, nil
}

func (c *Config) servesEnvironment(e core.Environment) bool {
	for _, v := range c.Environments {
		if v == e {
			return true
		}
	}
	return false
}

// priorityFor maps type and urgency to apns-priority.
//
//   - background: always 5. The provider calls any other value an error.
//   - alert: always 10, whatever the urgency. An alert is a user-visible notification
//     (a reminder, an alarm) and must not be delayed for power reasons. The urgency
//     drives the interruption level and the sound in the payload, not the priority.
//   - Live Activity: 10 for time_sensitive and critical, 5 for normal. 5 does not
//     count toward the system's hourly update budget.
//
// The provider documents 1 as well (prevent waking the device); the relay never uses it.
func priorityFor(t core.PushType, u core.Urgency) (string, bool) {
	switch u {
	case core.UrgencyNormal, core.UrgencyTimeSensitive, core.UrgencyCritical:
	default:
		return "", false
	}
	switch t {
	case core.TypeBackground:
		return "5", true
	case core.TypeAlert:
		return "10", true
	case core.TypeLiveActivity:
		if u == core.UrgencyNormal {
			return "5", true
		}
		return "10", true
	}
	return "", false
}

// apnsID turns the envelope id (base64url of 16 bytes) into the canonical UUID
// text, so a retry of one envelope carries the same apns-id.
func apnsID(envelopeID string) (string, bool) {
	if len(envelopeID) != 22 {
		return "", false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(envelopeID)
	if err != nil || len(b) != 16 {
		return "", false
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, v := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hexdigits[v>>4], hexdigits[v&0x0f])
	}
	return string(out), true
}

// validHexToken accepts the core's token shape: an even number of hex digits, 32 to
// 256. It is checked again here because the token goes into a URL path.
func validHexToken(s string) bool {
	if len(s) < 32 || len(s) > 256 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
