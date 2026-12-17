package core

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// Platform is a push platform. The relay knows ios and macos; a new platform is a
// new constant here, a token rule and a gateway adapter, never a branch elsewhere.
type Platform string

// The known platforms.
const (
	// PlatformIOS is the iOS platform.
	PlatformIOS Platform = "ios"
	// PlatformMacOS is the macOS platform (a Mac Catalyst app). It has no Live Activities.
	PlatformMacOS Platform = "macos"
)

// Platforms returns the known platforms in a fixed order.
func Platforms() []Platform { return []Platform{PlatformIOS, PlatformMacOS} }

// Environment is the provider environment a token belongs to.
type Environment string

// The known environments.
const (
	// EnvProduction is the production environment.
	EnvProduction Environment = "production"
	// EnvDevelopment is the development (sandbox) environment.
	EnvDevelopment Environment = "development"
)

// PushType is the kind of a push.
type PushType string

// The known push types.
const (
	// TypeAlert is an end-to-end encrypted user-visible notification.
	TypeAlert PushType = "alert"
	// TypeBackground is a silent push without content.
	TypeBackground PushType = "background"
	// TypeLiveActivity updates, starts or ends a Live Activity.
	TypeLiveActivity PushType = "liveactivity"
)

// Urgency is a delivery priority level. Each platform's gateway maps it to its
// own mechanism; each level has its own rate-limit bucket.
type Urgency string

// The known urgency levels.
const (
	// UrgencyNormal is the default level.
	UrgencyNormal Urgency = "normal"
	// UrgencyTimeSensitive breaks through focus modes where the platform allows.
	UrgencyTimeSensitive Urgency = "time_sensitive"
	// UrgencyCritical is the highest level.
	UrgencyCritical Urgency = "critical"
)

// LiveActivityEvent is what a Live Activity push does.
type LiveActivityEvent string

// The Live Activity events.
const (
	// EventUpdate changes the state of a running activity.
	EventUpdate LiveActivityEvent = "update"
	// EventEnd ends a running activity.
	EventEnd LiveActivityEvent = "end"
	// EventStart starts an activity by push; allowed only when the profile says so.
	EventStart LiveActivityEvent = "start"
)

// ParsePlatform returns the Platform named s.
func ParsePlatform(s string) (Platform, bool) {
	for _, p := range Platforms() {
		if s == string(p) {
			return p, true
		}
	}
	return "", false
}

// platformNames lists the names of the known platforms.
func platformNames() []string {
	var names []string
	for _, p := range Platforms() {
		names = append(names, string(p))
	}
	return names
}

// ParseEnvironment returns the Environment named s.
func ParseEnvironment(s string) (Environment, bool) {
	switch Environment(s) {
	case EnvProduction, EnvDevelopment:
		return Environment(s), true
	}
	return "", false
}

// ParsePushType returns the PushType named s.
func ParsePushType(s string) (PushType, bool) {
	switch PushType(s) {
	case TypeAlert, TypeBackground, TypeLiveActivity:
		return PushType(s), true
	}
	return "", false
}

// ParseUrgency returns the Urgency named s.
func ParseUrgency(s string) (Urgency, bool) {
	switch Urgency(s) {
	case UrgencyNormal, UrgencyTimeSensitive, UrgencyCritical:
		return Urgency(s), true
	}
	return "", false
}

// parseEvent returns the LiveActivityEvent named s.
func parseEvent(s string) (LiveActivityEvent, bool) {
	switch LiveActivityEvent(s) {
	case EventUpdate, EventEnd, EventStart:
		return LiveActivityEvent(s), true
	}
	return "", false
}

// redacted is what every secret-bearing type prints instead of its secret.
const redacted = "[redacted]"

// writeRedacted implements fmt.Formatter for the secret-bearing types: whatever the verb,
// the output is the type's safe description and nothing else.
func writeRedacted(f fmt.State, s string) { _, _ = io.WriteString(f, s) }

// DeviceToken is a provider push token. It identifies a device to the provider,
// so it is the one datum the relay must never print, log or return. The type
// prints as "[redacted]" with every fmt verb, in JSON and in slog; the only
// way to the value is Reveal, which the gateway alone should call.
type DeviceToken string

// Reveal returns the token. Call it only to hand the token to a provider.
func (t DeviceToken) Reveal() string { return string(t) }

// String returns "[redacted]".
func (DeviceToken) String() string { return redacted }

// GoString returns "[redacted]" for %#v.
func (DeviceToken) GoString() string { return redacted }

// Format prints "[redacted]" for every verb, including %d, which fmt would otherwise not route through String.
func (DeviceToken) Format(f fmt.State, _ rune) { writeRedacted(f, redacted) }

// MarshalText returns "[redacted]", so JSON encoding cannot leak the token.
func (DeviceToken) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue returns "[redacted]" for log/slog.
func (DeviceToken) LogValue() slog.Value { return slog.StringValue(redacted) }

// PublicKey is a device's attested public key as raw bytes. It is public by
// nature, but it identifies one app install, so it is treated like a token.
type PublicKey []byte

// String returns "[redacted]".
func (PublicKey) String() string { return redacted }

// GoString returns "[redacted]" for %#v.
func (PublicKey) GoString() string { return redacted }

// Format prints "[redacted]" for every verb, including %d, which would otherwise print the bytes.
func (PublicKey) Format(f fmt.State, _ rune) { writeRedacted(f, redacted) }

// MarshalText returns "[redacted]".
func (PublicKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue returns "[redacted]" for log/slog.
func (PublicKey) LogValue() slog.Value { return slog.StringValue(redacted) }

// b64 is base64url without padding, strict about unused trailing bits.
var b64 = base64.RawURLEncoding.Strict()

// encodeB64 returns the b64 form of data.
func encodeB64(data []byte) string { return b64.EncodeToString(data) }

// decodeB64 decodes s, which must consist of at most maxChars characters of the
// base64url alphabet and be canonical. The standard decoder silently skips
// CR and LF and Go's Strict mode alone does not reject them, so the alphabet
// is checked first: two parsers must never disagree about what a value is.
func decodeB64(s string, maxChars int) ([]byte, bool) {
	if len(s) == 0 || len(s) > maxChars {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if !isB64Char(s[i]) {
			return nil, false
		}
	}
	out, err := b64.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return out, true
}

func isLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isB64Char(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// ServerID returns the identity of a server: b64(SHA-256(public key)).
func ServerID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return encodeB64(sum[:])
}

// serverIDChars is the length of a server id: 32 bytes in base64url.
const serverIDChars = 43

// validServerID reports whether s has the shape of a server id.
func validServerID(s string) bool {
	b, ok := decodeB64(s, serverIDChars)
	return ok && len(b) == sha256.Size
}

// isIdent reports whether s has 1..max characters, each a letter, digit, '_' or '-'.
func isIdent(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLetter(c) && !isDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// maxKIDLen is the longest key id of a ring (ticket, challenge, reference).
const maxKIDLen = 16

// maxContentKIDLen is the longest content-key id in an alert body.
const maxContentKIDLen = 32

// isAppID reports whether s is a valid app id: lower-case letters, digits and
// '-', 1..63 characters, not starting with '-'.
func isAppID(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && !isDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

// tokenRule is the syntax of the push tokens of one platform. Which characters a
// token may hold is a fact about the platform, not about the relay: a second
// platform adds a rule here and changes no ticket, registration or envelope format.
type tokenRule struct {
	// device validates and canonicalises a device push token.
	device func(string) (string, bool)
	// activity validates and canonicalises a Live Activity push token. A platform without
	// Live Activities leaves it nil: it has no activity token and cannot register the
	// liveactivity push type.
	activity func(string) (string, bool)
}

// tokenRules holds the rule of every known platform. A platform without an entry
// has no valid token, so nothing for it can be registered or pushed.
var tokenRules = map[Platform]tokenRule{
	// ios: hexadecimal; a device token has 16 to 100 bytes, an activity token 16 to 128.
	PlatformIOS: {
		device:   func(s string) (string, bool) { return canonicalHexToken(s, 32, 200) },
		activity: func(s string) (string, bool) { return canonicalHexToken(s, 32, 256) },
	},
	// macos: hexadecimal like ios; a device token has 16 to 100 bytes. There are no Live
	// Activities on this platform, so there is no activity rule.
	PlatformMacOS: {
		device: func(s string) (string, bool) { return canonicalHexToken(s, 32, 200) },
	},
}

// platformSupportsType reports whether the platform can carry the push type at all,
// whatever the profile allows. Only liveactivity depends on the platform: it needs the
// activity token rule.
func platformSupportsType(p Platform, t PushType) bool {
	if t != TypeLiveActivity {
		return true
	}
	r, ok := tokenRules[p]
	return ok && r.activity != nil
}

// canonicalToken validates a device token by the rule of its platform and returns
// its canonical spelling. An unknown platform has no rule and no valid token.
func canonicalToken(p Platform, s string) (string, bool) {
	r, ok := tokenRules[p]
	if !ok {
		return "", false
	}
	return r.device(s)
}

// canonicalActivityToken is canonicalToken for a Live Activity token.
func canonicalActivityToken(p Platform, s string) (string, bool) {
	r, ok := tokenRules[p]
	if !ok || r.activity == nil {
		return "", false
	}
	return r.activity(s)
}

// canonicalHexToken validates a hexadecimal token of the given bounds and
// returns it in lower case, so the same token has one spelling everywhere
// (it feeds the device reference MAC).
func canonicalHexToken(s string, minChars, maxChars int) (string, bool) {
	if len(s) < minChars || len(s) > maxChars || len(s)%2 != 0 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isDigit(c) && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return "", false
		}
	}
	return strings.ToLower(s), true
}
