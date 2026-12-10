// Package apns is the push gateway adapter for Apple's push service. It turns a
// validated core.Push into one provider request and the provider's answer into a
// typed core.Result.
//
// The package is self-contained: it imports the core and the standard library
// only. It writes to no log and no file and keeps no per-request state. Device
// tokens appear only in the request path sent to the provider; no error, result
// or formatted value this package returns contains a device token, the provider
// token or key bytes. Everything that differs per app is in Config; no app name
// appears in the code.
//
// Facts about the provider are cited in docs/adapters/apns.md.
package apns

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// Key types under which the key source hands out the provider keys. The kid of
// a key is the provider's key id, the bytes are the PEM text of the .p8 file.
const (
	KeyTypeProduction  = "apns-production"
	KeyTypeDevelopment = "apns-development"
)

// KeySource gives access to the provider keys of one key type: kid to the PEM
// text of the key. The wiring connects the key adapter to it.
type KeySource interface {
	Keys(ctx context.Context, keyType string) (map[string][]byte, error)
}

// Clock is the injected time source.
type Clock interface {
	Now() time.Time
}

// ClockFunc adapts a function to Clock.
type ClockFunc func() time.Time

// Now calls f.
func (f ClockFunc) Now() time.Time { return f() }

// Production and development endpoints (host:port).
const (
	ProductionEndpoint  = "api.push.apple.com:443"
	DevelopmentEndpoint = "api.sandbox.push.apple.com:443"
)

// Defaults of Timeouts and Config.
const (
	DefaultDialTimeout           = 5 * time.Second
	DefaultTLSHandshakeTimeout   = 5 * time.Second
	DefaultResponseHeaderTimeout = 10 * time.Second
	DefaultOverallTimeout        = 20 * time.Second
	DefaultIdleConnTimeout       = 90 * time.Second
	DefaultSendPingTimeout       = 15 * time.Second
	DefaultPingTimeout           = 10 * time.Second
	DefaultFreshConnectionAfter  = 30 * time.Second
	DefaultRateLimitRetryAfter   = 60 * time.Second
	// DefaultTokenRenewAfter is the age at which a provider token is replaced.
	DefaultTokenRenewAfter = 40 * time.Minute

	// Bounds of TokenRenewAfter: the provider wants a token no more often than every 20
	// minutes and rejects one older than an hour. The upper bound leaves a margin of five
	// minutes for a request that was prepared with the old token.
	minTokenRenewAfter = 20 * time.Minute
	maxTokenRenewAfter = 55 * time.Minute

	maxLocKeyChars = 64 // the longest key the margin test and the size guarantee are built on
)

// Timeouts bound every phase of a request. A zero field takes its default.
type Timeouts struct {
	// Dial bounds establishing the TCP connection.
	Dial time.Duration
	// TLSHandshake bounds the TLS handshake.
	TLSHandshake time.Duration
	// ResponseHeader bounds the wait for the response after the request was written.
	ResponseHeader time.Duration
	// Overall bounds one Deliver call, including a retry with a renewed token.
	Overall time.Duration
	// IdleConn closes a pooled connection that was idle for this long.
	IdleConn time.Duration
	// SendPing is the time without any received frame after which the HTTP/2 transport
	// sends a health-check ping; PingTimeout is how long it waits for the answer before it
	// closes the connection.
	SendPing, Ping time.Duration
	// FreshConnectionAfter: when the previous use of an environment's connection pool lies
	// more than this long in the past (by the injected clock, so a frozen process counts),
	// idle connections are closed before the next request, which then dials a fresh one.
	FreshConnectionAfter time.Duration
}

// Fallback is the neutral localised text an alert carries until the app's
// notification extension replaces it. The values are keys of the app's string
// table; they come from this configuration, never from a server.
type Fallback struct {
	// TitleKey is the optional title key.
	TitleKey string
	// BodyKey is the required body key.
	BodyKey string
}

// LiveActivityConfig is the per-app Live Activity configuration.
type LiveActivityConfig struct {
	// AttributesType is the name of the app's ActivityAttributes type, sent as
	// attributes-type when an activity is started by push. Required to start one.
	AttributesType string
	// The localisation keys of an activity alert derive from the profile's alert key by one
	// naming rule: TitleKeyPrefix + key + TitleKeySuffix for the title and
	// BodyKeyPrefix + key + BodyKeySuffix for the body. Both results must differ.
	TitleKeyPrefix, TitleKeySuffix string
	BodyKeyPrefix, BodyKeySuffix   string
	// AlertSound is the sound name of an activity alert, or empty for none.
	AlertSound string
}

// namingUnset reports whether no part of the naming rule is configured.
func (l LiveActivityConfig) namingUnset() bool {
	return l.TitleKeyPrefix == "" && l.TitleKeySuffix == "" && l.BodyKeyPrefix == "" && l.BodyKeySuffix == ""
}

// namesDiffer reports whether the naming rule gives a title key that differs from the
// body key. Equal keys would show one string as both.
func (l LiveActivityConfig) namesDiffer() bool {
	return l.TitleKeyPrefix != l.BodyKeyPrefix || l.TitleKeySuffix != l.BodyKeySuffix
}

// Config is the per-app configuration of one gateway: the gateway of one app on one Apple
// platform. The platform decides which pushes it accepts; the provider, the topic and the
// payload are the same for every Apple platform.
type Config struct {
	// Platform is the platform the gateway delivers for (ios or macos). A push for another
	// platform is rejected before anything is sent.
	Platform core.Platform
	// TeamID is the 10-character team id (claim iss of the provider token).
	TeamID string
	// BundleID is the app's bundle id; the topic derives from it.
	BundleID string
	// Environments lists the environments this gateway serves. A push for another one is
	// rejected before anything is sent.
	Environments []core.Environment
	// Fallback is the neutral alert text.
	Fallback Fallback
	// LiveActivity configures Live Activity pushes.
	LiveActivity LiveActivityConfig
	// Timeouts bound the connection and the request.
	Timeouts Timeouts
	// RateLimitRetryAfter is the retry time reported when the provider throttles a device
	// token; the provider names none. Default 60 seconds.
	RateLimitRetryAfter time.Duration
	// TokenRenewAfter is the age at which the provider token is renewed, 20 to 55 minutes.
	// Default 40 minutes.
	TokenRenewAfter time.Duration
}

// Options are the injection points of New. The zero value is the production setup.
type Options struct {
	// RootCAs replaces the system roots, for tests that trust a test CA. Verification is
	// never switched off.
	RootCAs *x509.CertPool
	// Endpoints replaces the host:port of an environment, for tests.
	Endpoints map[core.Environment]string
	// Transport replaces the HTTP transport, for tests that inject faults. The gateway then
	// builds none of its own.
	Transport http.RoundTripper
}

// Errors of the constructor and of key handling. None carries key material.
var (
	// ErrConfig means the configuration is invalid.
	ErrConfig = errors.New("apns: invalid configuration")
	// ErrNoKey means the key source has no key for the environment.
	ErrNoKey = errors.New("apns: no provider key")
	// ErrKeyInvalid means the key with the highest kid is not a P-256 PKCS#8 PEM key, or the
	// key id is malformed.
	ErrKeyInvalid = errors.New("apns: provider key is invalid")
	// ErrKeysUnavailable means the key source failed.
	ErrKeysUnavailable = errors.New("apns: key source failed")
)

func configErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrConfig, fmt.Sprintf(format, args...))
}

func withDefault(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

// normalized returns a copy with defaults filled in, or an error.
func (c Config) normalized() (Config, error) {
	if _, ok := core.ParsePlatform(string(c.Platform)); !ok {
		return c, configErr("Platform is not a known platform")
	}
	if !validTeamID(c.TeamID) {
		return c, configErr("TeamID must be 10 upper-case letters or digits")
	}
	if !validBundleID(c.BundleID) {
		return c, configErr("BundleID is not a bundle identifier")
	}
	if len(c.Environments) == 0 {
		return c, configErr("Environments is empty")
	}
	seen := map[core.Environment]bool{}
	for _, e := range c.Environments {
		if _, ok := core.ParseEnvironment(string(e)); !ok || seen[e] {
			return c, configErr("Environments has an unknown or repeated environment")
		}
		seen[e] = true
	}
	if !validLocKey(c.Fallback.BodyKey, maxLocKeyChars) ||
		(c.Fallback.TitleKey != "" && !validLocKey(c.Fallback.TitleKey, maxLocKeyChars)) {
		return c, configErr("Fallback keys must be 1..%d characters of letters, digits, '.', '_', '-'", maxLocKeyChars)
	}
	la := c.LiveActivity
	if la.AttributesType != "" && !validAttributesType(la.AttributesType) {
		return c, configErr("LiveActivity.AttributesType must be a Swift type name")
	}
	for _, s := range []string{la.TitleKeyPrefix, la.TitleKeySuffix, la.BodyKeyPrefix, la.BodyKeySuffix} {
		if len(s) > 32 || !validLocChars(s) {
			return c, configErr("LiveActivity key prefixes and suffixes must be at most 32 characters of letters, digits, '.', '_', '-'")
		}
	}
	// A naming rule is either not configured at all (no Live Activity alert is built then) or
	// it tells the title key from the body key.
	if !la.namingUnset() && !la.namesDiffer() {
		return c, configErr("LiveActivity title and body keys must differ")
	}
	if la.AlertSound != "" && !validSoundName(la.AlertSound) {
		return c, configErr("LiveActivity.AlertSound is not a sound file name")
	}

	t := &c.Timeouts
	t.Dial = withDefault(t.Dial, DefaultDialTimeout)
	t.TLSHandshake = withDefault(t.TLSHandshake, DefaultTLSHandshakeTimeout)
	t.ResponseHeader = withDefault(t.ResponseHeader, DefaultResponseHeaderTimeout)
	t.Overall = withDefault(t.Overall, DefaultOverallTimeout)
	t.IdleConn = withDefault(t.IdleConn, DefaultIdleConnTimeout)
	t.SendPing = withDefault(t.SendPing, DefaultSendPingTimeout)
	t.Ping = withDefault(t.Ping, DefaultPingTimeout)
	t.FreshConnectionAfter = withDefault(t.FreshConnectionAfter, DefaultFreshConnectionAfter)
	for _, d := range []time.Duration{t.Dial, t.TLSHandshake, t.ResponseHeader, t.Overall, t.IdleConn, t.SendPing, t.Ping, t.FreshConnectionAfter} {
		if d < 0 {
			return c, configErr("timeouts must not be negative")
		}
	}
	c.RateLimitRetryAfter = withDefault(c.RateLimitRetryAfter, DefaultRateLimitRetryAfter)
	if c.RateLimitRetryAfter < 0 {
		return c, configErr("RateLimitRetryAfter must not be negative")
	}
	c.TokenRenewAfter = withDefault(c.TokenRenewAfter, DefaultTokenRenewAfter)
	if c.TokenRenewAfter < minTokenRenewAfter || c.TokenRenewAfter > maxTokenRenewAfter {
		return c, configErr("TokenRenewAfter must be between %v and %v", minTokenRenewAfter, maxTokenRenewAfter)
	}
	return c, nil
}

func validTeamID(s string) bool {
	if len(s) != 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < 'A' || s[i] > 'Z') && (s[i] < '0' || s[i] > '9') {
			return false
		}
	}
	return true
}

func validBundleID(s string) bool {
	if len(s) == 0 || len(s) > 155 || s[0] == '.' || s[len(s)-1] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func validLocChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validLocKey(s string, max int) bool { return len(s) > 0 && len(s) <= max && validLocChars(s) }

func validAttributesType(s string) bool {
	if len(s) == 0 || len(s) > 64 || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && s[i] != '_' {
			return false
		}
	}
	return true
}

func validSoundName(s string) bool {
	return len(s) <= 64 && validLocChars(s) && s != ""
}

func isAlnum(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}
