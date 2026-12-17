package core

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// MaxRegistrationBytes bounds a registration body.
const MaxRegistrationBytes = 4096

// Registration is a validated registration request: what a device asks the relay
// to remember in its ticket. It prints without its token and ticket.
type Registration struct {
	// App is the app id; it equals the profile's.
	App string
	// Platform is the device's platform.
	Platform Platform
	// Environment is the provider environment of Token.
	Environment Environment
	// Token is the device's push token, in canonical lower-case hex.
	Token DeviceToken
	// Types lists the push types the device wants, all allowed by the profile.
	Types []PushType
	// ServerID is the identity of the app's server the ticket is bound to.
	ServerID string
	// Ticket is the previous ticket on a renewal, empty on a first registration.
	// It is only checked for shape here; opening it is OpenTicket's job.
	Ticket string
}

// String describes the request without its token and ticket.
func (r Registration) String() string {
	return fmt.Sprintf("core.Registration{app=%s platform=%s env=%s types=%v server_id=%s token=%s ticket=%s}",
		r.App, r.Platform, r.Environment, r.Types, r.ServerID, redacted, redacted)
}

// GoString is String, for %#v.
func (r Registration) GoString() string { return r.String() }

// Format prints String for every verb.
func (r Registration) Format(f fmt.State, _ rune) { writeRedacted(f, r.String()) }

// LogValue returns the description for log/slog.
func (r Registration) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON refuses to serialise a Registration: it holds a token and a ticket, and the
// only wire form of either is the one the client sent.
func (Registration) MarshalJSON() ([]byte, error) {
	return nil, errors.New("core: a Registration has no JSON form")
}

// IsRenewal reports whether the request carries a previous ticket.
func (r Registration) IsRenewal() bool { return r.Ticket != "" }

// ParseRegistration validates the body of POST /v1/register against the profile.
// It is strict (duplicate and unknown members are errors) and returns a *Failure
// whose result is ResultRejected with a Reason. The body is not otherwise
// interpreted: attestation or assertion covers it byte for byte (AttestationHash).
func ParseRegistration(profile *Profile, body []byte) (Registration, error) {
	if len(body) > MaxRegistrationBytes {
		return Registration{}, reject(ReasonTooLarge)
	}
	if err := checkStrictJSON(body); err != nil {
		return Registration{}, reject(reasonOf(err))
	}
	o, err := decodeObject(body, "app", "platform", "env", "token", "types", "server_id", "ticket")
	if err != nil {
		return Registration{}, reject(reasonOf(err))
	}
	var r Registration

	app, present, ok := o.str("app")
	if !present || !ok {
		return Registration{}, reject(ReasonMalformed)
	}
	if app != profile.AppID() {
		return Registration{}, reject(ReasonAppMismatch)
	}
	r.App = app

	name, present, ok := o.str("platform")
	if !present || !ok {
		return Registration{}, reject(ReasonMalformed)
	}
	platform, known := ParsePlatform(name)
	if _, served := profile.Platform(platform); !known || !served {
		return Registration{}, reject(ReasonBadPlatform)
	}
	r.Platform = platform

	name, present, ok = o.str("env")
	if !present || !ok {
		return Registration{}, reject(ReasonMalformed)
	}
	env, known := ParseEnvironment(name)
	if !known || !profile.AllowsEnvironment(platform, env) {
		return Registration{}, reject(ReasonBadEnvironment)
	}
	r.Environment = env

	token, present, ok := o.str("token")
	if !present || !ok {
		return Registration{}, reject(ReasonMalformed)
	}
	canon, valid := canonicalToken(platform, token)
	if !valid {
		return Registration{}, reject(ReasonBadToken)
	}
	r.Token = DeviceToken(canon)

	if o["types"] == nil {
		return Registration{}, reject(ReasonMalformed)
	}
	typeNames, err := stringList(o["types"])
	if err != nil || len(typeNames) == 0 || len(typeNames) > 3 {
		return Registration{}, reject(ReasonTypeNotAllowed)
	}
	for _, n := range typeNames {
		pt, known := ParsePushType(n)
		if !known || !profile.AllowsType(pt) || !platformSupportsType(platform, pt) {
			return Registration{}, reject(ReasonTypeNotAllowed)
		}
		r.Types = append(r.Types, pt)
	}

	serverID, present, ok := o.str("server_id")
	if !present || !ok {
		return Registration{}, reject(ReasonMalformed)
	}
	if !validServerID(serverID) {
		return Registration{}, reject(ReasonBadServerID)
	}
	r.ServerID = serverID

	ticket, present, ok := o.str("ticket")
	if !ok || (present && (!strings.HasPrefix(ticket, ticketTag+".") || len(ticket) > maxTicketChars)) {
		return Registration{}, reject(ReasonBadTicket)
	}
	r.Ticket = ticket
	return r, nil
}

// AttestationHash is the value an attestation or assertion must cover:
//
//	SHA-256(challenge string bytes || 0x0A || exact request body bytes)
//
// The challenge is the string as the relay issued it and the body is the byte
// sequence as sent, hashed without any re-serialisation, so client and relay
// cannot disagree about a canonical form. Because the hash covers the whole
// body, a captured attestation cannot be reused for another token or server.
func AttestationHash(challenge string, body []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(challenge))
	h.Write([]byte{'\n'})
	h.Write(body)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}
