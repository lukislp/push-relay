package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Bounds of the envelope (ADR 0001, section 6).
const (
	// MaxEnvelopeBytes is the largest accepted envelope body. It is the relay's own limit and says
	// nothing about the provider's: the ticket and the framing never reach the provider.
	MaxEnvelopeBytes = 8192
	// ProviderPayloadLimit is the provider's payload limit that a gateway must respect (4 KiB).
	// The gateway enforces it from the typed Push; the core guarantees the margin below.
	ProviderPayloadLimit = 4096
	// ProviderWrapperMargin is the room, in bytes, that every valid Push leaves under
	// ProviderPayloadLimit for the gateway's own wrapper around the fields of the Push
	// (JSON keys, the alert placeholder, the push-type members).
	// TestLargestAlertLeavesTheWrapperMargin computes the largest alert a valid Push can describe.
	ProviderWrapperMargin = 512
	// ClockSkewWindow is how far ts may differ from the relay's clock, either way.
	ClockSkewWindow = 120 * time.Second
	// MaxTTL is the longest delivery.ttl.
	MaxTTL = 7 * 24 * time.Hour

	envelopeVersion = 1
	signaturePrefix = "relay.v1\n"
	maxHostChars    = 255
	idBytes         = 16
	idChars         = 22
	maxOpaqueBytes  = 32 // collapse and group values, decoded
	maxOpaqueChars  = 43 // the same, base64url
	// A Live Activity time must lie in [ts - 1 day, ts + 30 days].
	laTimeBefore = 24 * time.Hour
	laTimeAfter  = 30 * 24 * time.Hour

	// Content ciphertext: nonce(12) || ciphertext || tag(16), the plaintext padded to
	// a multiple of 256 bytes and at most 2560 (contract/relay.v1/README.md).
	contentPadUnit   = 256
	contentMaxPadded = 2560
	contentMinSealed = gcmNonceLen + contentPadUnit + gcmTagLen
	contentMaxSealed = gcmNonceLen + contentMaxPadded + gcmTagLen
	contentMaxChars  = (contentMaxSealed*4 + 2) / 3
)

// EnvelopeRequest is what the transport hands the core for POST /v1/push.
type EnvelopeRequest struct {
	// Host is the host name the client signed: the public host of the relay
	// instance, as the client wrote it in its request.
	Host string
	// Signature is the value of the Relay-Signature header.
	Signature string
	// Body is the exact request body.
	Body []byte
}

// AlertBody is the validated body of an alert push. The relay never decrypts E.
type AlertBody struct {
	// KID names the content key the server used.
	KID string
	// E is the end-to-end encrypted content, b64(nonce || ciphertext || tag).
	E string
	// Group is an opaque grouping value (b64, at most 32 bytes decoded), or empty.
	Group string
}

// LiveActivityAlert is the optional alert of a Live Activity push: a
// localisation key from the profile and its numeric arguments.
type LiveActivityAlert struct {
	// Key is a profile-listed localisation key.
	Key string
	// Args are the numeric arguments, as JSON number tokens; their count equals the profile's.
	Args []json.Number
}

// LiveActivityBody is the validated body of a Live Activity push.
type LiveActivityBody struct {
	// Token is the Live Activity push token, in lower-case hex.
	Token DeviceToken
	// Event is what the push does.
	Event LiveActivityEvent
	// State is the compact JSON content state, valid against the profile's field spec.
	State []byte
	// Attributes is the compact JSON of the attributes (event start only), else nil.
	Attributes []byte
	// StaleAt is when the state becomes stale; the zero time when absent.
	StaleAt time.Time
	// DismissAt is when the activity is dismissed; the zero time when absent.
	DismissAt time.Time
	// Alert is the optional alert, or nil.
	Alert *LiveActivityAlert
}

// String describes the body without its token.
func (b LiveActivityBody) String() string {
	return fmt.Sprintf("core.LiveActivityBody{event=%s token=%s}", b.Event, redacted)
}

// GoString is String, for %#v.
func (b LiveActivityBody) GoString() string { return b.String() }

// Format prints String for every verb.
func (b LiveActivityBody) Format(f fmt.State, _ rune) { writeRedacted(f, b.String()) }

// LogValue returns the description for log/slog.
func (b LiveActivityBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// Push is a fully validated push, in neutral terms: everything a gateway needs
// and nothing provider-specific. A server cannot influence provider headers or
// topics because the core has no field for them; the gateway derives those from
// the profile and from the values here.
//
// A Push prints without its token with every fmt verb, in JSON and in slog.
type Push struct {
	// App is the app id.
	App string
	// ServerID is the verified identity of the sending server.
	ServerID string
	// ID is the envelope id, b64 of 16 bytes.
	ID string
	// Platform and Environment select the gateway and its endpoint.
	Platform    Platform
	Environment Environment
	// Token is the target: the ticket's device token, or for a Live Activity the
	// activity's token from the body.
	Token DeviceToken
	// Type is the push type; exactly one of Alert and LiveActivity matches it,
	// or neither for TypeBackground.
	Type PushType
	// Urgency is the delivery priority level.
	Urgency Urgency
	// TTL is how long the provider may hold the push.
	TTL time.Duration
	// Collapse is the opaque collapse value; the envelope id when the server set none.
	Collapse string
	// Alert is set for TypeAlert.
	Alert *AlertBody
	// LiveActivity is set for TypeLiveActivity.
	LiveActivity *LiveActivityBody
}

// String describes the push without its token.
func (p Push) String() string {
	return fmt.Sprintf("core.Push{app=%s type=%s urgency=%s platform=%s env=%s id=%s token=%s}",
		p.App, p.Type, p.Urgency, p.Platform, p.Environment, p.ID, redacted)
}

// GoString is String, for %#v.
func (p Push) GoString() string { return p.String() }

// Format prints String for every verb.
func (p Push) Format(f fmt.State, _ rune) { writeRedacted(f, p.String()) }

// LogValue returns the description for log/slog.
func (p Push) LogValue() slog.Value { return slog.StringValue(p.String()) }

// MarshalJSON refuses to serialise a Push: it holds a token, and nothing should
// put a Push on a wire.
func (Push) MarshalJSON() ([]byte, error) {
	return nil, errors.New("core: a Push has no JSON form")
}

// Verifier checks envelopes for one app instance. It is immutable and safe for
// concurrent use.
type Verifier struct {
	profile *Profile
	tickets *KeyRing
}

// NewVerifier returns a Verifier for the profile and the ticket key ring.
func NewVerifier(profile *Profile, tickets *KeyRing) (*Verifier, error) {
	if profile == nil {
		return nil, errors.New("core: verifier needs a profile")
	}
	if err := tickets.expect(PurposeTicket); err != nil {
		return nil, err
	}
	return &Verifier{profile: profile, tickets: tickets}, nil
}

// SignedMessage is the byte string a server signs: "relay.v1\n" || host || "\n" || body.
func SignedMessage(host string, body []byte) []byte {
	msg := make([]byte, 0, len(signaturePrefix)+len(host)+1+len(body))
	msg = append(msg, signaturePrefix...)
	msg = append(msg, host...)
	msg = append(msg, '\n')
	return append(msg, body...)
}

// VerifySignature performs the first two steps of envelope verification, the part
// the edge worker repeats, and returns the server's verified public key.
//
// The signature is made with the key named inside the signed body, so the body
// is read twice. Step one is lenient and trusts nothing: the body must be one
// valid JSON document in UTF-8 without a duplicate key at any depth (so every
// parser sees the same single value for "pub"), and its top-level "pub" must be
// the base64url form of 32 bytes. Step two checks the Relay-Signature header,
// base64url of 64 bytes, as an Ed25519 signature over SignedMessage(host, body)
// with that key. Only after step two holds is any other member read.
//
// Failures are *Failure values with ResultRejected: ReasonTooLarge,
// ReasonMalformed, ReasonDuplicateKey, ReasonBadPublicKey, ReasonBadSignature.
func VerifySignature(host, signatureHeader string, body []byte) (ed25519.PublicKey, error) {
	if len(body) > MaxEnvelopeBytes {
		return nil, reject(ReasonTooLarge)
	}
	if err := checkStrictJSON(body); err != nil {
		return nil, reject(reasonOf(err))
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil || top == nil {
		return nil, reject(ReasonMalformed)
	}
	var pubText string
	if json.Unmarshal(top["pub"], &pubText) != nil {
		return nil, reject(ReasonBadPublicKey)
	}
	pub, ok := decodeB64(pubText, maxOpaqueChars)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, reject(ReasonBadPublicKey)
	}
	sig, ok := decodeB64(signatureHeader, 86)
	if !ok || len(sig) != ed25519.SignatureSize || !validHost(host) {
		return nil, reject(ReasonBadSignature)
	}
	if !ed25519.Verify(pub, SignedMessage(host, body), sig) {
		return nil, reject(ReasonBadSignature)
	}
	return ed25519.PublicKey(pub), nil
}

// validHost allows what a host name or host:port can contain, so the "\n" that
// delimits the host in the signed message cannot appear inside it.
func validHost(h string) bool {
	if len(h) == 0 || len(h) > maxHostChars {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !isLetter(c) && !isDigit(c) && strings.IndexByte(".-:[]", c) < 0 {
			return false
		}
	}
	return true
}

// envelopeMembers are the top-level members of an envelope.
var envelopeMembers = []string{"v", "app", "ticket", "type", "ts", "id", "pub", "delivery", "body"}

// Verify checks an envelope and returns the validated Push, or a *Failure. The
// checks run in this order and the first failure wins, so an envelope wrong in
// two ways reports the earlier one:
//
//  1. size, then structure and signature (VerifySignature);
//  2. the outer envelope: members and their JSON types, version 1;
//  3. the ticket opens (ticket_invalid), names the signing server (ticket_invalid),
//     is not expired (ticket_expired), belongs to this app (rejected app_mismatch
//     for the envelope, ticket_invalid for the ticket), and its platform and
//     environment are in the profile (ticket_invalid);
//  4. the type is allowed by the ticket and the profile, the urgency by the profile
//     (rejected);
//  5. ts is within ClockSkewWindow of now (clock_skew, carrying now);
//  6. id, delivery and the typed body (rejected, with a reason).
//
// Step 3 opens the ticket before comparing server ids, because the ticket's
// server id is inside it. No error or reason contains any part of the input.
func (v *Verifier) Verify(req EnvelopeRequest, now time.Time) (Push, error) {
	pub, err := VerifySignature(req.Host, req.Signature, req.Body)
	if err != nil {
		return Push{}, err
	}
	env, err := parseOuterEnvelope(req.Body)
	if err != nil {
		return Push{}, err
	}

	ticket, err := v.checkTicket(env, pub, now)
	if err != nil {
		return Push{}, err
	}

	pt, urgency, err := v.checkAllowed(env, ticket)
	if err != nil {
		return Push{}, err
	}

	if skew := now.Unix() - env.ts; skew > int64(ClockSkewWindow/time.Second) || -skew > int64(ClockSkewWindow/time.Second) {
		return Push{}, fail(ClockSkew(now))
	}

	push := Push{
		App: env.app, ServerID: ticket.ServerID, Platform: ticket.Platform, Environment: ticket.Environment,
		Token: ticket.Token, Type: pt, Urgency: urgency,
	}
	if err := parseIDAndDelivery(env, &push); err != nil {
		return Push{}, err
	}
	switch pt {
	case TypeAlert:
		push.Alert, err = parseAlertBody(env.body)
	case TypeBackground:
		_, err = decodeObject(env.body)
		if err != nil {
			err = reject(reasonOf(err))
		}
	case TypeLiveActivity:
		push.LiveActivity, err = v.parseLiveActivityBody(env.body, ticket.Platform, env.ts)
		if err == nil {
			push.Token = push.LiveActivity.Token
		}
	}
	if err != nil {
		return Push{}, err
	}
	return push, nil
}

// outerEnvelope is the envelope after the signature held: members read with
// their JSON types, nothing validated yet beyond the version.
type outerEnvelope struct {
	app, ticket, typ, id string
	ts                   int64
	delivery, body       json.RawMessage
}

func parseOuterEnvelope(body []byte) (outerEnvelope, error) {
	o, err := decodeObject(body, envelopeMembers...)
	if err != nil {
		return outerEnvelope{}, reject(reasonOf(err))
	}
	var e outerEnvelope
	v, present, ok := o.integer("v")
	if !present || !ok {
		return e, reject(ReasonMalformed)
	}
	if v != envelopeVersion {
		return e, reject(ReasonUnsupportedVersion)
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"app", &e.app}, {"ticket", &e.ticket}, {"type", &e.typ}, {"id", &e.id}} {
		s, present, ok := o.str(f.name)
		if !present || !ok {
			return e, reject(ReasonMalformed)
		}
		*f.dst = s
	}
	ts, present, ok := o.integer("ts")
	if !present || !ok {
		return e, reject(ReasonMalformed)
	}
	e.ts = ts
	e.delivery, e.body = o["delivery"], o["body"]
	if e.delivery == nil || e.body == nil || o["pub"] == nil {
		return e, reject(ReasonMalformed)
	}
	return e, nil
}

// checkTicket is step 3.
func (v *Verifier) checkTicket(env outerEnvelope, pub ed25519.PublicKey, now time.Time) (Ticket, error) {
	ticket, err := OpenTicket(v.tickets, now, env.ticket)
	expired := errors.Is(err, ErrTicketExpired)
	if err != nil && !expired {
		return Ticket{}, fail(TicketInvalid())
	}
	if ticket.ServerID != ServerID(pub) {
		return Ticket{}, fail(TicketInvalid())
	}
	if expired {
		return Ticket{}, fail(TicketExpired())
	}
	if env.app != v.profile.AppID() {
		return Ticket{}, reject(ReasonAppMismatch)
	}
	if ticket.App != env.app || !v.profile.AllowsEnvironment(ticket.Platform, ticket.Environment) {
		return Ticket{}, fail(TicketInvalid())
	}
	return ticket, nil
}

// checkAllowed is step 4. It reads the urgency from delivery, which the outer
// step has not looked into.
func (v *Verifier) checkAllowed(env outerEnvelope, ticket Ticket) (PushType, Urgency, error) {
	pt, ok := ParsePushType(env.typ)
	if !ok || !ticket.Allows(pt) || !v.profile.AllowsType(pt) {
		return "", "", reject(ReasonTypeNotAllowed)
	}
	d, err := decodeObject(env.delivery, "urgency", "ttl", "collapse")
	if err != nil {
		return "", "", reject(reasonOf(err))
	}
	name, present, ok := d.str("urgency")
	if !present || !ok {
		return "", "", reject(ReasonMalformed)
	}
	urgency, ok := ParseUrgency(name)
	if !ok || !v.profile.AllowsUrgency(urgency) {
		return "", "", reject(ReasonUrgencyNotAllowed)
	}
	return pt, urgency, nil
}

// parseIDAndDelivery is the first part of step 6.
func parseIDAndDelivery(env outerEnvelope, push *Push) error {
	if id, ok := decodeB64(env.id, idChars); !ok || len(id) != idBytes {
		return reject(ReasonBadID)
	}
	push.ID = env.id
	d, err := decodeObject(env.delivery, "urgency", "ttl", "collapse")
	if err != nil {
		return reject(reasonOf(err))
	}
	ttl, present, ok := d.integer("ttl")
	if !present || !ok || ttl < 0 || ttl > int64(MaxTTL/time.Second) {
		return reject(ReasonBadDelivery)
	}
	push.TTL = time.Duration(ttl) * time.Second
	collapse, present, ok := d.str("collapse")
	switch {
	case !ok:
		return reject(ReasonBadDelivery)
	case !present:
		push.Collapse = env.id // derived from id: a replay replaces, it does not add
	default:
		if _, valid := decodeOpaque(collapse); !valid {
			return reject(ReasonBadDelivery)
		}
		push.Collapse = collapse
	}
	return nil
}

// decodeOpaque validates an opaque b64 value: 1..32 bytes decoded.
func decodeOpaque(s string) ([]byte, bool) {
	b, ok := decodeB64(s, maxOpaqueChars)
	if !ok || len(b) == 0 || len(b) > maxOpaqueBytes {
		return nil, false
	}
	return b, true
}

func parseAlertBody(raw json.RawMessage) (*AlertBody, error) {
	o, err := decodeObject(raw, "kid", "e", "group")
	if err != nil {
		return nil, reject(reasonOf(err))
	}
	kid, present, ok := o.str("kid")
	if !present || !ok || !isIdent(kid, maxContentKIDLen) {
		return nil, reject(ReasonBadBody)
	}
	e, present, ok := o.str("e")
	if !present || !ok {
		return nil, reject(ReasonBadBody)
	}
	sealed, ok := decodeB64(e, contentMaxChars)
	if !ok || len(sealed) < contentMinSealed || len(sealed) > contentMaxSealed ||
		(len(sealed)-gcmNonceLen-gcmTagLen)%contentPadUnit != 0 {
		return nil, reject(ReasonBadBody)
	}
	group, present, ok := o.str("group")
	if !ok {
		return nil, reject(ReasonBadBody)
	}
	if present {
		if _, valid := decodeOpaque(group); !valid {
			return nil, reject(ReasonBadBody)
		}
	}
	return &AlertBody{KID: kid, E: e, Group: group}, nil
}

func (v *Verifier) parseLiveActivityBody(raw json.RawMessage, platform Platform, ts int64) (*LiveActivityBody, error) {
	la := v.profile.LiveActivity()
	if la == nil { // unreachable: the profile allows the type, so it has the settings
		return nil, reject(ReasonTypeNotAllowed)
	}
	o, err := decodeObject(raw, "token", "event", "state", "attributes", "stale_at", "dismiss_at", "alert")
	if err != nil {
		return nil, reject(reasonOf(err))
	}
	var b LiveActivityBody
	token, present, ok := o.str("token")
	canon, valid := canonicalActivityToken(platform, token)
	if !present || !ok || !valid {
		return nil, reject(ReasonBadBody)
	}
	b.Token = DeviceToken(canon)

	name, present, ok := o.str("event")
	event, known := parseEvent(name)
	if !present || !ok || !known {
		return nil, reject(ReasonBadBody)
	}
	if event == EventStart && !la.PushToStart() {
		return nil, reject(ReasonEventNotAllowed)
	}
	b.Event = event

	if o["state"] == nil {
		return nil, reject(ReasonBadBody)
	}
	if la.State().Validate(o["state"]) != nil {
		return nil, reject(ReasonBadState)
	}
	b.State = compactJSON(o["state"])
	switch {
	case event == EventStart && o["attributes"] == nil:
		return nil, reject(ReasonBadBody)
	case event != EventStart && o["attributes"] != nil:
		return nil, reject(ReasonBadBody)
	case event == EventStart:
		if la.Attributes().Validate(o["attributes"]) != nil {
			return nil, reject(ReasonBadState)
		}
		b.Attributes = compactJSON(o["attributes"])
	}

	for _, f := range []struct {
		name string
		dst  *time.Time
	}{{"stale_at", &b.StaleAt}, {"dismiss_at", &b.DismissAt}} {
		n, present, ok := o.integer(f.name)
		if !ok || (present && (n < ts-int64(laTimeBefore/time.Second) || n > ts+int64(laTimeAfter/time.Second))) {
			return nil, reject(ReasonBadBody)
		}
		if present {
			*f.dst = time.Unix(n, 0).UTC()
		}
	}
	if o["alert"] != nil {
		if b.Alert, err = parseLiveActivityAlert(o["alert"], la); err != nil {
			return nil, err
		}
	}
	return &b, nil
}

func parseLiveActivityAlert(raw json.RawMessage, la *LiveActivityProfile) (*LiveActivityAlert, error) {
	o, err := decodeObject(raw, "key", "args")
	if err != nil {
		return nil, reject(reasonOf(err))
	}
	key, present, ok := o.str("key")
	if !present || !ok {
		return nil, reject(ReasonBadBody)
	}
	want, allowed := la.AlertArgCount(key)
	if !allowed {
		return nil, reject(ReasonBadBody)
	}
	var args []json.RawMessage
	if o["args"] == nil || json.Unmarshal(o["args"], &args) != nil || len(args) != want {
		return nil, reject(ReasonBadBody)
	}
	alert := &LiveActivityAlert{Key: key, Args: make([]json.Number, 0, len(args))}
	for _, a := range args {
		a = bytes.TrimSpace(a)
		if _, ok := parseFiniteNumber(a); !ok {
			return nil, reject(ReasonBadBody)
		}
		alert.Args = append(alert.Args, json.Number(a))
	}
	return alert, nil
}

// compactJSON returns raw without insignificant whitespace.
func compactJSON(raw []byte) []byte {
	var out bytes.Buffer
	if json.Compact(&out, raw) != nil { // cannot happen: raw is part of a valid document
		return append([]byte(nil), raw...)
	}
	return out.Bytes()
}
