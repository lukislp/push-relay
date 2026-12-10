package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
)

// Ticket lifetimes (ADR 0001, section 5).
const (
	// TicketLifetime is how long a ticket is valid.
	TicketLifetime = 30 * 24 * time.Hour
	// TicketRenewalGrace is how long after its expiry a ticket may still be
	// presented for renewal. After that the app attests again.
	TicketRenewalGrace = 60 * 24 * time.Hour
)

const (
	ticketTag     = "t1"
	ticketVersion = 1
	gcmNonceLen   = 12
	gcmTagLen     = 16
	// maxTicketChars bounds a ticket string before it is parsed. The largest
	// ticket (200-character token, 256-byte key) is about 900 characters.
	maxTicketChars = 2048
	minAttestedKey = 16
	maxAttestedKey = 256
)

// Errors of ticket handling. None carries key material, token or ticket text.
var (
	// ErrTicketMalformed means the string is not a ticket.
	ErrTicketMalformed = errors.New("core: malformed ticket")
	// ErrTicketUnknownKey means the ticket names a kid that is not in the ring.
	ErrTicketUnknownKey = errors.New("core: ticket key id unknown")
	// ErrTicketInvalid means authentication or the payload check failed: the
	// ticket was not sealed by this ring, was altered, or holds an invalid payload.
	ErrTicketInvalid = errors.New("core: ticket invalid")
	// ErrTicketExpired means the ticket is authentic but past its expiry. OpenTicket
	// returns the ticket alongside this error so the renewal rule can be applied.
	ErrTicketExpired = errors.New("core: ticket expired")
)

// Ticket is the content of a registered device's ticket: what the relay needs to
// push to that device and to check who may ask. It exists in clear only inside
// the relay; servers and the edge see the sealed string.
//
// A Ticket prints without its token and key with every fmt verb, in JSON and in slog.
type Ticket struct {
	// App is the app id the ticket was issued for.
	App string
	// Platform is the device's platform.
	Platform Platform
	// Environment is the provider environment of Token.
	Environment Environment
	// Token is the device's push token.
	Token DeviceToken
	// Types lists the push types the device allowed.
	Types []PushType
	// ServerID is the identity of the one server the ticket is bound to.
	ServerID string
	// AttestedKey is the public key of the device's attestation, the key a
	// renewal assertion is verified with.
	AttestedKey PublicKey
	// IssuedAt is when the ticket was issued.
	IssuedAt time.Time
	// ExpiresAt is the first second at which the ticket is no longer valid.
	ExpiresAt time.Time
}

// String describes the ticket without its token and key.
func (t Ticket) String() string {
	return fmt.Sprintf("core.Ticket{app=%s platform=%s env=%s types=%v server_id=%s token=%s key=%s exp=%d}",
		t.App, t.Platform, t.Environment, t.Types, t.ServerID, redacted, redacted, t.ExpiresAt.Unix())
}

// GoString is String, for %#v.
func (t Ticket) GoString() string { return t.String() }

// Format prints String for every verb.
func (t Ticket) Format(f fmt.State, _ rune) { writeRedacted(f, t.String()) }

// LogValue returns the description for log/slog.
func (t Ticket) LogValue() slog.Value { return slog.StringValue(t.String()) }

// MarshalJSON refuses to serialise a Ticket: the only wire form of a ticket is
// the sealed string, and a clear JSON form would be a way to leak the token.
func (Ticket) MarshalJSON() ([]byte, error) {
	return nil, errors.New("core: a Ticket has no JSON form; seal it")
}

// Expired reports whether the ticket is past its lifetime at now.
func (t Ticket) Expired(now time.Time) bool { return now.Unix() >= t.ExpiresAt.Unix() }

// Renewable reports whether the ticket may still be presented for renewal at
// now: valid, or expired for at most TicketRenewalGrace.
func (t Ticket) Renewable(now time.Time) bool {
	return now.Unix() < t.ExpiresAt.Add(TicketRenewalGrace).Unix()
}

// Allows reports whether the device allowed the push type.
func (t Ticket) Allows(pt PushType) bool {
	for _, v := range t.Types {
		if v == pt {
			return true
		}
	}
	return false
}

// NewTicket builds the ticket for a validated registration. attestedKey is the
// public key proven by the attestation (or, on renewal, taken from the old ticket).
func NewTicket(reg Registration, attestedKey []byte, now time.Time) (Ticket, error) {
	if len(attestedKey) < minAttestedKey || len(attestedKey) > maxAttestedKey {
		return Ticket{}, errors.New("core: attested key has an invalid length")
	}
	t := Ticket{
		App:         reg.App,
		Platform:    reg.Platform,
		Environment: reg.Environment,
		Token:       reg.Token,
		Types:       append([]PushType(nil), reg.Types...),
		ServerID:    reg.ServerID,
		AttestedKey: append(PublicKey(nil), attestedKey...),
		IssuedAt:    now,
		ExpiresAt:   now.Add(TicketLifetime),
	}
	return t, t.validate()
}

// validate checks every field a ticket must hold.
func (t Ticket) validate() error {
	if !isAppID(t.App) {
		return errors.New("core: ticket app id invalid")
	}
	if _, ok := ParsePlatform(string(t.Platform)); !ok {
		return errors.New("core: ticket platform invalid")
	}
	if _, ok := ParseEnvironment(string(t.Environment)); !ok {
		return errors.New("core: ticket environment invalid")
	}
	if canon, ok := canonicalToken(t.Platform, string(t.Token)); !ok || canon != string(t.Token) {
		return errors.New("core: ticket token invalid")
	}
	if len(t.Types) == 0 || len(t.Types) > 3 {
		return errors.New("core: ticket types invalid")
	}
	seen := map[PushType]bool{}
	for _, pt := range t.Types {
		if _, ok := ParsePushType(string(pt)); !ok || seen[pt] || !platformSupportsType(t.Platform, pt) {
			return errors.New("core: ticket types invalid")
		}
		seen[pt] = true
	}
	if !validServerID(t.ServerID) {
		return errors.New("core: ticket server id invalid")
	}
	if len(t.AttestedKey) < minAttestedKey || len(t.AttestedKey) > maxAttestedKey {
		return errors.New("core: ticket attested key invalid")
	}
	if t.IssuedAt.Unix() < 0 || t.ExpiresAt.Unix() <= t.IssuedAt.Unix() {
		return errors.New("core: ticket times invalid")
	}
	return nil
}

// ticketPayload is the plaintext of a ticket, in the member order of the
// contract. The order matters only for reproducing the test vectors byte for
// byte; no reader may depend on it.
type ticketPayload struct {
	V        int      `json:"v"`
	App      string   `json:"app"`
	Platform string   `json:"platform"`
	Env      string   `json:"env"`
	Token    string   `json:"token"`
	Types    []string `json:"types"`
	ServerID string   `json:"server_id"`
	Key      string   `json:"key"`
	IAT      int64    `json:"iat"`
	EXP      int64    `json:"exp"`
}

// SealTicket encrypts t under the ring's current key:
//
//	t1.<kid>.<b64(nonce(12) || AES-256-GCM(key, payload, AAD = "t1" 0x00 kid))>
//
// The nonce is read from rnd (a short read is an error) and must never repeat
// under one key; a CSPRNG with 96-bit nonces is safe for far more tickets than
// a relay issues in one key's life.
func SealTicket(ring *KeyRing, t Ticket, rnd io.Reader) (string, error) {
	if err := ring.expect(PurposeTicket); err != nil {
		return "", err
	}
	if err := t.validate(); err != nil {
		return "", err
	}
	p := ticketPayload{
		V: ticketVersion, App: t.App, Platform: string(t.Platform), Env: string(t.Environment),
		Token: string(t.Token), ServerID: t.ServerID, Key: encodeB64(t.AttestedKey),
		IAT: t.IssuedAt.Unix(), EXP: t.ExpiresAt.Unix(),
	}
	for _, pt := range t.Types {
		p.Types = append(p.Types, string(pt))
	}
	plaintext, err := json.Marshal(p)
	if err != nil {
		return "", errors.New("core: cannot encode the ticket payload")
	}
	kid := ring.CurrentKID(t.IssuedAt) // the ticket is sealed when it is issued
	key, _ := ring.key(kid)
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcmNonceLen)
	if _, err := io.ReadFull(rnd, nonce); err != nil {
		return "", errors.New("core: no randomness for the ticket nonce")
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, ticketAAD(kid)) // nonce || ciphertext || tag
	return ticketTag + "." + kid + "." + encodeB64(sealed), nil
}

// OpenTicket authenticates and decrypts a ticket string. The errors say why it
// failed, in this order: ErrTicketMalformed (syntax), ErrTicketUnknownKey (kid not
// in the ring), ErrTicketInvalid (authentication or payload). A ticket that is
// authentic but past its expiry returns the Ticket together with ErrTicketExpired,
// so the caller can apply the renewal rule (Ticket.Renewable); every other error
// returns the zero Ticket.
func OpenTicket(ring *KeyRing, now time.Time, s string) (Ticket, error) {
	if err := ring.expect(PurposeTicket); err != nil {
		return Ticket{}, err
	}
	if len(s) > maxTicketChars {
		return Ticket{}, ErrTicketMalformed
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 || parts[0] != ticketTag || !isIdent(parts[1], maxKIDLen) {
		return Ticket{}, ErrTicketMalformed
	}
	blob, ok := decodeB64(parts[2], maxTicketChars)
	if !ok || len(blob) < gcmNonceLen+gcmTagLen {
		return Ticket{}, ErrTicketMalformed
	}
	kid := parts[1]
	key, known := ring.key(kid)
	if !known {
		return Ticket{}, ErrTicketUnknownKey
	}
	gcm, err := newGCM(key)
	if err != nil {
		return Ticket{}, ErrTicketInvalid
	}
	plaintext, err := gcm.Open(nil, blob[:gcmNonceLen], blob[gcmNonceLen:], ticketAAD(kid))
	if err != nil {
		return Ticket{}, ErrTicketInvalid
	}
	t, err := parseTicketPayload(plaintext)
	if err != nil {
		return Ticket{}, ErrTicketInvalid
	}
	if t.Expired(now) {
		return t, ErrTicketExpired
	}
	return t, nil
}

// parseTicketPayload reads the plaintext of a ticket strictly. A ticket this
// relay sealed always passes; a failure means a bug or a key compromise.
func parseTicketPayload(plaintext []byte) (Ticket, error) {
	if err := checkStrictJSON(plaintext); err != nil {
		return Ticket{}, err
	}
	o, err := decodeObject(plaintext, "v", "app", "platform", "env", "token", "types", "server_id", "key", "iat", "exp")
	if err != nil {
		return Ticket{}, err
	}
	if v, present, ok := o.integer("v"); !present || !ok || v != ticketVersion {
		return Ticket{}, ReasonUnsupportedVersion
	}
	var t Ticket
	var strs [6]string
	for i, name := range []string{"app", "platform", "env", "token", "server_id", "key"} {
		s, present, ok := o.str(name)
		if !present || !ok {
			return Ticket{}, ReasonMalformed
		}
		strs[i] = s
	}
	t.App, t.Platform, t.Environment = strs[0], Platform(strs[1]), Environment(strs[2])
	t.Token, t.ServerID = DeviceToken(strs[3]), strs[4]
	key, ok := decodeB64(strs[5], maxAttestedKey*2)
	if !ok {
		return Ticket{}, ReasonMalformed
	}
	t.AttestedKey = key
	types, err := stringList(o["types"])
	if err != nil {
		return Ticket{}, ReasonMalformed
	}
	for _, s := range types {
		t.Types = append(t.Types, PushType(s))
	}
	iat, present, ok := o.integer("iat")
	exp, present2, ok2 := o.integer("exp")
	if !present || !present2 || !ok || !ok2 {
		return Ticket{}, ReasonMalformed
	}
	t.IssuedAt, t.ExpiresAt = time.Unix(iat, 0).UTC(), time.Unix(exp, 0).UTC()
	return t, t.validate()
}

func ticketAAD(kid string) []byte { return []byte(ticketTag + "\x00" + kid) }

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("core: bad ticket key")
	}
	return cipher.NewGCM(block)
}

// DeviceRef derives the device reference of a push token for one server:
// b64(HMAC-SHA-256(K_ref, server_id || 0x00 || token)), with the ring's current key
// and the token in its canonical spelling for the platform. It lets a server
// recognise "this device" without holding the token. Because the server id is
// part of the input, two servers of one app get unrelated references for one
// device. It is stable for one server, token and key, and changes when any does,
// so a server must treat it as a value that can change at any renewal.
func DeviceRef(ring *KeyRing, now time.Time, platform Platform, serverID string, token DeviceToken) (string, error) {
	if err := ring.expect(PurposeDeviceRef); err != nil {
		return "", err
	}
	if !validServerID(serverID) {
		return "", errors.New("core: device reference needs a valid server id")
	}
	if canon, ok := canonicalToken(platform, string(token)); !ok || canon != string(token) {
		return "", errors.New("core: device reference needs a canonical token")
	}
	key, _ := ring.key(ring.CurrentKID(now))
	h := hmac.New(sha256.New, key)
	h.Write([]byte(serverID))
	h.Write([]byte{0})
	h.Write([]byte(token))
	return encodeB64(h.Sum(nil)), nil
}
