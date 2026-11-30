package core

import (
	"errors"
	"fmt"
	"log/slog"
)

// Bounds of the register wrapper (contract/relay.v1/README.md, section 4.1).
const (
	// MaxRegisterBytes bounds the body of POST /v1/register: the JSON wrapper that carries the
	// challenge, the registration bytes and the attestation or assertion. It is larger than
	// MaxRegistrationBytes because attestation objects are several kilobytes.
	MaxRegisterBytes = 16384

	// maxAttestationBytes bounds a decoded attestation object (first registration).
	maxAttestationBytes = 8192
	// maxAssertionBytes bounds a decoded assertion (renewal); real ones are a few hundred bytes.
	maxAssertionBytes = 2048
)

// RegisterRequest is the parsed wrapper of POST /v1/register. The registration
// itself stays as the exact bytes the device hashed: the attestation covers
// AttestationHash(Challenge, Request), so nobody may re-serialise it.
//
// Exactly one of Attestation (first registration) and Assertion (renewal) is set.
// A RegisterRequest prints without any of its members, in every fmt verb, in JSON
// and in slog, because Request holds the push token.
type RegisterRequest struct {
	// Challenge is the challenge string exactly as the relay issued it.
	Challenge string
	// Request is the exact registration JSON the device hashed, decoded from base64url.
	Request []byte
	// Attestation is the proof of a first registration, decoded; nil on a renewal.
	Attestation []byte
	// Assertion is the proof of a renewal, decoded; nil on a first registration.
	Assertion []byte
}

// IsRenewal reports whether the wrapper carries an assertion.
func (r RegisterRequest) IsRenewal() bool { return r.Assertion != nil }

// String describes the request without any of its members.
func (r RegisterRequest) String() string {
	return fmt.Sprintf("core.RegisterRequest{renewal=%t challenge=%s request=%s proof=%s}",
		r.IsRenewal(), redacted, redacted, redacted)
}

// GoString is String, for %#v.
func (r RegisterRequest) GoString() string { return r.String() }

// Format prints String for every verb.
func (r RegisterRequest) Format(f fmt.State, _ rune) { writeRedacted(f, r.String()) }

// LogValue returns the description for log/slog.
func (r RegisterRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON refuses to serialise a RegisterRequest: it holds a token and a proof.
func (RegisterRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("core: a RegisterRequest has no JSON form")
}

// base64url character budgets of the decoded bounds.
const (
	maxRequestChars     = (MaxRegistrationBytes*4 + 2) / 3
	maxAttestationChars = (maxAttestationBytes*4 + 2) / 3
	maxAssertionChars   = (maxAssertionBytes*4 + 2) / 3
)

// ParseRegisterRequest reads the body of POST /v1/register:
//
//	{"challenge":"c1.…","request":"<b64 of the exact registration bytes>",
//	 "attestation":"<b64>"}     (first registration)
//	{"challenge":"c1.…","request":"<b64>","assertion":"<b64>"}   (renewal)
//
// It applies the strict JSON rules of the contract (valid UTF-8, one value, no
// duplicate key, exact member names, no null) and returns a *Failure with
// ResultRejected: too_large, malformed, duplicate_key or unknown_field. It does
// not look inside the challenge, the registration or the proof: those are checked
// by their own steps, in the order of the contract. Exactly one of attestation and
// assertion must be present; both or neither is malformed.
func ParseRegisterRequest(body []byte) (RegisterRequest, error) {
	if len(body) > MaxRegisterBytes {
		return RegisterRequest{}, reject(ReasonTooLarge)
	}
	if err := checkStrictJSON(body); err != nil {
		return RegisterRequest{}, reject(reasonOf(err))
	}
	o, err := decodeObject(body, "challenge", "request", "attestation", "assertion")
	if err != nil {
		return RegisterRequest{}, reject(reasonOf(err))
	}
	var r RegisterRequest
	challenge, present, ok := o.str("challenge")
	if !present || !ok {
		return RegisterRequest{}, reject(ReasonMalformed)
	}
	r.Challenge = challenge

	if r.Request, err = decodeMember(o, "request", maxRequestChars); err != nil {
		return RegisterRequest{}, err
	}
	if r.Request == nil {
		return RegisterRequest{}, reject(ReasonMalformed)
	}
	if r.Attestation, err = decodeMember(o, "attestation", maxAttestationChars); err != nil {
		return RegisterRequest{}, err
	}
	if r.Assertion, err = decodeMember(o, "assertion", maxAssertionChars); err != nil {
		return RegisterRequest{}, err
	}
	if (r.Attestation == nil) == (r.Assertion == nil) {
		return RegisterRequest{}, reject(ReasonMalformed)
	}
	return r, nil
}

// decodeMember reads member name as strict base64url of at most maxChars characters.
// An absent member yields (nil, nil); a too long one ReasonTooLarge; any other defect ReasonMalformed.
func decodeMember(o object, name string, maxChars int) ([]byte, error) {
	s, present, ok := o.str(name)
	if !present {
		return nil, nil
	}
	if !ok {
		return nil, reject(ReasonMalformed)
	}
	if len(s) > maxChars {
		return nil, reject(ReasonTooLarge)
	}
	b, valid := decodeB64(s, maxChars)
	if !valid {
		return nil, reject(ReasonMalformed)
	}
	return b, nil
}

// ValidHost reports whether h can be the host a signature covers: 1..255 characters
// of letters, digits and ". - : [ ]", so the "\n" that ends it in the signed message
// cannot occur inside it. A relay instance validates its configured public host with it.
func ValidHost(h string) bool { return validHost(h) }
