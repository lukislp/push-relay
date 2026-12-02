package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"
)

// ChallengeLifetime is how long an issued challenge is valid.
const ChallengeLifetime = 5 * time.Minute

// Layout of a challenge payload: a 16-byte nonce, then the expiry as a
// big-endian uint64 of Unix seconds.
const (
	challengeNonceLen   = 16
	challengePayloadLen = challengeNonceLen + 8
	// maxChallengeChars bounds a challenge string before it is parsed.
	maxChallengeChars = 256
)

const challengeTag = "c1"

// Errors of VerifyChallenge. They are distinct so the caller can tell the cases
// apart, and none carries key material or the challenge itself.
var (
	// ErrChallengeMalformed means the string is not a challenge.
	ErrChallengeMalformed = errors.New("core: malformed challenge")
	// ErrChallengeUnknownKey means the challenge names a kid that is not in the ring.
	ErrChallengeUnknownKey = errors.New("core: challenge key id unknown")
	// ErrChallengeBadMAC means the MAC does not verify.
	ErrChallengeBadMAC = errors.New("core: challenge authentication failed")
	// ErrChallengeExpired means the challenge is authentic but past its expiry.
	ErrChallengeExpired = errors.New("core: challenge expired")
)

// IssueChallenge returns a new stateless challenge,
//
//	c1.<kid>.<b64(nonce(16) || expiry(8))>.<b64(HMAC-SHA-256(key, "c1" 0x00 kid 0x00 payload))>
//
// signed with the ring's current key and valid for ChallengeLifetime from now.
// The nonce is read from rnd; a short read is an error.
func IssueChallenge(ring *KeyRing, now time.Time, rnd io.Reader) (string, error) {
	if err := ring.expect(PurposeChallenge); err != nil {
		return "", err
	}
	payload := make([]byte, challengePayloadLen)
	if _, err := io.ReadFull(rnd, payload[:challengeNonceLen]); err != nil {
		return "", errors.New("core: no randomness for the challenge nonce")
	}
	expiry := now.Add(ChallengeLifetime).Unix()
	if expiry < 0 {
		return "", errors.New("core: challenge expiry before 1970")
	}
	binary.BigEndian.PutUint64(payload[challengeNonceLen:], uint64(expiry))
	kid := ring.CurrentKID(now)
	key, _ := ring.key(kid)
	mac := challengeMAC(key, kid, payload)
	return challengeTag + "." + kid + "." + encodeB64(payload) + "." + encodeB64(mac), nil
}

// VerifyChallenge checks a challenge string against the ring and the time. The
// checks run in a fixed order, each returning its own error: syntax, known kid,
// MAC, then expiry. A challenge is expired when its expiry second is at or
// before now. The MAC comparison is constant-time.
func VerifyChallenge(ring *KeyRing, now time.Time, challenge string) error {
	if err := ring.expect(PurposeChallenge); err != nil {
		return err
	}
	if len(challenge) > maxChallengeChars {
		return ErrChallengeMalformed
	}
	parts := strings.Split(challenge, ".")
	if len(parts) != 4 || parts[0] != challengeTag || !isIdent(parts[1], maxKIDLen) {
		return ErrChallengeMalformed
	}
	payload, ok := decodeB64(parts[2], maxChallengeChars)
	if !ok || len(payload) != challengePayloadLen {
		return ErrChallengeMalformed
	}
	mac, ok := decodeB64(parts[3], maxChallengeChars)
	if !ok || len(mac) != sha256.Size {
		return ErrChallengeMalformed
	}
	kid := parts[1]
	key, known := ring.key(kid)
	if !known {
		return ErrChallengeUnknownKey
	}
	if !hmac.Equal(mac, challengeMAC(key, kid, payload)) {
		return ErrChallengeBadMAC
	}
	expiry := binary.BigEndian.Uint64(payload[challengeNonceLen:])
	if expiry <= uint64(max(now.Unix(), 0)) {
		return ErrChallengeExpired
	}
	return nil
}

// challengeMAC is HMAC-SHA-256(key, "c1" 0x00 kid 0x00 payload) where payload is
// the raw 24 bytes, not their base64 form.
func challengeMAC(key []byte, kid string, payload []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(challengeTag))
	h.Write([]byte{0})
	h.Write([]byte(kid))
	h.Write([]byte{0})
	h.Write(payload)
	return h.Sum(nil)
}
