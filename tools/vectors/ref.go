package main

// This file is a second, deliberately independent implementation of the byte
// formats of relay.v1, written straight from contract/relay.v1/README.md and
// using only the standard library primitives. It does not import internal/core:
// the vectors are computed here, and internal/core is then tested against them,
// so a mistake in the core cannot hide by being copied into the expectations.
//
// It also serves as the reference for the content encryption (README section
// "Content encryption"), which the relay itself never performs.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

func b64e(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// derive returns a 32-byte TEST ONLY value from a label: SHA-256 of a fixed prefix and the label.
func derive(label string) []byte {
	s := sha256.Sum256([]byte("relay.v1 TEST ONLY " + label))
	return s[:]
}

// refChallenge builds c1.<kid>.<b64(nonce||expiry)>.<b64(mac)>.
func refChallenge(kid string, key, nonce []byte, expiry int64) string {
	payload := make([]byte, 0, 24)
	payload = append(payload, nonce...)
	payload = binary.BigEndian.AppendUint64(payload, uint64(expiry)) //nolint:gosec // vector expiries are positive Unix times
	m := hmac.New(sha256.New, key)
	m.Write([]byte("c1\x00" + kid + "\x00"))
	m.Write(payload)
	return "c1." + kid + "." + b64e(payload) + "." + b64e(m.Sum(nil))
}

// refSealTicket builds t1.<kid>.<b64(nonce||ciphertext||tag)>.
func refSealTicket(kid string, key, nonce, payload []byte) string {
	gcm := mustGCM(key)
	sealed := gcm.Seal(append([]byte(nil), nonce...), nonce, payload, []byte("t1\x00"+kid))
	return "t1." + kid + "." + b64e(sealed)
}

// refDeviceRef is b64(HMAC-SHA-256(key, server_id || 0x00 || token)).
func refDeviceRef(key []byte, serverID, token string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(serverID + "\x00"))
	m.Write([]byte(token))
	return b64e(m.Sum(nil))
}

func mustGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

// Content encryption bounds.
const (
	padUnit   = 256
	maxPadded = 2560
)

// contentAAD is app_id || 0x00 || type || 0x00 || kid.
func contentAAD(appID, pushType, kid string) []byte {
	return []byte(appID + "\x00" + pushType + "\x00" + kid)
}

// padContent pads compact JSON with trailing spaces to the next multiple of 256
// bytes. Spaces after the closing brace are insignificant whitespace in JSON, so
// the padded text parses to the same value and no length prefix is needed.
func padContent(compact []byte) ([]byte, error) {
	if len(compact) == 0 || compact[len(compact)-1] != '}' || !json.Valid(compact) {
		return nil, errors.New("plaintext must be one compact JSON object")
	}
	padded := (len(compact) + padUnit - 1) / padUnit * padUnit
	if padded > maxPadded {
		return nil, fmt.Errorf("plaintext of %d bytes exceeds %d once padded", len(compact), maxPadded)
	}
	out := make([]byte, padded)
	copy(out, compact)
	for i := len(compact); i < padded; i++ {
		out[i] = ' '
	}
	return out, nil
}

// refContentEncrypt returns e = b64(nonce || ciphertext || tag).
func refContentEncrypt(key, nonce []byte, appID, pushType, kid string, compact []byte) (string, error) {
	padded, err := padContent(compact)
	if err != nil {
		return "", err
	}
	sealed := mustGCM(key).Seal(append([]byte(nil), nonce...), nonce, padded, contentAAD(appID, pushType, kid))
	return b64e(sealed), nil
}

// refContentDecrypt reverses refContentEncrypt and returns the padded plaintext.
func refContentDecrypt(key []byte, appID, pushType, kid, e string) ([]byte, error) {
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(e)
	if err != nil || len(sealed) < 12+padUnit+16 || (len(sealed)-28)%padUnit != 0 {
		return nil, errors.New("not a content ciphertext")
	}
	return mustGCM(key).Open(nil, sealed[:12], sealed[12:], contentAAD(appID, pushType, kid))
}
