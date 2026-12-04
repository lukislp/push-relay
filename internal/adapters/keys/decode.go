// Package keys holds the two local key sources that ship with the relay: keys from
// environment variables and keys from a directory. The cloud key source is the
// separate package internal/adapters/ssmkeys; both plug into the same port
// (ports.KeySource) through configuration.
//
// Encoding. A symmetric key (key types ticket, challenge, device-ref) is written as
// standard base64 with padding of exactly 32 bytes: 44 characters. That is what
// `openssl rand -base64 32` prints and what the runbook stores in the secret store. A file may end
// with one line feed; nothing else is tolerated around the text. Any other key type is a
// provider key file (a PEM text, for example) and is handed over byte for byte, at most
// 16 KiB, never empty.
//
// No error in this package contains key bytes, and nothing here writes a log.
package keys

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

const (
	// maxOpaqueKeyBytes bounds a provider key file.
	maxOpaqueKeyBytes = 16 << 10
	// maxKIDChars is the longest key id a source accepts: the provider key ids it carries
	// are shorter, and the ring kids (at most 16) are enforced by the core.
	maxKIDChars = 32
)

// Errors of the key sources. They name the kind of defect only.
var (
	// ErrBadKeyType means the requested key type is not a well-formed name.
	ErrBadKeyType = errors.New("keys: malformed key type")
	// ErrBadKID means a key id has an invalid syntax.
	ErrBadKID = errors.New("keys: malformed key id")
	// ErrBadKey means a key value has an invalid encoding or length.
	ErrBadKey = errors.New("keys: malformed key value")
	// ErrInsecureFile means a key file is readable by its group or by everyone.
	ErrInsecureFile = errors.New("keys: key file is readable by group or others")
)

// symmetric lists the key types whose value is a 32-byte key in base64.
var symmetric = map[string]bool{
	ports.KeyTypeTicket:    true,
	ports.KeyTypeChallenge: true,
	ports.KeyTypeDeviceRef: true,
}

// validKID reports whether kid is 1..32 characters of letters, digits, '_' and '-'.
func validKID(kid string) bool {
	if len(kid) == 0 || len(kid) > maxKIDChars {
		return false
	}
	for i := 0; i < len(kid); i++ {
		c := kid[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// decodeValue turns the text of one key into its bytes, by the rules of the key type.
// raw is the value as stored; trailingNewline says that one final line feed (or CR LF)
// is tolerated, which is the case for a file and never for an environment variable.
func decodeValue(keyType string, raw []byte, trailingNewline bool) ([]byte, error) {
	if trailingNewline {
		raw = bytes.TrimSuffix(raw, []byte("\n"))
		raw = bytes.TrimSuffix(raw, []byte("\r"))
	}
	if !symmetric[keyType] {
		if len(raw) == 0 || len(raw) > maxOpaqueKeyBytes {
			return nil, ErrBadKey
		}
		return append([]byte(nil), raw...), nil
	}
	// A 32-byte key is 44 characters of the standard alphabet. Strict decoding refuses
	// non-zero trailing bits, and the length check refuses everything but 32 bytes.
	if len(raw) != base64.StdEncoding.EncodedLen(core.KeyLen) {
		return nil, ErrBadKey
	}
	// The buffer is sized for the text, not for a good key: Decode panics on a short one,
	// and a 44-character text that is not padding-terminated decodes to 33 bytes.
	out := make([]byte, base64.StdEncoding.DecodedLen(len(raw)))
	n, err := base64.StdEncoding.Strict().Decode(out, raw)
	if err != nil || n != core.KeyLen {
		return nil, ErrBadKey
	}
	return out[:n], nil
}

// keyError wraps a defect with where it was found, never with what was found.
func keyError(err error, where string) error { return fmt.Errorf("%w (%s)", err, where) }
