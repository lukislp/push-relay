package core

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"
)

// Purpose says what a key ring is for. Rings of different purposes never mix:
// every function that takes a ring checks its purpose, so a ticket key cannot be
// passed where a challenge key is expected.
type Purpose string

// The three purposes of ADR 0001, section 4.
const (
	// PurposeTicket is the AES-256-GCM key that seals tickets.
	PurposeTicket Purpose = "ticket"
	// PurposeChallenge is the HMAC-SHA-256 key that authenticates challenges.
	PurposeChallenge Purpose = "challenge"
	// PurposeDeviceRef is the HMAC-SHA-256 key that derives device references.
	PurposeDeviceRef Purpose = "device_ref"
)

// KeyLen is the length in bytes of every key: AES-256 and a full-width HMAC-SHA-256 key.
const KeyLen = 32

// Errors of key handling. None of them contains key material.
var (
	// ErrKeyRing means a key ring could not be built from the given keys.
	ErrKeyRing = errors.New("core: invalid key ring")
	// ErrWrongPurpose means a key ring of another purpose was passed.
	ErrWrongPurpose = errors.New("core: key ring has the wrong purpose")
)

// KeyRing holds the keys of one purpose, addressed by key id (kid). One kid is
// current at a given time and signs or seals new data (SelectKID: the highest kid
// that is active by then); every kid in the ring is accepted when verifying or
// opening, which is how a rotation overlaps. The ring keeps the activation time of
// every kid and decides the current kid when it is asked, so a kid loaded early
// starts to sign on time without the ring being rebuilt. A KeyRing is immutable
// after NewKeyRing and safe for concurrent use.
type KeyRing struct {
	purpose    Purpose
	activeFrom map[string]time.Time
	keys       map[string][]byte
}

// NewKeyRing builds a ring. Every kid must be 1..16 ASCII letters, digits, '_' or
// '-' (it appears between dots in tokens), and must not look like a date prefix
// without being one (ParseKID); every key must be exactly KeyLen bytes. The key
// bytes are copied.
func NewKeyRing(purpose Purpose, keys map[string][]byte) (*KeyRing, error) {
	switch purpose {
	case PurposeTicket, PurposeChallenge, PurposeDeviceRef:
	default:
		return nil, fmt.Errorf("%w: unknown purpose", ErrKeyRing)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no keys", ErrKeyRing)
	}
	own := make(map[string][]byte, len(keys))
	from := make(map[string]time.Time, len(keys))
	for kid, key := range keys {
		if !isIdent(kid, maxKIDLen) {
			return nil, fmt.Errorf("%w: a key id is not 1..%d characters of letters, digits, '_' or '-'", ErrKeyRing, maxKIDLen)
		}
		at, err := ParseKID(kid)
		if err != nil {
			return nil, err
		}
		if len(key) != KeyLen {
			return nil, fmt.Errorf("%w: key %q is not %d bytes", ErrKeyRing, kid, KeyLen)
		}
		own[kid] = append([]byte(nil), key...)
		from[kid] = at
	}
	return &KeyRing{purpose: purpose, activeFrom: from, keys: own}, nil
}

// Purpose returns what the ring is for.
func (r *KeyRing) Purpose() Purpose { return r.purpose }

// CurrentKID returns the kid that issues at now: the highest active kid, or the
// lowest one when none is active yet (SelectKID).
func (r *KeyRing) CurrentKID(now time.Time) string {
	kid, _ := SelectKID(r.activeFrom, now) // a ring is never empty
	return kid
}

// HasKey reports whether kid is in the ring.
func (r *KeyRing) HasKey(kid string) bool {
	_, ok := r.keys[kid]
	return ok
}

// KIDs returns the kids of the ring in sorted order.
func (r *KeyRing) KIDs() []string {
	kids := make([]string, 0, len(r.keys))
	for kid := range r.keys {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	return kids
}

// expect returns ErrWrongPurpose unless the ring is for purpose.
func (r *KeyRing) expect(purpose Purpose) error {
	if r == nil || r.purpose != purpose {
		return ErrWrongPurpose
	}
	return nil
}

// key returns the key for kid. The slice is the ring's own; callers must not modify it.
func (r *KeyRing) key(kid string) ([]byte, bool) {
	k, ok := r.keys[kid]
	return k, ok
}

// String describes the ring without key bytes.
func (r *KeyRing) String() string {
	if r == nil {
		return "core.KeyRing(nil)"
	}
	return fmt.Sprintf("core.KeyRing{purpose=%s kids=%v keys=%s}", r.purpose, r.KIDs(), redacted)
}

// GoString is String, for %#v.
func (r *KeyRing) GoString() string { return r.String() }

// Format prints String for every verb.
func (r *KeyRing) Format(f fmt.State, _ rune) { writeRedacted(f, r.String()) }

// LogValue returns the description for log/slog.
func (r *KeyRing) LogValue() slog.Value { return slog.StringValue(r.String()) }
