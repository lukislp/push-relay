// Package relay is the application layer: the use cases of the relay. It turns the
// domain (internal/core) and the ports (internal/ports) into the five operations
// the HTTP adapter exposes. It imports the standard library, internal/core and
// internal/ports and nothing else, and it names no app and no provider: whatever
// differs per app comes from the profile, whatever differs per provider comes from
// a port. Both rules are enforced in CI (docs/architecture.md).
//
// The package keeps no state about a request. What it holds for the life of the
// process is configuration and caches: the profile, the key rings, and the registries
// of gateways and verifiers. docs/privacy-claims.md says what that means.
package relay

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// Key refresh timing.
const (
	// DefaultKeyRefresh is how long a loaded key ring is used before the source is asked again.
	DefaultKeyRefresh = 10 * time.Minute
	// keyRetry is how soon a failed load is retried at the earliest, so a broken source is
	// not asked on every request. It is shortened to the refresh interval when that is smaller.
	keyRetry = 30 * time.Second
	// keyLoadTimeout bounds one call to the key source.
	keyLoadTimeout = 5 * time.Second
)

// ErrKeysUnavailable means a key ring could not be loaded and none was loaded before.
// It names no key type, kid or source detail.
var ErrKeysUnavailable = errors.New("relay: key ring unavailable")

// keyTypeOf maps the purpose of a ring to the key type its source is asked for.
var keyTypeOf = map[core.Purpose]string{
	core.PurposeTicket:    ports.KeyTypeTicket,
	core.PurposeChallenge: ports.KeyTypeChallenge,
	core.PurposeDeviceRef: ports.KeyTypeDeviceRef,
}

// CurrentKID returns the kid that signs among keys: the highest in byte order, the
// rotation rule of the key runbook (docs/ops, section "Keys"). Every kid stays accepted for
// verification; only issuing uses this one. The rule is byte order, not numeric
// order: "20261201-10" sorts before "20261201-2", so an owner who may exceed nine
// keys a day pads the counter. An empty map has no current kid.
func CurrentKID(keys map[string][]byte) (string, bool) {
	best, found := "", false
	for kid := range keys {
		if !found || kid > best {
			best, found = kid, true
		}
	}
	return best, found
}

// BuildRing builds the ring of one purpose from the keys of a source: all of them are
// accepted, the highest kid is current. The key bytes are copied, so the caller may
// wipe its map. The error says what is wrong with the set, never what a key holds.
func BuildRing(purpose core.Purpose, keys map[string][]byte) (*core.KeyRing, error) {
	current, ok := CurrentKID(keys)
	if !ok {
		return nil, ports.ErrNoKeys
	}
	return core.NewKeyRing(purpose, current, keys)
}

// slot is the cache entry of one purpose.
type slot struct {
	ring      *core.KeyRing
	refreshAt time.Time
	failing   bool
}

// KeyRings loads the three key rings from a KeySource on first use and again once the
// refresh interval has passed, so a rotation is picked up without a restart. A failed
// refresh keeps the last good ring; it never discards it and never logs. The failure
// is visible only through Status, which the health use case reports. It is safe for
// concurrent use.
type KeyRings struct {
	src     ports.KeySource
	clock   ports.Clock
	refresh time.Duration

	mu    sync.Mutex
	slots map[core.Purpose]*slot
}

// NewKeyRings returns a cache over src. A refresh of zero or less means DefaultKeyRefresh.
func NewKeyRings(src ports.KeySource, clock ports.Clock, refresh time.Duration) *KeyRings {
	if refresh <= 0 {
		refresh = DefaultKeyRefresh
	}
	return &KeyRings{src: src, clock: clock, refresh: refresh, slots: map[core.Purpose]*slot{}}
}

// Ring returns the ring of a purpose, loading or refreshing it when due. When a
// refresh fails and a ring was loaded before, the old ring is returned and no error.
// When nothing was ever loaded the error is ErrKeysUnavailable.
func (k *KeyRings) Ring(ctx context.Context, purpose core.Purpose) (*core.KeyRing, error) {
	keyType, known := keyTypeOf[purpose]
	if !known {
		return nil, core.ErrKeyRing
	}
	k.mu.Lock()
	defer k.mu.Unlock()

	s := k.slots[purpose]
	if s == nil {
		s = &slot{}
		k.slots[purpose] = s
	}
	now := k.clock.Now()
	if now.Before(s.refreshAt) {
		if s.ring == nil {
			return nil, ErrKeysUnavailable // a failed first load, not retried yet
		}
		return s.ring, nil
	}

	// The load must not be cut short by one impatient client: a cancelled request would
	// otherwise count as a failure and hold the retry back for everyone.
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyLoadTimeout)
	defer cancel()
	ring, err := k.load(loadCtx, purpose, keyType)
	if err != nil {
		s.failing = true
		s.refreshAt = now.Add(min(keyRetry, k.refresh))
		if s.ring == nil {
			return nil, ErrKeysUnavailable
		}
		return s.ring, nil
	}
	s.ring, s.failing, s.refreshAt = ring, false, now.Add(k.refresh)
	return ring, nil
}

func (k *KeyRings) load(ctx context.Context, purpose core.Purpose, keyType string) (*core.KeyRing, error) {
	keys, err := k.src.Keys(ctx, keyType)
	if err != nil {
		return nil, err
	}
	return BuildRing(purpose, keys)
}

// KeyStatus says how one ring stands.
type KeyStatus struct {
	// Loaded is true when a ring is held.
	Loaded bool
	// Failing is true when the last attempt to load or refresh it failed.
	Failing bool
}

// Status reports the state of a ring without loading anything and without any key id.
func (k *KeyRings) Status(purpose core.Purpose) KeyStatus {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := k.slots[purpose]
	if s == nil {
		return KeyStatus{}
	}
	return KeyStatus{Loaded: s.ring != nil, Failing: s.failing}
}
