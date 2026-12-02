// Package rotationports declares what the rotation tool's application layer
// (internal/rotator) needs from the outside, as interfaces with plain types. Reading
// and writing are separate ports, so a dry run can be wired with the readers and with
// writers that refuse every call: it cannot mutate, by construction (ADR 0002,
// section 7).
//
// It imports the standard library and internal/rotation and nothing else, and it
// names no provider. Randomness is not a port: it is an io.Reader handed in at
// wiring, as for the relay (docs/architecture.md).
package rotationports

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
)

// Clock is the only source of time of the rotator, so tests can fix it and skip the
// waits.
type Clock interface {
	Now() time.Time
	// Sleep waits for d or until ctx ends, whichever is first.
	Sleep(ctx context.Context, d time.Duration) error
}

// KeyMetadata lists the relay key ids of one key type in one region, from metadata
// only: it never reads a key value.
type KeyMetadata interface {
	Kids(ctx context.Context, region string, keyType rotation.KeyType) ([]string, error)
}

// KeyWriter writes and deletes relay keys. PutKey never overwrites: a kid that exists
// already is ErrKeyExists. DeleteKey of a kid that does not exist succeeds.
type KeyWriter interface {
	PutKey(ctx context.Context, region string, keyType rotation.KeyType, kid string, value []byte) error
	DeleteKey(ctx context.Context, region string, keyType rotation.KeyType, kid string) error
}

// ErrKeyExists is returned (possibly wrapped) by PutKey for a kid that exists.
var ErrKeyExists = errors.New("rotationports: the kid exists already")

// AccessKeys reads the access keys of the edge credential's user.
type AccessKeys interface {
	List(ctx context.Context) ([]rotation.EdgeKey, error)
	// LastUsed returns when a key was last used; used is false when it never was.
	LastUsed(ctx context.Context, id string) (at time.Time, used bool, err error)
}

// AccessKeyWriter creates, switches and deletes the access keys of the edge
// credential's user. Delete of a key that does not exist succeeds.
type AccessKeyWriter interface {
	Create(ctx context.Context) (NewKey, error)
	SetActive(ctx context.Context, id string, active bool) error
	Delete(ctx context.Context, id string) error
}

// NewKey is a freshly created access key with its secret. The secret lives in this
// buffer only; Wipe overwrites it. Its formatting verbs print no secret.
type NewKey struct {
	ID      string
	Secret  []byte
	Created time.Time
}

const redacted = "rotationports.NewKey{redacted}"

// String returns a fixed text without any secret.
func (NewKey) String() string { return redacted }

// GoString is String, for %#v.
func (NewKey) GoString() string { return redacted }

// Format prints the fixed text for every verb.
func (NewKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// Wipe overwrites the secret.
func (k *NewKey) Wipe() {
	for i := range k.Secret {
		k.Secret[i] = 0
	}
	k.Secret = nil
}

// Endpoint is one of the relay's function endpoints that the edge calls, signed
// with the edge credential.
type Endpoint struct {
	Region string
	// Role is "register" or "push".
	Role string
	URL  string
}

// Endpoints lists the relay's function endpoints in every region.
type Endpoints interface {
	List(ctx context.Context) ([]Endpoint, error)
}

// DirectProber proves a new key against one endpoint: a signed GET /healthz with that
// key. ErrForbidden means the endpoint refused the signature (possibly only not yet:
// the key store of the credential is eventually consistent).
type DirectProber interface {
	Prove(ctx context.Context, ep Endpoint, key NewKey) error
}

// ErrForbidden is returned (possibly wrapped) by a DirectProber whose request was
// refused for its signature.
var ErrForbidden = errors.New("rotationports: the signature was refused")

// EdgeConfig reads the edge's deployment and its API token.
type EdgeConfig interface {
	// CurrentVersion names the version the edge serves now.
	CurrentVersion(ctx context.Context) (string, error)
	// Token reports the state of the API token.
	Token(ctx context.Context) (rotation.TokenState, error)
	// Secrets reports which credential secrets exist (names only, never a value).
	Secrets(ctx context.Context) (rotation.SecretState, error)
}

// RunLock keeps two acting runs of one app apart, also outside the workflow's own
// concurrency group (a run started by hand from another branch, a re-run, a second
// workflow). It is a marker in a store both runs see; Take fails with ErrLockHeld when
// the marker exists, atomically.
type RunLock interface {
	// Observe reports whether the marker exists, when it was written and by whom.
	Observe(ctx context.Context) (LockInfo, error)
	// Take writes the marker; ErrLockHeld when it exists already. Any other error
	// leaves it open whether the marker was written.
	Take(ctx context.Context, holder string) error
	// Release removes the marker; a marker already gone counts as released.
	Release(ctx context.Context) error
	// Where names the marker, for the text that tells a person how to remove it.
	Where() LockLocation
}

// LockInfo is what Observe saw. Holder is the public note the holder wrote.
type LockInfo struct {
	Exists bool
	Since  time.Time
	Holder string
}

// LockLocation names the marker: its region and its name in the store, and the
// command a person runs to remove it by hand.
type LockLocation struct {
	Region       string
	Name         string
	RemoveByHand string
}

// ErrLockHeld is returned (possibly wrapped) by RunLock.Take when another run holds
// the lock.
var ErrLockHeld = errors.New("rotationports: the run lock is held")

// EdgeConfigWriter changes the edge's configuration.
type EdgeConfigWriter interface {
	// PutCredential stores the key as the edge's one combined credential secret, in
	// one call.
	PutCredential(ctx context.Context, key NewKey) error
	// Redeploy serves the given version again (the rollback of phase A).
	Redeploy(ctx context.Context, version string) error
	// DeleteLegacyCredential deletes the two separate secrets of the old format, if
	// they still exist.
	DeleteLegacyCredential(ctx context.Context) error
}

// Edge calls the public edge, as any client would.
type Edge interface {
	Health(ctx context.Context) (rotation.EdgeHealth, error)
	// ChallengeKID asks for a challenge and returns the kid it carries.
	ChallengeKID(ctx context.Context) (string, error)
	// Probe sends a well-formed envelope signed by a throw-away server key with a
	// ticket the relay cannot open, and returns the typed result.
	Probe(ctx context.Context) (string, error)
}

// Masker hides a value from the run's log (an access key id), as soon as it is read.
type Masker interface {
	Mask(value string)
}

// Reporter receives the run's findings and actions as they happen. Its texts carry
// kids, times and fingerprints only.
type Reporter interface {
	Report(f rotation.Finding)
}
