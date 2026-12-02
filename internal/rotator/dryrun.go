package rotator

import (
	"context"
	"errors"
	"sync"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// ErrDryRun is what every writer of a dry run answers.
var ErrDryRun = errors.New("rotator: dry run, nothing is written")

// Refusing implements every writing port and refuses every call, recording only the
// name of the call. A dry run is wired with it in place of the real writers, so it
// cannot change anything even if the run's own dry-run check had a bug (ADR 0002,
// section 7).
type Refusing struct {
	mu    sync.Mutex
	calls []string
}

var (
	_ rotationports.KeyWriter        = (*Refusing)(nil)
	_ rotationports.AccessKeyWriter  = (*Refusing)(nil)
	_ rotationports.EdgeConfigWriter = (*Refusing)(nil)
	_ rotationports.DirectProber     = (*Refusing)(nil)
)

func (r *Refusing) record(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name)
	return ErrDryRun
}

// Calls returns the names of the refused calls.
func (r *Refusing) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// PutKey refuses.
func (r *Refusing) PutKey(context.Context, string, rotation.KeyType, string, []byte) error {
	return r.record("PutKey")
}

// DeleteKey refuses.
func (r *Refusing) DeleteKey(context.Context, string, rotation.KeyType, string) error {
	return r.record("DeleteKey")
}

// Create refuses.
func (r *Refusing) Create(context.Context) (rotationports.NewKey, error) {
	return rotationports.NewKey{}, r.record("Create")
}

// SetActive refuses.
func (r *Refusing) SetActive(context.Context, string, bool) error { return r.record("SetActive") }

// Delete refuses.
func (r *Refusing) Delete(context.Context, string) error { return r.record("Delete") }

// PutCredential refuses.
func (r *Refusing) PutCredential(context.Context, rotationports.NewKey) error {
	return r.record("PutCredential")
}

// Redeploy refuses.
func (r *Refusing) Redeploy(context.Context, string) error { return r.record("Redeploy") }

// Prove refuses: a dry run creates no key to prove.
func (r *Refusing) Prove(context.Context, rotationports.Endpoint, rotationports.NewKey) error {
	return r.record("Prove")
}

// DeleteLegacyCredential refuses.
func (r *Refusing) DeleteLegacyCredential(context.Context) error {
	return r.record("DeleteLegacyCredential")
}
