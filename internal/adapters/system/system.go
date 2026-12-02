// Package system holds the adapters to the host: the wall clock and the operating
// system's random source.
package system

import (
	"context"
	"crypto/rand"
	"io"
	"time"
)

// Clock is the wall clock. It implements ports.Clock and rotationports.Clock.
type Clock struct{}

// Now returns the current time in UTC.
func (Clock) Now() time.Time { return time.Now().UTC() }

// Sleep waits for d or until ctx ends, whichever is first.
func (Clock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Random returns the source of randomness for nonces: the operating system's CSPRNG.
func Random() io.Reader { return rand.Reader }
