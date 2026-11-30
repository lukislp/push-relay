// Package system holds the adapters to the host: the wall clock and the operating
// system's random source.
package system

import (
	"crypto/rand"
	"io"
	"time"
)

// Clock is the wall clock. It implements ports.Clock.
type Clock struct{}

// Now returns the current time in UTC.
func (Clock) Now() time.Time { return time.Now().UTC() }

// Random returns the source of randomness for nonces: the operating system's CSPRNG.
func Random() io.Reader { return rand.Reader }
