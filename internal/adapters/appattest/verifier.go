package appattest

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// Limits on untrusted input, checked before any decoding. A real attestation
// object is about 6 KB (credential and intermediate certificate, a receipt of
// about 4 KB, the authenticator data); a real assertion is about 150 bytes.
const (
	// MaxAttestationBytes bounds an attestation object.
	MaxAttestationBytes = 16 * 1024
	// MaxAssertionBytes bounds an assertion object.
	MaxAssertionBytes = 2 * 1024
	// PublicKeyLen is the length of the public key VerifyAttestation returns
	// and VerifyAssertion takes: an uncompressed SEC1 (X9.62) P-256 point,
	// 0x04 || X || Y. It is also the exact input of Apple's key identifier
	// (the key identifier is its SHA-256).
	PublicKeyLen = 65
	// CertificateSkew is the clock difference tolerated when a certificate's
	// validity window is checked.
	CertificateSkew = 5 * time.Minute
)

// Clock is the verifier's only source of time. It is satisfied by the relay's
// clock port.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
}

// AppIdentity names the app an attestation must belong to.
//
// It is a local stand-in for the identity type of the attestation port; the
// wiring switches to the port's type without any change in behaviour.
type AppIdentity struct {
	// TeamID is the Apple team (App ID prefix).
	TeamID string
	// BundleID is the app's bundle identifier.
	BundleID string
	// Environment is the App Attest environment the app must be in:
	// core.EnvProduction (distributed through TestFlight or the App Store) or
	// core.EnvDevelopment (development builds, Apple's sandbox).
	Environment core.Environment
}

// Verifier verifies App Attest objects. It holds no state besides its trust
// anchor and clock, so it is safe for concurrent use.
type Verifier struct {
	clock Clock
	roots *x509.CertPool
}

// New returns a Verifier that trusts only the embedded Apple App Attestation
// Root CA. A nil clock means the system clock. There is deliberately no way to
// give it another root; tests use an unexported constructor in a _test file.
func New(clock Clock) *Verifier {
	if clock == nil {
		clock = systemClock{}
	}
	return &Verifier{clock: clock, roots: appleRoots()}
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// VerifyAttestation verifies an attestation object against hash, the client
// data hash the device attested (the 32-byte value the core computes), and
// returns the attested public key in the PublicKeyLen encoding.
func (v *Verifier) VerifyAttestation(ctx context.Context, attestation []byte, hash [32]byte, app AppIdentity) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, err := app.resolve()
	if err != nil {
		return nil, err
	}
	return v.verifyAttestation(attestation, hash, id)
}

// VerifyAssertion verifies an assertion object against hash and the public key
// an earlier attestation returned.
func (v *Verifier) VerifyAssertion(ctx context.Context, assertion []byte, hash [32]byte, publicKey []byte, app AppIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id, err := app.resolve()
	if err != nil {
		return err
	}
	return verifyAssertion(assertion, hash, publicKey, id)
}

// resolvedIdentity is an AppIdentity reduced to what the steps compare with.
type resolvedIdentity struct {
	appID string
	env   core.Environment
}

// resolve checks the identity and derives the App ID: the team id, a period
// and the bundle id.
func (a AppIdentity) resolve() (resolvedIdentity, error) {
	if a.TeamID == "" || a.BundleID == "" || len(a.TeamID) > 64 || len(a.BundleID) > 256 {
		return resolvedIdentity{}, ErrIdentity
	}
	if a.Environment != core.EnvProduction && a.Environment != core.EnvDevelopment {
		return resolvedIdentity{}, ErrIdentity
	}
	return resolvedIdentity{appID: a.TeamID + "." + a.BundleID, env: a.Environment}, nil
}
