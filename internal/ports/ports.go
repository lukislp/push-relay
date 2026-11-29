// Package ports declares the interfaces the core and the adapters meet at.
// It holds interfaces and the plain types they use, nothing else.
//
// Every method set below is provisional until the architecture decision
// (docs/adr/0001-relay-architecture-and-contract.md) is accepted. Adapters
// implement these interfaces; the core never imports an adapter, a cloud SDK
// or a provider SDK (see docs/architecture.md).
package ports

import (
	"context"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// Clock is the only source of time for the core, so tests can fix it.
// Provisional.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
}

// KeySource hands out key material by name. Where the bytes come from (an
// environment variable, a file, a secret store) is the adapter's business.
// Provisional.
type KeySource interface {
	// Key returns the key stored under id. It must not log the bytes.
	Key(ctx context.Context, id string) ([]byte, error)
}

// PushGateway delivers one already-prepared push to a push provider.
// Provisional.
type PushGateway interface {
	// Deliver sends payload to the device identified by deviceToken and
	// reports the provider's verdict in neutral terms. A non-nil error means
	// the gateway could not give a verdict at all.
	Deliver(ctx context.Context, deviceToken string, payload []byte) (core.DeliveryResult, error)
}

// AttestationVerifier checks proof that a request comes from a genuine app
// instance. Provisional.
type AttestationVerifier interface {
	// Verify returns nil when attestation is valid for challenge.
	Verify(ctx context.Context, attestation, challenge []byte) error
}
