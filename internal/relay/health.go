package relay

import (
	"context"

	"github.com/lukislp/push-relay/internal/core"
)

// HealthStatus is the coarse state of an instance.
type HealthStatus string

// The states. They carry no detail on purpose: no key id, no key type, no error text.
const (
	// HealthOK means the profile is loaded and every key ring the instance needs is held and current.
	HealthOK HealthStatus = "ok"
	// HealthDegraded means the instance works, but a key ring could not be refreshed: it
	// serves with the last good ring. The owner should look at the key source.
	HealthDegraded HealthStatus = "degraded"
	// HealthUnavailable means the instance cannot do its work: no profile, or a key ring
	// that was never loaded.
	HealthUnavailable HealthStatus = "unavailable"
)

// Health is the use case behind GET /healthz: liveness plus a coarse readiness. It
// calls no provider, so a provider outage never takes an instance out of rotation.
type Health struct {
	profile  *core.Profile
	rings    *KeyRings
	required []core.Purpose
}

// NewHealth returns the use case. required lists the key rings the served routes need
// (the register routes need all three, the push route the ticket ring only).
func NewHealth(profile *core.Profile, rings *KeyRings, required ...core.Purpose) *Health {
	return &Health{profile: profile, rings: rings, required: append([]core.Purpose(nil), required...)}
}

// Check reports the state. It tries to load or refresh the required rings when they are
// due, exactly as a request would, and reads the outcome from the cache.
func (h *Health) Check(ctx context.Context) HealthStatus {
	if h.profile == nil {
		return HealthUnavailable
	}
	status := HealthOK
	for _, p := range h.required {
		if _, err := h.rings.Ring(ctx, p); err != nil {
			return HealthUnavailable
		}
		if h.rings.Status(p).Failing {
			status = HealthDegraded
		}
	}
	return status
}
