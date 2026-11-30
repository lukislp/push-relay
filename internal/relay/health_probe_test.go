package relay

import (
	"context"
	"errors"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

func TestHealthIsReadyOnlyWhenEveryAdapterProbeSucceeds(t *testing.T) {
	ok := func(context.Context) error { return nil }
	failing := func(context.Context) error { return errors.New("provider key detail that must never show") }

	e := newEnv(t)
	base := NewHealth(e.profile, e.rings, core.PurposeTicket)
	if got := base.WithProbes(ok, ok).Check(context.Background()); got != HealthOK {
		t.Errorf("all probes succeed: %s", got)
	}
	got := base.WithProbes(ok, failing).Check(context.Background())
	if got != HealthUnavailable {
		t.Errorf("one probe fails: %s", got)
	}
	if string(got) != "unavailable" {
		t.Errorf("the state carries detail: %q", got)
	}
}

func TestWithProbesLeavesTheOriginalHealthAlone(t *testing.T) {
	e := newEnv(t)
	base := NewHealth(e.profile, e.rings, core.PurposeTicket)
	_ = base.WithProbes(func(context.Context) error { return errors.New("down") })
	if got := base.Check(context.Background()); got != HealthOK {
		t.Errorf("adding a probe to a copy changed the original: %s", got)
	}
}

func TestAProbeIsAskedOnEveryCheck(t *testing.T) {
	e := newEnv(t)
	calls := 0
	h := NewHealth(e.profile, e.rings, core.PurposeTicket).WithProbes(func(context.Context) error { calls++; return nil })
	h.Check(context.Background())
	h.Check(context.Background())
	if calls != 2 {
		t.Errorf("the probe ran %d times in two checks", calls)
	}
}
