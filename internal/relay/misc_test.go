package relay

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

func TestChallengeIssuesAChallengeThatTheCoreVerifies(t *testing.T) {
	e := newEnv(t)
	uc := NewChallenge(e.rings, e.clock, e.rnd)
	out := uc.Issue(context.Background())
	wantResult(t, out.Result, core.Accepted())
	if err := core.VerifyChallenge(e.ring(core.PurposeChallenge), e.clock.Now(), out.Challenge); err != nil {
		t.Fatalf("the issued challenge does not verify: %v", err)
	}
	if !strings.HasPrefix(out.Challenge, "c1.k1.") {
		t.Fatalf("challenge %q is not signed with the current key", out.Challenge)
	}
	if again := uc.Issue(context.Background()); again.Challenge == out.Challenge {
		t.Fatal("two challenges are equal: the nonce does not change")
	}
}

func TestChallengeIsUnavailableWithoutKeysOrRandomness(t *testing.T) {
	e := newEnv(t)
	e.src.fail(errors.New("down"))
	out := NewChallenge(e.rings, e.clock, e.rnd).Issue(context.Background())
	wantResult(t, out.Result, core.Unavailable(false))
	if out.Challenge != "" {
		t.Fatal("a refusal carries a challenge")
	}

	e = newEnv(t)
	out = NewChallenge(e.rings, e.clock, failReader{}).Issue(context.Background())
	wantResult(t, out.Result, core.Unavailable(false))
}

func TestAppInfoIsThePublicSubsetOfTheProfile(t *testing.T) {
	e := newEnv(t)
	info := NewAppInfo(e.profile)
	view, ok := info.Get("example-app")
	if !ok {
		t.Fatal("the instance's own app was not found")
	}
	b, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"app_id", "contract", "platforms", "types", "urgency", "limits", "liveactivity"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("member %q missing: %s", k, b)
		}
	}
	if doc["contract"] != "relay.v1" || doc["app_id"] != "example-app" {
		t.Errorf("identity members wrong: %s", b)
	}
	// Nothing that identifies the publisher's team or the bundle, and no key material.
	for _, secret := range []string{"ABCDE12345", "org.example.app", "team_id", "bundle_id", "attest"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the public view contains %q: %s", secret, b)
		}
	}
	la := doc["liveactivity"].(map[string]any)
	if la["push_to_start"] != true || len(la["state"].([]any)) != 5 || len(la["attributes"].([]any)) != 2 {
		t.Errorf("live activity view wrong: %v", la)
	}
	if args := la["alert_keys"].(map[string]any); args["progress.milestone"] != float64(1) || args["task.done"] != float64(0) {
		t.Errorf("alert keys wrong: %v", args)
	}
	limits := doc["limits"].(map[string]any)["critical"].(map[string]any)
	if limits["requests"] != float64(10) || limits["window_seconds"] != float64(60) {
		t.Errorf("limits wrong: %v", limits)
	}
}

func TestAppInfoDoesNotAnswerForAnotherApp(t *testing.T) {
	info := NewAppInfo(newEnv(t).profile)
	for _, id := range []string{"other-app", "", "example-app/x", "EXAMPLE-APP"} {
		if _, ok := info.Get(id); ok {
			t.Errorf("answered for %q", id)
		}
	}
}

func TestHealthReportsTheCoarseState(t *testing.T) {
	all := []core.Purpose{core.PurposeTicket, core.PurposeChallenge, core.PurposeDeviceRef}
	t.Run("ok", func(t *testing.T) {
		e := newEnv(t)
		if got := NewHealth(e.profile, e.rings, all...).Check(context.Background()); got != HealthOK {
			t.Fatalf("status = %s", got)
		}
	})
	t.Run("a ring that was never loaded makes it unavailable", func(t *testing.T) {
		e := newEnv(t)
		delete(e.src.keys, "challenge")
		if got := NewHealth(e.profile, e.rings, all...).Check(context.Background()); got != HealthUnavailable {
			t.Fatalf("status = %s", got)
		}
	})
	t.Run("only the rings the function needs count", func(t *testing.T) {
		e := newEnv(t)
		delete(e.src.keys, "challenge")
		if got := NewHealth(e.profile, e.rings, core.PurposeTicket).Check(context.Background()); got != HealthOK {
			t.Fatalf("status = %s", got)
		}
	})
	t.Run("a failed refresh is degraded, not unavailable", func(t *testing.T) {
		e := newEnv(t)
		h := NewHealth(e.profile, e.rings, all...)
		h.Check(context.Background())
		e.src.fail(errors.New("down"))
		e.clock.Advance(DefaultKeyRefresh)
		if got := h.Check(context.Background()); got != HealthDegraded {
			t.Fatalf("status = %s", got)
		}
	})
	t.Run("no profile", func(t *testing.T) {
		e := newEnv(t)
		if got := NewHealth(nil, e.rings, all...).Check(context.Background()); got != HealthUnavailable {
			t.Fatalf("status = %s", got)
		}
	})
}

func TestHealthRevealsNoKeyIds(t *testing.T) {
	e := newEnv(t)
	h := NewHealth(e.profile, e.rings, core.PurposeTicket)
	got := string(h.Check(context.Background()))
	for _, kid := range []string{"k0", "k1"} {
		if strings.Contains(got, kid) {
			t.Fatalf("status %q names a key id", got)
		}
	}
}
