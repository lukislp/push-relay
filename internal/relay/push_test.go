package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

type pushFixture struct {
	*env
	gw  *fakeGateway
	uc  *Push
	srv server
}

func newPushFixture(t testing.TB) *pushFixture {
	t.Helper()
	e := newEnv(t)
	f := &pushFixture{env: e, gw: &fakeGateway{res: core.Accepted()}, srv: newServer(1)}
	uc, err := NewPush(e.profile, e.rings, e.clock, testHost, Gateways{core.PlatformIOS: f.gw})
	if err != nil {
		t.Fatal(err)
	}
	f.uc = uc
	return f
}

// alert returns the members of a valid alert envelope for the fixture's server.
func (f *pushFixture) alert() map[string]any {
	return map[string]any{
		"v": 1, "app": "example-app", "ticket": f.ticketFor(f.srv, nil, f.clock.Now().Add(-24*time.Hour)),
		"type": "alert", "ts": f.clock.Now().Unix(),
		"id": b64.EncodeToString(bytes.Repeat([]byte{7}, 16)), "pub": f.srv.pub,
		"delivery": map[string]any{"urgency": "normal", "ttl": 60},
		"body":     map[string]any{"kid": "c1", "e": b64.EncodeToString(bytes.Repeat([]byte{9}, 12+256+16))},
	}
}

// sign marshals m and signs it for host.
func (f *pushFixture) sign(m map[string]any, host string) (signature string, body []byte) {
	f.t.Helper()
	body, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	sig := ed25519.Sign(f.srv.priv, core.SignedMessage(host, body))
	return b64.EncodeToString(sig), body
}

func (f *pushFixture) run(m map[string]any) core.Result {
	sig, body := f.sign(m, testHost)
	return f.uc.Run(context.Background(), sig, body)
}

func TestPushHandsTheValidatedPushToTheGatewayOfItsPlatform(t *testing.T) {
	f := newPushFixture(t)
	wantResult(t, f.run(f.alert()), core.Accepted())
	if len(f.gw.got) != 1 {
		t.Fatalf("gateway called %d times, want 1", len(f.gw.got))
	}
	p := f.gw.got[0]
	if p.App != "example-app" || p.Type != core.TypeAlert || p.Urgency != core.UrgencyNormal ||
		p.Platform != core.PlatformIOS || p.Environment != core.EnvProduction ||
		p.Token != testToken || p.ServerID != f.srv.id || p.TTL != time.Minute || p.Alert == nil {
		t.Fatalf("gateway got %s", p)
	}
}

func TestPushRelaysTheVerdictsAGatewayMayGive(t *testing.T) {
	results := []core.Result{
		core.Accepted(), core.TokenInvalid(), core.RateLimited(90 * time.Second), core.RateLimited(0),
		core.Unavailable(false), core.Unavailable(true),
	}
	for _, reason := range ports.GatewayRefusals() {
		results = append(results, core.Rejected(reason))
	}
	for _, res := range results {
		t.Run(res.String(), func(t *testing.T) {
			f := newPushFixture(t)
			f.gw.res = res
			wantResult(t, f.run(f.alert()), res)
		})
	}
}

// TestAGatewayRefusalIsPassedOnAsNotDelivered pins the meaning of a gateway's rejected
// answer: the server sees the reason and is told nothing is on its way, never the
// unavailable / handed_off true that means "may be delivered".
func TestAGatewayRefusalIsPassedOnAsNotDelivered(t *testing.T) {
	for _, reason := range ports.GatewayRefusals() {
		f := newPushFixture(t)
		f.gw.res = core.Rejected(reason)
		got := f.run(f.alert())
		if got.Code != core.ResultRejected || got.Reason != reason {
			t.Errorf("gateway refusal %q reached the server as %s", reason, got)
		}
	}
}

// TestNoVerdictOfTheCoreOrOfARegistrationIsAGatewayRefusal keeps the list honest in the
// other direction: every reason that belongs to the verification of a ticket, a
// signature, a registration or an envelope's structure is outside it.
func TestNoVerdictOfTheCoreOrOfARegistrationIsAGatewayRefusal(t *testing.T) {
	outside := []core.Reason{
		core.ReasonDuplicateKey, core.ReasonUnknownField, core.ReasonBadPublicKey, core.ReasonBadSignature,
		core.ReasonUnsupportedVersion, core.ReasonAppMismatch, core.ReasonBadServerID, core.ReasonBadTicket,
		core.ReasonBadChallenge, core.ReasonChallengeExpired, core.ReasonBadAttestation, core.ReasonBadAssertion, "",
	}
	listed := ports.GatewayRefusals()
	for _, reason := range outside {
		if slices.Contains(listed, reason) {
			t.Errorf("reason %q is on the gateway list", reason)
		}
		f := newPushFixture(t)
		f.gw.res = core.Rejected(reason)
		wantResult(t, f.run(f.alert()), core.Unavailable(true))
	}
	src, err := os.ReadFile("../core/result.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := bytes.Count(src, []byte(" Reason = \""))
	if len(listed)+len(outside)-1 != declared { // "" is not one of the core's reasons
		t.Errorf("%d listed and %d outside reasons do not add up to the %d reasons of the core: sort a new reason into one of the two lists",
			len(listed), len(outside)-1, declared)
	}
}

func TestPushAnswersUnavailableHandedOffWhenTheGatewayMisbehaves(t *testing.T) {
	tests := map[string]struct {
		res core.Result
		err error
	}{
		"error":                {core.Result{}, errors.New("boom")},
		"error with a verdict": {core.Accepted(), errors.New("boom")},
		"zero result":          {core.Result{}, nil},
		"ticket verdict":       {core.TicketInvalid(), nil},
		"ticket expired":       {core.TicketExpired(), nil},
		"clock skew":           {core.ClockSkew(testNow), nil},
		"rejected other":       {core.Rejected(core.ReasonBadSignature), nil},
		"negative retry":       {core.RateLimited(-time.Second), nil},
		"unknown code":         {core.Result{Code: 99}, nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newPushFixture(t)
			f.gw.res, f.gw.err = tt.res, tt.err
			wantResult(t, f.run(f.alert()), core.Unavailable(true))
		})
	}
}

// TestAGatewayThatKnowsNothingWasSentIsBelievedOnlyWithoutAnError pins the rule of
// ports.PushGateway: unavailable with handed_off false and a nil error reaches the server
// as "not sent", while any non-nil error means "the gateway cannot say" and is answered
// as handed_off true, whatever result came with it.
func TestAGatewayThatKnowsNothingWasSentIsBelievedOnlyWithoutAnError(t *testing.T) {
	f := newPushFixture(t)
	f.gw.res, f.gw.err = core.Unavailable(false), nil
	wantResult(t, f.run(f.alert()), core.Unavailable(false))

	f = newPushFixture(t)
	f.gw.res, f.gw.err = core.Unavailable(false), errors.New("the gateway cannot say")
	wantResult(t, f.run(f.alert()), core.Unavailable(true))

	f = newPushFixture(t)
	f.gw.res, f.gw.err = core.Result{}, errors.New("boom")
	wantResult(t, f.run(f.alert()), core.Unavailable(true))
}

func TestPushWithoutAGatewayIsUnavailableAndNothingIsHandedOff(t *testing.T) {
	f := newPushFixture(t)
	uc, err := NewPush(f.profile, f.rings, f.clock, testHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, body := f.sign(f.alert(), testHost)
	wantResult(t, uc.Run(context.Background(), sig, body), core.Unavailable(false))
}

func TestPushRefusalsComeFromTheCoreAndNeverReachTheGateway(t *testing.T) {
	tests := []struct {
		name string
		mod  func(f *pushFixture, m map[string]any)
		want core.Result
	}{
		{"app mismatch", func(_ *pushFixture, m map[string]any) { m["app"] = "other-app" }, core.Rejected(core.ReasonAppMismatch)},
		{"type not allowed", func(_ *pushFixture, m map[string]any) { m["type"] = "sms" }, core.Rejected(core.ReasonTypeNotAllowed)},
		{"clock skew", func(f *pushFixture, m map[string]any) { m["ts"] = f.clock.Now().Add(time.Hour).Unix() }, core.ClockSkew(testNow)},
		{"ticket of another server", func(f *pushFixture, m map[string]any) {
			m["ticket"] = f.ticketFor(newServer(2), nil, testNow)
		}, core.TicketInvalid()},
		{"expired ticket", func(f *pushFixture, m map[string]any) {
			m["ticket"] = f.ticketFor(f.srv, nil, testNow.Add(-31*24*time.Hour))
		}, core.TicketExpired()},
		{"garbage ticket", func(_ *pushFixture, m map[string]any) { m["ticket"] = "t1.k1.AAAA" }, core.TicketInvalid()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newPushFixture(t)
			m := f.alert()
			tt.mod(f, m)
			wantResult(t, f.run(m), tt.want)
			if len(f.gw.got) != 0 {
				t.Fatal("a refused envelope reached the gateway")
			}
		})
	}
}

func TestPushRefusesABadSignatureBeforeAnythingElse(t *testing.T) {
	f := newPushFixture(t)
	sig, body := f.sign(f.alert(), testHost)
	tampered := bytes.Replace(body, []byte(`"ttl":60`), []byte(`"ttl":61`), 1) // still valid JSON
	if bytes.Equal(tampered, body) {
		t.Fatal("test bug: nothing was tampered with")
	}
	wantResult(t, f.uc.Run(context.Background(), sig, tampered), core.Rejected(core.ReasonBadSignature))
	wantResult(t, f.uc.Run(context.Background(), "", body), core.Rejected(core.ReasonBadSignature))
	if len(f.gw.got) != 0 {
		t.Fatal("a refused envelope reached the gateway")
	}
}

func TestPushVerifiesAgainstTheConfiguredHostOnly(t *testing.T) {
	f := newPushFixture(t)
	// Signed for another host: refused, however the request got here.
	sig, body := f.sign(f.alert(), "evil.example.test")
	wantResult(t, f.uc.Run(context.Background(), sig, body), core.Rejected(core.ReasonBadSignature))
	// Signed for the configured host: accepted.
	sig, body = f.sign(f.alert(), testHost)
	wantResult(t, f.uc.Run(context.Background(), sig, body), core.Accepted())
}

func TestPushAnswersUnavailableWhenTheTicketKeysAreUnavailable(t *testing.T) {
	f := newPushFixture(t)
	sig, body := f.sign(f.alert(), testHost)
	broken := newFakeKeys()
	broken.fail(errors.New("down"))
	uc, err := NewPush(f.profile, NewKeyRings(broken, f.clock, 0), f.clock, testHost, Gateways{core.PlatformIOS: f.gw})
	if err != nil {
		t.Fatal(err)
	}
	wantResult(t, uc.Run(context.Background(), sig, body), core.Unavailable(false))
	if len(f.gw.got) != 0 {
		t.Fatal("the gateway was called without a verified push")
	}
}

func TestPushPicksUpARotatedTicketKeyAfterTheRefreshInterval(t *testing.T) {
	f := newPushFixture(t)
	sig, body := f.sign(f.alert(), testHost) // sealed with k1
	wantResult(t, f.uc.Run(context.Background(), sig, body), core.Accepted())
	// The old key leaves the store and a new one signs: the old ticket is refused once refreshed.
	f.src.set("ticket", map[string][]byte{"k2": key32(0x12), "k3": key32(0x13)})
	wantResult(t, f.uc.Run(context.Background(), sig, body), core.Accepted()) // still cached
	f.clock.Advance(DefaultKeyRefresh)
	// The body's own ts is now old, but the ticket check comes first and fails.
	wantResult(t, f.uc.Run(context.Background(), sig, body), core.TicketInvalid())
}

func TestPushPanicsNeverEscapeAsSuccess(t *testing.T) {
	// A gateway that panics is the HTTP adapter's concern (it recovers and answers
	// unavailable handed_off true); the use case must not swallow it into a success.
	f := newPushFixture(t)
	f.gw.hook = func() { panic("gateway bug") }
	defer func() {
		if recover() == nil {
			t.Fatal("the use case swallowed a panic")
		}
	}()
	f.run(f.alert())
}

func TestNewPushRefusesAnInvalidHost(t *testing.T) {
	e := newEnv(t)
	for _, host := range []string{"", "push.example.test\nx", "a b", "push.example.test/path"} {
		if _, err := NewPush(e.profile, e.rings, e.clock, host, nil); !errors.Is(err, ErrBadHost) {
			t.Errorf("host %q: err = %v, want ErrBadHost", host, err)
		}
	}
	if _, err := NewPush(e.profile, e.rings, e.clock, "push.example.test:8443", nil); err != nil {
		t.Errorf("a host with a port was refused: %v", err)
	}
}

func TestPushCopiesTheGatewayRegistry(t *testing.T) {
	f := newPushFixture(t)
	reg := Gateways{core.PlatformIOS: f.gw}
	uc, err := NewPush(f.profile, f.rings, f.clock, testHost, reg)
	if err != nil {
		t.Fatal(err)
	}
	delete(reg, core.PlatformIOS)
	sig, body := f.sign(f.alert(), testHost)
	wantResult(t, uc.Run(context.Background(), sig, body), core.Accepted())
}
