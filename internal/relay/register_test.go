package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// registerFixture is one Register use case with its fake verifier.
type registerFixture struct {
	*env
	ver *fakeVerifier
	uc  *Register
	srv server
}

func newRegisterFixture(t testing.TB) *registerFixture {
	t.Helper()
	e := newEnv(t)
	f := &registerFixture{env: e, ver: newVerifier(), srv: newServer(1)}
	f.uc = NewRegister(e.profile, e.rings, e.clock, e.rnd, Verifiers{core.PlatformIOS: f.ver})
	return f
}

func (f *registerFixture) run(body []byte) RegisterOutcome {
	return f.uc.Run(context.Background(), body)
}

// first returns a valid first-registration body.
func (f *registerFixture) first(mod func(map[string]any)) (body, request []byte, challenge string) {
	challenge = f.challenge()
	request = regJSON(f.srv, mod)
	return wrapper(challenge, request, "attestation", []byte("attestation-bytes")), request, challenge
}

func wantIssued(t *testing.T, out RegisterOutcome) {
	t.Helper()
	if out.Result.Code != core.ResultAccepted || out.Issued == nil {
		t.Fatalf("not issued: %s", resultJSON(out.Result))
	}
}

func wantRefused(t *testing.T, out RegisterOutcome, want core.Result) {
	t.Helper()
	wantResult(t, out.Result, want)
	if out.Issued != nil {
		t.Fatal("a refusal carries a ticket")
	}
}

func TestFirstRegistrationIssuesATicketAfterTheVerifierAcceptedExactlyTheHash(t *testing.T) {
	f := newRegisterFixture(t)
	body, request, challenge := f.first(nil)
	out := f.run(body)
	wantIssued(t, out)

	if f.ver.attestN != 1 || f.ver.assertN != 0 {
		t.Fatalf("verifier calls: attestation %d, assertion %d; want 1 and 0", f.ver.attestN, f.ver.assertN)
	}
	if f.ver.hash != core.AttestationHash(challenge, request) {
		t.Fatal("the verifier was not called with AttestationHash(challenge, exact request bytes)")
	}
	if !bytes.Equal(f.ver.attestBlob, []byte("attestation-bytes")) {
		t.Fatal("the verifier did not get the decoded attestation")
	}
	wantApp := ports.AppIdentity{TeamID: "ABCDE12345", BundleID: "org.example.app", Environment: core.EnvProduction}
	if f.ver.app != wantApp {
		t.Fatalf("identity = %+v, want the profile's %+v", f.ver.app, wantApp)
	}

	tk, err := core.OpenTicket(f.ring(core.PurposeTicket), f.clock.Now(), out.Issued.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tk.AttestedKey, f.ver.key) || tk.ServerID != f.srv.id || tk.Token != testToken {
		t.Fatalf("ticket does not carry the verified key, server and token: %s", tk)
	}
	wantRef, err := core.DeviceRef(f.ring(core.PurposeDeviceRef), f.clock.Now(), core.PlatformIOS, f.srv.id, testToken)
	if err != nil || out.Issued.DeviceRef != wantRef {
		t.Fatalf("device_ref = %q, want %q (%v)", out.Issued.DeviceRef, wantRef, err)
	}
	if !out.Issued.ExpiresAt.Equal(tk.ExpiresAt) || !tk.ExpiresAt.Equal(testNow.Add(core.TicketLifetime)) {
		t.Fatalf("expires_at = %v", out.Issued.ExpiresAt)
	}
}

func TestRegistrationFailuresAreTypedAndNeverReachTheVerifierBeforeTheirStep(t *testing.T) {
	long := strings.Repeat("A", core.MaxRegisterBytes)
	tests := []struct {
		name        string
		body        func(f *registerFixture) []byte
		want        core.Result
		wantVerifer int // calls expected: refusals before the proof make none
	}{
		{"wrapper not JSON", func(*registerFixture) []byte { return []byte("nope") }, core.Rejected(core.ReasonMalformed), 0},
		{"wrapper too large", func(*registerFixture) []byte { return []byte(`{"challenge":"` + long + `"}`) }, core.Rejected(core.ReasonTooLarge), 0},
		{"wrapper duplicate member", func(f *registerFixture) []byte {
			b, _, _ := f.first(nil)
			return bytes.Replace(b, []byte(`"challenge"`), []byte(`"request":"AA","challenge"`), 1)
		}, core.Rejected(core.ReasonDuplicateKey), 0},
		{"wrapper unknown member", func(f *registerFixture) []byte {
			b, _, _ := f.first(nil)
			return bytes.Replace(b, []byte(`{`), []byte(`{"extra":1,`), 1)
		}, core.Rejected(core.ReasonUnknownField), 0},
		{"no proof", func(f *registerFixture) []byte {
			return wrapper(f.challenge(), regJSON(f.srv, nil), "", nil)
		}, core.Rejected(core.ReasonMalformed), 0},
		{"two proofs", func(f *registerFixture) []byte {
			b, _, _ := f.first(nil)
			return bytes.Replace(b, []byte(`{`), []byte(`{"assertion":"AAAA",`), 1)
		}, core.Rejected(core.ReasonMalformed), 0},
		{"challenge malformed", func(f *registerFixture) []byte {
			return wrapper("not-a-challenge", regJSON(f.srv, nil), "attestation", []byte("x"))
		}, core.Rejected(core.ReasonBadChallenge), 0},
		{"challenge from another ring", func(f *registerFixture) []byte {
			other, err := BuildRing(core.PurposeChallenge, map[string][]byte{"k1": key32(0x77)})
			if err != nil {
				t.Fatal(err)
			}
			c, err := core.IssueChallenge(other, f.clock.Now(), f.rnd)
			if err != nil {
				t.Fatal(err)
			}
			return wrapper(c, regJSON(f.srv, nil), "attestation", []byte("x"))
		}, core.Rejected(core.ReasonBadChallenge), 0},
		{"challenge expired", func(f *registerFixture) []byte {
			b, _, _ := f.first(nil)
			f.clock.Advance(core.ChallengeLifetime)
			return b
		}, core.Rejected(core.ReasonChallengeExpired), 0},
		{"registration for another app", func(f *registerFixture) []byte {
			b, _, _ := f.first(func(m map[string]any) { m["app"] = "other-app" })
			return b
		}, core.Rejected(core.ReasonAppMismatch), 0},
		{"registration with a bad token", func(f *registerFixture) []byte {
			b, _, _ := f.first(func(m map[string]any) { m["token"] = "zz" })
			return b
		}, core.Rejected(core.ReasonBadToken), 0},
		{"registration asks for a type the profile forbids", func(f *registerFixture) []byte {
			b, _, _ := f.first(func(m map[string]any) { m["types"] = []string{"sms"} })
			return b
		}, core.Rejected(core.ReasonTypeNotAllowed), 0},
		{"previous ticket but an attestation", func(f *registerFixture) []byte {
			b, _, _ := f.first(func(m map[string]any) { m["ticket"] = f.ticketFor(f.srv, nil, testNow) })
			return b
		}, core.Rejected(core.ReasonMalformed), 0},
		{"assertion but no previous ticket", func(f *registerFixture) []byte {
			return wrapper(f.challenge(), regJSON(f.srv, nil), "assertion", []byte("x"))
		}, core.Rejected(core.ReasonMalformed), 0},
		{"the verifier says the attestation is invalid", func(f *registerFixture) []byte {
			f.ver.attestErr = fmt.Errorf("chain: %w", ports.ErrProofInvalid)
			b, _, _ := f.first(nil)
			return b
		}, core.Rejected(core.ReasonBadAttestation), 1},
		{"the verifier cannot decide", func(f *registerFixture) []byte {
			f.ver.attestErr = errors.New("trust anchor unavailable")
			b, _, _ := f.first(nil)
			return b
		}, core.Unavailable(false), 1},
		{"the verifier returns an impossible key", func(f *registerFixture) []byte {
			f.ver.key = []byte{1, 2, 3}
			b, _, _ := f.first(nil)
			return b
		}, core.Unavailable(false), 1},
		{"no verifier for the platform", func(f *registerFixture) []byte {
			f.uc = NewRegister(f.profile, f.rings, f.clock, f.rnd, Verifiers{})
			b, _, _ := f.first(nil)
			return b
		}, core.Unavailable(false), 0},
		{"challenge keys unavailable", func(f *registerFixture) []byte {
			b, _, _ := f.first(nil)
			f.clock.Advance(DefaultKeyRefresh)
			f.src.fail(errors.New("down"))
			f.rings = NewKeyRings(f.src, f.clock, 0)
			f.uc = NewRegister(f.profile, f.rings, f.clock, f.rnd, Verifiers{core.PlatformIOS: f.ver})
			return b
		}, core.Unavailable(false), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRegisterFixture(t)
			body := tt.body(f)
			out := f.run(body)
			wantRefused(t, out, tt.want)
			if f.ver.calls() != tt.wantVerifer {
				t.Fatalf("verifier called %d times, want %d", f.ver.calls(), tt.wantVerifer)
			}
		})
	}
}

// renewal returns a renewal body for a ticket that was issued at iat for oldServer.
func (f *registerFixture) renewal(oldTicket string, mod func(map[string]any)) (body, request []byte, challenge string) {
	challenge = f.challenge()
	request = regJSON(f.srv, func(m map[string]any) {
		m["ticket"] = oldTicket
		if mod != nil {
			mod(m)
		}
	})
	return wrapper(challenge, request, "assertion", []byte("assertion-bytes")), request, challenge
}

func TestRenewalKeepsTheAttestedKeyAndMayChangeTokenAndServer(t *testing.T) {
	f := newRegisterFixture(t)
	old := f.ticketFor(newServer(9), nil, testNow.Add(-24*time.Hour))
	newSrv := f.srv
	body, request, challenge := f.renewal(old, func(m map[string]any) { m["token"] = otherToken })

	out := f.run(body)
	wantIssued(t, out)
	if f.ver.assertN != 1 || f.ver.attestN != 0 {
		t.Fatalf("verifier calls: attestation %d, assertion %d; want 0 and 1", f.ver.attestN, f.ver.assertN)
	}
	if f.ver.hash != core.AttestationHash(challenge, request) {
		t.Fatal("the assertion was not checked over AttestationHash(challenge, exact request bytes)")
	}
	oldKey := bytes.Repeat([]byte{0x04}, 65)
	if !bytes.Equal(f.ver.gotKey, oldKey) {
		t.Fatal("the assertion was not verified against the key inside the old ticket")
	}
	tk, err := core.OpenTicket(f.ring(core.PurposeTicket), f.clock.Now(), out.Issued.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tk.AttestedKey, oldKey) {
		t.Fatal("the new ticket does not carry the same attested key")
	}
	if tk.Token != otherToken || tk.ServerID != newSrv.id {
		t.Fatalf("the new ticket does not carry the new token and server: %s", tk)
	}
	if !tk.IssuedAt.Equal(f.clock.Now()) {
		t.Fatal("the new ticket has no new lifetime")
	}
}

func TestRenewalAcceptsAnExpiredTicketOnlyWithinTheGrace(t *testing.T) {
	for _, tt := range []struct {
		name     string
		expiredA time.Duration // how long ago the ticket expired
		ok       bool
	}{
		{"valid", -time.Hour, true},
		{"expired one hour ago", time.Hour, true},
		{"expired 59 days ago", 59 * 24 * time.Hour, true},
		{"expired 61 days ago", 61 * 24 * time.Hour, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newRegisterFixture(t)
			iat := testNow.Add(-tt.expiredA - core.TicketLifetime)
			body, _, _ := f.renewal(f.ticketFor(f.srv, nil, iat), nil)
			out := f.run(body)
			if tt.ok {
				wantIssued(t, out)
				return
			}
			wantRefused(t, out, core.TicketInvalid())
			if f.ver.calls() != 0 {
				t.Fatal("a ticket past the renewal grace reached the verifier")
			}
		})
	}
}

func TestRenewalRefusalsAreTicketInvalidAndNeverReachTheVerifier(t *testing.T) {
	tests := []struct {
		name string
		old  func(f *registerFixture) string
		mod  func(map[string]any)
	}{
		{"not a ticket string", func(*registerFixture) string { return "t1.k1.AAAA" }, nil},
		{"sealed by another ring", func(f *registerFixture) string {
			other, err := BuildRing(core.PurposeTicket, map[string][]byte{"k1": key32(0x66)})
			if err != nil {
				t.Fatal(err)
			}
			tk, err := core.NewTicket(core.Registration{
				App: "example-app", Platform: core.PlatformIOS, Environment: core.EnvProduction, Token: testToken,
				Types: []core.PushType{core.TypeAlert}, ServerID: f.srv.id,
			}, bytes.Repeat([]byte{4}, 65), testNow)
			if err != nil {
				t.Fatal(err)
			}
			s, err := core.SealTicket(other, tk, f.rnd)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}, nil},
		{"another app", func(f *registerFixture) string {
			return f.ticketFor(f.srv, func(tk *core.Ticket) { tk.App = "other-app" }, testNow)
		}, nil},
		{"another environment", func(f *registerFixture) string {
			return f.ticketFor(f.srv, func(tk *core.Ticket) { tk.Environment = core.EnvDevelopment }, testNow)
		}, nil},
		{"the request names another environment than the ticket", func(f *registerFixture) string {
			return f.ticketFor(f.srv, nil, testNow)
		}, func(m map[string]any) { m["env"] = "development" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRegisterFixture(t)
			body, _, _ := f.renewal(tt.old(f), tt.mod)
			wantRefused(t, f.run(body), core.TicketInvalid())
			if f.ver.calls() != 0 {
				t.Fatal("a refused ticket reached the verifier")
			}
		})
	}
}

func TestRenewalWithAnInvalidAssertionIsRejectedAndIssuesNothing(t *testing.T) {
	f := newRegisterFixture(t)
	f.ver.assertErr = ports.ErrProofInvalid
	body, _, _ := f.renewal(f.ticketFor(f.srv, nil, testNow), nil)
	wantRefused(t, f.run(body), core.Rejected(core.ReasonBadAssertion))
	if f.ver.assertN != 1 {
		t.Fatal("the verifier was not asked")
	}

	f.ver.assertErr = errors.New("cannot decide")
	body, _, _ = f.renewal(f.ticketFor(f.srv, nil, testNow), nil)
	wantRefused(t, f.run(body), core.Unavailable(false))
}

func TestRenewalWithoutAVerifierIsUnavailable(t *testing.T) {
	f := newRegisterFixture(t)
	f.uc = NewRegister(f.profile, f.rings, f.clock, f.rnd, nil)
	body, _, _ := f.renewal(f.ticketFor(f.srv, nil, testNow), nil)
	wantRefused(t, f.run(body), core.Unavailable(false))
}

// TestNoTicketIsIssuedWithoutASuccessfulVerifierCall pins the central security property of
// the use case: over every way a request can fail or succeed, a ticket comes out only
// when a verifier call succeeded in the same run.
func TestNoTicketIsIssuedWithoutASuccessfulVerifierCall(t *testing.T) {
	f := newRegisterFixture(t)
	good := f.ticketFor(f.srv, nil, testNow)
	bodies := map[string]func() []byte{
		"first":          func() []byte { b, _, _ := f.first(nil); return b },
		"renewal":        func() []byte { b, _, _ := f.renewal(good, nil); return b },
		"garbage":        func() []byte { return []byte("{}") },
		"first no proof": func() []byte { return wrapper(f.challenge(), regJSON(f.srv, nil), "", nil) },
		"renewal w attst": func() []byte {
			return wrapper(f.challenge(), regJSON(f.srv, func(m map[string]any) { m["ticket"] = good }), "attestation", []byte("x"))
		},
	}
	for name, mk := range bodies {
		for _, verdict := range []error{nil, ports.ErrProofInvalid, errors.New("down")} {
			t.Run(fmt.Sprintf("%s/%v", name, verdict), func(t *testing.T) {
				f.ver.attestErr, f.ver.assertErr = verdict, verdict
				before := f.ver.calls()
				out := f.run(mk())
				verified := f.ver.calls() > before && verdict == nil
				if out.Issued != nil && !verified {
					t.Fatal("a ticket was issued without a successful verifier call")
				}
			})
		}
	}
}

func TestRegisterAnswersUnavailableWhenTheTicketOrReferenceKeysAreMissing(t *testing.T) {
	for _, typ := range []string{ports.KeyTypeTicket, ports.KeyTypeDeviceRef} {
		t.Run(typ, func(t *testing.T) {
			f := newRegisterFixture(t)
			body, _, _ := f.first(nil)
			delete(f.src.keys, typ)
			wantRefused(t, f.run(body), core.Unavailable(false))
			if f.ver.calls() != 0 {
				t.Fatal("the verifier ran although no ticket could be issued")
			}
		})
	}
}

func TestRegisterAnswersUnavailableWhenRandomnessFails(t *testing.T) {
	f := newRegisterFixture(t)
	f.uc = NewRegister(f.profile, f.rings, f.clock, failReader{}, Verifiers{core.PlatformIOS: f.ver})
	body, _, _ := f.first(nil)
	wantRefused(t, f.run(body), core.Unavailable(false))
}

func TestRegisterCopiesTheVerifierRegistry(t *testing.T) {
	f := newRegisterFixture(t)
	reg := Verifiers{core.PlatformIOS: f.ver}
	uc := NewRegister(f.profile, f.rings, f.clock, f.rnd, reg)
	delete(reg, core.PlatformIOS)
	body, _, _ := f.first(nil)
	wantIssued(t, uc.Run(context.Background(), body))
}

func TestRegisterTwiceWithTheSameChallengeIsAllowedInsideTheWindow(t *testing.T) {
	// The relay keeps no state, so a challenge can be used again until it expires; the
	// contract says so (README, section 12, property 3) and the test pins it.
	f := newRegisterFixture(t)
	body, _, _ := f.first(nil)
	wantIssued(t, f.run(body))
	wantIssued(t, f.run(body))
	f.clock.Advance(core.ChallengeLifetime)
	wantRefused(t, f.run(body), core.Rejected(core.ReasonChallengeExpired))
}
