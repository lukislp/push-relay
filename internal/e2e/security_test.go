package e2e

// Security properties over real HTTP. Each test is named after the property it protects.

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/relay"
)

func TestTheConfiguredHostIsTheOnlyHostAnEnvelopeIsVerifiedAgainst(t *testing.T) {
	h := newHarness(t)
	srv := newServer(1)
	ticket := h.registerFirst(srv, testToken).Ticket

	// A correctly signed envelope is accepted whatever the request says about its host.
	for name, headers := range map[string]map[string]string{
		"Host header":         {"Host": "evil.example.test"},
		"X-Forwarded-Host":    {"X-Forwarded-Host": "evil.example.test"},
		"Forwarded":           {"Forwarded": "host=evil.example.test"},
		"X-Original-Host":     {"X-Original-Host": "evil.example.test"},
		"all of them at once": {"Host": "evil.example.test", "X-Forwarded-Host": "evil.example.test", "Forwarded": "host=evil.example.test"},
	} {
		t.Run("accepted despite "+name, func(t *testing.T) {
			hdr, body := sign(srv, h.envelope(srv, ticket), publicHost)
			for k, v := range headers {
				hdr[k] = v
			}
			_, got := h.do(h.pushURL, "POST", "/v1/push", hdr, body)
			wantBody(t, got, `{"result":"accepted"}`)
		})
	}

	// An envelope signed for the host the request claims is refused, whatever the claim.
	for name, headers := range map[string]map[string]string{
		"Host header":      {"Host": "evil.example.test"},
		"X-Forwarded-Host": {"X-Forwarded-Host": "evil.example.test"},
		"Forwarded":        {"Forwarded": "host=evil.example.test"},
	} {
		t.Run("refused when only "+name+" matches", func(t *testing.T) {
			hdr, body := sign(srv, h.envelope(srv, ticket), "evil.example.test")
			for k, v := range headers {
				hdr[k] = v
			}
			before := len(h.gw.pushes())
			_, got := h.do(h.pushURL, "POST", "/v1/push", hdr, body)
			wantBody(t, got, `{"result":"rejected","reason":"bad_signature"}`)
			if len(h.gw.pushes()) != before {
				t.Fatal("the gateway got a push signed for another host")
			}
		})
	}
}

func TestATicketSealedByAnotherInstanceIsRefusedEvenWithTheSameKeyIds(t *testing.T) {
	ours, theirs := newHarness(t), newHarnessWithKeys(t, 0x55)
	srv := newServer(1)
	foreign := theirs.registerFirst(srv, testToken).Ticket
	_, got := ours.pushEnvelope(srv, ours.envelope(srv, foreign), publicHost)
	wantBody(t, got, `{"result":"ticket_invalid"}`)
	if len(ours.gw.pushes()) != 0 {
		t.Fatal("a foreign ticket reached the gateway")
	}
}

// TestNoTicketIsIssuedWithoutASuccessfulVerifierCallOverHTTP drives the register endpoint with
// a set of bad and good requests and checks, from the outside, that a ticket appears in an
// answer only when the verifier accepted a proof in that very request.
func TestNoTicketIsIssuedWithoutASuccessfulVerifierCallOverHTTP(t *testing.T) {
	h := newHarness(t)
	srv := newServer(1)
	first := h.registerFirst(srv, testToken)

	type attempt struct {
		name string
		body func() []byte
	}
	reg := func() ([]byte, string) { c := h.newChallenge(); return registrationJSON(srv, testToken, ""), c }
	attempts := []attempt{
		{"empty wrapper", func() []byte { return []byte("{}") }},
		{"no proof", func() []byte {
			r, c := reg()
			return []byte(`{"challenge":"` + c + `","request":"` + b64.EncodeToString(r) + `"}`)
		}},
		{"challenge from nowhere", func() []byte {
			r, _ := reg()
			return registerBody("c1.k1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", r, "attestation", []byte("x"))
		}},
		{"renewal with a forged ticket", func() []byte {
			c := h.newChallenge()
			return registerBody(c, registrationJSON(srv, testToken, "t1.k1.AAAA"), "assertion", []byte("x"))
		}},
		{"first registration whose proof the verifier refuses", func() []byte {
			r, c := reg()
			h.ver.expect("another challenge", r) // the verifier expects a different hash
			return registerBody(c, r, "attestation", []byte("x"))
		}},
		{"renewal whose assertion the verifier refuses", func() []byte {
			c := h.newChallenge()
			r := registrationJSON(srv, testToken, first.Ticket)
			h.ver.expect("another challenge", r)
			return registerBody(c, r, "assertion", []byte("x"))
		}},
	}
	for _, a := range attempts {
		t.Run(a.name, func(t *testing.T) {
			code, got := h.postJSON(h.registerURL, "/v1/register", a.body())
			if code != 200 {
				t.Fatalf("status %d", code)
			}
			if strings.Contains(string(got), `"ticket":`) || strings.Contains(string(got), `"accepted"`) {
				t.Fatalf("a refused request got a ticket or was accepted: %s", got)
			}
		})
	}
	// And the same registration with a proof the verifier accepts does yield one.
	h.registerFirst(srv, testToken)
}

func TestBodyCapsApplyBeforeParsing(t *testing.T) {
	h := newHarness(t)
	// A body that is also invalid UTF-8 and invalid JSON is refused for its size, not its syntax:
	// the answer is too_large, which is what the core gives for an oversized envelope, and not
	// the malformed it would give for the bytes.
	for path, size := range map[string]int{"/v1/push": 8193, "/v1/register": 16385, "/v1/challenge": 1025} {
		base := h.registerURL
		if path == "/v1/push" {
			base = h.pushURL
		}
		code, got := h.postJSON(base, path, bytes.Repeat([]byte{0xff}, size))
		if code != 200 {
			t.Errorf("%s: status %d, want 200", path, code)
		}
		wantBody(t, got, `{"result":"rejected","reason":"too_large"}`)
		// One byte under the cap is read and judged by the core, which says malformed.
		if path != "/v1/challenge" {
			_, got = h.postJSON(base, path, bytes.Repeat([]byte{0xff}, size-1))
			wantBody(t, got, `{"result":"rejected","reason":"malformed"}`)
		}
	}
	if h.ver.calls() != 0 || len(h.gw.pushes()) != 0 {
		t.Fatal("an oversized body reached a verifier or a gateway")
	}
}

func TestAFailedKeyRefreshKeepsTheLastGoodRingAndShowsAsDegraded(t *testing.T) {
	h := newHarness(t)
	srv := newServer(1)
	ticket := h.registerFirst(srv, testToken).Ticket
	h.src.setFailure(errBoom)
	h.clock.Advance(relay.DefaultKeyRefresh + time.Second)

	// Pushes and registrations keep working with the last good rings.
	_, got := h.pushEnvelope(srv, h.envelope(srv, ticket), publicHost)
	wantBody(t, got, `{"result":"accepted"}`)
	h.registerFirst(srv, testToken)

	// The failure shows in the health state, with no detail.
	for _, base := range []string{h.registerURL, h.pushURL} {
		code, body := h.do(base, "GET", "/healthz", nil, nil)
		if code != 200 {
			t.Fatalf("healthz status %d", code)
		}
		wantBody(t, body, `{"status":"degraded"}`)
	}
	// The store recovers: the next refresh clears it.
	h.src.setFailure(nil)
	h.clock.Advance(time.Minute)
	_, body := h.do(h.registerURL, "GET", "/healthz", nil, nil)
	wantBody(t, body, `{"status":"ok"}`)
}

func TestANeverLoadedKeyRingMakesTheInstanceNotReadyAndRefusesWork(t *testing.T) {
	h := newHarness(t)
	h.src.setFailure(errBoom)
	code, body := h.do(h.registerURL, "GET", "/healthz", nil, nil)
	if code != 503 {
		t.Fatalf("healthz status %d, want 503", code)
	}
	wantBody(t, body, `{"status":"unavailable"}`)
	code, body = h.postJSON(h.registerURL, "/v1/challenge", nil)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	wantBody(t, body, `{"result":"unavailable","handed_off":false}`)
}

func TestARotatedTicketKeyIsPickedUpWithoutARestartAndOldTicketsStayValid(t *testing.T) {
	h := newHarness(t)
	srv := newServer(1)
	old := h.registerFirst(srv, testToken).Ticket // sealed with k1
	h.src.mu.Lock()
	h.src.keys["ticket"]["k2"] = bytes.Repeat([]byte{0x77}, core.KeyLen)
	h.src.mu.Unlock()
	h.clock.Advance(relay.DefaultKeyRefresh)

	fresh := h.registerFirst(srv, testToken).Ticket
	if !strings.HasPrefix(fresh, "t1.k2.") {
		t.Fatalf("a new ticket was not sealed with the new current key: %s", fresh[:8])
	}
	for _, ticket := range []string{old, fresh} {
		_, got := h.pushEnvelope(srv, h.envelope(srv, ticket), publicHost)
		wantBody(t, got, `{"result":"accepted"}`)
	}
}
