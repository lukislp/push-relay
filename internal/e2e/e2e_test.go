package e2e

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

func TestHealthAndAppInfoOverRealHTTP(t *testing.T) {
	h := newHarness(t)
	for _, base := range []string{h.registerURL, h.pushURL} {
		code, body := h.do(base, "GET", "/healthz", nil, nil)
		if code != 200 {
			t.Fatalf("healthz: %d %s", code, body)
		}
		wantBody(t, body, `{"status":"ok"}`)
	}
	code, body := h.do(h.registerURL, "GET", "/v1/apps/example-app", nil, nil)
	var info map[string]any
	if code != 200 || json.Unmarshal(body, &info) != nil || info["app_id"] != "example-app" || info["contract"] != "relay.v1" {
		t.Fatalf("apps: %d %s", code, body)
	}
	if code, _ = h.do(h.registerURL, "GET", "/v1/apps/another-app", nil, nil); code != 404 {
		t.Fatalf("another app: %d, want 404", code)
	}
}

// TestRegisterRenewAndPushEndToEnd is the whole life of a device: challenge, first
// registration, a push signed by its server, a renewal with a changed token, a push with
// the new ticket.
func TestRegisterRenewAndPushEndToEnd(t *testing.T) {
	h := newHarness(t)
	srv := newServer(1)

	// First registration: the verifier is called with exactly AttestationHash(challenge, request bytes).
	first := h.registerFirst(srv, testToken)
	if attests, _, badHash, _ := h.ver.counts(); attests != 1 || badHash != 0 {
		t.Fatalf("verifier: %d attestation calls, %d with a wrong hash", attests, badHash)
	}
	if first.ExpiresAt != t0.Add(core.TicketLifetime).Unix() || len(first.DeviceRef) != 43 || !strings.HasPrefix(first.Ticket, "t1.k1.") {
		t.Fatalf("registration answer: %+v", first)
	}

	// The server signs an envelope with its own key and the ticket; the push function hands the
	// neutral push to the gateway and relays its verdict. The request names another host than
	// the one that was signed: only the configured host counts.
	code, body := h.pushEnvelope(srv, h.envelope(srv, first.Ticket), publicHost)
	wantBody(t, body, `{"result":"accepted"}`)
	if code != 200 {
		t.Fatalf("push status %d", code)
	}
	pushes := h.gw.pushes()
	if len(pushes) != 1 {
		t.Fatalf("gateway got %d pushes, want 1", len(pushes))
	}
	p := pushes[0]
	if p.App != "example-app" || p.ServerID != srv.id || p.Platform != core.PlatformIOS || p.Environment != core.EnvProduction ||
		p.Token.Reveal() != testToken || p.Type != core.TypeAlert || p.Urgency != core.UrgencyNormal ||
		p.TTL != time.Hour || p.Collapse != b64.EncodeToString(bytes.Repeat([]byte{7}, 16)) || p.Alert == nil || p.Alert.KID != "c1" {
		t.Fatalf("the gateway got %s", p)
	}

	// The gateway's verdicts reach the server unchanged.
	h.gw.setResult(core.TokenInvalid())
	_, body = h.pushEnvelope(srv, h.envelope(srv, first.Ticket), publicHost)
	wantBody(t, body, `{"result":"token_invalid"}`)
	h.gw.setResult(core.Unavailable(true))
	_, body = h.pushEnvelope(srv, h.envelope(srv, first.Ticket), publicHost)
	wantBody(t, body, `{"result":"unavailable","handed_off":true}`)
	h.gw.setResult(core.Accepted())

	// Renewal by assertion, ten days later, with a changed token. The assertion is checked
	// against the key the first attestation produced.
	h.clock.Advance(10 * 24 * time.Hour)
	challenge := h.newChallenge()
	request := registrationJSON(srv, newToken, first.Ticket)
	h.ver.expect(challenge, request)
	h.ver.expectKey(h.ver.key)
	code, body = h.postJSON(h.registerURL, "/v1/register", registerBody(challenge, request, "assertion", []byte("assertion")))
	var renewed registered
	if code != 200 || json.Unmarshal(body, &renewed) != nil || renewed.Result != "accepted" {
		t.Fatalf("renewal: %d %s", code, body)
	}
	if _, asserts, badHash, badKey := h.ver.counts(); asserts != 1 || badHash != 0 || badKey != 0 {
		t.Fatalf("verifier: %d assertion calls, %d wrong hashes, %d wrong keys", asserts, badHash, badKey)
	}
	if renewed.Ticket == first.Ticket || renewed.DeviceRef == first.DeviceRef {
		t.Fatal("a renewal changed neither the ticket nor (for a new token) the device reference")
	}
	if renewed.ExpiresAt != t0.Add(10*24*time.Hour).Add(core.TicketLifetime).Unix() {
		t.Fatalf("the renewed ticket has no fresh lifetime: %d", renewed.ExpiresAt)
	}

	// The new ticket pushes to the new token.
	_, body = h.pushEnvelope(srv, h.envelope(srv, renewed.Ticket), publicHost)
	wantBody(t, body, `{"result":"accepted"}`)
	pushes = h.gw.pushes()
	if last := pushes[len(pushes)-1]; last.Token.Reveal() != newToken {
		t.Fatalf("the renewed ticket does not push to the new token: %s", last)
	}
}

// TestEveryRefusalPathOverRealHTTP walks the refusal paths and checks, after each, the
// answer and that nothing reached the verifier or the gateway that should not have.
func TestEveryRefusalPathOverRealHTTP(t *testing.T) {
	h := newHarness(t)
	srv := newServer(1)
	first := h.registerFirst(srv, testToken)
	attests, pushes := h.ver.calls(), len(h.gw.pushes())

	untouched := func(t *testing.T) {
		t.Helper()
		if h.ver.calls() != attests {
			t.Fatal("a refused request reached the attestation verifier")
		}
		if len(h.gw.pushes()) != pushes {
			t.Fatal("a refused request reached the gateway")
		}
	}

	t.Run("bad signature", func(t *testing.T) {
		headers, body := sign(srv, h.envelope(srv, first.Ticket), publicHost)
		tampered := bytes.Replace(body, []byte(`"ttl":3600`), []byte(`"ttl":3601`), 1)
		_, got := h.do(h.pushURL, "POST", "/v1/push", headers, tampered)
		wantBody(t, got, `{"result":"rejected","reason":"bad_signature"}`)
		untouched(t)
	})
	t.Run("missing signature", func(t *testing.T) {
		_, body := sign(srv, h.envelope(srv, first.Ticket), publicHost)
		_, got := h.postJSON(h.pushURL, "/v1/push", body)
		wantBody(t, got, `{"result":"rejected","reason":"bad_signature"}`)
		untouched(t)
	})
	t.Run("signed for another host", func(t *testing.T) {
		_, got := h.pushEnvelope(srv, h.envelope(srv, first.Ticket), "evil.example.test")
		wantBody(t, got, `{"result":"rejected","reason":"bad_signature"}`)
		untouched(t)
	})
	t.Run("ticket of another server", func(t *testing.T) {
		other := newServer(2)
		_, got := h.pushEnvelope(other, h.envelope(other, first.Ticket), publicHost)
		wantBody(t, got, `{"result":"ticket_invalid"}`)
		untouched(t)
	})
	t.Run("ticket sealed by another instance", func(t *testing.T) {
		// Another deployment of the same app, with its own keys, issues a ticket for the same server.
		theirs := newHarnessWithKeys(t, 0x40).registerFirst(srv, testToken)
		_, got := h.pushEnvelope(srv, h.envelope(srv, theirs.Ticket), publicHost)
		wantBody(t, got, `{"result":"ticket_invalid"}`)
		untouched(t)
	})
	t.Run("expired ticket", func(t *testing.T) {
		h.clock.Advance(31 * 24 * time.Hour)
		defer h.clock.Advance(-31 * 24 * time.Hour)
		_, got := h.pushEnvelope(srv, h.envelope(srv, first.Ticket), publicHost)
		wantBody(t, got, `{"result":"ticket_expired"}`)
		untouched(t)
	})
	t.Run("clock skew carries the relay time", func(t *testing.T) {
		m := h.envelope(srv, first.Ticket)
		m["ts"] = h.clock.Now().Add(time.Hour).Unix()
		_, got := h.pushEnvelope(srv, m, publicHost)
		wantBody(t, got, `{"result":"clock_skew","relay_time":`+itoa(h.clock.Now().Unix())+`}`)
		untouched(t)
	})
	t.Run("type the ticket does not allow", func(t *testing.T) {
		m := h.envelope(srv, first.Ticket)
		m["type"] = "sms"
		_, got := h.pushEnvelope(srv, m, publicHost)
		wantBody(t, got, `{"result":"rejected","reason":"type_not_allowed"}`)
		untouched(t)
	})
	t.Run("oversized push body", func(t *testing.T) {
		code, got := h.do(h.pushURL, "POST", "/v1/push", map[string]string{"Content-Type": "application/json", "Relay-Signature": "x"}, bytes.Repeat([]byte("a"), 8193))
		if code != 200 {
			t.Fatalf("status %d, want 200", code)
		}
		wantBody(t, got, `{"result":"rejected","reason":"too_large"}`)
		untouched(t)
	})
	t.Run("oversized register body", func(t *testing.T) {
		code, got := h.postJSON(h.registerURL, "/v1/register", bytes.Repeat([]byte("a"), 16385))
		if code != 200 {
			t.Fatalf("status %d, want 200", code)
		}
		wantBody(t, got, `{"result":"rejected","reason":"too_large"}`)
		untouched(t)
	})
	t.Run("unknown route", func(t *testing.T) {
		for _, base := range []string{h.registerURL, h.pushURL} {
			code, got := h.do(base, "GET", "/v1/unknown", nil, nil)
			if code != 404 {
				t.Fatalf("status %d, want 404", code)
			}
			wantBody(t, got, "")
		}
	})
	t.Run("a route of the other function", func(t *testing.T) {
		if code, _ := h.postJSON(h.pushURL, "/v1/register", []byte("{}")); code != 404 {
			t.Fatalf("register on the push function: %d, want 404", code)
		}
		if code, _ := h.postJSON(h.registerURL, "/v1/push", []byte("{}")); code != 404 {
			t.Fatalf("push on the register function: %d, want 404", code)
		}
	})
	t.Run("wrong method", func(t *testing.T) {
		code, got := h.do(h.pushURL, "GET", "/v1/push", nil, nil)
		if code != 405 {
			t.Fatalf("status %d, want 405", code)
		}
		wantBody(t, got, "")
	})
	t.Run("wrong content type", func(t *testing.T) {
		code, got := h.do(h.pushURL, "POST", "/v1/push", map[string]string{"Content-Type": "text/plain"}, []byte("{}"))
		if code != 415 {
			t.Fatalf("status %d, want 415", code)
		}
		wantBody(t, got, "")
	})
	t.Run("a challenge replayed after its expiry", func(t *testing.T) {
		challenge := h.newChallenge()
		request := registrationJSON(srv, testToken, "")
		body := registerBody(challenge, request, "attestation", []byte("attestation"))
		h.ver.expect(challenge, request)
		before := h.ver.calls()
		h.clock.Advance(core.ChallengeLifetime)
		defer h.clock.Advance(-core.ChallengeLifetime)
		_, got := h.postJSON(h.registerURL, "/v1/register", body)
		wantBody(t, got, `{"result":"rejected","reason":"challenge_expired"}`)
		if h.ver.calls() != before {
			t.Fatal("an expired challenge reached the verifier")
		}
	})
	t.Run("a proof the verifier refuses", func(t *testing.T) {
		challenge := h.newChallenge()
		request := registrationJSON(srv, testToken, "")
		h.ver.expect(challenge, request[:len(request)-1]) // the verifier expects another hash
		_, got := h.postJSON(h.registerURL, "/v1/register", registerBody(challenge, request, "attestation", []byte("attestation")))
		wantBody(t, got, `{"result":"rejected","reason":"bad_attestation"}`)
		attests = h.ver.calls() // the verifier was legitimately called once
	})
	t.Run("a renewal with a ticket of another app or a forged ticket", func(t *testing.T) {
		challenge := h.newChallenge()
		request := registrationJSON(srv, testToken, "t1.k2.AAAA")
		before := h.ver.calls()
		_, got := h.postJSON(h.registerURL, "/v1/register", registerBody(challenge, request, "assertion", []byte("assertion")))
		wantBody(t, got, `{"result":"ticket_invalid"}`)
		if h.ver.calls() != before {
			t.Fatal("a forged ticket reached the verifier")
		}
	})
}

// TestWithoutAdaptersTheInstanceAnswersUnavailableHonestly is the shape of the binary of this
// change: no gateway and no verifier registered.
func TestWithoutAdaptersTheInstanceAnswersUnavailableHonestly(t *testing.T) {
	h := newHarnessNoAdapters(t)
	srv := newServer(1)
	challenge := h.newChallenge()
	request := registrationJSON(srv, testToken, "")
	_, got := h.postJSON(h.registerURL, "/v1/register", registerBody(challenge, request, "attestation", []byte("a")))
	wantBody(t, got, `{"result":"unavailable","handed_off":false}`)

	// A ticket for a push has to come from somewhere: seal one with the instance's own ring.
	ring, err := h.rings.Ring(t.Context(), core.PurposeTicket)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := core.NewTicket(core.Registration{
		App: "example-app", Platform: core.PlatformIOS, Environment: core.EnvProduction, Token: testToken,
		Types: []core.PushType{core.TypeAlert}, ServerID: srv.id,
	}, bytes.Repeat([]byte{4}, 65), h.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := core.SealTicket(ring, tk, h.rnd)
	if err != nil {
		t.Fatal(err)
	}
	_, got = h.pushEnvelope(srv, h.envelope(srv, sealed), publicHost)
	wantBody(t, got, `{"result":"unavailable","handed_off":false}`)
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
