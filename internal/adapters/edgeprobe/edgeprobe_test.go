package edgeprobe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var fixed = time.Date(2027, 3, 1, 3, 17, 0, 0, time.UTC)

func setup(t *testing.T, h http.HandlerFunc) (*Edge, string) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	e, err := New(Config{Host: host, App: "app", Now: func() time.Time { return fixed }, Random: rand.Reader}, pool)
	if err != nil {
		t.Fatal(err)
	}
	return e, host
}

func TestHealth(t *testing.T) {
	status, body := 200, `{"status":"ok","credential":"tU2Px6jm","regions":{"eu-central-1":"ok","eu-west-1":"ok"}}`
	e, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	h, err := e.Health(context.Background())
	if err != nil || !h.OK() || h.Credential != "tU2Px6jm" {
		t.Fatalf("%+v %v", h, err)
	}
	status, body = 503, `{"status":"down","credential":"tU2Px6jm","regions":{}}`
	if h, err = e.Health(context.Background()); err != nil || h.OK() || !h.Reachable || h.Status != "down" {
		t.Fatalf("a 503 health answer: %+v %v", h, err)
	}
	status, body = 200, `{"status":"ok","regions":{}}`
	if h, err = e.Health(context.Background()); err != nil || h.Credential != "" {
		t.Fatalf("an edge without the fingerprint: %+v %v", h, err)
	}
	status, body = 200, `{"status":"ok","credential":"not a fingerprint"}`
	if _, err = e.Health(context.Background()); err == nil {
		t.Fatal("a malformed fingerprint was accepted")
	}
	status, body = 502, `<html>bad gateway</html>`
	if _, err = e.Health(context.Background()); err == nil || strings.Contains(err.Error(), "html") {
		t.Fatalf("err = %v", err)
	}
}

func TestChallengeKID(t *testing.T) {
	e, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/challenge" || string(b) != "{}" {
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write([]byte(`{"challenge":"c1.2027030404-1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}`))
	})
	kid, err := e.ChallengeKID(context.Background())
	if err != nil || kid != "2027030404-1" {
		t.Fatalf("kid = %q %v", kid, err)
	}
	for _, bad := range []string{"c2.k.a.b", "c1.k.a", "c1.bad kid.a.b", "c1..a.b"} {
		if _, ok := ChallengeKID(bad); ok {
			t.Errorf("ChallengeKID(%q) accepted", bad)
		}
	}
}

// TestProbeEnvelope checks the probe the way the relay does (contract section 6): the
// signature over "relay.v1\n" host "\n" body with the pub inside, the members in
// ascending order, a ticket of valid syntax, and ts from the clock.
func TestProbeEnvelope(t *testing.T) {
	var host string
	e, h := setup(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env struct {
			App      string          `json:"app"`
			Body     json.RawMessage `json:"body"`
			Delivery struct {
				TTL     int    `json:"ttl"`
				Urgency string `json:"urgency"`
			} `json:"delivery"`
			ID     string `json:"id"`
			Pub    string `json:"pub"`
			Ticket string `json:"ticket"`
			TS     int64  `json:"ts"`
			Type   string `json:"type"`
			V      int    `json:"v"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if r.URL.Path != "/v1/push" || dec.Decode(&env) != nil {
			w.WriteHeader(400)
			return
		}
		pub, err1 := b64.DecodeString(env.Pub)
		sig, err2 := b64.DecodeString(r.Header.Get("Relay-Signature"))
		id, err3 := b64.DecodeString(env.ID)
		ok := err1 == nil && err2 == nil && err3 == nil && len(pub) == 32 && len(id) == 16 &&
			ed25519.Verify(pub, append([]byte("relay.v1\n"+host+"\n"), body...), sig)
		parts := strings.Split(env.Ticket, ".")
		blob, err4 := b64.DecodeString(parts[len(parts)-1])
		ok = ok && len(parts) == 3 && parts[0] == "t1" && err4 == nil && len(blob) >= 28 && len(env.Ticket) <= 2048
		ok = ok && env.App == "app" && env.V == 1 && env.Type == "background" && string(env.Body) == "{}" && env.Delivery.Urgency == "normal" && env.TS == fixed.Unix()
		// Members in ascending order.
		keys := []string{`"app"`, `"body"`, `"delivery"`, `"id"`, `"pub"`, `"ticket"`, `"ts"`, `"type"`, `"v"`}
		last := -1
		for _, k := range keys {
			i := bytes.Index(body, []byte(k))
			ok = ok && i > last
			last = i
		}
		if !ok {
			_, _ = w.Write([]byte(`{"result":"rejected","reason":"bad_signature"}`))
			return
		}
		_, _ = w.Write([]byte(`{"result":"ticket_invalid"}`))
	})
	host = h
	res, err := e.Probe(context.Background())
	if err != nil || res != "ticket_invalid" {
		t.Fatalf("probe = %q %v", res, err)
	}
}

func TestProbeNon200(t *testing.T) {
	e, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"result":"unavailable","handed_off":false}`))
	})
	if _, err := e.Probe(context.Background()); err == nil {
		t.Fatal("a 503 probe answer is not an error")
	}
}

func TestConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"upper case":   {Host: "Push.Example.org", App: "app", Now: time.Now, Random: rand.Reader},
		"default port": {Host: "push.example.org:443", App: "app", Now: time.Now, Random: rand.Reader},
		"with scheme":  {Host: "https://push.example.org", App: "app", Now: time.Now, Random: rand.Reader},
		"no clock":     {Host: "push.example.org", App: "app", Random: rand.Reader},
		"bad app":      {Host: "push.example.org", App: "App", Now: time.Now, Random: rand.Reader},
	} {
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
