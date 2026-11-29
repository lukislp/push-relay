package core

// These tests run every vector of contract/relay.v1/vectors through the core.
// The vectors are produced by tools/vectors, an independent implementation of
// the byte formats; a failure here means the core and the contract disagree.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const contractDir = "../../contract/relay.v1"

func readContract(t testing.TB, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(contractDir, rel)) //nolint:gosec // test reads fixed files of the repository
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func loadVectors(t *testing.T, name string, into any) {
	t.Helper()
	if err := json.Unmarshal(readContract(t, "vectors/"+name), into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type ringVector struct {
	Current string            `json:"current"`
	KeysHex map[string]string `json:"keys_hex"`
}

type keysVector struct {
	Host    string `json:"host"`
	T0      int64  `json:"t0"`
	ServerA struct {
		PublicB64 string `json:"public_b64"`
		ServerID  string `json:"server_id"`
	} `json:"server_a"`
	Rings map[string]ringVector `json:"rings"`
}

func (k keysVector) ring(t testing.TB, name string, purpose Purpose) *KeyRing {
	t.Helper()
	rv, ok := k.Rings[name]
	if !ok {
		t.Fatalf("ring %q missing", name)
	}
	keys := map[string][]byte{}
	for kid, h := range rv.KeysHex {
		keys[kid] = mustHex(t, h)
	}
	r, err := NewKeyRing(purpose, rv.Current, keys)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func loadKeys(t *testing.T) keysVector {
	var k keysVector
	loadVectors(t, "keys.json", &k)
	return k
}

// failureJSON returns the wire form of the result inside err, as generic JSON.
func failureJSON(t *testing.T, err error) any {
	t.Helper()
	var f *Failure
	if !errors.As(err, &f) {
		t.Fatalf("error %v is not a *Failure", err)
	}
	b, jerr := json.Marshal(f.Result)
	if jerr != nil {
		t.Fatal(jerr)
	}
	var v any
	if jerr := json.Unmarshal(b, &v); jerr != nil {
		t.Fatal(jerr)
	}
	return v
}

// normalise turns v into generic JSON (numbers as float64) so a view built from
// Go values compares with a decoded vector.
func normalise(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func vectorBody(body, bodyB64 string, t testing.TB) []byte {
	t.Helper()
	if bodyB64 != "" {
		b, ok := decodeB64(bodyB64, 1<<20)
		if !ok {
			t.Fatal("bad body_b64")
		}
		return b
	}
	return []byte(body)
}

func TestVectorsSignature(t *testing.T) {
	keys := loadKeys(t)
	var doc struct {
		Cases []struct {
			Name      string `json:"name"`
			Host      string `json:"host"`
			Body      string `json:"body"`
			BodyB64   string `json:"body_b64"`
			Signature string `json:"signature"`
			Valid     bool   `json:"valid"`
			ServerID  string `json:"server_id"`
			Result    any    `json:"result"`
		} `json:"cases"`
	}
	loadVectors(t, "signature.json", &doc)
	if len(doc.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			pub, err := VerifySignature(c.Host, c.Signature, vectorBody(c.Body, c.BodyB64, t))
			if c.Valid {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				if ServerID(pub) != c.ServerID || c.ServerID != keys.ServerA.ServerID {
					t.Errorf("server id mismatch")
				}
				return
			}
			if got := failureJSON(t, err); !reflect.DeepEqual(got, c.Result) {
				t.Errorf("got %v, want %v", got, c.Result)
			}
		})
	}
}

func TestVectorsChallenge(t *testing.T) {
	keys := loadKeys(t)
	ring := keys.ring(t, "challenge", PurposeChallenge)
	var doc struct {
		Issue []struct {
			Name     string `json:"name"`
			NonceHex string `json:"nonce_hex"`
			Now      int64  `json:"now"`
			Expect   string `json:"expect_challenge"`
		} `json:"issue"`
		Verify []struct {
			Name      string `json:"name"`
			Challenge string `json:"challenge"`
			Now       int64  `json:"now"`
			Expect    string `json:"expect"`
		} `json:"verify"`
	}
	loadVectors(t, "challenge.json", &doc)
	for _, c := range doc.Issue {
		got, err := IssueChallenge(ring, time.Unix(c.Now, 0), bytes.NewReader(mustHex(t, c.NonceHex)))
		if err != nil || got != c.Expect {
			t.Errorf("%s: got %q, %v; want %q", c.Name, got, err, c.Expect)
		}
	}
	names := map[error]string{
		nil:                    "valid",
		ErrChallengeMalformed:  "malformed",
		ErrChallengeUnknownKey: "unknown_kid",
		ErrChallengeBadMAC:     "bad_mac",
		ErrChallengeExpired:    "expired",
	}
	for _, c := range doc.Verify {
		err := VerifyChallenge(ring, time.Unix(c.Now, 0), c.Challenge)
		if got := names[err]; got != c.Expect {
			t.Errorf("%s: got %q (%v), want %q", c.Name, got, err, c.Expect)
		}
	}
}

type ticketVector struct {
	App         string   `json:"app"`
	Platform    string   `json:"platform"`
	Env         string   `json:"env"`
	Token       string   `json:"token"`
	Types       []string `json:"types"`
	ServerID    string   `json:"server_id"`
	AttestedKey string   `json:"attested_key"`
	IAT         int64    `json:"iat"`
	EXP         int64    `json:"exp"`
}

func (v ticketVector) ticket(t *testing.T) Ticket {
	key, ok := decodeB64(v.AttestedKey, 1000)
	if !ok {
		t.Fatal("bad attested key in vector")
	}
	tk := Ticket{App: v.App, Platform: Platform(v.Platform), Environment: Environment(v.Env), Token: DeviceToken(v.Token),
		ServerID: v.ServerID, AttestedKey: key, IssuedAt: time.Unix(v.IAT, 0).UTC(), ExpiresAt: time.Unix(v.EXP, 0).UTC()}
	for _, s := range v.Types {
		tk.Types = append(tk.Types, PushType(s))
	}
	return tk
}

func TestVectorsTicket(t *testing.T) {
	keys := loadKeys(t)
	ring := keys.ring(t, "ticket", PurposeTicket)
	var doc struct {
		Seal []struct {
			Name     string       `json:"name"`
			KID      string       `json:"kid"`
			NonceHex string       `json:"nonce_hex"`
			Ticket   ticketVector `json:"ticket"`
			Expect   string       `json:"expect_ticket"`
		} `json:"seal"`
		Open []struct {
			Name      string        `json:"name"`
			Ticket    string        `json:"ticket"`
			Now       int64         `json:"now"`
			Expect    string        `json:"expect"`
			Content   *ticketVector `json:"content"`
			Renewable *bool         `json:"renewable"`
		} `json:"open"`
	}
	loadVectors(t, "ticket.json", &doc)
	for _, c := range doc.Seal {
		if c.KID != ring.CurrentKID() {
			t.Fatalf("%s: seal vectors use the current key", c.Name)
		}
		got, err := SealTicket(ring, c.Ticket.ticket(t), bytes.NewReader(mustHex(t, c.NonceHex)))
		if err != nil || got != c.Expect {
			t.Errorf("%s: got %q, %v; want %q", c.Name, got, err, c.Expect)
		}
	}
	names := map[error]string{nil: "valid", ErrTicketExpired: "expired", ErrTicketInvalid: "invalid",
		ErrTicketUnknownKey: "unknown_kid", ErrTicketMalformed: "malformed"}
	for _, c := range doc.Open {
		now := time.Unix(c.Now, 0)
		tk, err := OpenTicket(ring, now, c.Ticket)
		if got := names[err]; got != c.Expect {
			t.Errorf("%s: got %q (%v), want %q", c.Name, got, err, c.Expect)
			continue
		}
		if c.Content != nil && !reflect.DeepEqual(normalise(t, ticketView(tk)), normalise(t, *c.Content)) {
			t.Errorf("%s: content differs: %+v", c.Name, ticketView(tk))
		}
		if c.Renewable != nil && tk.Renewable(now) != *c.Renewable {
			t.Errorf("%s: renewable = %v, want %v", c.Name, tk.Renewable(now), *c.Renewable)
		}
	}
}

func ticketView(tk Ticket) ticketVector {
	v := ticketVector{App: tk.App, Platform: string(tk.Platform), Env: string(tk.Environment), Token: tk.Token.Reveal(),
		ServerID: tk.ServerID, AttestedKey: encodeB64(tk.AttestedKey), IAT: tk.IssuedAt.Unix(), EXP: tk.ExpiresAt.Unix()}
	for _, pt := range tk.Types {
		v.Types = append(v.Types, string(pt))
	}
	return v
}

func TestVectorsDeviceRef(t *testing.T) {
	var doc struct {
		Cases []struct {
			Name      string `json:"name"`
			KeyHex    string `json:"key_hex"`
			ServerID  string `json:"server_id"`
			Token     string `json:"token"`
			DeviceRef string `json:"device_ref"`
		} `json:"cases"`
	}
	loadVectors(t, "device_ref.json", &doc)
	seen := map[string]bool{}
	for _, c := range doc.Cases {
		ring, err := NewKeyRing(PurposeDeviceRef, "k1", map[string][]byte{"k1": mustHex(t, c.KeyHex)})
		if err != nil {
			t.Fatal(err)
		}
		got, err := DeviceRef(ring, PlatformIOS, c.ServerID, DeviceToken(c.Token))
		if err != nil || got != c.DeviceRef {
			t.Errorf("%s: got %q, %v; want %q", c.Name, got, err, c.DeviceRef)
		}
		if seen[got] {
			t.Errorf("%s: reference repeats", c.Name)
		}
		seen[got] = true
	}
}

func loadProfile(t testing.TB, rel string) *Profile {
	t.Helper()
	p, err := ParseProfile(readContract(t, rel))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return p
}

func registrationView(r Registration) map[string]any {
	types := make([]string, len(r.Types))
	for i, pt := range r.Types {
		types[i] = string(pt)
	}
	return map[string]any{"app": r.App, "platform": r.Platform, "env": r.Environment, "token": r.Token.Reveal(),
		"types": types, "server_id": r.ServerID, "ticket": r.Ticket}
}

func TestVectorsRegistration(t *testing.T) {
	var doc struct {
		Parse []struct {
			Name         string         `json:"name"`
			Profile      string         `json:"profile"`
			Body         string         `json:"body"`
			Valid        bool           `json:"valid"`
			Registration map[string]any `json:"registration"`
			Result       any            `json:"result"`
		} `json:"parse"`
		Hash []struct {
			Name      string `json:"name"`
			Challenge string `json:"challenge"`
			Body      string `json:"body"`
			SHA256Hex string `json:"sha256_hex"`
		} `json:"hash"`
	}
	loadVectors(t, "registration.json", &doc)
	for _, c := range doc.Parse {
		reg, err := ParseRegistration(loadProfile(t, c.Profile), []byte(c.Body))
		if c.Valid {
			if err != nil {
				t.Errorf("%s: want valid, got %v", c.Name, err)
			} else if !reflect.DeepEqual(normalise(t, registrationView(reg)), normalise(t, c.Registration)) {
				t.Errorf("%s: got %v, want %v", c.Name, registrationView(reg), c.Registration)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: want failure, got a registration", c.Name)
		} else if got := failureJSON(t, err); !reflect.DeepEqual(got, c.Result) {
			t.Errorf("%s: got %v, want %v", c.Name, got, c.Result)
		}
	}
	for _, c := range doc.Hash {
		sum := AttestationHash(c.Challenge, []byte(c.Body))
		if hex.EncodeToString(sum[:]) != c.SHA256Hex {
			t.Errorf("%s: hash differs", c.Name)
		}
		want := sha256.Sum256([]byte(c.Challenge + "\n" + c.Body))
		if sum != want {
			t.Errorf("%s: hash is not SHA-256(challenge, LF, body)", c.Name)
		}
	}
}

// pushView is the projection of a Push that the vectors describe.
func pushView(p Push) map[string]any {
	m := map[string]any{"app": p.App, "server_id": p.ServerID, "id": p.ID, "platform": p.Platform, "env": p.Environment,
		"token": p.Token.Reveal(), "type": p.Type, "urgency": p.Urgency, "ttl": int64(p.TTL / time.Second), "collapse": p.Collapse}
	if a := p.Alert; a != nil {
		av := map[string]any{"kid": a.KID, "e": a.E}
		if a.Group != "" {
			av["group"] = a.Group
		}
		m["alert"] = av
	}
	if l := p.LiveActivity; l != nil {
		lv := map[string]any{"token": l.Token.Reveal(), "event": l.Event, "state": json.RawMessage(l.State)}
		if l.Attributes != nil {
			lv["attributes"] = json.RawMessage(l.Attributes)
		}
		if !l.StaleAt.IsZero() {
			lv["stale_at"] = l.StaleAt.Unix()
		}
		if !l.DismissAt.IsZero() {
			lv["dismiss_at"] = l.DismissAt.Unix()
		}
		if l.Alert != nil {
			lv["alert"] = map[string]any{"key": l.Alert.Key, "args": l.Alert.Args}
		}
		m["liveactivity"] = lv
	}
	return m
}

func TestVectorsEnvelope(t *testing.T) {
	keys := loadKeys(t)
	ring := keys.ring(t, "ticket", PurposeTicket)
	var doc struct {
		Cases []struct {
			Name      string `json:"name"`
			Profile   string `json:"profile"`
			Host      string `json:"host"`
			Now       int64  `json:"now"`
			Signature string `json:"signature"`
			Body      string `json:"body"`
			BodyB64   string `json:"body_b64"`
			Expect    struct {
				Valid  bool           `json:"valid"`
				Result any            `json:"result"`
				Push   map[string]any `json:"push"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "envelope.json", &doc)
	if len(doc.Cases) < 50 {
		t.Fatalf("only %d envelope cases", len(doc.Cases))
	}
	profiles := map[string]*Verifier{}
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v, ok := profiles[c.Profile]
			if !ok {
				var err error
				if v, err = NewVerifier(loadProfile(t, c.Profile), ring); err != nil {
					t.Fatal(err)
				}
				profiles[c.Profile] = v
			}
			req := EnvelopeRequest{Host: c.Host, Signature: c.Signature, Body: vectorBody(c.Body, c.BodyB64, t)}
			push, err := v.Verify(req, time.Unix(c.Now, 0))
			if c.Expect.Valid {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				if got, want := normalise(t, pushView(push)), normalise(t, c.Expect.Push); !reflect.DeepEqual(got, want) {
					t.Errorf("push differs:\n got %v\nwant %v", got, want)
				}
				return
			}
			if err == nil {
				t.Fatal("want failure, got a push")
			}
			if got := failureJSON(t, err); !reflect.DeepEqual(got, c.Expect.Result) {
				t.Errorf("got %v, want %v", got, c.Expect.Result)
			}
		})
	}
}

// TestVectorsCoverEveryReason makes sure the envelope vectors exercise every
// result code the core can return for a push, so a new branch cannot ship untested.
func TestVectorsCoverEveryReason(t *testing.T) {
	var doc struct {
		Cases []struct {
			Expect struct {
				Valid  bool `json:"valid"`
				Result struct {
					Result string `json:"result"`
					Reason string `json:"reason"`
				} `json:"result"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "envelope.json", &doc)
	seen := map[string]bool{}
	for _, c := range doc.Cases {
		if c.Expect.Valid {
			seen["valid"] = true
		} else {
			seen[c.Expect.Result.Result+"/"+c.Expect.Result.Reason] = true
		}
	}
	for _, want := range []string{"valid", "ticket_invalid/", "ticket_expired/", "clock_skew/",
		"rejected/too_large", "rejected/malformed", "rejected/duplicate_key", "rejected/unknown_field", "rejected/bad_public_key",
		"rejected/bad_signature", "rejected/unsupported_version", "rejected/app_mismatch", "rejected/type_not_allowed",
		"rejected/urgency_not_allowed", "rejected/bad_id", "rejected/bad_delivery", "rejected/bad_body", "rejected/bad_state",
		"rejected/event_not_allowed"} {
		if !seen[want] {
			t.Errorf("no envelope vector expects %s", want)
		}
	}
	if !strings.Contains(string(readContract(t, "vectors/envelope.json")), "order_") {
		t.Error("no order vectors")
	}
}
