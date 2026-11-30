package e2e

// Contract tests: the language-neutral vectors of contract/relay.v1/vectors, run through the real
// HTTP handlers and the real use cases. internal/core runs the same vectors against the
// core alone; these tests show that the layers above it do not change a verdict.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
	"github.com/lukislp/push-relay/internal/relay"
)

const contractDir = "../../contract/relay.v1"

func readVector(t testing.TB, rel string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(contractDir, rel)) //nolint:gosec // fixed files of this repository
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
}

func loadVectorProfile(t testing.TB, rel string) *core.Profile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(contractDir, rel)) //nolint:gosec // fixed files of this repository
	if err != nil {
		t.Fatal(err)
	}
	p, err := core.ParseProfile(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// vectorKeys is a ports.KeySource that serves the key rings of keys.json.
type vectorKeys map[string]map[string][]byte

func (v vectorKeys) Keys(_ context.Context, keyType string) (map[string][]byte, error) {
	m, ok := v[keyType]
	if !ok {
		return nil, ports.ErrNoKeys
	}
	return m, nil
}

func loadVectorKeys(t testing.TB) (vectorKeys, string) {
	t.Helper()
	var doc struct {
		Host  string `json:"host"`
		Rings map[string]struct {
			KeysHex map[string]string `json:"keys_hex"`
		} `json:"rings"`
	}
	readVector(t, "vectors/keys.json", &doc)
	out := vectorKeys{}
	for ring, keyType := range map[string]string{"ticket": ports.KeyTypeTicket, "challenge": ports.KeyTypeChallenge, "device_ref": ports.KeyTypeDeviceRef} {
		out[keyType] = map[string][]byte{}
		for kid, h := range doc.Rings[ring].KeysHex {
			b, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(err)
			}
			out[keyType][kid] = b
		}
	}
	return out, doc.Host
}

// view is the neutral description of a push that the vectors use.
func view(p core.Push) map[string]any {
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

func generic(t testing.TB, v any) any {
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

func fromB64(t testing.TB, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestEnvelopeVectorsThroughTheHTTPLayer sends every envelope vector to POST /v1/push. A vector
// that the core refuses comes back as the same typed result, with HTTP 200, and an oversized one
// (the `too_large` vector) is answered by the transport with that same result before a byte is read;
// a valid vector reaches the gateway as exactly the neutral push the vector expects.
func TestEnvelopeVectorsThroughTheHTTPLayer(t *testing.T) {
	keys, _ := loadVectorKeys(t)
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
	readVector(t, "vectors/envelope.json", &doc)
	if len(doc.Cases) < 50 {
		t.Fatalf("only %d envelope cases", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			body := []byte(c.Body)
			if c.BodyB64 != "" {
				body = fromB64(t, c.BodyB64)
			}
			clock := &fakeClock{t: time.Unix(c.Now, 0).UTC()}
			gw := &gateway{res: core.Accepted()}
			rings := relay.NewKeyRings(keys, clock, 0)
			// The host a request is verified against is configured, so each vector host is a deployment.
			uc, err := relay.NewPush(loadVectorProfile(t, c.Profile), rings, clock, c.Host, relay.Gateways{core.PlatformIOS: gw})
			if err != nil {
				// A host that cannot be part of a signed message cannot be configured: the instance
				// refuses to start, so no request could reach it.
				if !bytes.ContainsAny([]byte(c.Host), "\n \t/") {
					t.Fatalf("host %q refused: %v", c.Host, err)
				}
				return
			}
			h, err := httpserver.Handler(httpserver.GroupPush, httpserver.Deps{Push: uc, Health: relay.NewHealth(nil, rings)})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", "/v1/push", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Relay-Signature", c.Signature)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != 200 {
				t.Fatalf("status %d, body %s", rec.Code, rec.Body)
			}
			var got any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if c.Expect.Valid {
				if !reflect.DeepEqual(got, generic(t, map[string]any{"result": "accepted"})) {
					t.Fatalf("answer %s, want accepted", rec.Body)
				}
				pushes := gw.pushes()
				if len(pushes) != 1 {
					t.Fatalf("gateway got %d pushes, want 1", len(pushes))
				}
				if want := generic(t, c.Expect.Push); !reflect.DeepEqual(generic(t, view(pushes[0])), want) {
					t.Fatalf("push differs:\n got %v\nwant %v", generic(t, view(pushes[0])), want)
				}
				return
			}
			if !reflect.DeepEqual(got, c.Expect.Result) {
				t.Fatalf("answer %s, want %v", rec.Body, c.Expect.Result)
			}
			if len(gw.pushes()) != 0 {
				t.Fatal("a refused envelope reached the gateway")
			}
		})
	}
}

// TestRegisterRequestVectorsThroughTheHTTPLayer sends every wrapper vector to POST /v1/register at
// the time its challenge is valid. The verifier fake checks that the use case computed the
// attestation hash the independent generator computed, and got the proof the vector carries.
func TestRegisterRequestVectorsThroughTheHTTPLayer(t *testing.T) {
	keys, _ := loadVectorKeys(t)
	var keysDoc struct {
		T0 int64 `json:"t0"`
	}
	readVector(t, "vectors/keys.json", &keysDoc)
	var doc struct {
		Parse []struct {
			Name       string         `json:"name"`
			Body       string         `json:"body"`
			Valid      bool           `json:"valid"`
			Renewal    *bool          `json:"renewal"`
			ProofB64   string         `json:"proof_b64"`
			HashHex    string         `json:"attestation_hash_hex"`
			RequestB64 string         `json:"request_b64"`
			Result     map[string]any `json:"result"`
		} `json:"parse"`
	}
	readVector(t, "vectors/register_request.json", &doc)
	if len(doc.Parse) < 20 {
		t.Fatalf("only %d wrapper cases", len(doc.Parse))
	}
	for _, c := range doc.Parse {
		t.Run(c.Name, func(t *testing.T) {
			clock := &fakeClock{t: time.Unix(keysDoc.T0+1, 0).UTC()}
			ver := &recordingVerifier{key: bytes.Repeat([]byte{0x04}, 65)}
			rings := relay.NewKeyRings(keys, clock, 0)
			uc := relay.NewRegister(loadVectorProfile(t, "example-profile.json"), rings, clock, &seqReader{}, relay.Verifiers{core.PlatformIOS: ver})
			h, err := httpserver.Handler(httpserver.GroupRegister, httpserver.Deps{
				Challenge: relay.NewChallenge(rings, clock, &seqReader{}), Register: uc,
				Apps: relay.NewAppInfo(loadVectorProfile(t, "example-profile.json")), Health: relay.NewHealth(nil, rings),
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", "/v1/register", bytes.NewReader([]byte(c.Body)))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != 200 {
				t.Fatalf("status %d, body %s", rec.Code, rec.Body)
			}
			if !c.Valid {
				var got map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, c.Result) {
					t.Fatalf("answer %s, want %v", rec.Body, c.Result)
				}
				if ver.calls != 0 {
					t.Fatal("a refused wrapper reached the verifier")
				}
				return
			}
			var got registered
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Result != "accepted" || got.Ticket == "" {
				t.Fatalf("answer %s, want a ticket", rec.Body)
			}
			if ver.calls != 1 || hex.EncodeToString(ver.hash[:]) != c.HashHex {
				t.Fatalf("verifier: %d calls, hash %x, want the vector's %s", ver.calls, ver.hash, c.HashHex)
			}
			if !bytes.Equal(ver.proof, fromB64(t, c.ProofB64)) || ver.renewal != *c.Renewal {
				t.Fatalf("verifier got the wrong proof or the wrong kind (renewal=%v)", ver.renewal)
			}
		})
	}
}

// recordingVerifier is a verifier fake that accepts any proof and records what it was given.
type recordingVerifier struct {
	key     []byte
	calls   int
	hash    [32]byte
	proof   []byte
	renewal bool
}

func (v *recordingVerifier) VerifyAttestation(_ context.Context, attestation []byte, hash [32]byte, _ ports.AppIdentity) ([]byte, error) {
	v.calls++
	v.hash, v.proof, v.renewal = hash, attestation, false
	return v.key, nil
}

func (v *recordingVerifier) VerifyAssertion(_ context.Context, assertion []byte, hash [32]byte, _ []byte, _ ports.AppIdentity) error {
	v.calls++
	v.hash, v.proof, v.renewal = hash, assertion, true
	return nil
}
