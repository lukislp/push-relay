package core

// Fuzz targets for every parser. `go test` runs only the seed corpora (the
// vectors plus a few hand-made inputs), which is what CI does. To fuzz for real:
//
//	go test ./internal/core -run '^$' -fuzz '^FuzzVerifyEnvelope$' -fuzztime 60s
//
// The properties: no input panics, and a value that was accepted is accepted
// again, identically, when presented again.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fuzzFixture is the shared setup: rings and the server key of the vectors.
type fuzzFixture struct {
	keys      keysVector
	challenge *KeyRing
	tickets   *KeyRing
	verifier  *Verifier
	signer    ed25519.PrivateKey
}

func newFuzzFixture(f *testing.F) *fuzzFixture {
	f.Helper()
	k := loadKeysF(f)
	var doc struct {
		ServerA struct {
			SeedHex string `json:"seed_hex"`
		} `json:"server_a"`
	}
	loadVectorsF(f, "keys.json", &doc)
	seed, err := hex.DecodeString(doc.ServerA.SeedHex)
	if err != nil {
		f.Fatal(err)
	}
	fx := &fuzzFixture{keys: k, signer: ed25519.NewKeyFromSeed(seed)}
	fx.challenge = k.ring(f, "challenge", PurposeChallenge)
	fx.tickets = k.ring(f, "ticket", PurposeTicket)
	fx.verifier, err = NewVerifier(loadProfile(f, "example-profile.json"), fx.tickets)
	if err != nil {
		f.Fatal(err)
	}
	return fx
}

// loadKeysF and loadVectorsF are the *testing.F flavours of the helpers in vectors_test.go.
func loadKeysF(f *testing.F) keysVector {
	f.Helper()
	var k keysVector
	loadVectorsF(f, "keys.json", &k)
	return k
}

func loadVectorsF(f *testing.F, name string, into any) {
	f.Helper()
	if err := json.Unmarshal(readContract(f, "vectors/"+name), into); err != nil {
		f.Fatalf("%s: %v", name, err)
	}
}

type envelopeSeed struct {
	Host      string `json:"host"`
	Signature string `json:"signature"`
	Body      string `json:"body"`
	BodyB64   string `json:"body_b64"`
}

func envelopeSeeds(f *testing.F) []envelopeSeed {
	var doc struct {
		Cases []envelopeSeed `json:"cases"`
	}
	loadVectorsF(f, "envelope.json", &doc)
	for i, c := range doc.Cases {
		if c.BodyB64 != "" {
			b, _ := decodeB64(c.BodyB64, 1<<20)
			doc.Cases[i].Body = string(b)
		}
	}
	return doc.Cases
}

var fuzzNow = time.Unix(1795467000, 0).UTC()

func FuzzVerifyChallenge(f *testing.F) {
	fx := newFuzzFixture(f)
	var doc struct {
		Verify []struct {
			Challenge string `json:"challenge"`
		} `json:"verify"`
	}
	loadVectorsF(f, "challenge.json", &doc)
	for _, c := range doc.Verify {
		f.Add(c.Challenge)
	}
	f.Add("c1.k1..")
	f.Add("c1...")
	f.Add(strings.Repeat("c1.", 100))
	f.Fuzz(func(t *testing.T, s string) {
		err1 := VerifyChallenge(fx.challenge, fuzzNow, s)
		if err2 := VerifyChallenge(fx.challenge, fuzzNow, s); err1 != err2 {
			t.Fatalf("not deterministic: %v then %v", err1, err2)
		}
	})
}

func FuzzOpenTicket(f *testing.F) {
	fx := newFuzzFixture(f)
	var doc struct {
		Open []struct {
			Ticket string `json:"ticket"`
		} `json:"open"`
	}
	loadVectorsF(f, "ticket.json", &doc)
	for _, c := range doc.Open {
		f.Add(c.Ticket)
	}
	f.Add("t1.k1.")
	f.Add("t1..")
	f.Fuzz(func(t *testing.T, s string) {
		a, err1 := OpenTicket(fx.tickets, fuzzNow, s)
		b, err2 := OpenTicket(fx.tickets, fuzzNow, s)
		if err1 != err2 || !reflect.DeepEqual(a, b) {
			t.Fatal("not deterministic")
		}
		if err1 == nil {
			// An accepted ticket must be one the ring can seal again to an equivalent value.
			if err := a.validate(); err != nil {
				t.Fatalf("an opened ticket is invalid: %v", err)
			}
		}
	})
}

func FuzzVerifySignature(f *testing.F) {
	for _, c := range envelopeSeeds(f) {
		f.Add(c.Host, c.Signature, []byte(c.Body))
	}
	f.Add("", "", []byte(nil))
	f.Fuzz(func(t *testing.T, host, sig string, body []byte) {
		pub1, err1 := VerifySignature(host, sig, body)
		pub2, err2 := VerifySignature(host, sig, body)
		if (err1 == nil) != (err2 == nil) || !pub1.Equal(pub2) {
			t.Fatal("not deterministic")
		}
		if err1 == nil {
			if len(pub1) != ed25519.PublicKeySize || len(body) > MaxEnvelopeBytes {
				t.Fatalf("accepted a signature with key length %d and body length %d", len(pub1), len(body))
			}
		} else if failureOf(err1) == nil {
			t.Fatalf("error %v is not a *Failure", err1)
		}
	})
}

func FuzzParseRegistration(f *testing.F) {
	profile := loadProfile(f, "example-profile.json")
	var doc struct {
		Parse []struct {
			Body string `json:"body"`
		} `json:"parse"`
	}
	loadVectorsF(f, "registration.json", &doc)
	for _, c := range doc.Parse {
		f.Add([]byte(c.Body))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		a, err1 := ParseRegistration(profile, body)
		b, err2 := ParseRegistration(profile, body)
		if (err1 == nil) != (err2 == nil) || !reflect.DeepEqual(a, b) {
			t.Fatal("not deterministic")
		}
		if err1 == nil {
			if a.App != profile.AppID() || !profile.AllowsEnvironment(a.Platform, a.Environment) || len(a.Types) == 0 {
				t.Fatalf("accepted a registration the profile does not allow: %v", a)
			}
			for _, pt := range a.Types {
				if !profile.AllowsType(pt) {
					t.Fatalf("accepted a type the profile does not allow: %s", pt)
				}
			}
			if _, ok := canonicalHexToken(a.Token.Reveal(), minTokenChars, maxTokenChars); !ok || a.Token.Reveal() != strings.ToLower(a.Token.Reveal()) {
				t.Fatal("accepted a token that is not canonical hex")
			}
		} else if failureOf(err1) == nil {
			t.Fatalf("error %v is not a *Failure", err1)
		}
	})
}

func FuzzParseProfile(f *testing.F) {
	f.Add(readContract(f, "example-profile.json"))
	f.Add(readContract(f, "vectors/profiles/restricted-profile.json"))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"app_id":"a"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParseProfile(data)
		if err != nil {
			return
		}
		again, err := ParseProfile(data)
		if err != nil || !reflect.DeepEqual(p, again) {
			t.Fatal("an accepted profile must parse again to the same value")
		}
		// Every accessor must work on an accepted profile.
		_ = p.Types()
		_ = p.Urgencies()
		for _, u := range p.Urgencies() {
			if _, ok := p.Limit(u); !ok {
				t.Fatalf("no limit for the allowed urgency %s", u)
			}
		}
		if la := p.LiveActivity(); la != nil {
			_ = la.State().Fields()
			_ = la.Attributes().Fields()
			_ = la.AlertKeys()
		} else if p.AllowsType(TypeLiveActivity) {
			t.Fatal("liveactivity allowed without settings")
		}
	})
}

func FuzzVerifyEnvelopeRaw(f *testing.F) {
	fx := newFuzzFixture(f)
	for _, c := range envelopeSeeds(f) {
		f.Add(c.Host, c.Signature, []byte(c.Body))
	}
	f.Fuzz(func(t *testing.T, host, sig string, body []byte) {
		req := EnvelopeRequest{Host: host, Signature: sig, Body: body}
		_, err := fx.verifier.Verify(req, fuzzNow)
		if err != nil && failureOf(err) == nil {
			t.Fatalf("error %v is not a *Failure", err)
		}
	})
}

// FuzzVerifyEnvelope signs whatever body the fuzzer produces with the key of the
// vectors, so the mutations get past the signature check and exercise the typed
// parsers behind it. A bodies that names another pub fails at the signature, as it should.
func FuzzVerifyEnvelope(f *testing.F) {
	fx := newFuzzFixture(f)
	for _, c := range envelopeSeeds(f) {
		f.Add([]byte(c.Body), fuzzNow.Unix())
	}
	f.Fuzz(func(t *testing.T, body []byte, now int64) {
		at := time.Unix(now, 0)
		sign := func() EnvelopeRequest {
			const host = "push.example.test"
			return EnvelopeRequest{Host: host, Signature: encodeB64(ed25519.Sign(fx.signer, SignedMessage(host, body))), Body: body}
		}
		req := sign()
		push1, err1 := fx.verifier.Verify(req, at)
		push2, err2 := fx.verifier.Verify(req, at)
		if (err1 == nil) != (err2 == nil) || !reflect.DeepEqual(push1, push2) {
			t.Fatal("verification is not deterministic")
		}
		if err1 != nil {
			if failureOf(err1) == nil {
				t.Fatalf("error %v is not a *Failure", err1)
			}
			return
		}
		// A verified push is fully validated: spot-check what a gateway will rely on.
		if push1.App != "example-app" || push1.Token.Reveal() == "" || push1.Collapse == "" || push1.TTL < 0 || push1.TTL > MaxTTL {
			t.Fatalf("verified push is incomplete: %v ttl=%v", push1, push1.TTL)
		}
		if _, ok := decodeB64(push1.ID, idChars); !ok {
			t.Fatal("verified push has a bad id")
		}
		switch push1.Type {
		case TypeAlert:
			if push1.Alert == nil || push1.LiveActivity != nil {
				t.Fatal("alert push without alert body")
			}
		case TypeLiveActivity:
			if push1.LiveActivity == nil || push1.Alert != nil || !json.Valid(push1.LiveActivity.State) {
				t.Fatal("liveactivity push without a valid state")
			}
		case TypeBackground:
			if push1.Alert != nil || push1.LiveActivity != nil {
				t.Fatal("background push with a body")
			}
		default:
			t.Fatalf("verified push of type %q", push1.Type)
		}
		// The signed body inside the clock window must also verify one second later.
		if _, err := fx.verifier.Verify(req, at.Add(time.Second)); err != nil && failureOf(err).Result.Code != ResultClockSkew && failureOf(err).Result.Code != ResultTicketExpired {
			t.Fatalf("re-verifying one second later: %v", err)
		}
	})
}
