package core

// Security properties. Each test is named after the property it protects.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// coreSources returns the non-test Go files of the package with their text.
func coreSources(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources: %v", err)
	}
	out := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // the package's own files
		if err != nil {
			t.Fatal(err)
		}
		out[f] = string(b)
	}
	return out
}

func TestSecretsAreNeverComparedWithBytesEqual(t *testing.T) {
	banned := regexp.MustCompile(`\bbytes\.(Equal|Compare)\(|\bstrings\.(EqualFold|Compare)\(`)
	for name, src := range coreSources(t) {
		if banned.MatchString(src) {
			t.Errorf("%s compares with bytes.Equal/Compare or strings.Compare: use hmac.Equal or subtle.ConstantTimeCompare for anything secret", name)
		}
	}
}

func TestEveryMACComparisonIsConstantTime(t *testing.T) {
	src := coreSources(t)
	if !strings.Contains(src["challenge.go"], "hmac.Equal(") {
		t.Error("challenge.go must verify the MAC with hmac.Equal")
	}
	if !strings.Contains(src["ticket.go"], "gcm.Open(") {
		t.Error("ticket.go must authenticate with AES-GCM Open (which compares the tag in constant time)")
	}
	if !strings.Contains(src["envelope.go"], "ed25519.Verify(") {
		t.Error("envelope.go must verify the signature with ed25519.Verify")
	}
}

func TestCoreReadsNeitherTheClockNorARandomSourceNorTheEnvironment(t *testing.T) {
	forbiddenImports := map[string]bool{"crypto/rand": true, "math/rand": true, "math/rand/v2": true, "os": true, "net": true, "net/http": true, "io/ioutil": true}
	for name := range coreSources(t) {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if forbiddenImports[path] {
				t.Errorf("%s imports %s: the core takes randomness and I/O as arguments", name, path)
			}
		}
	}
	for name, src := range coreSources(t) {
		if strings.Contains(src, "time.Now(") || strings.Contains(src, "time.Since(") || strings.Contains(src, "time.Until(") {
			t.Errorf("%s reads the clock: time is an argument", name)
		}
	}
}

func TestOnlyReviewedCryptographicPrimitivesAreUsed(t *testing.T) {
	allowed := map[string]bool{"crypto/aes": true, "crypto/cipher": true, "crypto/ed25519": true, "crypto/hmac": true,
		"crypto/sha256": true, "crypto/subtle": true}
	for name := range coreSources(t) {
		f, _ := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(path, "crypto/") && !allowed[path] {
				t.Errorf("%s imports %s, which is not on the list of primitives the design uses", name, path)
			}
		}
	}
}

func TestTicketSealedUnderOneRingDoesNotOpenUnderAnother(t *testing.T) {
	a := testRing(t, PurposeTicket, 0x10)
	b := testRing(t, PurposeTicket, 0x50) // same kids, different keys
	s, err := SealTicket(a, testTicket(t, 1, nil), &seqReader{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenTicket(b, testNow, s); !errors.Is(err, ErrTicketInvalid) {
		t.Errorf("got %v, want ErrTicketInvalid", err)
	}
}

func TestTicketForAppAIsRejectedInAnEnvelopeForAppB(t *testing.T) {
	f := newEnvFixture(t) // serves example-app
	m := f.alertMap()
	m["ticket"] = f.sealTicket(func(tk *Ticket) { tk.App = "app-a" })
	_, err := f.verify(f.request(m), testNow)
	wantFailure(t, err, TicketInvalid())

	// Another instance (app B) with its own ring never opens app A's tickets at all.
	ringB := testRing(t, PurposeTicket, 0x70)
	profileB, err := ParseProfile(mutateProfile(t, func(p map[string]any) { p["app_id"] = "app-b" }))
	if err != nil {
		t.Fatal(err)
	}
	vb, _ := NewVerifier(profileB, ringB)
	m = f.alertMap()
	m["app"] = "app-b"
	_, err = vb.Verify(f.request(m), testNow)
	wantFailure(t, err, TicketInvalid())
}

func TestValidSignatureByServerXWithATicketBoundToServerYIsRejected(t *testing.T) {
	f := newEnvFixture(t)
	privY, _ := testServer(2)
	serverY := ServerID(privY.Public().(ed25519.PublicKey))
	m := f.alertMap() // signed by server 1 ("X"), pub of X
	m["ticket"] = f.sealTicket(func(tk *Ticket) { tk.ServerID = serverY })
	_, err := f.verify(f.request(m), testNow)
	wantFailure(t, err, TicketInvalid())
}

func TestReplayedEnvelopeOutsideTheWindowIsClockSkew(t *testing.T) {
	f := newEnvFixture(t)
	req := f.request(f.alertMap())
	for _, later := range []time.Duration{121 * time.Second, time.Hour, 24 * time.Hour} {
		_, err := f.verify(req, testNow.Add(later))
		wantFailure(t, err, ClockSkew(testNow.Add(later)))
	}
	if _, err := f.verify(req, testNow.Add(120*time.Second)); err != nil {
		t.Errorf("the edge of the window must still pass: %v", err)
	}
	_, err := f.verify(req, testNow.Add(-121*time.Second))
	wantFailure(t, err, ClockSkew(testNow.Add(-121*time.Second)))
}

func TestDuplicateJSONKeysAreRejectedEvenWhenTheSignatureIsValid(t *testing.T) {
	f := newEnvFixture(t)
	body, _ := json.Marshal(f.alertMap())
	dup := bytes.Replace(body, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1)
	_, err := f.verify(f.requestRaw(dup), testNow) // signed over the duplicate-key bytes
	wantFailure(t, err, Rejected(ReasonDuplicateKey))
	// A duplicated pub is the dangerous case: first-wins and last-wins parsers would disagree about the signer.
	pub := `"pub":"` + f.pubB64 + `"`
	dupPub := bytes.Replace(body, []byte(pub), []byte(`"pub":"`+encodeB64(make([]byte, 32))+`",`+pub), 1)
	_, err = f.verify(f.requestRaw(dupPub), testNow)
	wantFailure(t, err, Rejected(ReasonDuplicateKey))
}

func TestOversizedInputIsRejectedBeforeAnyParsing(t *testing.T) {
	f := newEnvFixture(t)
	huge := bytes.Repeat([]byte("{"), 10<<20) // would blow the stack of a recursive parser
	_, err := f.v.Verify(EnvelopeRequest{Host: "h.example", Signature: "x", Body: huge}, testNow)
	wantFailure(t, err, Rejected(ReasonTooLarge))

	ring := testRing(t, PurposeChallenge, 0x20)
	if err := VerifyChallenge(ring, testNow, strings.Repeat("a", 1<<20)); !errors.Is(err, ErrChallengeMalformed) {
		t.Errorf("oversized challenge: %v", err)
	}
	tickets := testRing(t, PurposeTicket, 0x10)
	if _, err := OpenTicket(tickets, testNow, "t1.k1."+strings.Repeat("A", 1<<20)); !errors.Is(err, ErrTicketMalformed) {
		t.Errorf("oversized ticket: %v", err)
	}
	_, err = ParseRegistration(exampleProfile(t), huge)
	wantFailure(t, err, Rejected(ReasonTooLarge))
	if _, err := ParseProfile(huge); !errors.Is(err, ErrProfile) {
		t.Errorf("oversized profile: %v", err)
	}
}

func TestSignatureCoversHostAndEveryBodyByte(t *testing.T) {
	f := newEnvFixture(t)
	req := f.request(f.alertMap())
	if _, err := f.verify(req, testNow); err != nil {
		t.Fatal(err)
	}
	otherHost := req
	otherHost.Host = "other.example.test"
	_, err := f.verify(otherHost, testNow)
	wantFailure(t, err, Rejected(ReasonBadSignature))
	for i := range req.Body {
		changed := append([]byte(nil), req.Body...)
		changed[i] ^= 1
		if _, err := f.verify(EnvelopeRequest{Host: req.Host, Signature: req.Signature, Body: changed}, testNow); err == nil {
			t.Fatalf("changing body byte %d still verifies", i)
		}
	}
}

func TestSignatureOfAnotherKeyIsRejected(t *testing.T) {
	f := newEnvFixture(t)
	other, _ := testServer(9)
	body, _ := json.Marshal(f.alertMap())
	sig := ed25519.Sign(other, SignedMessage("push.example.test", body))
	_, err := f.verify(EnvelopeRequest{Host: "push.example.test", Signature: encodeB64(sig), Body: body}, testNow)
	wantFailure(t, err, Rejected(ReasonBadSignature))
}

func TestMemberNamesAreMatchedExactlyNotCaseInsensitively(t *testing.T) {
	f := newEnvFixture(t)
	body, _ := json.Marshal(f.alertMap())
	upper := bytes.Replace(body, []byte(`"app":`), []byte(`"APP":`), 1)
	_, err := f.verify(f.requestRaw(upper), testNow)
	wantFailure(t, err, Rejected(ReasonUnknownField))
}

func TestNonCanonicalEncodingsAreRejected(t *testing.T) {
	f := newEnvFixture(t)
	req := f.request(f.alertMap())
	sig := req.Signature
	for name, bad := range map[string]string{
		"padded":           sig + "==",
		"standard 'plus'":  strings.Repeat("+", len(sig)),
		"embedded newline": sig[:10] + "\n" + sig[10:],
		"trailing space":   sig + " ",
	} {
		_, err := f.verify(EnvelopeRequest{Host: req.Host, Signature: bad, Body: req.Body}, testNow)
		if f := failureOf(err); f == nil || f.Result != Rejected(ReasonBadSignature) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestEveryFailureOfVerifyIsATypedFailure(t *testing.T) {
	f := newEnvFixture(t)
	for _, body := range [][]byte{nil, {}, []byte("x"), []byte("{}"), []byte(`{"pub":1}`), bytes.Repeat([]byte("a"), 5000)} {
		_, err := f.verify(f.requestRaw(body), testNow)
		if failureOf(err) == nil {
			t.Errorf("body %q: error %v is not a *Failure", body, err)
		}
	}
}
