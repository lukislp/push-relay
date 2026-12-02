package core

// Privacy properties. These tests back sentences of the privacy text: what the
// relay can and cannot reveal about a device.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// secretForms returns every spelling of a secret a leak could take.
func secretForms(secret []byte, text string) []string {
	forms := []string{
		text, strings.ToUpper(text), hex.EncodeToString(secret), strings.ToUpper(hex.EncodeToString(secret)),
		base64.RawURLEncoding.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret),
		base64.RawURLEncoding.EncodeToString([]byte(text)), base64.StdEncoding.EncodeToString([]byte(text)),
		hex.EncodeToString([]byte(text)),
	}
	out := forms[:0]
	for _, f := range forms {
		if len(f) >= 12 { // shorter strings would match by chance
			out = append(out, f)
		}
	}
	return out
}

func assertNoSecret(t *testing.T, what, output string, forms []string) {
	t.Helper()
	for _, f := range forms {
		if f != "" && strings.Contains(output, f) {
			t.Errorf("%s leaks a secret (%d characters of it appear): %.60q", what, len(f), output)
			return
		}
	}
}

// secretBearing returns real values of every core type that holds a secret.
func secretBearing(t *testing.T) (values map[string]any, forms []string) {
	f := newEnvFixture(t)
	tickets := testRing(t, PurposeTicket, 0x66)
	tk := testTicket(t, 1, nil)
	reg := testRegistration(1)
	reg.Ticket = "t1.k1." + strings.Repeat("Q", 40)
	push, err := f.verify(f.request(f.alertMap()), testNow)
	if err != nil {
		t.Fatal(err)
	}
	m := f.alertMap()
	laToken := strings.Repeat("e1", 32)
	m["type"] = "liveactivity"
	m["body"] = map[string]any{"token": laToken, "event": "update", "state": map[string]any{"progress": 1, "phase": "idle"}}
	laPush, err := f.verify(f.request(m), testNow)
	if err != nil {
		t.Fatal(err)
	}
	values = map[string]any{
		"DeviceToken": DeviceToken(testToken), "*DeviceToken": func() *DeviceToken { d := DeviceToken(testToken); return &d }(),
		"PublicKey": tk.AttestedKey, "Ticket": tk, "*Ticket": &tk, "[]Ticket": []Ticket{tk},
		"Registration": reg, "*Registration": &reg, "Push": push, "*Push": &push, "LiveActivity Push": laPush,
		"LiveActivityBody": *laPush.LiveActivity, "KeyRing": tickets,
		"struct holding a token": struct{ T DeviceToken }{testToken},
		"map holding a token":    map[string]DeviceToken{"t": testToken},
	}
	forms = append(forms, secretForms(nil, testToken)...)
	forms = append(forms, secretForms(nil, laToken)...)
	forms = append(forms, secretForms(tk.AttestedKey, "")...)
	forms = append(forms, secretForms(testKey(0x66), "")...)
	forms = append(forms, secretForms(testKey(0x67), "")...)
	forms = append(forms, reg.Ticket)
	_, pub := testServer(1)
	forms = append(forms, pub)
	return values, forms
}

func TestSecretBearingTypesNeverFormatTheirSecrets(t *testing.T) {
	values, forms := secretBearing(t)
	// %p is left out on purpose: fmt prints a non-pointer given to %p as a "bad verb" and, while doing
	// so, calls no methods at all, so no type can redact it. go vet reports that call as a mistake.
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%10.3v", "%-40s"}
	for name, v := range values {
		for _, verb := range verbs {
			assertNoSecret(t, name+" with "+verb, fmt.Sprintf(verb, v), forms)
		}
		assertNoSecret(t, name+" with Sprint", fmt.Sprint(v), forms)
		assertNoSecret(t, name+" with Sprintln", fmt.Sprintln(v, v), forms)
		assertNoSecret(t, name+" inside an error", fmt.Errorf("context: %w (%v)", errors.New("x"), v).Error(), forms)
	}
}

// TestStringGoStringAndLogValueAreRedactedWhenCalledDirectly covers the methods
// fmt does not reach (Format takes precedence), which code can still call by name.
func TestStringGoStringAndLogValueAreRedactedWhenCalledDirectly(t *testing.T) {
	values, forms := secretBearing(t)
	for name, v := range values {
		if s, ok := v.(fmt.Stringer); ok {
			assertNoSecret(t, name+".String()", s.String(), forms)
		}
		if g, ok := v.(fmt.GoStringer); ok {
			assertNoSecret(t, name+".GoString()", g.GoString(), forms)
		}
		if l, ok := v.(slog.LogValuer); ok {
			assertNoSecret(t, name+".LogValue()", l.LogValue().String(), forms)
		}
	}
}

func TestSecretBearingTypesNeverLogTheirSecrets(t *testing.T) {
	values, forms := secretBearing(t)
	for name, v := range values {
		var text, jsonOut bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("event", "value", v)
		slog.New(slog.NewJSONHandler(&jsonOut, nil)).Info("event", "value", v)
		assertNoSecret(t, name+" in slog text", text.String(), forms)
		assertNoSecret(t, name+" in slog JSON", jsonOut.String(), forms)
	}
}

func TestSecretBearingTypesNeverMarshalTheirSecrets(t *testing.T) {
	values, forms := secretBearing(t)
	for name, v := range values {
		out, err := json.Marshal(v)
		assertNoSecret(t, name+" in JSON", string(out), forms)
		if err == nil && !strings.Contains(string(out), redacted) && string(out) != "{}" && string(out) != "null" {
			t.Logf("%s marshals to %s", name, out)
		}
	}
	// A Ticket and a Push have no JSON form at all.
	for _, v := range []any{testTicket(t, 1, nil), Push{Token: testToken}} {
		if _, err := json.Marshal(v); err == nil {
			t.Errorf("%T marshals; it must not", v)
		}
	}
}

func TestRedactedTypesStillReturnTheirValueOnRequest(t *testing.T) {
	// Redaction must not corrupt the data path: the gateway needs the real token.
	if DeviceToken(testToken).Reveal() != testToken {
		t.Error("Reveal must return the token")
	}
	f := newEnvFixture(t)
	push, _ := f.verify(f.request(f.alertMap()), testNow)
	if push.Token.Reveal() != testToken {
		t.Error("the push must carry the real token to the gateway")
	}
}

func TestNoFailureTextOrResultJSONContainsInput(t *testing.T) {
	keys := loadKeys(t)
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
				Valid bool `json:"valid"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "envelope.json", &doc)
	ring := keys.ring(t, "ticket", PurposeTicket)
	verifiers := map[string]*Verifier{}
	checked := 0
	for _, c := range doc.Cases {
		if c.Expect.Valid {
			continue
		}
		v := verifiers[c.Profile]
		if v == nil {
			v, _ = NewVerifier(loadProfile(t, c.Profile), ring)
			verifiers[c.Profile] = v
		}
		body := vectorBody(c.Body, c.BodyB64, t)
		_, err := v.Verify(EnvelopeRequest{Host: c.Host, Signature: c.Signature, Body: body}, timeAt(c.Now))
		if err == nil {
			t.Fatalf("%s: expected a failure", c.Name)
		}
		out := err.Error() + failureText(t, err) + fmt.Sprintf("%v %+v %#v", err, err, err)
		// Every string value of the request must be absent from the answer: ticket, public key, signature, token, id.
		var members map[string]json.RawMessage
		if json.Unmarshal(body, &members) == nil {
			for _, name := range []string{"ticket", "pub", "id"} {
				var s string
				if json.Unmarshal(members[name], &s) == nil && len(s) >= 12 {
					assertNoSecret(t, c.Name+" "+name, out, []string{s})
				}
			}
		}
		assertNoSecret(t, c.Name, out, append(secretForms(nil, "00112233445566778899aabbccddeeff"), c.Signature[:min(len(c.Signature), 40)]))
		checked++
	}
	if checked < 40 {
		t.Errorf("only %d failure vectors were checked", checked)
	}
}

func failureText(t *testing.T, err error) string {
	t.Helper()
	f := failureOf(err)
	if f == nil {
		t.Fatalf("not a failure: %v", err)
	}
	b, jerr := json.Marshal(f.Result)
	if jerr != nil {
		t.Fatal(jerr)
	}
	return string(b) + f.Result.String()
}

func TestEveryErrorOfTheCoreIsConstantText(t *testing.T) {
	secretInput := "SECRETINPUT-0123456789abcdef"
	ring := testRing(t, PurposeTicket, 0x10)
	chRing := testRing(t, PurposeChallenge, 0x20)
	var errs []error
	_, e := OpenTicket(ring, testNow, "t1.k9."+secretInput)
	errs = append(errs, e)
	_, e = OpenTicket(ring, testNow, secretInput)
	errs = append(errs, e)
	errs = append(errs, VerifyChallenge(chRing, testNow, "c1.k9."+secretInput+".x"), VerifyChallenge(chRing, testNow, secretInput))
	_, e = ParseProfile([]byte(`{"app_id":"` + secretInput + `"}`))
	errs = append(errs, e)
	_, e = ParseRegistration(exampleProfile(t), []byte(`{"app":"`+secretInput+`"}`))
	errs = append(errs, e)
	_, e = NewKeyRing(PurposeTicket, map[string][]byte{secretInput: nil})
	errs = append(errs, e)
	for _, err := range errs {
		if err == nil {
			t.Error("expected an error")
			continue
		}
		// ParseProfile and NewKeyRing name configuration, which is not secret; the others must not echo input.
		if strings.Contains(err.Error(), secretInput) && !errors.Is(err, ErrProfile) && !errors.Is(err, ErrKeyRing) {
			t.Errorf("error %q repeats its input", err)
		}
	}
}

func TestTicketStringDoesNotContainThePushTokenInAnyEncoding(t *testing.T) {
	ring := testRing(t, PurposeTicket, 0x10)
	s, err := SealTicket(ring, testTicket(t, 1, nil), &seqReader{})
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := decodeB64(strings.Split(s, ".")[2], 4096)
	raw, _ := hex.DecodeString(testToken)
	for _, form := range append(secretForms(raw, testToken), string(raw), testToken[:16], testToken[len(testToken)-16:]) {
		if strings.Contains(s, form) {
			t.Errorf("the ticket string contains the token as %q…", form[:min(len(form), 12)])
		}
		if bytes.Contains(blob, []byte(form)) {
			t.Errorf("the decoded ticket contains the token as %q…", form[:min(len(form), 12)])
		}
	}
	if bytes.Contains(blob, raw) {
		t.Error("the decoded ticket contains the raw token bytes")
	}
}

func TestTicketsOfTheSameDeviceDifferWhenSealedAgain(t *testing.T) {
	// Two tickets for one token must not be linkable by their text: each has its own nonce.
	ring := testRing(t, PurposeTicket, 0x10)
	r := &seqReader{}
	a, _ := SealTicket(ring, testTicket(t, 1, nil), r)
	b, _ := SealTicket(ring, testTicket(t, 1, nil), r)
	if a == b || strings.Split(a, ".")[2][:16] == strings.Split(b, ".")[2][:16] {
		t.Error("tickets of one device share a prefix: the nonce is not fresh")
	}
}

func TestDeviceRefDiffersPerReferenceKeyAndRevealsNoToken(t *testing.T) {
	a := testRing(t, PurposeDeviceRef, 0x40)
	b := testRing(t, PurposeDeviceRef, 0x41)
	sid := testRegistration(1).ServerID
	refA, _ := DeviceRef(a, testNow, PlatformIOS, sid, testToken)
	refB, _ := DeviceRef(b, testNow, PlatformIOS, sid, testToken)
	if refA == refB {
		t.Error("the same token under two keys must give two references")
	}
	raw, _ := hex.DecodeString(testToken)
	for _, ref := range []string{refA, refB} {
		assertNoSecret(t, "device_ref", ref, secretForms(raw, testToken))
		if len(ref) != 43 {
			t.Errorf("a reference is 43 characters, got %d", len(ref))
		}
	}
}

func TestDeviceRefOfTwoTokensDoNotCollide(t *testing.T) {
	ring := testRing(t, PurposeDeviceRef, 0x40)
	seen := map[string]string{}
	for i := 0; i < 200; i++ {
		tok := DeviceToken(fmt.Sprintf("%064x", i))
		ref, err := DeviceRef(ring, testNow, PlatformIOS, testRegistration(1).ServerID, tok)
		if err != nil {
			t.Fatal(err)
		}
		if prev, dup := seen[ref]; dup {
			t.Fatalf("tokens %s and %s share a reference", prev, tok.Reveal())
		}
		seen[ref] = tok.Reveal()
	}
}

func TestServerIDRevealsOnlyAHashOfThePublicKey(t *testing.T) {
	priv, pubText := testServer(3)
	pub := priv.Public().(ed25519.PublicKey)
	id := ServerID(pub)
	if strings.Contains(id, pubText[:12]) || len(id) != 43 {
		t.Errorf("server id %q", id)
	}
}

func timeAt(unix int64) time.Time { return time.Unix(unix, 0) }
