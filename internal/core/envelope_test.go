package core

import (
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The vectors (vectors_test.go) cover every branch of the verification order.
// These tests check properties of the verifier that a vector cannot express.

func TestVerifyReturnsTheNeutralPush(t *testing.T) {
	f := newEnvFixture(t)
	push, err := f.verify(f.request(f.alertMap()), testNow)
	if err != nil {
		t.Fatal(err)
	}
	m := f.alertMap()
	if push.App != "example-app" || push.Type != TypeAlert || push.Urgency != UrgencyNormal || push.TTL != 60*time.Second ||
		push.Platform != PlatformIOS || push.Environment != EnvProduction || push.Token != testToken ||
		push.ID != m["id"] || push.Collapse != m["id"] || push.Alert == nil || push.LiveActivity != nil {
		t.Errorf("unexpected push: %+v", push)
	}
	if push.ServerID != ServerID(f.priv.Public().(ed25519.PublicKey)) {
		t.Error("the push must carry the verified server id")
	}
}

func TestVerifyIsPure(t *testing.T) {
	f := newEnvFixture(t)
	req := f.request(f.alertMap())
	a, errA := f.verify(req, testNow)
	b, errB := f.verify(req, testNow)
	if errA != nil || errB != nil || !reflect.DeepEqual(a, b) {
		t.Error("verifying the same request twice must give the same push")
	}
}

func TestVerifyDoesNotModifyTheRequestBody(t *testing.T) {
	f := newEnvFixture(t)
	req := f.request(f.alertMap())
	before := string(req.Body)
	_, _ = f.verify(req, testNow)
	if string(req.Body) != before {
		t.Error("Verify changed the request body")
	}
}

func TestPushCollapseIsTheServersWhenGivenAndTheIDOtherwise(t *testing.T) {
	f := newEnvFixture(t)
	m := f.alertMap()
	push, _ := f.verify(f.request(m), testNow)
	if push.Collapse != push.ID {
		t.Errorf("collapse %q, want the id %q", push.Collapse, push.ID)
	}
	own := encodeB64([]byte("my-collapse-key"))
	m["delivery"].(map[string]any)["collapse"] = own
	push, _ = f.verify(f.request(m), testNow)
	if push.Collapse != own {
		t.Errorf("collapse %q, want the server's %q", push.Collapse, own)
	}
}

func TestVerifyTTLBounds(t *testing.T) {
	f := newEnvFixture(t)
	for ttl, ok := range map[int64]bool{0: true, 1: true, 604800: true, 604801: false, -1: false} {
		m := f.alertMap()
		m["delivery"].(map[string]any)["ttl"] = ttl
		_, err := f.verify(f.request(m), testNow)
		if (err == nil) != ok {
			t.Errorf("ttl %d: err = %v, want ok = %v", ttl, err, ok)
		}
	}
}

func TestVerifyContentCiphertextBounds(t *testing.T) {
	f := newEnvFixture(t)
	sizes := map[int]bool{
		12 + 256 + 16: true, 12 + 512 + 16: true, 12 + 2304 + 16: true,
		12 + 255 + 16: false, 12 + 257 + 16: false, 12 + 16: false, 100: false, 12 + 2560 + 16: true, 12 + 2816 + 16: false,
	}
	for size, ok := range sizes {
		m := f.alertMap()
		m["body"].(map[string]any)["e"] = encodeB64(make([]byte, size))
		_, err := f.verify(f.request(m), testNow)
		if (err == nil) != ok {
			t.Errorf("ciphertext of %d bytes: err = %v, want ok = %v", size, err, ok)
		}
	}
	if contentMaxSealed != 12+2560+16 || contentMinSealed != 12+256+16 {
		t.Error("the content ciphertext bounds are those of ADR 0001 section 7")
	}
}

func TestVerifySizeLimitIsExactlyEightKiB(t *testing.T) {
	f := newEnvFixture(t)
	body, _ := json.Marshal(f.alertMap())
	pad := func(n int) []byte { return append(append([]byte(nil), body...), []byte(strings.Repeat(" ", n))...) }
	atLimit := pad(MaxEnvelopeBytes - len(body))
	over := pad(MaxEnvelopeBytes - len(body) + 1)
	if len(atLimit) != 8192 || len(over) != 8193 {
		t.Fatal("test arithmetic")
	}
	if _, err := f.verify(f.requestRaw(atLimit), testNow); err != nil {
		t.Errorf("8192 bytes: %v", err)
	}
	_, err := f.verify(f.requestRaw(over), testNow)
	wantFailure(t, err, Rejected(ReasonTooLarge))
}

func TestVerifyLiveActivityTokenIsTheTarget(t *testing.T) {
	f := newEnvFixture(t)
	laToken := strings.Repeat("cd", 32)
	m := f.alertMap()
	m["type"] = "liveactivity"
	m["body"] = map[string]any{"token": strings.ToUpper(laToken), "event": "update", "state": map[string]any{"progress": 1, "phase": "idle"}}
	push, err := f.verify(f.request(m), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if push.Token.Reveal() != laToken || push.LiveActivity.Token.Reveal() != laToken {
		t.Error("a Live Activity push targets the token of the body, lower-cased")
	}
	if push.Alert != nil {
		t.Error("only the body of its type is set")
	}
}

func TestVerifyPassesOnlyValidatedFieldsToTheGateway(t *testing.T) {
	// The Push has no member through which a server could set a provider header or topic: the
	// envelope's unknown members are rejected, and Push holds only the fields below.
	want := []string{"App", "ServerID", "ID", "Platform", "Environment", "Token", "Type", "Urgency", "TTL", "Collapse", "Alert", "LiveActivity"}
	typ := reflect.TypeOf(Push{})
	var got []string
	for i := 0; i < typ.NumField(); i++ {
		got = append(got, typ.Field(i).Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Push fields changed: %v", got)
	}
}

func TestNewVerifierNeedsAProfile(t *testing.T) {
	if _, err := NewVerifier(nil, testRing(t, PurposeTicket, 1)); err == nil {
		t.Error("a nil profile must be refused")
	}
}

func TestSignedMessageLayout(t *testing.T) {
	got := string(SignedMessage("h.example", []byte(`{"x":1}`)))
	if got != "relay.v1\nh.example\n{\"x\":1}" {
		t.Errorf("signed message %q", got)
	}
}

func TestValidHost(t *testing.T) {
	for h, ok := range map[string]bool{
		"push.example.test": true, "localhost:8080": true, "[::1]:80": true, "a-b.c": true,
		"": false, "a b": false, "a\nb": false, "a/b": false, "a\x00b": false, strings.Repeat("a", 256): false,
	} {
		if validHost(h) != ok {
			t.Errorf("validHost(%q) = %v, want %v", h, !ok, ok)
		}
	}
}

// TestLargestAlertLeavesTheWrapperMargin computes the largest provider-side alert
// that a valid Push can describe and checks that it leaves ProviderWrapperMargin
// under ProviderPayloadLimit. The gateway builds the provider payload from the
// typed Push (a later change); this test is what makes it safe for it to assume
// the margin. The 4 KiB figure is the provider's payload limit; the relay's
// envelope limit (MaxEnvelopeBytes) is separate and larger.
func TestLargestAlertLeavesTheWrapperMargin(t *testing.T) {
	// Every variable-length field of an alert Push that ends up in the provider
	// request: the encrypted content, its key id, the group, and the collapse value.
	largest := contentMaxChars + maxContentKIDLen + maxOpaqueChars + maxOpaqueChars
	if largest+ProviderWrapperMargin > ProviderPayloadLimit {
		t.Errorf("the largest alert is %d bytes; with the %d-byte margin it exceeds the %d-byte provider limit",
			largest, ProviderWrapperMargin, ProviderPayloadLimit)
	}
	// The same bound, taken from a real verified push with the largest values.
	f := newEnvFixture(t)
	m := f.alertMap()
	m["body"] = map[string]any{"kid": repeat("k", maxContentKIDLen), "e": encodeB64(make([]byte, contentMaxSealed)), "group": encodeB64(make([]byte, 32))}
	m["delivery"].(map[string]any)["collapse"] = encodeB64(make([]byte, 32))
	push, err := f.verify(f.request(m), testNow)
	if err != nil {
		t.Fatal(err)
	}
	got := len(push.Alert.E) + len(push.Alert.KID) + len(push.Alert.Group) + len(push.Collapse)
	if got != largest || got+ProviderWrapperMargin > ProviderPayloadLimit {
		t.Errorf("a verified largest push measures %d bytes, expected %d and a margin of %d under %d", got, largest, ProviderWrapperMargin, ProviderPayloadLimit)
	}
}
