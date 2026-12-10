package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// macosProfile writes the example profile with a macos entry next to the ios one and
// returns its path. The macos entry has the production environment only, like a Mac
// Catalyst app, and the delivery settings of the ios entry.
func macosProfile(t *testing.T, ios, macos ports.AppIdentity) string {
	t.Helper()
	raw, err := os.ReadFile(exampleProfilePath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	platforms := m["platforms"].(map[string]any)
	iosEntry := platforms["ios"].(map[string]any)
	macEntry := map[string]any{}
	for k, v := range iosEntry {
		macEntry[k] = v
	}
	for entry, id := range map[string]struct {
		e map[string]any
		i ports.AppIdentity
	}{"ios": {iosEntry, ios}, "macos": {macEntry, macos}} {
		_ = entry
		id.e["team_id"], id.e["bundle_id"] = id.i.TeamID, id.i.BundleID
	}
	macEntry["environments"] = []any{"production"}
	platforms["macos"] = macEntry
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "example-app.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var (
	testIOSApp   = ports.AppIdentity{TeamID: "ABCDE12345", BundleID: "org.example.app", Environment: core.EnvProduction}
	testMacOSApp = ports.AppIdentity{TeamID: "ZYXWV98765", BundleID: "org.example.mac", Environment: core.EnvProduction}
)

// TestAProfileNamingMacOSStartsWithAMacOSVerifierAndGateway: the platform is wired, so a
// profile that names it starts in every route group, each with exactly its adapters.
func TestAProfileNamingMacOSStartsWithAMacOSVerifierAndGateway(t *testing.T) {
	path := macosProfile(t, testIOSApp, testMacOSApp)
	tests := map[string]struct{ verifiers, gateways int }{
		"register": {2, 0},
		"push":     {0, 2},
		"all":      {2, 2},
	}
	for group, want := range tests {
		t.Run(group, func(t *testing.T) {
			env := envFor(group)
			env["RELAY_PROFILE_PATH"] = path
			a, err := assemble(configFor(t, env), runtimeWith(keyEnv()), seams{})
			if err != nil {
				t.Fatal(err)
			}
			if len(a.verifiers) != want.verifiers || len(a.gateways) != want.gateways {
				t.Fatalf("%d verifiers and %d gateways, want %d and %d", len(a.verifiers), len(a.gateways), want.verifiers, want.gateways)
			}
			if want.gateways > 0 && a.gateways[core.PlatformMacOS] == a.gateways[core.PlatformIOS] {
				t.Error("both platforms share one gateway")
			}
		})
	}
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

// TestTheWiredVerifiersApplyTheirPlatformsKeyPolicyToARealMacAttestation runs the assembled
// verifiers, not the adapter constructors, over the real Mac Catalyst attestation: the
// macos entry accepts it and the ios entry refuses it, so the platform map cannot be
// wired with the wrong verifier.
func TestTheWiredVerifiersApplyTheirPlatformsKeyPolicyToARealMacAttestation(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "adapters", "appattest", "testdata", "macos-attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		ClientDataHash string `json:"client_data_hash"`
		Attestation    string `json:"attestation"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	hashBytes, err1 := base64.StdEncoding.DecodeString(fx.ClientDataHash)
	attestation, err2 := base64.StdEncoding.DecodeString(fx.Attestation)
	if err1 != nil || err2 != nil || len(hashBytes) != 32 {
		t.Fatal("the fixture is unreadable")
	}
	var hash [32]byte
	copy(hash[:], hashBytes)

	app := ports.AppIdentity{TeamID: "GAP8W46W8A", BundleID: "app.studylife.mobile", Environment: core.EnvProduction}
	rt := runtimeWith(keyEnv())
	rt.clock = fixedClock{time.Date(2026, 12, 10, 20, 20, 0, 0, time.UTC)}
	env := envFor("register")
	env["RELAY_PROFILE_PATH"] = macosProfile(t, app, app)
	a, err := assemble(configFor(t, env), rt, seams{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.verifiers[core.PlatformMacOS].VerifyAttestation(context.Background(), attestation, hash, app); err != nil {
		t.Errorf("the macos verifier refused a real Mac attestation: %v", err)
	}
	_, err = a.verifiers[core.PlatformIOS].VerifyAttestation(context.Background(), attestation, hash, app)
	if !errors.Is(err, ports.ErrProofInvalid) || !strings.Contains(err.Error(), "key policy") {
		t.Errorf("the ios verifier gave %v, want the key policy refusal", err)
	}
}

// TestAMacOSDeviceRegistersAndIsPushedToWithTheAppsTopic is the end-to-end flow for a Mac: the
// registration reaches the verifier with the identity of the macos entry, the ticket pushes
// to the production provider with the same topic and the same request shape as an iOS
// device, and a Live Activity is not available there.
func TestAMacOSDeviceRegistersAndIsPushedToWithTheAppsTopic(t *testing.T) {
	in := newInstanceFor(t, core.PlatformMacOS, macosProfile(t, testIOSApp, testMacOSApp))

	first, hash, _ := in.register(testDeviceToken, "")
	if first.Result != "accepted" || !strings.HasPrefix(first.Ticket, "t1.") {
		t.Fatalf("registration: %+v", first)
	}
	if len(in.verifier.attests) != 1 || in.verifier.attests[0].hash != hash || in.verifier.attests[0].app != testMacOSApp {
		t.Fatalf("the verifier was asked %+v, want the attestation hash and the macos identity", in.verifier.attests)
	}

	answer, id := in.push(first.Ticket, nil)
	if answer != `{"result":"accepted"}` {
		t.Fatalf("push: %s", answer)
	}
	reqs := in.provider.requests()
	if len(reqs) != 1 {
		t.Fatalf("the provider saw %d requests", len(reqs))
	}
	r := reqs[0]
	if r.Path != "/3/device/"+testDeviceToken {
		t.Errorf("path = %q", r.Path)
	}
	for header, want := range map[string]string{
		"Apns-Topic": testMacOSApp.BundleID, "Apns-Push-Type": "alert", "Apns-Priority": "10",
		"Apns-Collapse-Id": id, "Apns-Id": apnsID(t, id),
	} {
		if got := r.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	assertProviderToken(t, r.Header.Get("Authorization"), in.provPub, testMacOSApp.TeamID)
	if !strings.Contains(string(r.Body), `"loc-key":"push.fallback.body"`) || !strings.Contains(string(r.Body), `"mutable-content":1`) {
		t.Errorf("payload: %s", r.Body)
	}

	// The platform is in the ticket: a Mac that asks for a Live Activity is refused at registration.
	_, body := in.post("/v1/challenge", "{}", "")
	var ch struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal([]byte(body), &ch); err != nil {
		t.Fatal(err)
	}
	reg := `{"app":"example-app","platform":"macos","env":"production","token":"` + testDeviceToken +
		`","types":["alert","liveactivity"],"server_id":"` + in.serverID() + `"}`
	wrapper := `{"challenge":"` + ch.Challenge + `","request":"` + b64.EncodeToString([]byte(reg)) + `","attestation":"` + b64.EncodeToString([]byte("test-only-attestation")) + `"}`
	if _, answer := in.post("/v1/register", wrapper, ""); !strings.Contains(answer, "type_not_allowed") {
		t.Errorf("a Live Activity on macos: %s", answer)
	}
}
