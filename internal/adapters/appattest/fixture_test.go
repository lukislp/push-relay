package appattest

// The golden fixture: a real attestation object that DCAppAttestService produced
// for a Mac Catalyst build of the StudyAtrium app (macOS 27.2.1, captured on
// 2026-12-10 around 20:16 UTC, App Attest environment production). It chains to
// the real Apple App Attestation Root CA, so the tests that use it run the
// production Verifier with a clock fixed inside the three-day validity of the
// credential certificate. The team id is public (it is in the App Store listing).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// fixtureNow is inside the validity window of the fixture's credential certificate.
var fixtureNow = time.Date(2026, 12, 10, 20, 20, 0, 0, time.UTC)

// fixtureApp is the app the fixture was made for.
func fixtureApp() AppIdentity {
	return AppIdentity{TeamID: "GAP8W46W8A", BundleID: "app.studylife.mobile", Environment: core.EnvProduction}
}

type realFixture struct {
	keyID       []byte
	hash        [32]byte
	attestation []byte
}

func loadFixture(t testing.TB) realFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/macos-attestation.json")
	if err != nil {
		t.Fatal(err)
	}
	var j struct {
		KeyID          string `json:"key_id"`
		ClientDataHash string `json:"client_data_hash"`
		Attestation    string `json:"attestation"`
	}
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	var f realFixture
	if f.keyID, err = base64.StdEncoding.DecodeString(j.KeyID); err != nil {
		t.Fatal(err)
	}
	h, err := base64.StdEncoding.DecodeString(j.ClientDataHash)
	if err != nil || len(h) != len(f.hash) {
		t.Fatalf("client data hash: %v", err)
	}
	copy(f.hash[:], h)
	if f.attestation, err = base64.StdEncoding.DecodeString(j.Attestation); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f realFixture) verifyAs(v *Verifier, app AppIdentity) ([]byte, error) {
	return v.VerifyAttestation(context.Background(), f.attestation, f.hash, app)
}

// TestARealMacAttestationPresentedAsIOSIsRejected is the security gap this
// verifier policy closes: the attestation is genuine, chains to Apple's root and
// is valid for the app in every other step, and only the macOS key policy
// extension tells it is not from an iPhone or iPad.
func TestARealMacAttestationPresentedAsIOSIsRejected(t *testing.T) {
	f := loadFixture(t)
	_, err := f.verifyAs(New(testClock{fixtureNow}), fixtureApp())
	wantErr(t, err, ErrKeyPolicy)
}

// TestTheFixtureIsOtherwiseValid pins that the previous test fails because of the
// key policy and for no other reason: with the policy check out of the way every
// Apple step passes and the attested key is the fixture's key.
func TestTheFixtureIsOtherwiseValid(t *testing.T) {
	f := loadFixture(t)
	v := New(testClock{fixtureNow})
	v.policy = func(*x509.Certificate) error { return nil }
	key, err := f.verifyAs(v, fixtureApp())
	if err != nil {
		t.Fatal(err)
	}
	if id := sha256.Sum256(key); !bytes.Equal(id[:], f.keyID) {
		t.Fatal("SHA-256 of the attested key is not the key id the device reported")
	}
}
