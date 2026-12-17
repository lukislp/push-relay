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

func TestARealMacAttestationVerifiesAsMacOS(t *testing.T) {
	f := loadFixture(t)
	key, err := f.verifyAs(NewMacOS(testClock{fixtureNow}), fixtureApp())
	if err != nil {
		t.Fatal(err)
	}
	if id := sha256.Sum256(key); !bytes.Equal(id[:], f.keyID) {
		t.Fatal("SHA-256 of the attested key is not the key id the device reported")
	}
	// The relying party id is the signing identifier: team id and the bundle id of the Catalyst app.
	if rp := rpHashOf("GAP8W46W8A", "app.studylife.mobile"); !bytes.Contains(authDataOf(t, f), rp[:]) {
		t.Fatal("the fixture's rpIdHash is not SHA-256 of GAP8W46W8A.app.studylife.mobile")
	}
}

// TestTheRealMacAttestationIsRefusedWhenAnyOtherInputChanges: the golden object stays
// bound to its app, environment, challenge and time.
func TestTheRealMacAttestationIsRefusedWhenAnyOtherInputChanges(t *testing.T) {
	f := loadFixture(t)
	other := func(edit func(*AppIdentity)) AppIdentity {
		a := fixtureApp()
		edit(&a)
		return a
	}
	for name, tc := range map[string]struct {
		now  time.Time
		hash [32]byte
		app  AppIdentity
		want error
	}{
		"another team":        {fixtureNow, f.hash, other(func(a *AppIdentity) { a.TeamID = "ABCDE12345" }), ErrRPID},
		"another bundle":      {fixtureNow, f.hash, other(func(a *AppIdentity) { a.BundleID = "app.studylife.mobile.push" }), ErrRPID},
		"development":         {fixtureNow, f.hash, other(func(a *AppIdentity) { a.Environment = core.EnvDevelopment }), ErrEnvironment},
		"another challenge":   {fixtureNow, flipBit(f.hash), fixtureApp(), ErrNonceMismatch},
		"after the validity":  {fixtureNow.AddDate(0, 0, 10), f.hash, fixtureApp(), ErrCertValidity},
		"before the validity": {fixtureNow.AddDate(0, 0, -10), f.hash, fixtureApp(), ErrCertValidity},
	} {
		t.Run(name, func(t *testing.T) {
			f := f
			f.hash = tc.hash
			_, err := f.verifyAs(NewMacOS(testClock{tc.now}), tc.app)
			wantErr(t, err, tc.want)
		})
	}
}

// authDataOf returns the authenticator data of the fixture.
func authDataOf(t testing.TB, f realFixture) []byte {
	t.Helper()
	obj, err := decodeAttestation(f.attestation)
	if err != nil {
		t.Fatal(err)
	}
	return obj.AuthData
}
