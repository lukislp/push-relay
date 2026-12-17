package appattest

// The synthetic authority: a test root, an intermediate and generators for
// complete attestation objects and assertions. Every field a verification
// step looks at can be replaced, so each step has a test that breaks exactly
// that step and nothing before it. None of this is reachable from production
// code (this file is a _test file); the production Verifier trusts only the
// embedded Apple root.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/lukislp/push-relay/internal/core"
)

// testNow is the instant every test verifier's clock shows.
var testNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

type testClock struct{ t time.Time }

func (c testClock) Now() time.Time { return c.t }

// newWithRoots is the test-only constructor: a Verifier with a trust anchor
// other than Apple's. It lives in a _test file, so no non-test code can call it.
func newWithRoots(clock Clock, roots *x509.CertPool) *Verifier {
	return &Verifier{clock: clock, roots: roots, policy: rejectKeyPolicy}
}

func mustKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// must returns v and panics on err: the generators have no way to continue.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type ca struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

type authority struct {
	root  ca
	inter ca
	pool  *x509.CertPool
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func newCA(t testing.TB, name string, parent *ca, nb, na time.Time) ca {
	t.Helper()
	key := mustKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Test Authority"}},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	issuer, signer := tmpl, key
	if parent != nil {
		tmpl.MaxPathLen, tmpl.MaxPathLenZero = 0, true
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return ca{key: key, cert: must(x509.ParseCertificate(der)), der: der}
}

// newAuthority builds a root and an intermediate valid around testNow.
func newAuthority(t testing.TB) *authority {
	t.Helper()
	a := &authority{}
	a.root = newCA(t, "Test App Attestation Root CA", nil, testNow.AddDate(-1, 0, 0), testNow.AddDate(10, 0, 0))
	a.inter = newCA(t, "Test App Attestation CA 1", &a.root, testNow.AddDate(-1, 0, 0), testNow.AddDate(5, 0, 0))
	a.pool = x509.NewCertPool()
	a.pool.AddCert(a.root.cert)
	return a
}

// verifier returns a Verifier that trusts this authority's root, with the
// clock at testNow.
func (a *authority) verifier() *Verifier { return newWithRoots(testClock{testNow}, a.pool) }

// oidApplePrivateEKU stands in for the private extended key usage of Apple's leaf.
var oidApplePrivateEKU = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 4, 24}

func nonceExtOf(value []byte) pkix.Extension {
	return pkix.Extension{Id: oidNonce, Value: value}
}

// derNonce is the extension value Apple produces: SEQUENCE { [1] { OCTET STRING } }.
func derNonce(t testing.TB, nonce []byte) []byte {
	t.Helper()
	b, err := asn1.Marshal(struct {
		N []byte `asn1:"explicit,tag:1"`
	}{nonce})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// credentialCert signs a credential certificate for pub with the given
// extensions and validity.
func (a *authority) credentialCert(t testing.TB, pub any, exts []pkix.Extension, nb, na time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: "device", OrganizationalUnit: []string{"AAA Certification"}},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidApplePrivateEKU},
		ExtraExtensions:       exts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.inter.cert, pub, a.inter.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func publicBytes(t testing.TB, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	return must(k.PublicKey.Bytes())
}

func rpHashOf(team, bundle string) [32]byte { return sha256.Sum256([]byte(team + "." + bundle)) }

// Test identities.
const (
	testTeam   = "ABCDE12345"
	testBundle = "org.example.app"
)

func prodApp() AppIdentity {
	return AppIdentity{TeamID: testTeam, BundleID: testBundle, Environment: core.EnvProduction}
}

func devApp() AppIdentity {
	return AppIdentity{TeamID: testTeam, BundleID: testBundle, Environment: core.EnvDevelopment}
}

// attestSpec describes one attestation object. The zero value of every
// override means "do the right thing".
type attestSpec struct {
	app  AppIdentity
	hash [32]byte
	key  *ecdsa.PrivateKey

	// authenticator data
	rpHash       *[32]byte
	counter      uint32
	aaguid       *[16]byte
	credentialID []byte
	cose         func(*coseKey)
	extensions   []byte // nil: a valid default; empty non-nil: none
	editAuthData func([]byte) []byte

	// certificate
	nonce       []byte // nil: SHA-256(authData || hash), computed after editAuthData
	nonceExt    *pkix.Extension
	omitNonce   bool
	extraExts   []pkix.Extension // further credential certificate extensions
	certKey     any              // nil: the attested key
	notBefore   time.Time
	notAfter    time.Time
	editX5C     func([][]byte) [][]byte
	replaceRoot *authority // sign with this authority instead

	// object
	format  string
	receipt []byte
	omit    map[string]bool
}

// newAttestSpec returns a spec for a valid attestation of a fresh key.
func newAttestSpec(t testing.TB, app AppIdentity, hash [32]byte) *attestSpec {
	return &attestSpec{app: app, hash: hash, key: mustKey(t)}
}

func aaguidFor(env core.Environment) [16]byte {
	if env == core.EnvDevelopment {
		return aaguidDevelopment
	}
	return aaguidProduction
}

func defaultExtensions(t testing.TB) []byte {
	t.Helper()
	b, err := cbor.Marshal(map[string]any{
		extBundleVersion:      "1.0",
		extValidationCategory: []byte{1, 0, 0, 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func coseOf(k *ecdsa.PrivateKey, t testing.TB) coseKey {
	pb := publicBytes(t, k)
	return coseKey{Kty: coseKtyEC2, Alg: coseAlgES256, Crv: coseCrvP256, X: pb[1:33], Y: pb[33:]}
}

// authData builds the attestation's authenticator data.
func (s *attestSpec) authData(t testing.TB) []byte {
	t.Helper()
	rp := rpHashOf(s.app.TeamID, s.app.BundleID)
	if s.rpHash != nil {
		rp = *s.rpHash
	}
	aaguid := aaguidFor(s.app.Environment)
	if s.aaguid != nil {
		aaguid = *s.aaguid
	}
	cred := s.credentialID
	if cred == nil {
		id := sha256.Sum256(publicBytes(t, s.key))
		cred = id[:]
	}
	ck := coseOf(s.key, t)
	if s.cose != nil {
		s.cose(&ck)
	}
	coseBytes, err := cbor.Marshal(ck)
	if err != nil {
		t.Fatal(err)
	}
	ext := s.extensions
	if ext == nil {
		ext = defaultExtensions(t)
	}
	var b []byte
	b = append(b, rp[:]...)
	b = append(b, 0x40)
	b = binary.BigEndian.AppendUint32(b, s.counter)
	b = append(b, aaguid[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(cred))) //nolint:gosec // test data, at most a few dozen bytes
	b = append(b, cred...)
	b = append(b, coseBytes...)
	b = append(b, ext...)
	if s.editAuthData != nil {
		b = s.editAuthData(b)
	}
	return b
}

// object builds the complete attestation object.
func (a *authority) attestation(t testing.TB, s *attestSpec) []byte {
	t.Helper()
	signer := a
	if s.replaceRoot != nil {
		signer = s.replaceRoot
	}
	ad := s.authData(t)
	nonce := s.nonce
	if nonce == nil {
		n := nonceOf(ad, s.hash)
		nonce = n[:]
	}
	var exts []pkix.Extension
	switch {
	case s.nonceExt != nil:
		exts = append(exts, *s.nonceExt)
	case !s.omitNonce:
		exts = append(exts, nonceExtOf(derNonce(t, nonce)))
	}
	exts = append(exts, s.extraExts...)
	nb, na := s.notBefore, s.notAfter
	if nb.IsZero() {
		nb = testNow.Add(-time.Hour)
	}
	if na.IsZero() {
		na = testNow.Add(72 * time.Hour)
	}
	var pub any = &s.key.PublicKey
	if s.certKey != nil {
		pub = s.certKey
	}
	x5c := [][]byte{signer.credentialCert(t, pub, exts, nb, na), signer.inter.der}
	if s.editX5C != nil {
		x5c = s.editX5C(x5c)
	}
	receipt := s.receipt
	if receipt == nil {
		receipt = []byte("receipt-bytes-not-inspected")
	}
	format := s.format
	if format == "" {
		format = formatName
	}
	stmt := map[string]any{"x5c": x5c, "receipt": receipt}
	obj := map[string]any{"fmt": format, "attStmt": stmt, "authData": ad}
	for k := range s.omit {
		delete(obj, k)
		delete(stmt, k)
	}
	b, err := cbor.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// assertSpec describes one assertion object.
type assertSpec struct {
	app          AppIdentity
	hash         [32]byte
	key          *ecdsa.PrivateKey
	counter      uint32
	rpHash       *[32]byte
	extensions   []byte
	editAuthData func([]byte) []byte
	// sign replaces the signature computation.
	sign func(key *ecdsa.PrivateKey, authData []byte, hash [32]byte) []byte
	omit map[string]bool
}

func newAssertSpec(app AppIdentity, hash [32]byte, key *ecdsa.PrivateKey) *assertSpec {
	return &assertSpec{app: app, hash: hash, key: key, counter: 1}
}

// appleSign is the construction App Attest uses: ECDSA over SHA-256 of the
// nonce, the nonce being SHA-256(authenticatorData || clientDataHash).
func appleSign(t testing.TB) func(*ecdsa.PrivateKey, []byte, [32]byte) []byte {
	return func(key *ecdsa.PrivateKey, ad []byte, hash [32]byte) []byte {
		n := nonceOf(ad, hash)
		d := sha256.Sum256(n[:])
		return must(ecdsa.SignASN1(rand.Reader, key, d[:]))
	}
}

func (s *assertSpec) authData() []byte {
	rp := rpHashOf(s.app.TeamID, s.app.BundleID)
	if s.rpHash != nil {
		rp = *s.rpHash
	}
	var b []byte
	b = append(b, rp[:]...)
	b = append(b, 0x00)
	b = binary.BigEndian.AppendUint32(b, s.counter)
	b = append(b, s.extensions...)
	if s.editAuthData != nil {
		b = s.editAuthData(b)
	}
	return b
}

func assertion(t testing.TB, s *assertSpec) []byte {
	t.Helper()
	ad := s.authData()
	sign := s.sign
	if sign == nil {
		sign = appleSign(t)
	}
	obj := map[string]any{"signature": sign(s.key, ad, s.hash), "authenticatorData": ad}
	for k := range s.omit {
		delete(obj, k)
	}
	b, err := cbor.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// hashOf returns a distinct 32-byte client data hash per label.
func hashOf(label string) [32]byte { return sha256.Sum256([]byte("client data: " + label)) }

// oidAppleExtension is 1.2.840.113635.100.8.<n>, one of Apple's attestation extensions.
func oidAppleExtension(n int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, n}
}

// macosVerifier returns a Verifier for platform macos that trusts this
// authority's root, with the clock at testNow.
func (a *authority) macosVerifier() *Verifier {
	v := a.verifier()
	v.policy = requireMacOSKeyPolicy
	return v
}
