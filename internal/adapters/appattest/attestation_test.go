package appattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// attest verifies raw under the authority's verifier.
func attest(a *authority, raw []byte, hash [32]byte, app AppIdentity) ([]byte, error) {
	return a.verifier().VerifyAttestation(context.Background(), raw, hash, app)
}

// wantErr fails the test unless err is exactly the step's sentinel.
func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func TestAttestationAcceptsAValidObject(t *testing.T) {
	a := newAuthority(t)
	for name, tc := range map[string]struct {
		app    AppIdentity
		aaguid *[16]byte
	}{
		"production":          {app: prodApp()},
		"development":         {app: devApp()},
		"development sandbox": {app: devApp(), aaguid: &aaguidDevelopmentSandbox},
	} {
		t.Run(name, func(t *testing.T) {
			h := hashOf(name)
			s := newAttestSpec(t, tc.app, h)
			s.aaguid = tc.aaguid
			key, err := attest(a, a.attestation(t, s), h, tc.app)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(key, publicBytes(t, s.key)) {
				t.Fatal("returned key is not the attested key")
			}
		})
	}
}

func TestAttestedKeyIsAnUncompressedP256PointThatAssertionsParseBack(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("encoding")
	s := newAttestSpec(t, prodApp(), h)
	key, err := attest(a, a.attestation(t, s), h, prodApp())
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != PublicKeyLen || key[0] != 0x04 {
		t.Fatalf("key is %d bytes starting %#x, want %d bytes starting 0x04", len(key), key[0], PublicKeyLen)
	}
	// The core bounds the ticket's key to 16..256 bytes.
	if len(key) < 16 || len(key) > 256 {
		t.Fatal("key does not fit the ticket's bounds")
	}
	// Apple's key identifier is SHA-256 of exactly these bytes.
	if got := sha256.Sum256(key); !bytes.Equal(got[:], mustCredentialID(t, s)) {
		t.Fatal("SHA-256 of the key is not the key identifier")
	}
	// Round trip: an assertion made by the attested private key verifies with it.
	h2 := hashOf("renewal")
	as := assertion(t, newAssertSpec(prodApp(), h2, s.key))
	if err := a.verifier().VerifyAssertion(context.Background(), as, h2, key, prodApp()); err != nil {
		t.Fatalf("assertion with the returned key: %v", err)
	}
	parsed, err := parsePublicKey(key)
	if err != nil || !parsed.Equal(&s.key.PublicKey) {
		t.Fatalf("parsePublicKey: %v", err)
	}
}

func mustCredentialID(t testing.TB, s *attestSpec) []byte {
	t.Helper()
	ad := s.authData(t)
	return ad[attestBase : attestBase+keyIDLen]
}

func TestGeneratedAuthDataHasTheShapeOfApplesSample(t *testing.T) {
	// Apple's validation guide: rpIdHash 32, flags 1 (0x40), counter 4, aaguid
	// 16, credentialIdLength 2, credentialId 32, COSE key 77, then extensions.
	s := newAttestSpec(t, prodApp(), hashOf("shape"))
	ad := s.authData(t)
	if ad[32] != 0x40 {
		t.Fatalf("flags = %#x", ad[32])
	}
	if got := len(ad) - (32 + 1 + 4 + 16 + 2 + 32); got <= 77 {
		t.Fatalf("COSE key plus extensions = %d bytes, want 77 plus extensions", got)
	}
	d, err := parseAttestedData(ad)
	if err != nil {
		t.Fatal(err)
	}
	if len(ad)-attestBase-keyIDLen-len(d.extensions) != 77 {
		t.Fatal("the COSE key is not 77 bytes")
	}
}

// Step 1: the certificate chain.

func TestAttestationStep1ChainToTheTrustAnchor(t *testing.T) {
	a := newAuthority(t)
	other := newAuthority(t)
	h := hashOf("chain")

	t.Run("a chain to another root is rejected", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.replaceRoot = other
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertChain)
	})
	t.Run("a missing intermediate is rejected", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.editX5C = func(c [][]byte) [][]byte { return c[:1] }
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertChain)
	})
	t.Run("an intermediate of another root is rejected", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.editX5C = func(c [][]byte) [][]byte { return [][]byte{c[0], other.inter.der} }
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertChain)
	})
	t.Run("a leaf that is not a certificate is rejected", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.editX5C = func(c [][]byte) [][]byte { c[0] = []byte{0x30, 0x03, 0x01, 0x01, 0x00}; return c }
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertChain)
	})
	t.Run("an intermediate that is not a certificate is rejected", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.editX5C = func(c [][]byte) [][]byte { c[1] = []byte{0x01, 0x02}; return c }
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertChain)
	})
	t.Run("a leaf with a flipped signature bit is rejected", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.editX5C = func(c [][]byte) [][]byte { c[0][len(c[0])-1] ^= 1; return c }
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertChain)
	})
	t.Run("more than four certificates is not an App Attest chain", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.editX5C = func(c [][]byte) [][]byte { return append(c, c[1], c[1], c[1]) }
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrMalformed)
	})
	t.Run("a root listed in x5c adds no trust", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.replaceRoot = other
		s.editX5C = func(c [][]byte) [][]byte { return append(c, other.root.der) }
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertChain)
	})
}

func TestAttestationStep1CertificateValidity(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("validity")
	build := func(nb, na time.Time) []byte {
		s := newAttestSpec(t, prodApp(), h)
		s.notBefore, s.notAfter = nb, na
		return a.attestation(t, s)
	}
	for name, tc := range map[string]struct {
		nb, na time.Time
		want   error
	}{
		"valid for three days":                 {testNow.Add(-time.Hour), testNow.Add(71 * time.Hour), nil},
		"expired an hour ago":                  {testNow.Add(-73 * time.Hour), testNow.Add(-time.Hour), ErrCertValidity},
		"not valid for another hour":           {testNow.Add(time.Hour), testNow.Add(73 * time.Hour), ErrCertValidity},
		"expired within the skew is accepted":  {testNow.Add(-72 * time.Hour), testNow.Add(-(CertificateSkew - time.Minute)), nil},
		"expired beyond the skew is rejected":  {testNow.Add(-72 * time.Hour), testNow.Add(-(CertificateSkew + time.Minute)), ErrCertValidity},
		"starting within the skew is accepted": {testNow.Add(CertificateSkew - time.Minute), testNow.Add(72 * time.Hour), nil},
		"starting beyond the skew is rejected": {testNow.Add(CertificateSkew + time.Minute), testNow.Add(72 * time.Hour), ErrCertValidity},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := attest(a, build(tc.nb, tc.na), h, prodApp())
			if tc.want == nil && err != nil {
				t.Fatal(err)
			}
			if tc.want != nil {
				wantErr(t, err, tc.want)
			}
		})
	}

	t.Run("an expired intermediate is rejected", func(t *testing.T) {
		a2 := &authority{root: a.root, pool: a.pool}
		a2.inter = newCA(t, "Expired Intermediate", &a.root, testNow.AddDate(-2, 0, 0), testNow.Add(-time.Hour))
		s := newAttestSpec(t, prodApp(), h)
		_, err := a.verifier().VerifyAttestation(context.Background(), a2.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCertValidity)
	})
}

// Steps 2 to 4: the nonce.

func TestAttestationStep4NonceInTheCertificate(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("nonce")
	tests := map[string]struct {
		edit func(*attestSpec)
		want error
	}{
		"a random nonce": {func(s *attestSpec) { s.nonce = bytes.Repeat([]byte{7}, 32) }, ErrNonceMismatch},
		"a nonce over the authenticator data only": {func(s *attestSpec) {
			d := sha256.Sum256(s.authData(t))
			s.nonce = d[:]
		}, ErrNonceMismatch},
		"a nonce over the data without the hash": {func(s *attestSpec) {
			n := nonceOf(s.authData(t), [32]byte{})
			s.nonce = n[:]
		}, ErrNonceMismatch},
		"no nonce extension":       {func(s *attestSpec) { s.omitNonce = true }, ErrNonceExtension},
		"an empty extension value": {func(s *attestSpec) { e := nonceExtOf(nil); s.nonceExt = &e }, ErrNonceExtension},
		"not DER":                  {func(s *attestSpec) { e := nonceExtOf([]byte{1, 2, 3}); s.nonceExt = &e }, ErrNonceExtension},
		"a nonce of 31 bytes":      {func(s *attestSpec) { s.nonce = bytes.Repeat([]byte{7}, 31) }, ErrNonceExtension},
		"a nonce of 33 bytes":      {func(s *attestSpec) { s.nonce = bytes.Repeat([]byte{7}, 33) }, ErrNonceExtension},
		"trailing bytes after the sequence": {func(s *attestSpec) {
			n := nonceOf(s.authData(t), s.hash)
			e := nonceExtOf(append(derNonce(t, n[:]), 0x00))
			s.nonceExt = &e
		}, ErrNonceExtension},
		"the nonce without the explicit tag": {func(s *attestSpec) {
			n := nonceOf(s.authData(t), s.hash)
			e := nonceExtOf(must(derMarshal(struct{ N []byte }{n[:]})))
			s.nonceExt = &e
		}, ErrNonceExtension},
		"the nonce under another tag": {func(s *attestSpec) {
			n := nonceOf(s.authData(t), s.hash)
			e := nonceExtOf(must(derMarshal(struct {
				N []byte `asn1:"explicit,tag:2"`
			}{n[:]})))
			s.nonceExt = &e
		}, ErrNonceExtension},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s := newAttestSpec(t, prodApp(), h)
			tc.edit(s)
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			wantErr(t, err, tc.want)
		})
	}
}

func TestAttestationBindsToTheClientDataHash(t *testing.T) {
	a := newAuthority(t)
	body1 := []byte(`{"app":"x","token":"aa","server_id":"s1"}`)
	body2 := []byte(`{"app":"x","token":"bb","server_id":"s1"}`)
	body3 := []byte(`{"app":"x","token":"aa","server_id":"s2"}`)
	const challenge = "c1.k1.abc.def"
	h1 := core.AttestationHash(challenge, body1)
	s := newAttestSpec(t, prodApp(), h1)
	raw := a.attestation(t, s)

	if _, err := attest(a, raw, h1, prodApp()); err != nil {
		t.Fatalf("valid for its own hash: %v", err)
	}
	for name, h2 := range map[string][32]byte{
		"another push token":   core.AttestationHash(challenge, body2),
		"another server":       core.AttestationHash(challenge, body3),
		"another challenge":    core.AttestationHash("c1.k1.xyz.def", body1),
		"the zero hash":        {},
		"a single flipped bit": flipBit(h1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := attest(a, raw, h2, prodApp())
			wantErr(t, err, ErrNonceMismatch)
		})
	}
}

func flipBit(h [32]byte) [32]byte { h[31] ^= 1; return h }

// Step 5: the key identifier, derived from the certificate's key.

func TestAttestationStep5CredentialCertificateKeyMustBeP256(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("p384")
	s := newAttestSpec(t, prodApp(), h)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.certKey = &p384.PublicKey
	_, err = attest(a, a.attestation(t, s), h, prodApp())
	wantErr(t, err, ErrPublicKey)
}

// Step 6: the relying party id.

func TestAttestationStep6RPIDHash(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("rpid")
	raw := a.attestation(t, newAttestSpec(t, prodApp(), h))
	for name, app := range map[string]AppIdentity{
		"another team":                       {TeamID: "ZZZZZ99999", BundleID: testBundle, Environment: core.EnvProduction},
		"another bundle":                     {TeamID: testTeam, BundleID: "org.example.other", Environment: core.EnvProduction},
		"a bundle that extends the real one": {TeamID: testTeam, BundleID: testBundle + ".x", Environment: core.EnvProduction},
		"team and bundle swapped":            {TeamID: testBundle, BundleID: testTeam, Environment: core.EnvProduction},
	} {
		t.Run("verified for "+name, func(t *testing.T) {
			_, err := attest(a, raw, h, app)
			wantErr(t, err, ErrRPID)
		})
	}
	for name, hash := range map[string][32]byte{
		"another team":   rpHashOf("ZZZZZ99999", testBundle),
		"another bundle": rpHashOf(testTeam, "org.example.other"),
		"no separator":   sha256.Sum256([]byte(testTeam + testBundle)),
		"all zero":       {},
	} {
		t.Run("attested for "+name, func(t *testing.T) {
			s := newAttestSpec(t, prodApp(), h)
			rp := hash
			s.rpHash = &rp
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			wantErr(t, err, ErrRPID)
		})
	}
}

// Step 7: the counter.

func TestAttestationStep7CounterIsZero(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("counter")
	for _, c := range []uint32{1, 2, 256, 1 << 31, 0xFFFFFFFF} {
		s := newAttestSpec(t, prodApp(), h)
		s.counter = c
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrCounter)
	}
}

// Step 8: the aaguid and the environment.

func TestAttestationStep8AAGUIDNamesTheExpectedEnvironment(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("aaguid")
	t.Run("a development attestation for a production identity", func(t *testing.T) {
		raw := a.attestation(t, newAttestSpec(t, devApp(), h))
		_, err := attest(a, raw, h, prodApp())
		wantErr(t, err, ErrEnvironment)
	})
	t.Run("a production attestation for a development identity", func(t *testing.T) {
		raw := a.attestation(t, newAttestSpec(t, prodApp(), h))
		_, err := attest(a, raw, h, devApp())
		wantErr(t, err, ErrEnvironment)
	})
	t.Run("a sandbox attestation for a production identity", func(t *testing.T) {
		s := newAttestSpec(t, devApp(), h)
		s.aaguid = &aaguidDevelopmentSandbox
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrEnvironment)
	})
	for name, g := range map[string][16]byte{
		"all zero":                               {},
		"appattest with a seventh non-zero byte": {'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't', 0, 0, 0, 0, 0, 0, 1},
		"appattest in capitals":                  {'A', 'P', 'P', 'A', 'T', 'T', 'E', 'S', 'T'},
		"appattestdevelo":                        {'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't', 'd', 'e', 'v', 'e', 'l', 'o', 0},
	} {
		for _, app := range []AppIdentity{prodApp(), devApp()} {
			t.Run("an unknown aaguid: "+name+" for "+string(app.Environment), func(t *testing.T) {
				s := newAttestSpec(t, app, h)
				s.aaguid = &g
				_, err := attest(a, a.attestation(t, s), h, app)
				wantErr(t, err, ErrEnvironment)
			})
		}
	}
	t.Run("an identity without a known environment", func(t *testing.T) {
		raw := a.attestation(t, newAttestSpec(t, prodApp(), h))
		for _, env := range []core.Environment{"", "staging", "Production"} {
			app := prodApp()
			app.Environment = env
			_, err := attest(a, raw, h, app)
			wantErr(t, err, ErrIdentity)
		}
	})
	t.Run("an identity without team or bundle", func(t *testing.T) {
		raw := a.attestation(t, newAttestSpec(t, prodApp(), h))
		for _, app := range []AppIdentity{
			{BundleID: testBundle, Environment: core.EnvProduction},
			{TeamID: testTeam, Environment: core.EnvProduction},
		} {
			_, err := attest(a, raw, h, app)
			wantErr(t, err, ErrIdentity)
		}
	})
}

// Step 9: the credential id.

func TestAttestationStep9CredentialIDIsTheKeyIdentifier(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("credid")
	other := sha256.Sum256(publicBytes(t, mustKey(t)))
	for name, tc := range map[string]struct {
		id   []byte
		want error
	}{
		"the identifier of another key": {other[:], ErrCredentialID},
		"all zero":                      {make([]byte, 32), ErrCredentialID},
		"31 bytes":                      {other[:31], ErrAuthData},
		"33 bytes":                      {append(append([]byte{}, other[:]...), 0), ErrAuthData},
		"empty":                         {[]byte{}, ErrAuthData},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAttestSpec(t, prodApp(), h)
			s.credentialID = tc.id
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			wantErr(t, err, tc.want)
		})
	}
}

func TestAttestationCredentialKeyInTheAuthenticatorData(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("cose")
	otherKey := publicBytes(t, mustKey(t))
	for name, edit := range map[string]func(*coseKey){
		"the key of another device": func(k *coseKey) { k.X, k.Y = otherKey[1:33], otherKey[33:] },
		"another curve":             func(k *coseKey) { k.Crv = 2 },
		"another algorithm":         func(k *coseKey) { k.Alg = -257 },
		"another key type":          func(k *coseKey) { k.Kty = 1 },
		"a short x":                 func(k *coseKey) { k.X = k.X[:31] },
		"no y":                      func(k *coseKey) { k.Y = nil },
	} {
		t.Run(name, func(t *testing.T) {
			s := newAttestSpec(t, prodApp(), h)
			s.cose = edit
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			wantErr(t, err, ErrPublicKey)
		})
	}
}

// Steps 10 and 11: the extensions.

func TestAttestationExtensions(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("ext")
	for name, tc := range map[string]struct {
		ext  []byte
		want error
	}{
		"none":                              {[]byte{}, nil},
		"an unsigned category":              {mapOf(kv(tstr(extValidationCategory), uintv(1)), kv(tstr(extBundleVersion), tstr("2.0"))), nil},
		"a category alone":                  {mapOf(kv(tstr(extValidationCategory), bstr([]byte{1, 0, 0, 0}))), nil},
		"another known value":               {mapOf(kv(tstr(extValidationCategory), bstr([]byte{9, 0, 0, 0}))), nil},
		"an unknown key":                    {mapOf(kv(tstr("future_key"), uintv(7))), nil},
		"a category of three bytes":         {mapOf(kv(tstr(extValidationCategory), bstr([]byte{1, 0, 0}))), ErrExtensions},
		"a category above 32 bits":          {mapOf(kv(tstr(extValidationCategory), []byte{0x1b, 0, 0, 0, 1, 0, 0, 0, 0})), ErrExtensions},
		"a category that is text":           {mapOf(kv(tstr(extValidationCategory), tstr("1"))), ErrExtensions},
		"a bundle version that is a number": {mapOf(kv(tstr(extBundleVersion), uintv(1))), ErrExtensions},
		"a bundle version that is too long": {mapOf(kv(tstr(extBundleVersion), tstr(string(bytes.Repeat([]byte("1"), maxBundleVersionLen+1))))), ErrExtensions},
		"extensions that are not a map":     {uintv(1), ErrExtensions},
		"a map followed by more bytes":      {append(mapOf(kv(tstr(extBundleVersion), tstr("1"))), 0x00), ErrExtensions},
		"a duplicate key":                   {mapOf(kv(tstr(extBundleVersion), tstr("1")), kv(tstr(extBundleVersion), tstr("2"))), ErrExtensions},
		"an indefinite-length map":          {[]byte{0xbf, 0xff}, ErrExtensions},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAttestSpec(t, prodApp(), h)
			s.extensions = tc.ext
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantErr(t, err, tc.want)
		})
	}
}

// Truncated authenticator data at every boundary.

func TestAttestationTruncatedAuthDataIsRejectedAtEveryLength(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("truncate")
	full := newAttestSpec(t, prodApp(), h).authData(t)
	// The authenticator data is complete without extensions: the COSE key
	// ends at attestBase + keyIDLen + 77.
	keyEnd := attestBase + keyIDLen + 77
	if len(full) <= keyEnd {
		t.Fatal("test data has no extensions")
	}
	for n := 0; n < len(full); n++ {
		s := newAttestSpec(t, prodApp(), h)
		s.editAuthData = func(b []byte) []byte { return b[:n] }
		// The nonce is computed over the truncated bytes, so only the layout fails.
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		switch {
		case n == keyEnd:
			// Extensions are optional: this is a complete authenticator data.
			if err != nil {
				t.Fatalf("length %d (key end): %v", n, err)
			}
		case n == 0:
			// An empty authData member is a missing member.
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("length 0: error = %v, want ErrMalformed", err)
			}
		case n < keyEnd:
			if !errors.Is(err, ErrAuthData) {
				t.Fatalf("length %d: error = %v, want ErrAuthData", n, err)
			}
		default:
			wantErr(t, err, ErrExtensions)
		}
	}
}

func TestAttestationTrailingBytesAfterTheExtensionsAreRejected(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("trailing")
	s := newAttestSpec(t, prodApp(), h)
	s.editAuthData = func(b []byte) []byte { return append(b, 0x00) }
	_, err := attest(a, a.attestation(t, s), h, prodApp())
	wantErr(t, err, ErrExtensions)
}

// The object itself.

func TestAttestationFormatAndMembers(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("object")
	t.Run("another format", func(t *testing.T) {
		for _, f := range []string{"packed", "none", "Apple-AppAttest", "apple-appattest "} {
			s := newAttestSpec(t, prodApp(), h)
			s.format = f
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			wantErr(t, err, ErrFormat)
		}
	})
	for _, member := range []string{"fmt", "attStmt", "authData", "x5c", "receipt"} {
		t.Run("missing "+member, func(t *testing.T) {
			s := newAttestSpec(t, prodApp(), h)
			s.omit = map[string]bool{member: true}
			_, err := attest(a, a.attestation(t, s), h, prodApp())
			wantErr(t, err, ErrMalformed)
		})
	}
	t.Run("an empty receipt", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.receipt = []byte{}
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrMalformed)
	})
	t.Run("the receipt is not inspected beyond its presence", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.receipt = []byte{0xff}
		if _, err := attest(a, a.attestation(t, s), h, prodApp()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAttestationInputSize(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("size")
	t.Run("one byte over the limit is not decoded", func(t *testing.T) {
		_, err := attest(a, make([]byte, MaxAttestationBytes+1), h, prodApp())
		wantErr(t, err, ErrTooLarge)
	})
	t.Run("a valid object padded beyond the limit is not decoded", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.receipt = make([]byte, MaxAttestationBytes)
		_, err := attest(a, a.attestation(t, s), h, prodApp())
		wantErr(t, err, ErrTooLarge)
	})
	t.Run("exactly the limit is decoded", func(t *testing.T) {
		_, err := attest(a, make([]byte, MaxAttestationBytes), h, prodApp())
		wantErr(t, err, ErrMalformed)
	})
	t.Run("empty and nil input", func(t *testing.T) {
		for _, in := range [][]byte{nil, {}} {
			_, err := attest(a, in, h, prodApp())
			wantErr(t, err, ErrMalformed)
		}
	})
	t.Run("a real-sized object fits the limit", func(t *testing.T) {
		s := newAttestSpec(t, prodApp(), h)
		s.receipt = make([]byte, 4096)
		raw := a.attestation(t, s)
		if len(raw) > MaxAttestationBytes/2 {
			t.Fatalf("a %d-byte receipt makes a %d-byte object: limit is too tight", 4096, len(raw))
		}
		if _, err := attest(a, raw, h, prodApp()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAttestationContextAndClock(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("ctx")
	raw := a.attestation(t, newAttestSpec(t, prodApp(), h))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.verifier().VerifyAttestation(ctx, raw, h, prodApp()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context: error = %v", err)
	}
	// A later clock makes the same object stale.
	late := newWithRoots(testClock{testNow.Add(100 * time.Hour)}, a.pool)
	if _, err := late.VerifyAttestation(context.Background(), raw, h, prodApp()); !errors.Is(err, ErrCertValidity) {
		t.Fatalf("late clock: error = %v", err)
	}
}
