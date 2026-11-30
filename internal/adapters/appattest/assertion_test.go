package appattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

func assertWith(a *authority, raw []byte, hash [32]byte, key []byte, app AppIdentity) error {
	return a.verifier().VerifyAssertion(context.Background(), raw, hash, key, app)
}

func TestAssertionAcceptsAValidObject(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	h := hashOf("assert")
	for name, tc := range map[string]struct {
		counter uint32
		ext     []byte
	}{
		"the first assertion":                {counter: 1},
		"a later assertion":                  {counter: 4711},
		"the largest counter":                {counter: 0xFFFFFFFF},
		"with Apple's extensions":            {counter: 1, ext: defaultExtensions(t)},
		"with extensions of a uint category": {counter: 1, ext: mapOf(kv(tstr(extValidationCategory), uintv(1)))},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAssertSpec(prodApp(), h, key)
			s.counter, s.extensions = tc.counter, tc.ext
			if err := assertWith(a, assertion(t, s), h, publicBytes(t, key), prodApp()); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("in the development environment", func(t *testing.T) {
		s := newAssertSpec(devApp(), h, key)
		if err := assertWith(a, assertion(t, s), h, publicBytes(t, key), devApp()); err != nil {
			t.Fatal(err)
		}
	})
}

// Step 2 and 3: the nonce and the signature.

func TestAssertionStep3SignatureConstruction(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	pub := publicBytes(t, key)
	h := hashOf("sign")
	spec := func(sign func(*ecdsa.PrivateKey, []byte, [32]byte) []byte) *assertSpec {
		s := newAssertSpec(prodApp(), h, key)
		s.sign = sign
		return s
	}
	signDigest := func(digest []byte) []byte {
		return must(ecdsa.SignASN1(rand.Reader, key, digest))
	}

	t.Run("the right construction: ECDSA over SHA-256 of the nonce", func(t *testing.T) {
		if err := assertWith(a, assertion(t, spec(appleSign(t))), h, pub, prodApp()); err != nil {
			t.Fatal(err)
		}
	})
	wrong := map[string]func(*ecdsa.PrivateKey, []byte, [32]byte) []byte{
		// The nonce used as the digest itself: the tempting construction.
		"the nonce signed as the digest": func(_ *ecdsa.PrivateKey, ad []byte, hh [32]byte) []byte {
			n := nonceOf(ad, hh)
			return signDigest(n[:])
		},
		// SHA-256 of the authenticator data alone.
		"the authenticator data without the hash": func(_ *ecdsa.PrivateKey, ad []byte, _ [32]byte) []byte {
			d := sha256.Sum256(ad)
			dd := sha256.Sum256(d[:])
			return signDigest(dd[:])
		},
		// The client data hash alone.
		"the client data hash without the authenticator data": func(_ *ecdsa.PrivateKey, _ []byte, hh [32]byte) []byte {
			d := sha256.Sum256(hh[:])
			return signDigest(d[:])
		},
		// Hash order reversed: clientDataHash || authenticatorData.
		"the concatenation in the wrong order": func(_ *ecdsa.PrivateKey, ad []byte, hh [32]byte) []byte {
			n := sha256.Sum256(append(append([]byte{}, hh[:]...), ad...))
			d := sha256.Sum256(n[:])
			return signDigest(d[:])
		},
		// A third hash round.
		"the nonce hashed twice": func(_ *ecdsa.PrivateKey, ad []byte, hh [32]byte) []byte {
			n := nonceOf(ad, hh)
			d1 := sha256.Sum256(n[:])
			d2 := sha256.Sum256(d1[:])
			return signDigest(d2[:])
		},
	}
	for name, sign := range wrong {
		t.Run(name, func(t *testing.T) {
			wantErr(t, assertWith(a, assertion(t, spec(sign)), h, pub, prodApp()), ErrSignature)
		})
	}

	t.Run("a signature by another key", func(t *testing.T) {
		impostor := mustKey(t)
		s := newAssertSpec(prodApp(), h, impostor)
		wantErr(t, assertWith(a, assertion(t, s), h, pub, prodApp()), ErrSignature)
	})
	t.Run("a signature that is not DER", func(t *testing.T) {
		s := spec(func(k *ecdsa.PrivateKey, ad []byte, hh [32]byte) []byte {
			sig := appleSign(t)(k, ad, hh)
			return sig[:len(sig)-1]
		})
		wantErr(t, assertWith(a, assertion(t, s), h, pub, prodApp()), ErrSignature)
	})
	t.Run("a signature with trailing bytes", func(t *testing.T) {
		s := spec(func(k *ecdsa.PrivateKey, ad []byte, hh [32]byte) []byte {
			return append(appleSign(t)(k, ad, hh), 0x00)
		})
		wantErr(t, assertWith(a, assertion(t, s), h, pub, prodApp()), ErrSignature)
	})
	t.Run("a signature of 64 raw bytes instead of DER", func(t *testing.T) {
		s := spec(func(_ *ecdsa.PrivateKey, _ []byte, _ [32]byte) []byte { return make([]byte, 64) })
		wantErr(t, assertWith(a, assertion(t, s), h, pub, prodApp()), ErrSignature)
	})
	t.Run("both S forms of one signature are valid: the standard has no low-S rule", func(t *testing.T) {
		s := spec(func(k *ecdsa.PrivateKey, ad []byte, hh [32]byte) []byte {
			return flipS(t, appleSign(t)(k, ad, hh))
		})
		if err := assertWith(a, assertion(t, s), h, pub, prodApp()); err != nil {
			t.Fatalf("n-s form rejected: %v", err)
		}
	})
	t.Run("the signature covers the authenticator data", func(t *testing.T) {
		s := newAssertSpec(prodApp(), h, key)
		raw := assertion(t, s)
		// The counter is the 37-byte data's bytes 33..36: change it after signing.
		tampered := bytes.Replace(raw, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2}, 1)
		if bytes.Equal(tampered, raw) {
			t.Fatal("test did not tamper")
		}
		wantErr(t, assertWith(a, tampered, h, pub, prodApp()), ErrSignature)
	})
}

// flipS turns (r, s) into (r, n-s), the other valid form of the signature.
func flipS(t *testing.T, sig []byte) []byte {
	t.Helper()
	r, s := parseDER(t, sig)
	s = new(big.Int).Sub(elliptic.P256().Params().N, s)
	return must(derMarshal(struct{ R, S *big.Int }{r, s}))
}

func parseDER(t *testing.T, sig []byte) (r, s *big.Int) {
	t.Helper()
	var v struct{ R, S *big.Int }
	if rest, err := asn1Unmarshal(sig, &v); err != nil || len(rest) != 0 {
		t.Fatalf("signature is not DER: %v", err)
	}
	return v.R, v.S
}

func TestAssertionBindsToTheClientDataHash(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	pub := publicBytes(t, key)
	const challenge = "c1.k1.abc.def"
	body1 := []byte(`{"token":"aa","server_id":"s1"}`)
	h1 := core.AttestationHash(challenge, body1)
	raw := assertion(t, newAssertSpec(prodApp(), h1, key))
	if err := assertWith(a, raw, h1, pub, prodApp()); err != nil {
		t.Fatal(err)
	}
	for name, h2 := range map[string][32]byte{
		"another push token": core.AttestationHash(challenge, []byte(`{"token":"bb","server_id":"s1"}`)),
		"another server":     core.AttestationHash(challenge, []byte(`{"token":"aa","server_id":"s2"}`)),
		"another challenge":  core.AttestationHash("c1.k1.other.def", body1),
		"the zero hash":      {},
		"one flipped bit":    flipBit(h1),
	} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, assertWith(a, raw, h2, pub, prodApp()), ErrSignature)
		})
	}
}

func TestAssertionRejectsAnotherKey(t *testing.T) {
	a := newAuthority(t)
	h := hashOf("key")
	raw := assertion(t, newAssertSpec(prodApp(), h, mustKey(t)))
	wantErr(t, assertWith(a, raw, h, publicBytes(t, mustKey(t)), prodApp()), ErrSignature)
}

// Step 4: the RP ID.

func TestAssertionStep4RPIDHash(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	pub := publicBytes(t, key)
	h := hashOf("rpid")
	raw := assertion(t, newAssertSpec(prodApp(), h, key))
	for name, app := range map[string]AppIdentity{
		"another team":   {TeamID: "ZZZZZ99999", BundleID: testBundle, Environment: core.EnvProduction},
		"another bundle": {TeamID: testTeam, BundleID: "org.example.other", Environment: core.EnvProduction},
	} {
		t.Run("verified for "+name, func(t *testing.T) {
			wantErr(t, assertWith(a, raw, h, pub, app), ErrRPID)
		})
	}
	for name, hash := range map[string][32]byte{
		"another team":   rpHashOf("ZZZZZ99999", testBundle),
		"another bundle": rpHashOf(testTeam, "org.example.other"),
		"all zero":       {},
	} {
		t.Run("asserted for "+name, func(t *testing.T) {
			s := newAssertSpec(prodApp(), h, key)
			rp := hash
			s.rpHash = &rp
			wantErr(t, assertWith(a, assertion(t, s), h, pub, prodApp()), ErrRPID)
		})
	}
}

// Step 5: the counter.

func TestAssertionStep5CounterIsGreaterThanZero(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	h := hashOf("counter")
	s := newAssertSpec(prodApp(), h, key)
	s.counter = 0
	wantErr(t, assertWith(a, assertion(t, s), h, publicBytes(t, key), prodApp()), ErrCounter)
}

// Steps 7 and 8: the extensions.

func TestAssertionExtensions(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	h := hashOf("ext")
	for name, ext := range map[string][]byte{
		"a category of three bytes":         mapOf(kv(tstr(extValidationCategory), bstr([]byte{1, 0, 0}))),
		"a bundle version that is a number": mapOf(kv(tstr(extBundleVersion), uintv(1))),
		"bytes that are no map":             {0xff},
		"a truncated map":                   {0xa1, 0x77},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAssertSpec(prodApp(), h, key)
			s.extensions = ext
			wantErr(t, assertWith(a, assertion(t, s), h, publicBytes(t, key), prodApp()), ErrExtensions)
		})
	}
}

// Truncated authenticator data.

func TestAssertionTruncatedAuthenticatorDataIsRejectedAtEveryLength(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	h := hashOf("truncate")
	for n := 0; n < assertionBase; n++ {
		s := newAssertSpec(prodApp(), h, key)
		s.editAuthData = func(b []byte) []byte { return b[:n] }
		err := assertWith(a, assertion(t, s), h, publicBytes(t, key), prodApp())
		if n == 0 {
			wantErr(t, err, ErrMalformed)
			continue
		}
		if !errors.Is(err, ErrAuthData) {
			t.Fatalf("length %d: error = %v, want ErrAuthData", n, err)
		}
	}
	// 37 bytes is complete.
	s := newAssertSpec(prodApp(), h, key)
	s.editAuthData = func(b []byte) []byte { return b[:assertionBase] }
	if err := assertWith(a, assertion(t, s), h, publicBytes(t, key), prodApp()); err != nil {
		t.Fatal(err)
	}
}

// The public key input.

func TestAssertionPublicKeyInput(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	h := hashOf("pubkey")
	raw := assertion(t, newAssertSpec(prodApp(), h, key))
	good := publicBytes(t, key)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	offCurve := append([]byte{0x04}, bytes.Repeat([]byte{1}, 64)...)
	compressed := elliptic.MarshalCompressed(elliptic.P256(), key.X, key.Y)
	for name, in := range map[string][]byte{
		"nil":                     nil,
		"empty":                   {},
		"64 bytes":                good[:64],
		"66 bytes":                append(append([]byte{}, good...), 0),
		"compressed":              compressed,
		"a point off the curve":   offCurve,
		"all zero":                make([]byte, PublicKeyLen),
		"a P-384 point":           must(p384.PublicKey.Bytes()),
		"without the 0x04 prefix": append([]byte{0x05}, good[1:]...),
	} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, assertWith(a, raw, h, in, prodApp()), ErrPublicKey)
		})
	}
}

// The object.

func TestAssertionMembersAndSize(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	pub := publicBytes(t, key)
	h := hashOf("object")
	for _, member := range []string{"signature", "authenticatorData"} {
		t.Run("missing "+member, func(t *testing.T) {
			s := newAssertSpec(prodApp(), h, key)
			s.omit = map[string]bool{member: true}
			wantErr(t, assertWith(a, assertion(t, s), h, pub, prodApp()), ErrMalformed)
		})
	}
	t.Run("one byte over the limit is not decoded", func(t *testing.T) {
		wantErr(t, assertWith(a, make([]byte, MaxAssertionBytes+1), h, pub, prodApp()), ErrTooLarge)
	})
	t.Run("a valid object padded beyond the limit is not decoded", func(t *testing.T) {
		s := newAssertSpec(prodApp(), h, key)
		s.extensions = mapOf(kv(tstr("pad"), bstr(make([]byte, MaxAssertionBytes))))
		wantErr(t, assertWith(a, assertion(t, s), h, pub, prodApp()), ErrTooLarge)
	})
	t.Run("exactly the limit is decoded", func(t *testing.T) {
		wantErr(t, assertWith(a, make([]byte, MaxAssertionBytes), h, pub, prodApp()), ErrMalformed)
	})
	t.Run("empty and nil input", func(t *testing.T) {
		for _, in := range [][]byte{nil, {}} {
			wantErr(t, assertWith(a, in, h, pub, prodApp()), ErrMalformed)
		}
	})
	t.Run("a real assertion is far below the limit", func(t *testing.T) {
		raw := assertion(t, newAssertSpec(prodApp(), h, key))
		if len(raw) > MaxAssertionBytes/4 {
			t.Fatalf("a %d-byte assertion: limit is too tight", len(raw))
		}
	})
	t.Run("an attestation object is not an assertion", func(t *testing.T) {
		att := a.attestation(t, newAttestSpec(t, prodApp(), h))
		wantErr(t, assertWith(a, att, h, pub, prodApp()), ErrMalformed)
	})
	t.Run("an invalid identity", func(t *testing.T) {
		raw := assertion(t, newAssertSpec(prodApp(), h, key))
		wantErr(t, assertWith(a, raw, h, pub, AppIdentity{}), ErrIdentity)
	})
	t.Run("a canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := a.verifier().VerifyAssertion(ctx, assertion(t, newAssertSpec(prodApp(), h, key)), h, pub, prodApp())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	})
}

// A replayed assertion verifies again: the counter cannot be tracked (see
// docs/adapters/appattest.md). The test pins the accepted limit so a change of
// it is a conscious one.
func TestAssertionReplayWithTheSameHashIsAcceptedByAStatelessVerifier(t *testing.T) {
	a := newAuthority(t)
	key := mustKey(t)
	h := hashOf("replay")
	raw := assertion(t, newAssertSpec(prodApp(), h, key))
	for range 3 {
		if err := assertWith(a, raw, h, publicBytes(t, key), prodApp()); err != nil {
			t.Fatal(err)
		}
	}
}
