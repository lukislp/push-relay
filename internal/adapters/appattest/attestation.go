package appattest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"time"
)

// oidNonce is the credential certificate extension that carries the nonce
// (Apple: OID 1.2.840.113635.100.8.2).
var oidNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// verifyAttestation runs Apple's attestation steps in Apple's order; the step
// numbers in the comments are the positions in the list on
// https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
// (docs/adapters/appattest.md reproduces it).
func (v *Verifier) verifyAttestation(attestation []byte, hash [32]byte, id resolvedIdentity) ([]byte, error) {
	obj, err := decodeAttestation(attestation)
	if err != nil {
		return nil, err
	}

	// Step 1: the x5c chain, from the credential certificate to Apple's root.
	leaf, err := v.verifyChain(obj.AttStmt.X5C)
	if err != nil {
		return nil, err
	}

	// Steps 2 and 3: nonce = SHA-256(authData || clientDataHash).
	nonce := nonceOf(obj.AuthData, hash)

	// Step 4: the credential certificate's nonce extension equals the nonce.
	got, err := certificateNonce(leaf)
	if err != nil {
		return nil, err
	}
	if !equal(got, nonce[:]) {
		return nil, ErrNonceMismatch
	}

	// Step 5: the SHA-256 of the credential certificate's public key is the
	// key identifier. No key identifier is sent, so it is derived here and
	// compared with the credential id in step 9.
	publicKey, err := certificatePublicKey(leaf)
	if err != nil {
		return nil, err
	}
	keyID := sha256.Sum256(publicKey)

	ad, err := parseAttestedData(obj.AuthData)
	if err != nil {
		return nil, err
	}

	// Step 6: the RP ID hash is SHA-256 of "<team id>.<bundle id>".
	rp := sha256.Sum256([]byte(id.appID))
	if !equal(ad.rpIDHash[:], rp[:]) {
		return nil, ErrRPID
	}

	// Step 7: the counter of an attestation is 0.
	if ad.counter != 0 {
		return nil, ErrCounter
	}

	// Step 8: the aaguid names the expected environment.
	if !aaguidMatches(id.env, ad.aaguid) {
		return nil, ErrEnvironment
	}

	// Step 9: the credential id is the key identifier.
	if !equal(ad.credentialID, keyID[:]) {
		return nil, ErrCredentialID
	}

	// Not an Apple step: the COSE key in the authenticator data is the key of
	// the credential certificate. Apple's list never compares them, but the
	// two are meant to be the same key, and a verifier that returns one while
	// the other is what the nonce signed over should not have to guess.
	if err := coseMatches(ad.key, publicKey); err != nil {
		return nil, err
	}

	// Steps 10 and 11: apple_validation_category_01 and
	// apple_bundle_version_01 in the extensions.
	if err := checkExtensions(ad.extensions); err != nil {
		return nil, err
	}

	// Not an Apple step: the platform's key policy of the credential certificate.
	if err := v.policy(leaf); err != nil {
		return nil, err
	}
	return publicKey, nil
}

// nonceOf is SHA-256(authenticatorData || clientDataHash), the nonce both of
// Apple's procedures use.
func nonceOf(authData []byte, clientDataHash [32]byte) [32]byte {
	h := sha256.New()
	h.Write(authData)
	h.Write(clientDataHash[:])
	var n [32]byte
	h.Sum(n[:0])
	return n
}

// verifyChain verifies the credential certificate (the first element) against
// the trust anchor through the remaining elements as intermediates, and
// returns it.
//
// Time: the chain is validated at the verifier's clock. Apple's credential
// certificates are valid for three days only (the sample in Apple's validation
// guide: 2026-04-20 18:13:12 to 2026-04-23 18:13:12 UTC), and the relay
// attests a device right after the device attested its key, so "now" is the
// right instant. CertificateSkew tolerates a verifier clock that is slightly
// off by validating at the nearest instant inside the leaf's window.
func (v *Verifier) verifyChain(x5c [][]byte) (*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(x5c[0])
	if err != nil {
		return nil, ErrCertChain
	}
	intermediates := x509.NewCertPool()
	for _, der := range x5c[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrCertChain
		}
		intermediates.AddCert(c)
	}

	now := v.clock.Now()
	if now.Add(CertificateSkew).Before(leaf.NotBefore) || now.Add(-CertificateSkew).After(leaf.NotAfter) {
		return nil, ErrCertValidity
	}
	at := clampTime(now, leaf.NotBefore, leaf.NotAfter)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: intermediates,
		CurrentTime:   at,
		// Apple's leaf carries a private extended key usage (1.2.840.113635.
		// 100.4.24); there is no server or client authentication purpose to ask for.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			return nil, ErrCertValidity
		}
		return nil, ErrCertChain
	}
	return leaf, nil
}

func clampTime(t, lo, hi time.Time) time.Time {
	if t.Before(lo) {
		return lo
	}
	if t.After(hi) {
		return hi
	}
	return t
}

// nonceExtension is the DER of the extension value: a SEQUENCE holding the
// nonce as an OCTET STRING inside an explicit context tag 1.
type nonceExtension struct {
	Nonce []byte `asn1:"explicit,tag:1"`
}

// certificateNonce extracts the nonce from the credential certificate: "a
// DER-encoded ASN.1 sequence. Decode the sequence and extract the single octet
// string that it contains."
func certificateNonce(leaf *x509.Certificate) ([]byte, error) {
	var value []byte
	found := false
	for _, e := range leaf.Extensions {
		if e.Id.Equal(oidNonce) {
			if found {
				return nil, ErrNonceExtension
			}
			found, value = true, e.Value
		}
	}
	if !found {
		return nil, ErrNonceExtension
	}
	var ext nonceExtension
	rest, err := asn1.Unmarshal(value, &ext)
	if err != nil || len(rest) != 0 || len(ext.Nonce) != sha256.Size {
		return nil, ErrNonceExtension
	}
	return ext.Nonce, nil
}

// certificatePublicKey returns the credential certificate's key as an
// uncompressed P-256 point. Anything else, or a point that is not on the
// curve, is rejected.
func certificatePublicKey(leaf *x509.Certificate) ([]byte, error) {
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrPublicKey
	}
	b, err := pub.Bytes()
	if err != nil || len(b) != PublicKeyLen {
		return nil, ErrPublicKey
	}
	return b, nil
}

// coseMatches checks that the COSE key is an ES256 key on P-256 and is the
// point publicKey (65 bytes: 0x04, X, Y).
func coseMatches(k coseKey, publicKey []byte) error {
	if k.Kty != coseKtyEC2 || k.Alg != coseAlgES256 || k.Crv != coseCrvP256 || len(k.X) != 32 || len(k.Y) != 32 {
		return ErrPublicKey
	}
	if !equal(k.X, publicKey[1:33]) || !equal(k.Y, publicKey[33:]) {
		return ErrPublicKey
	}
	return nil
}
