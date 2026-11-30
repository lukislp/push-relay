package appattest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
)

// verifyAssertion runs Apple's assertion steps in Apple's order; the numbers
// are the positions in the list on
// https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
// (docs/adapters/appattest.md reproduces it). Step 1, clientDataHash, is the
// caller's: it is the hash the core computed from the challenge and the
// request body.
func verifyAssertion(assertion []byte, hash [32]byte, publicKey []byte, id resolvedIdentity) error {
	obj, err := decodeAssertion(assertion)
	if err != nil {
		return err
	}
	pub, err := parsePublicKey(publicKey)
	if err != nil {
		return err
	}

	// Step 2: nonce = SHA-256(authenticatorData || clientDataHash).
	nonce := nonceOf(obj.AuthenticatorData, hash)

	// Step 3: the signature is valid for the nonce under the stored key.
	// App Attest signs like WebAuthn's ES256: the signature is an ASN.1 DER
	// ECDSA signature over SHA-256 of the signed bytes, and the signed bytes
	// are the nonce. The digest ECDSA verifies is therefore SHA-256(nonce), a
	// second hash. Verifying nonce itself as the digest is the tempting and
	// wrong construction (it is SHA-256 of authenticatorData || clientDataHash
	// signed directly).
	digest := sha256.Sum256(nonce[:])
	if !ecdsa.VerifyASN1(pub, digest[:], obj.Signature) {
		return ErrSignature
	}

	ad, err := parseAssertedData(obj.AuthenticatorData)
	if err != nil {
		return err
	}

	// Step 4: the RP ID hash is SHA-256 of "<team id>.<bundle id>".
	rp := sha256.Sum256([]byte(id.appID))
	if !equal(ad.rpIDHash[:], rp[:]) {
		return ErrRPID
	}

	// Step 5: the counter must exceed the previous one, or 0 on the first
	// assertion. A stateless verifier has no previous value: it can only
	// require more than 0, which every assertion of a key satisfies (the
	// first one carries 1). A replay is bounded by the challenge, not here.
	if ad.counter == 0 {
		return ErrCounter
	}

	// Step 6, the embedded challenge, is covered by the hash: it is
	// SHA-256(challenge || 0x0A || request body), and the core has already
	// verified the challenge's MAC and expiry.

	// Steps 7 and 8: validationCategory and bundleVersion, if present.
	return checkExtensions(ad.extensions)
}

// parsePublicKey parses the PublicKeyLen encoding: an uncompressed P-256 point
// on the curve.
func parsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) != PublicKeyLen {
		return nil, ErrPublicKey
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
	if err != nil {
		return nil, ErrPublicKey
	}
	return pub, nil
}
