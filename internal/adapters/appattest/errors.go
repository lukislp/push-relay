package appattest

import "github.com/lukislp/push-relay/internal/ports"

// Error is the type of every verification failure this package returns. Each
// failed step has its own value, so the application layer can map them with
// errors.Is. The text is a constant: it never contains input bytes,
// certificates or keys.
//
// Every failure but ErrIdentity is a verdict on the proof: the object the device
// sent does not verify. Those errors also match ports.ErrProofInvalid under
// errors.Is, which is how the application layer tells "the proof is wrong" (a
// refusal of the request) from "no verdict was possible" (unavailable). ErrIdentity
// is a fault of the relay's own configuration and does not match. A context error
// returned for a cancelled request is not an *Error and does not match either.
type Error struct {
	text string
	// proof is true for a failure that says the proof does not verify.
	proof bool
}

// Error returns the constant description of the failed step.
func (e *Error) Error() string { return e.text }

// Is makes a failed proof match ports.ErrProofInvalid.
func (e *Error) Is(target error) bool { return e.proof && target == ports.ErrProofInvalid }

func proofErr(text string) *Error { return &Error{text: text, proof: true} }

// The failures, one per step of Apple's verification procedure.
var (
	// ErrIdentity means the AppIdentity itself is unusable: an empty team or
	// bundle id, or an environment that is neither production nor
	// development. It is a configuration error, not a verdict on the device.
	ErrIdentity = &Error{text: "appattest: invalid app identity"}
	// ErrTooLarge means the object exceeds the size limit; it was not decoded.
	ErrTooLarge = proofErr("appattest: object too large")
	// ErrMalformed means the CBOR object cannot be decoded under the strict
	// rules, or a required member is missing or has the wrong type.
	ErrMalformed = proofErr("appattest: malformed object")
	// ErrFormat means the attestation statement format is not apple-appattest.
	ErrFormat = proofErr("appattest: unsupported attestation format")
	// ErrCertChain means the credential certificate does not chain to the
	// embedded Apple App Attestation Root CA, or a certificate cannot be read.
	ErrCertChain = proofErr("appattest: certificate chain not trusted")
	// ErrCertValidity means a certificate of the chain is expired or not yet
	// valid at the verifier's time (beyond the tolerated clock skew).
	ErrCertValidity = proofErr("appattest: certificate not valid at this time")
	// ErrNonceExtension means the credential certificate has no usable nonce
	// extension (OID 1.2.840.113635.100.8.2): missing or not the expected DER.
	ErrNonceExtension = proofErr("appattest: nonce extension missing or malformed")
	// ErrNonceMismatch means the nonce in the certificate is not
	// SHA-256(authData || clientDataHash): the attestation was made over a
	// different client data hash.
	ErrNonceMismatch = proofErr("appattest: nonce does not match the client data hash")
	// ErrAuthData means the authenticator data is truncated or does not have
	// the layout Apple documents.
	ErrAuthData = proofErr("appattest: malformed authenticator data")
	// ErrPublicKey means a public key is not a valid P-256 point, or the key in
	// the authenticator data is not the key of the credential certificate.
	ErrPublicKey = proofErr("appattest: invalid or mismatching public key")
	// ErrRPID means the relying party id hash is not SHA-256 of the app id
	// (team id, a period, bundle id).
	ErrRPID = proofErr("appattest: relying party id hash does not match the app")
	// ErrCounter means the sign counter is not what the step requires: zero in
	// an attestation, greater than zero in an assertion.
	ErrCounter = proofErr("appattest: unexpected sign counter")
	// ErrEnvironment means the aaguid is not the one of the expected
	// environment: a development attestation for a production identity, the
	// reverse, or an unknown value.
	ErrEnvironment = proofErr("appattest: environment mismatch")
	// ErrCredentialID means the credential id in the authenticator data is not
	// the key identifier derived from the credential certificate's key.
	ErrCredentialID = proofErr("appattest: credential id does not match the key identifier")
	// ErrExtensions means the extensions of the authenticator data
	// (apple_validation_category_01, apple_bundle_version_01) are malformed.
	ErrExtensions = proofErr("appattest: malformed authenticator data extensions")
	// ErrKeyPolicy means the credential certificate's key policy extension (OID
	// 1.2.840.113635.100.8.6, present on macOS only) is not what the platform the
	// attestation is verified for requires: present on ios, or missing, duplicated,
	// malformed or different from Apple's constant on macos.
	ErrKeyPolicy = proofErr("appattest: key policy not accepted for this platform")
	// ErrSignature means the assertion signature is not valid for the nonce
	// under the given public key.
	ErrSignature = proofErr("appattest: signature invalid")
)
