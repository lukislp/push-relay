package appattest

// Error is the type of every verification failure this package returns. Each
// failed step has its own value, so the application layer can map them with
// errors.Is. The text is a constant: it never contains input bytes,
// certificates or keys.
type Error struct {
	text string
}

// Error returns the constant description of the failed step.
func (e *Error) Error() string { return e.text }

// The failures, one per step of Apple's verification procedure.
var (
	// ErrIdentity means the AppIdentity itself is unusable: an empty team or
	// bundle id, or an environment that is neither production nor
	// development. It is a configuration error, not a verdict on the device.
	ErrIdentity = &Error{"appattest: invalid app identity"}
	// ErrTooLarge means the object exceeds the size limit; it was not decoded.
	ErrTooLarge = &Error{"appattest: object too large"}
	// ErrMalformed means the CBOR object cannot be decoded under the strict
	// rules, or a required member is missing or has the wrong type.
	ErrMalformed = &Error{"appattest: malformed object"}
	// ErrFormat means the attestation statement format is not apple-appattest.
	ErrFormat = &Error{"appattest: unsupported attestation format"}
	// ErrCertChain means the credential certificate does not chain to the
	// embedded Apple App Attestation Root CA, or a certificate cannot be read.
	ErrCertChain = &Error{"appattest: certificate chain not trusted"}
	// ErrCertValidity means a certificate of the chain is expired or not yet
	// valid at the verifier's time (beyond the tolerated clock skew).
	ErrCertValidity = &Error{"appattest: certificate not valid at this time"}
	// ErrNonceExtension means the credential certificate has no usable nonce
	// extension (OID 1.2.840.113635.100.8.2): missing or not the expected DER.
	ErrNonceExtension = &Error{"appattest: nonce extension missing or malformed"}
	// ErrNonceMismatch means the nonce in the certificate is not
	// SHA-256(authData || clientDataHash): the attestation was made over a
	// different client data hash.
	ErrNonceMismatch = &Error{"appattest: nonce does not match the client data hash"}
	// ErrAuthData means the authenticator data is truncated or does not have
	// the layout Apple documents.
	ErrAuthData = &Error{"appattest: malformed authenticator data"}
	// ErrPublicKey means a public key is not a valid P-256 point, or the key in
	// the authenticator data is not the key of the credential certificate.
	ErrPublicKey = &Error{"appattest: invalid or mismatching public key"}
	// ErrRPID means the relying party id hash is not SHA-256 of the app id
	// (team id, a period, bundle id).
	ErrRPID = &Error{"appattest: relying party id hash does not match the app"}
	// ErrCounter means the sign counter is not what the step requires: zero in
	// an attestation, greater than zero in an assertion.
	ErrCounter = &Error{"appattest: unexpected sign counter"}
	// ErrEnvironment means the aaguid is not the one of the expected
	// environment: a development attestation for a production identity, the
	// reverse, or an unknown value.
	ErrEnvironment = &Error{"appattest: environment mismatch"}
	// ErrCredentialID means the credential id in the authenticator data is not
	// the key identifier derived from the credential certificate's key.
	ErrCredentialID = &Error{"appattest: credential id does not match the key identifier"}
	// ErrExtensions means the extensions of the authenticator data
	// (apple_validation_category_01, apple_bundle_version_01) are malformed.
	ErrExtensions = &Error{"appattest: malformed authenticator data extensions"}
	// ErrSignature means the assertion signature is not valid for the nonce
	// under the given public key.
	ErrSignature = &Error{"appattest: signature invalid"}
)
