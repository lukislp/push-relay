// Package appattest verifies Apple App Attest attestations and assertions
// without any state, network access or logging.
//
// A device registers once per install with an attestation object whose
// client data hash binds it to one request; every renewal carries an assertion
// over a fresh hash, verified against the public key the attestation proved.
// [Verifier.VerifyAttestation] returns that key, [Verifier.VerifyAssertion]
// takes it back. Both follow the step list of Apple's "Validating apps that
// connect to your server"; docs/adapters/appattest.md maps every step to its
// code and its test and lists what a stateless verifier cannot do.
//
// The package depends on the standard library, on the strictly configured
// CBOR decoder github.com/fxamacker/cbor/v2, on internal/core for the
// environment type and on internal/ports for the attestation port's identity
// type and its proof-invalid error. The relay's wiring connects it to the
// attestation port.
//
// Hard rules, each guarded by a test:
//   - the only trust anchor is the embedded Apple App Attestation Root CA;
//   - no input byte, certificate or key is ever part of an error message;
//   - nothing is written to a log, to standard output or to disk.
package appattest
