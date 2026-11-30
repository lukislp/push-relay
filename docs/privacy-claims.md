# Privacy claims

Every sentence of the privacy text is backed by code and an automated test (ADR 0001, section 11).
This table is the register: a claim, the code that makes it true, and the test that fails when it
stops being true. A claim without a test is removed from the privacy text.

The claims are limited to what the publisher configures and what this code does. They do not
promise what the runtime, the network, the edge or the push provider keep on their side; the
privacy text names those as recipients.

Tests are in [`internal/e2e`](../internal/e2e) unless a path says otherwise. Names are the Go test
names; run one with `go test ./internal/e2e -run '<name>'`.

## Claims this change makes true

| # | Claim | Code | Test |
| --- | --- | --- | --- |
| 1 | The relay writes no request log. No log line, no access log and no error log of the server contains or is caused by request data. | `internal/adapters/httpserver` (no logger; `ErrorLog` is `io.Discard` in `New`); `internal/relay` (no log or file import) | `TestNoRequestDataReachesAnyLogSink`, `TestTheCaptureInstrumentSeesWhatItShould` (the control that proves the capture works), `TestTheRequestPathCannotTouchTheFileSystemOrALogger` (imports), `internal/adapters/httpserver` `TestNewSetsEveryTimeoutAndLimitAndDiscardsTheErrorLog` |
| 2 | A request writes nothing to disk. | `internal/relay`, `internal/adapters/httpserver` (no `os` import) | `TestNothingIsWrittenToDiskByAnyRequest` (working and temporary directory stay empty across the whole flow, error paths included), `TestTheRequestPathCannotTouchTheFileSystemOrALogger` |
| 3 | The relay keeps no per-request state. What it holds for the life of the process is the profile, the registries of gateways and verifiers, the configured host and the cached key rings. | `internal/relay` (use cases are immutable after construction; `KeyRings` caches rings only) | `TestTheProcessHoldsNoPerRequestStateAfterTheResponse` (every field reachable from the use cases and the key cache is identical before and after a full run of requests), `TestTheSnapshotInstrumentDetectsRetainedState` (control) |
| 4 | No response repeats a push token, a ticket (other than the one it issues), a key, a public key, a challenge (other than the one it issues) or any member of the request. | `internal/relay` and `internal/adapters/httpserver` write only typed results and the documented bodies | `TestNoResponseEchoesATokenATicketAKeyOrAPublicKey` (scans every response of the flow, refusals included) |
| 5 | The relay does not look at who is asking: it reads no client address, no forwarding header, no user agent and no cookie, and no such input changes an answer or what reaches the push provider. | `internal/adapters/httpserver` reads exactly two request headers, `Content-Type` and `Relay-Signature` | `TestTheHandlerReadsNoClientIdentifyingInput` (source scan), `TestTheAnswerAndThePushDoNotDependOnWhoAsks` |
| 6 | An envelope is verified against the host name configured for the instance, never against a value the request supplies. | `relay.NewPush` takes the host from configuration; `core.Verifier` gets it per call | `TestTheConfiguredHostIsTheOnlyHostAnEnvelopeIsVerifiedAgainst`, `internal/relay` `TestPushVerifiesAgainstTheConfiguredHostOnly` |
| 7 | A ticket is issued only after the device's proof verified in the same request, and the proof covers exactly the registration the device sent. | `relay.Register.Run` | `internal/relay` `TestFirstRegistrationIssuesATicketAfterTheVerifierAcceptedExactlyTheHash`, `TestNoTicketIsIssuedWithoutASuccessfulVerifierCallOverHTTP`, `internal/relay` `TestNoTicketIsIssuedWithoutASuccessfulVerifierCall` |
| 8 | Key material never appears in an error, a response or the health state. | `internal/adapters/keys`, `internal/relay.KeyRings`, `core.KeyRing` (prints `[redacted]`) | `internal/adapters/keys` `TestBothSourcesRefuseAMalformedSymmetricKeyWithoutQuotingIt`, `internal/relay` `TestKeyRingsErrorsCarryNoSourceDetail`, `TestBuildRingRefusesAnInvalidSetWithoutKeyBytes`, `TestHealthRevealsNoKeyIds` |
| 9 | A body is limited before it is read, and an oversized body is not parsed. | `internal/adapters/httpserver` (`http.MaxBytesReader`, declared length checked first) | `TestBodyCapsApplyBeforeParsing`, `internal/adapters/httpserver` `TestBodyCapsApplyBeforeAnyByteIsReadAndBeforeParsing`, `FuzzHandlerBodies` |

## Claims of the earlier core, for reference

The core's own privacy tests (`internal/core/privacy_test.go`: a token never prints in any format,
never reaches a log, a result or an error) are unchanged. This change adds the claims above on top of
them.

## Claims still open

These need code or tests that later changes bring; they are not claims yet.

- What the push provider receives (the gateway adapter).
- What the device-attestation verifier fetches and keeps (the verifier adapter).
- That the cloud key source never logs a parameter name or value (the cloud key source).
