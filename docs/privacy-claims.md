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

## Claims the adapters make true

Tests are in the package of the adapter, `internal/adapters/<name>`, unless a path says otherwise.

| # | Claim | Code | Test |
| --- | --- | --- | --- |
| 10 | The push gateway writes no log, no file and nothing to standard output or error. | `internal/adapters/apns` (no `log`, `os` or `fmt.Print*` in production code) | `apns` `TestNothingIsWrittenToStdoutStderrOrTheLoggers`, `TestProductionCodeNeverSwitchesOffCertificateVerificationOrWritesAnywhere` |
| 11 | A device token appears only in the path of the request to the push provider: in no result, error, formatted value or JSON the gateway returns. | `apns.Gateway.Deliver` (the token enters `prepared.path` only; results are typed constants) | `apns` `TestADeviceTokenAppearsOnlyInTheRequestPath`, `TestNoResultErrorOrFormattedValueContainsASecret`, `TestTheDeviceTokenIsValidatedAgainBeforeItEntersThePath` |
| 12 | The gateway stores nothing about a push: it keeps the connection pools and the provider token, and no field of a request survives it. | `apns.Gateway` holds configuration, the clock and one `envState` per environment | `apns` `TestNothingIsWrittenToStdoutStderrOrTheLoggers`, `cmd/relay` `TestAStartedRelayIsReadyAndTheGatewayIsOneLongLivedObject`, `internal/e2e` `TestTheProcessHoldsNoPerRequestStateAfterTheResponse` (the use cases that hold the gateway) |
| 13 | What the provider receives is what the profile and the envelope say and nothing else: the exact headers, the topic of the profile, the payload with the encrypted content and the fallback keys of the profile's delivery settings. | `apns.Config.prepare`, `buildPayload`, `ConfigFromProfile` | `cmd/relay` `TestTheWholeFlowOverRealHandlersReachesTheProviderWithExactlyTheExpectedRequest`, `apns` `TestAPushCannotInjectAHeaderAPathSegmentOrAJSONMember` |
| 14 | The attestation verifier makes no network call, reads no file and writes nothing: it checks the objects it is given against a root certificate embedded in the binary. | `internal/adapters/appattest` (imports allow-listed) | `appattest` `TestProductionImportsAreAllowListed`, `TestNothingIsWrittenWhileVerifying`, `TestProductionCodeHasNoPathToAnotherRoot` |
| 15 | The verifier returns no input, certificate or key in an error: every failure is one constant value, and it is a proof verdict or a fault of the relay, never a copy of what the device sent. | `appattest.Error`, `errors.go` | `appattest` `TestErrorsAreTheSentinelsAndNeverContainInput`, `TestEveryExportedFailureIsClassifiedAsProofVerdictOrFault`, `TestAFailedProofMatchesTheProofInvalidSentinelAndAFaultDoesNot` |
| 16 | The cloud key source returns no key material, credential or service message in an error and writes no log. | `internal/adapters/ssmkeys` (every error is an `*ssmkeys.Error` with a kind and a sanitised code) | `ssmkeys` `TestNoErrorPathExposesAValueACredentialASignatureOrTheMessage`, `TestTransportAndContextErrorsExposeNothing`, `TestFormattingTheSourceOrItsCredentialsNeverPrintsASecret`, `TestNothingIsWrittenToStdoutStderrTheStandardLoggerOrTheDefaultSlogHandler` |
| 17 | The cloud key source reads only the key types it was configured with and only below the instance's own path; the endpoint and the trust of its connection cannot be changed from configuration. | `ssmkeys.Source.Keys`, `cmd/relay/wire.go` (the seams for tests are not reachable) | `ssmkeys` `TestHostileKeyTypeIsRefusedLocallyWithoutAnyRequest`, `TestEveryRequestPathIsExactlyThePrefixPlusTheAllowedType`, `cmd/relay` `TestTheCloudKeySourceIsBuiltOnlyForSSMAndNeverAsksOutsideItsList`, `TestProductionCodeNeverNamesTheTestOptionsOfTheAdapters` |
| 18 | A function asks its key source for the key types of its own route group only: a register function never asks for a provider key, a push function never for the challenge or device reference key. | `cmd/relay/wire.go` (`assemble`) | `cmd/relay` `TestEachRouteGroupAsksOnlyForTheKeyTypesItMayRead`, `TestEachRouteGroupBuildsExactlyTheAdaptersItNeeds` |
| 19 | Whatever a gateway answers, the server is told "not delivered" only when nothing was sent or the provider refused the push; a refusal is never turned into "may be delivered" or the reverse. | `ports.GatewayRefusals`, `relay.GatewayMayReturn` | `cmd/relay` `TestEveryResultOfTheGatewayPassesTheApplicationLayersFilter`, `TestEveryAnswerOfTheProviderReachesTheServerAsTheMappedResult`, `apns` `TestEveryAnswerOfTheProviderMapsToAResultThePortAllows`, `internal/relay` `TestAGatewayRefusalIsPassedOnAsNotDelivered` |

## Claims of the earlier core, for reference

The core's own privacy tests (`internal/core/privacy_test.go`: a token never prints in any format,
never reaches a log, a result or an error) are unchanged. This change adds the claims above on top of
them.

## Claims still open

Nothing in this register has run against the real push provider, a real device attestation or the real cloud
service: the tests use local fakes of each (claims 10 to 19 hold for the code, not yet for what those services
keep on their side, which the privacy text names as recipients).

- What the push provider, the platform and the edge keep on their side of a request.
- What the cloud key service records of a read (its own audit trail is not under this code's control).
