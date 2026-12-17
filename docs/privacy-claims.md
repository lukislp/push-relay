# Privacy claims

Every sentence of the privacy text about the relay's **code** is backed by code and an automated
test (ADR 0001, section 11): the tables for the Go binary (claims 1 to 19) and for the edge Worker
(claims E1 to E5) list the claim, the code that makes it true and the test that fails when it stops
being true. Sentences about the **deployed configuration** (AWS, Cloudflare) are listed separately,
each with the evidence it has: an infrastructure test, a check the owner runs, or a review only. And
a third group cannot be proven by anything in this repository, because only the provider can
guarantee it; those are marked as such. A claim with no evidence of any kind is removed from the
privacy text.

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
| 13 | What the provider receives is what the profile and the envelope say and nothing else: the exact headers, the topic of the profile, the payload with the encrypted content and the fallback keys of the profile's delivery settings. | `apns.Config.prepare` (the gateway's platform), `buildPayload`, `ConfigFromProfile(profile, platform)` | `cmd/relay` `TestTheWholeFlowOverRealHandlersReachesTheProviderWithExactlyTheExpectedRequest`, `apns` `TestAPushCannotInjectAHeaderAPathSegmentOrAJSONMember`; for platform `macos`: `apns` `TestAMacOSGatewaySendsTheExactRequestOfTheIOSGateway` (same topic, headers and payload bytes as iOS, production endpoint only), `cmd/relay` `TestAMacOSDeviceRegistersAndIsPushedToWithTheAppsTopic` |
| 14 | The attestation verifier makes no network call, reads no file and writes nothing: it checks the objects it is given against a root certificate embedded in the binary. | `internal/adapters/appattest` (imports allow-listed) | `appattest` `TestProductionImportsAreAllowListed`, `TestNothingIsWrittenWhileVerifying`, `TestProductionCodeHasNoPathToAnotherRoot` |
| 15 | The verifier returns no input, certificate or key in an error: every failure is one constant value, and it is a proof verdict or a fault of the relay, never a copy of what the device sent. | `appattest.Error`, `errors.go` | `appattest` `TestErrorsAreTheSentinelsAndNeverContainInput`, `TestEveryExportedFailureIsClassifiedAsProofVerdictOrFault`, `TestAFailedProofMatchesTheProofInvalidSentinelAndAFaultDoesNot` |
| 16 | The cloud key source returns no key material, credential or service message in an error and writes no log. | `internal/adapters/ssmkeys` (every error is an `*ssmkeys.Error` with a kind and a sanitised code) | `ssmkeys` `TestNoErrorPathExposesAValueACredentialASignatureOrTheMessage`, `TestTransportAndContextErrorsExposeNothing`, `TestFormattingTheSourceOrItsCredentialsNeverPrintsASecret`, `TestNothingIsWrittenToStdoutStderrTheStandardLoggerOrTheDefaultSlogHandler` |
| 17 | The cloud key source reads only the key types it was configured with and only below the instance's own path; the endpoint and the trust of its connection cannot be changed from configuration. | `ssmkeys.Source.Keys`, `cmd/relay/wire.go` (the seams for tests are not reachable) | `ssmkeys` `TestHostileKeyTypeIsRefusedLocallyWithoutAnyRequest`, `TestEveryRequestPathIsExactlyThePrefixPlusTheAllowedType`, `cmd/relay` `TestTheCloudKeySourceIsBuiltOnlyForSSMAndNeverAsksOutsideItsList`, `TestProductionCodeNeverNamesTheTestOptionsOfTheAdapters` |
| 18 | A function asks its key source for the key types of its own route group only: a register function never asks for a provider key, a push function never for the challenge or device reference key. | `cmd/relay/wire.go` (`assemble`) | `cmd/relay` `TestEachRouteGroupAsksOnlyForTheKeyTypesItMayRead`, `TestEachRouteGroupBuildsExactlyTheAdaptersItNeeds` |
| 19 | Whatever a gateway answers, the server is told "not delivered" only when nothing was sent or the provider refused the push; a refusal is never turned into "may be delivered" or the reverse. | `ports.GatewayRefusals`, `relay.GatewayMayReturn` | `cmd/relay` `TestEveryResultOfTheGatewayPassesTheApplicationLayersFilter`, `TestEveryAnswerOfTheProviderReachesTheServerAsTheMappedResult`, `apns` `TestEveryAnswerOfTheProviderMapsToAResultThePortAllows`, `internal/relay` `TestAGatewayRefusalIsPassedOnAsNotDelivered` |

## Claims the edge Worker makes true

Tests are in [`edge/test`](../edge/test) (`pnpm test` in `edge/`).

| # | Claim | Code | Test |
| --- | --- | --- | --- |
| E1 | The Worker never hands a raw client IP or a raw server id to the rate limiting service. Every key is `HMAC-SHA-256(secret, domain NUL parts)` truncated to 128 bits, with a secret only the Worker holds. | `edge/src/core/limits.ts` (through the `KeyHasher` port), `edge/src/adapters/keyed-hash.ts` | `abuse.test.ts` "hands the limiter a keyed hash of the client address, never the address" and "counts a verified envelope against a keyed hash of app_id plus server_id, never the raw id"; `keyed-hash.test.ts` "rate limit keys" (stable, domain separated, per secret, 22 base64url characters, none of the input) |
| E2 | Without the hash secret the Worker serves nothing: a missing or short `RATE_LIMIT_KEY_SECRET` is a deployment error, and a failing hash refuses the request instead of falling back to a raw key. | `edge/src/adapters/env.ts` (`loadRuntime`), `edge/src/core/handler.ts` (`withinLimit`) | `keyed-hash.test.ts` "the worker without its rate limit secret"; `abuse.test.ts` "fails closed when the key hash cannot be made" |
| E3 | The Worker's code stores nothing and writes no log. The request it builds for the relay carries only allow-listed headers (by default `content-type`, `relay-signature` and the SigV4 headers), no client value, and its URL has no query string: the Worker sets no `CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP` or similar header. This is a claim about the request the code builds. Cloudflare may add platform headers (see P5) when it sends that request; the relay ignores them (claim 5) and logs nothing (claim 1, I1). | `edge/src` (no storage API, no `console`; allow-listed headers), `edge/src/core/config.ts` (the forwarding list refuses `cf-`, `x-forwarded-`, `x-real-` and other identifying names) | `architecture.test.ts` "nothing is stored or printed"; `privacy.test.ts` "privacy: what reaches the relay" (header allow-list, no client value anywhere in the outgoing request) and "privacy: nothing is logged"; `config.test.ts` "refuses to forward %s" |
| E5 | A limiter counts an IPv6 client by its /64 prefix, an IPv4-mapped IPv6 client as its IPv4 address and an IPv4 client as itself, and hands the limiter only the keyed hash (E1) of that unit. | `edge/src/core/limits.ts` (`ipCountingUnit`, `ipLimitKey`, `publicRouteLimitKey`) | `limits.test.ts` ("the unit one IP limiter counts for", "one IPv6 /64 against the router", "tighter per-address bucket of the unsigned routes") |
| E4 | The committed wrangler template switches Workers Logs and Logpush off explicitly, names no tail consumer, no `workers.dev` address and no storage binding. | `edge/wrangler.json`, `edge/check/log-settings.mjs` | `keyed-hash.test.ts` "the wrangler template switches every log off, explicitly" (includes the cases that must fail); `privacy.test.ts` "the wrangler configuration keeps nothing" |

## Claims about the deployed configuration

The deployed Cloudflare configuration (`edge/wrangler.<app>.json`) and the AWS account are not
proven by the code tests above. Evidence kinds: **test** (an automated test of the configuration in
this repository), **check** (a command the owner runs against the deployed copy), **review** (read
from the configuration, no automated test yet).

| # | Claim | Evidence |
| --- | --- | --- |
| I1 | The relay functions' IAM roles deny `logs:CreateLogGroup`, `logs:CreateLogStream` and `logs:PutLogEvents` and allow no `logs:*` or wildcard action, so Lambda cannot ship any log line. | test: `infra/modules/aws-lambda-instance/tests/security.tftest.hcl`, run `execution_roles_deny_log_writes`; the account boundary denies the same (`infra/modules/aws-account-baseline/main.tf`) |
| I2 | The OpenTofu code creates no CloudWatch log group for the functions. | review: no `aws_cloudwatch_log_group` resource in `infra/`. Not covered by a test. |
| I3 | X-Ray only passes headers through: no `tracing_config` is set, so Lambda stays in PassThrough mode and sends no traces. | review: `infra/modules/aws-lambda-instance/main.tf` (the `trivy:ignore` note on tracing); AWS documents PassThrough as "does not send traces automatically". Not covered by a test. |
| I4 | The account creates no CloudTrail trail, so no data events (function invocations) are recorded. Management events, such as the key reads from SSM, remain in the 90-day Event history without user data. | review: `infra/modules/aws-account-baseline/main.tf` has no trail. Whether the owner created one outside this code is checked in the AWS console. Not covered by a test. |
| I5 | Workers Logs, Logpush and tail consumers are off in the **deployed** Worker. | check: `pnpm run check:logs wrangler.<app>.json` in `edge/` (section 7 of [cloudflare-setup.md](ops/cloudflare-setup.md)) plus the dashboard look in the same section; the template itself is covered by E4 |

## What only the provider can guarantee

These sentences are true as far as the providers document them. Nothing in this repository can
prove them, and the privacy text must not state them as the publisher's own guarantee.

| # | Statement | Source of truth |
| --- | --- | --- |
| P1 | Cloudflare holds the Rate Limiting binding's counters per location, keyed by the keyed hash (E1), for a time it does not state. A rotation of the hash secret resets them. | Cloudflare documentation of the binding states that counts are local to each location and gives no retention. |
| P2 | The WAF rate limiting rule of the runbook (section 3) creates Security Events for the requests it blocks: client IP, path, user agent and country, kept up to 31 days on every plan, Free included. **Owner decision 2026-12-02: the rule is kept, and the privacy text names it openly.** | Cloudflare documentation of Security Events. The rule itself exists only in the dashboard, so no test sees it. |
| P3 | Cloudflare keeps edge analytics (request counts, status codes) that cannot be switched off. | Cloudflare. |
| P4 | Apple keeps what its terms say about the device token and the push. AWS keeps function metrics (counts only) and the 90-day management event history. | Apple, AWS. |
| P5 | When a Worker sends a request to an origin that is not on Cloudflare, Cloudflare adds its own headers to that request; to the best of the documentation these include `CF-Connecting-IP` and `X-Real-IP` (the client's address), `CF-Ray` and `CF-Worker`. The Worker's code does not set them and cannot remove them, so the function URL at AWS may receive the client's address. The relay ignores it (claim 5, `TestTheHandlerReadsNoClientIdentifyingInput`) and Lambda writes no log (I1), but the table below says "Server IP address: Relay (AWS) no" only about what the relay reads and keeps. **Not yet confirmed against a real Worker:** an echo test from a throwaway Worker would settle which headers arrive. | Cloudflare documentation of the headers it adds to a Worker's subrequest; unverified from this repository. |

## What each party sees

Corrected after the privacy audit of 2026-12-02. Use this list, not an older one, wherever the
metadata is described.

| Datum | Relay (AWS) | Cloudflare | Apple (APNs) |
| --- | --- | --- | --- |
| Time, urgency, push type (alert or Live Activity), padded size, TTL, collapse id | yes | yes (in transit) | urgency, type, size, TTL, collapse id; the time of delivery |
| Key id `kid` of the content key | yes | yes | yes (in the payload) |
| Server id | yes | yes | no |
| Server IP address | not kept: Cloudflare may pass it on to the function URL (P5), the relay ignores it and writes no log | yes | no |
| Alert device token | yes (it is inside the encrypted ticket, which the relay opens) | **no** (inside the encrypted ticket) | yes |
| Live Activity push token | yes | **yes, unencrypted** (it crosses Cloudflare in clear) | yes |
| Alert title and body, and an optional destination name (which page a tap opens) | no (ciphertext) | no (ciphertext) | no (ciphertext) |
| Live Activity state | yes, unencrypted | yes, unencrypted | yes |

Notes:

- The `kid` is random but stays the same for the lifetime of the content key, so it is a stable
  pseudonym per device and per server that every hop sees.
- The push type is visible to every hop, because the envelope states it and the relay routes by it.
- On registration Cloudflare also sees the device's IP address; the relay and Cloudflare see the
  App Attest proof.
- The same holds for every request: Cloudflare sees the sender's address and may add it to the
  request it sends to AWS (P5). The relay does not read it.
- AWS is `eu-central-1` and `eu-west-1`; Cloudflare's network and Apple's APNs are global.

## Claims of the earlier core, for reference

The core's own privacy tests (`internal/core/privacy_test.go`: a token never prints in any format,
never reaches a log, a result or an error) are unchanged. This change adds the claims above on top of
them.

## Claims still open

The Go tests have run against local fakes of the push provider, the device attestation and the cloud
service, not against the real ones (claims 10 to 19 hold for the code). The deployed stack has been
tried end to end with a real device, but that is a manual check, not a test in this register.

- What the push provider, the platform and the edge keep on their side of a request (section "What
  only the provider can guarantee"), and which platform headers Cloudflare adds to the Worker's request
  to AWS (P5).
- What the cloud key service records of a read (its own audit trail is not under this code's control).
- The deployed Cloudflare settings: only the owner's check (I5) and the dashboard see them.
- I2 to I4 are reviews of the infrastructure code without an automated test.
