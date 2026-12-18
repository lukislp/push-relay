# ADR 0001: Relay architecture and the `relay.v1` contract

- Status: proposed
- Date: 2026-11-29

## Context

Only the publisher of an App Store app can push to it, because the APNs key
belongs to the publisher's team. A self-hosted server of such an app therefore
cannot reach its own users' devices. This relay delivers a server's pushes with
the publisher's key.

The relay is built once and deployed once per app. StudyAtrium is the first
app; MowDeck follows. Once an app's relay is live, every server of that app
pushes through it, the publisher's own servers included; the direct APNs path
is removed from those servers.

A design review on 2026-11-29 checked the plan against the code of both apps.
This ADR records the decisions that follow from it. Section 12 lists what is
still unverified.

## 1. Decisions already taken

These were decided by the owner and are not reopened here.

| Topic | Decision |
| --- | --- |
| Scope | Relay only. No direct APNs from servers once the relay is live. Builds under another bundle ID get local reminders. |
| Deployment | One codebase, one instance per app (`push.<app-domain>`), each with its own functions, IAM role, concurrency and keys. |
| Language | Go. |
| Licence | Relay under AGPL-3.0; contract, test vectors and client libraries under Apache-2.0. |
| Architecture | Core, ports, adapters. No app or vendor knowledge in the core. |
| Runtime | An HTTP server in a container; AWS Lambda through the Lambda Web Adapter is one runtime adapter. |
| Regions | `eu-central-1` primary, `eu-west-1` secondary. |
| APNs key | One topic-specific key per instance and environment. |
| State | None beyond the request. Tickets are stateless. |
| Tickets | Encrypted, valid 30 days, renewed at app start and at half-life. |
| Live Activity tokens | Authorised by the device ticket plus the token in the envelope, not by a ticket per token. |
| Push-to-start | A per-profile switch. Off for StudyAtrium. |
| Content | Alert content is end-to-end encrypted between server and device. |
| Device proof | App Attest on iOS, and on Mac Catalyst as platform `macos` (ADR 0003). |
| Edge | Cloudflare Worker on the Free plan until the cut-over; reviewed again then. |
| OpenTofu state | S3 in the AWS account. |
| Cost | AWS Paid plan inside the Always Free limits, with a 1 USD budget alert. |
| Launch gate | Every sentence of the privacy text is backed by code and an automated test. |
| APNs priority, alerts | Alerts always go out with priority 10, whatever the urgency (decided 2026-11-30; `docs/adapters/apns.md`). |
| APNs priority, Live Activity | Updates use priority 5 for `normal` and 10 for `time_sensitive` and `critical`; a server sends timer phase changes as `time_sensitive` (decided 2026-11-30). |
| Readiness | A push function reports not ready (health `unavailable`) while its provider key is missing or unreadable (decided 2026-11-30). |

Everything below is proposed by this ADR and open to review.

## 2. Layers

```
cmd/relay                 wiring only
internal/core             domain: profiles, tickets, envelopes, results (no I/O)
internal/ports            Clock, KeySource, PushGateway, AttestationVerifier
internal/relay            application layer: the use cases (challenge, register, push, app info, health)
internal/adapters/...     httpserver, system, keys (env, file; ssm later), apns and appattest later
contract/                 relay.v1 (OpenAPI, JSON Schema, test vectors)
clients/                  server and app client libraries
infra/                    OpenTofu modules, one per runtime
edge/                     Cloudflare Worker
```

Rules, enforced in CI:

1. `internal/core` imports only the standard library.
2. Neither `internal/core` nor `internal/ports` imports an adapter, a cloud SDK
   or a provider SDK.
3. `internal/core` contains no app id and no provider name.
4. Every adapter of a port passes that port's contract tests.
5. `internal/relay`, the application layer, imports the standard library,
   `internal/core` and `internal/ports` and nothing else, and contains no app id
   and no provider name either. It combines the domain with the ports; the
   adapters are wired to it in `cmd/relay` only.

An app-specific need becomes a profile field any app could use, or a new
adapter behind an existing port. It never becomes a branch in the core.

## 3. App profile

The profile is reviewed configuration, deployed with the instance. It holds no
user data.

| Field | Meaning |
| --- | --- |
| `app_id` | Key in tickets and envelopes. |
| `platforms.ios` | Team id, bundle id, accepted environments (`production`, `development`), accepted App Attest environment. |
| `types` | Allowed push types: `alert`, `background`, `liveactivity`. |
| `urgency` | Allowed urgency levels: `normal`, `time_sensitive`, `critical`. |
| `liveactivity.state` | Field specification of the content state: an ordered list of typed fields (`integer` with bounds, `number`, `boolean`, `enum`, `free_text` with a length limit). A field specification replaces JSON Schema because `internal/core` may import only the standard library, which has no schema validator. |
| `liveactivity.free_text_fields` | Fields that may carry free text. Empty means numbers, booleans and enums only. Each entry is named in the privacy text. |
| `liveactivity.push_to_start` | Whether a server may start an activity by push, and the field specification of its attributes. |
| `liveactivity.alert_keys` | Localisation keys a Live Activity alert may use. |
| `limits` | Requests per window per server, per urgency level. |

The former push type `critical` is the urgency level of an alert. Each gateway
maps urgency to its platform (`interruption-level` on APNs, priority and
channel on FCM). No level is exempt from limits; each has its own bucket.

A Live Activity alert carries a localisation key and numeric arguments only.
The strings ship in the app bundle. A server cannot send alert text in clear.

## 4. Identities and keys

| Key | Held by | Purpose | Rotation |
| --- | --- | --- | --- |
| Server key (Ed25519) | Each self-hosted server | Signs envelopes. `server_id = base64url(SHA-256(public key))`. | Rotation is a new identity: every device re-registers at its next app start. |
| Ticket key (AES-256-GCM) | Relay instance | Encrypts and authenticates tickets. | `kid` in the ticket. An old key is accepted for 97 days after its successor became active (30 days of life, 60 days of renewal grace, 7 days of margin; [ADR 0002](0002-automated-key-rotation.md), section 3.2). |
| Challenge key (HMAC-SHA-256) | Relay instance | Authenticates stateless challenges. | `kid` in the challenge. An old key is accepted for one day after its successor became active. |
| Device reference key (HMAC-SHA-256) | Relay instance | Derives `device_ref` from the `server_id` and the push token. | Only on compromise, not with the ticket key. Every reference then changes at the device's next renewal; servers must not key their rows by it. An old key is dropped one day after its successor became active. |
| APNs key (`.p8`) | Relay instance | Provider token for one bundle id and environment. | New key in the developer portal, both regions updated, old key revoked. |
| Content key (AES-256-GCM) | Device and its server | End-to-end encryption of alert content. | New key on install, on server switch and on sign-in. |
| Attested key (P-256) | Device (Secure Enclave) | Proves a genuine app instance. | Once per install. |
| Worker credential | Edge worker of one app | Signs requests to that app's function URLs. | Automated, every 90 days. |

A `kid` carries the time from which it signs (`YYYYMMDDHH-n`, or `YYYYMMDD-n` for the older form). The relay loads
a new `kid` at once and signs with it only from that time, so that every instance in both regions knows the
key before any of them uses it ([ADR 0002](0002-automated-key-rotation.md), section 3.1).

Keys reach the relay through the `KeySource` port. On AWS the owner places
them in SSM Parameter Store in both regions. OpenTofu refers to parameters by
name and never holds a key value, so no key is in the state. The deploy role
is denied `ssm:GetParameter*` on key paths. Each function's role can read only
its own instance's path.

## 5. Registration

All messages are JSON over HTTPS. `b64` means base64url without padding.

1. `POST /v1/challenge` returns
   `c1.<kid>.<b64(nonce ‖ expiry)>.<b64(HMAC)>`, valid five minutes. Nothing
   is stored.
2. First registration on an install: the app creates an App Attest key and
   attests it with
   `clientDataHash = SHA-256(challenge ‖ 0x0A ‖ exact request body bytes)`. The
   bytes are hashed as sent; nothing is re-serialised.
   The body holds `app_id`, platform, environment, push token, wanted types
   and the `server_id` of the app's server.
3. `POST /v1/register` verifies, in this order: challenge MAC and expiry; the
   attestation certificate chain to Apple's App Attest root; the nonce derived
   from `clientDataHash`; the relying-party hash against team id and bundle id
   from the profile; counter zero; the attestation environment against the
   profile; that the requested types are allowed.
4. The relay returns a ticket and a `device_ref`.
5. The app hands ticket, `device_ref` and content key to its own server over
   that server's authenticated API.

Renewal uses an assertion, not a new attestation. The app signs
`SHA-256(challenge ‖ 0x0A ‖ exact request body bytes)` with the attested key and sends the old ticket.
The relay verifies the assertion against the public key inside that ticket. A
ticket expired by up to 60 days may still be renewed; after that the app
attests again.

Because the hash covers the whole body, a captured attestation or assertion
cannot be reused for another push token or another server.

On the wire, `POST /v1/register` carries a JSON wrapper: the challenge, the
registration as the base64url of its exact bytes, and the attestation or the
assertion. An attestation object is several kilobytes and does not fit the
header limits of the runtimes; the hash is taken over the decoded registration
bytes, so "exact bytes, never re-serialised" holds. In a renewal the token and
the `server_id` may differ from the old ticket's; the attested key is the old
ticket's and the assertion must verify against it. The contract README,
sections 4.1 to 4.4, specifies it; section 4.5 says what an app does with each
answer and when it renews (the half-life of section 1 is `expires_at` minus 15
days; "up to 60 days" above means less than 60 days after the expiry).

Accepted limit: the assertion counter cannot be tracked without a store. A
replay is bounded by the five-minute challenge and yields a ticket for the
same token and server.

### Ticket

`t1.<kid>.<b64(nonce ‖ AES-256-GCM(payload))>`

The payload holds `app_id`, platform, environment, push token, allowed types,
`server_id`, the attested public key, issue time and expiry. Servers and the
edge cannot read it. `device_ref = b64(HMAC(K_ref, server_id ‖ 0x00 ‖ push token))` lets a server
recognise "this device" without the token.

Accepted limit: a ticket cannot be revoked before it expires. A server a user
has left can trigger notifications for up to 30 days. It cannot produce
readable content, because the app replaces the content key when it switches
server. The privacy text says so.

Devices without App Attest (the simulator, and a Mac whose attestation the relay does not
accept) do not register and use local reminders. A Mac Catalyst build that does attest registers as
platform `macos` ([ADR 0003](0003-mac-catalyst-as-platform-macos.md)); its attestation must carry
Apple's macOS key policy; the `ios` verifier ignores that extension, because iPadOS attestations carry it too
(ADR 0003, amendment 2026-12-18).

## 6. Envelope

`POST /v1/push`, body:

```json
{
  "v": 1,
  "app": "<app_id>",
  "ticket": "t1.…",
  "type": "alert | background | liveactivity",
  "ts": 1795467000,
  "id": "<b64 of 16 random bytes>",
  "pub": "<b64 of the server's Ed25519 public key>",
  "delivery": { "urgency": "normal", "ttl": 3600, "collapse": "<opaque b64, at most 32 bytes>" },
  "body": { }
}
```

`body` depends on the type:

| Type | Body |
| --- | --- |
| `alert` | `kid` and `e` (nonce and ciphertext). Optional `group`, an opaque b64 value. |
| `background` | Empty. |
| `liveactivity` | `token`, `event` (`update`, `end`, or `start` where the profile allows it), `state` matching the profile schema, optional `stale_at`, `dismiss_at`, and `alert` with `key` and numeric `args`. `start` also carries `attributes` matching the profile. |

The header `Relay-Signature` carries the Ed25519 signature over
`"relay.v1\n" ‖ host ‖ "\n" ‖ exact body bytes`. Clients sign the bytes they
send; nobody re-serialises JSON.

The relay checks, in this order: size (8 KB; the provider's 4 KB payload limit is enforced by the gateway on the payload it builds, not on the envelope); signature; the ticket (it opens,
`SHA-256(pub)` equals its `server_id`, it is not expired, `app` matches); type
and urgency against ticket and profile; `ts` within two minutes; the body
against the type's rules. The ticket is opened first because its `server_id`
is inside it. The signature is checked with the `pub` named in the body, so the
body is read once leniently to find `pub`, and nothing else in it is trusted
until the signature holds.
[`contract/relay.v1/README.md`](../../contract/relay.v1/README.md) specifies
each step. The gateway then builds the provider request. A server
never sets provider headers or topics.

Collapse and group values are opaque so that they reveal no content category
to the provider. When a server sets no collapse value, the relay derives one
from `id`, so a replayed envelope replaces the first notification instead of
adding a second.

### Results

Once the core ran, the relay answers `200` with a typed result; an oversized
body is `rejected` / `too_large`, as the core says it. A request that is not a
call of the contract at all (unknown route, wrong method, wrong content type, a
body that cannot be read) gets a real HTTP status and no body. The edge worker
splits its answers the same way (contract README, section 7.3). A client
reads a `429` or `503` whose body is the typed result of its kind
(`rate_limited`, `unavailable`) as that result, because an edge limit provably
did not reach a provider; every other status is "no answer", and an alert is
not retried on it.

| Result | Meaning | Server action |
| --- | --- | --- |
| `accepted` | The provider accepted the push. | None. |
| `token_invalid` | The provider no longer knows the token. | Delete ticket and content key. |
| `ticket_expired` | The ticket is past its lifetime. | Keep the row; the app renews. |
| `ticket_invalid` | The ticket cannot be read or does not match. | Delete; the app registers again. |
| `rejected` | The envelope is malformed or not allowed. | Do not retry. |
| `clock_skew` | `ts` is outside the window; the answer carries the relay time. | Fix the clock; retry once. |
| `rate_limited` | Limit reached; the answer carries a retry time. | Retry after it. |
| `unavailable` | The provider or the relay could not take the push. Carries `handed_off: true or false`. | Retry with backoff when `handed_off` is false. |

## 7. Content encryption

- One AES-256-GCM key per device and server, created by the app and stored in
  the keychain with `AfterFirstUnlockThisDeviceOnly`, in an access group shared
  with the notification extension.
- `e = b64(nonce ‖ ciphertext ‖ tag)`, random 96-bit nonce.
- Additional authenticated data: `app_id ‖ 0x00 ‖ type ‖ 0x00 ‖ kid`.
- The plaintext is one JSON object with the optional strings `title` and
  `body` (at least one of them) and the required string `id`, the envelope's
  `id`; members it does not define are ignored by a reader. It is padded with
  trailing spaces (insignificant JSON whitespace) to a multiple of 256 bytes.
  The limit for the padded plaintext is 2,560 bytes. The exact layout is in
  the contract README, section 9.
- The alert is sent with a neutral localised fallback. The extension replaces
  it after decryption. If it cannot decrypt, the fallback stays.
- Background pushes carry no content. Live Activity state is not encrypted,
  because the system renders it without app code; the profile limits what it
  may contain.

## 8. Abuse limits

- The edge worker limits unauthenticated traffic per IP address.
- Limits per server apply only to envelopes whose signature was verified.
  Otherwise anyone could spend a server's budget by sending garbage with that
  server's public key. Proposal: the worker verifies the Ed25519 signature
  before it counts, and the relay verifies again. The alternative is to count
  after the relay confirmed the signature in a response header.
- The edge limit is approximate and per edge location. The documentation says
  "about 60 a minute", not "60".
- A deny list of `server_id` values lives in the worker configuration.
- No per-device limit exists, because it would need a store of device
  identifiers.
- Registration endpoints and the push endpoint run as two functions with
  separate reserved concurrency, so a flood of challenges cannot starve pushes.

## 9. Availability and failover

The edge worker sends to the primary region. It tries the secondary only when
the request provably did not reach a provider: connection failure, throttling
by the platform, or `unavailable` with `handed_off: false`. It never retries
an alert after a timeout. Live Activity and background pushes may be retried,
because they are idempotent.

The relay is best effort and has no SLA. With relay only, it is a single point
of failure for push. Monitoring covers `/healthz` of both regions and the
worker's daily request count.

## 10. Infrastructure

| Item | Decision |
| --- | --- |
| Functions | Two per instance and region (`register`, `push`), arm64, same binary, Lambda Web Adapter. |
| Entry | Function URLs with `AWS_IAM` auth. An unsigned call is refused before the function runs. |
| Worker credential | One IAM user per app with `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction`, limited by `lambda:InvokedViaFunctionUrl` to that app's functions. |
| Concurrency | Reserved concurrency on every function. This needs the account concurrency quota raised in both regions first. |
| Logs | The execution roles deny `logs:PutLogEvents`. Monitoring uses the built-in function metrics. |
| Deploy | GitHub Actions through OIDC. The role's trust policy pins the repository id, the owner id and a protected environment with a required reviewer. No pull request from a fork can assume it. |
| State | S3 bucket: encrypted, versioned, public access blocked, native locking, readable only by the deploy role. |
| Alarms | Budget alert at 1 USD. Alarms on invocations per day and on throttles. The free alarm and metric quota is counted per account across instances and regions. |

Phase 0 gate: an unsigned call to a function URL is refused without an
invocation; reserved concurrency is set; the budget alert fires in a test.

The owner creates accounts, keys, budgets and DNS. This repository delivers
the OpenTofu code and the instructions.

## 11. Privacy claims and the cut-over

Each sentence of the privacy text gets a row in `docs/privacy-claims.md` with
the code and the automated test that make it true. A claim without a test is
removed. Claims are limited to what the publisher configures: the text does
not promise what Cloudflare, AWS or Apple keep on their side, and it names all
three as recipients.

Cut-over order for an app:

1. The server gets a push transport port; direct APNs stays behind it.
2. An app release registers at the relay.
3. The publisher's test server pushes through the relay.
4. After that app version is adopted, production switches to the relay.
5. Direct APNs code and the APNs key are removed from servers and clusters.

## 12. To verify before the contract is frozen

Answered:

- App Attest on Mac Catalyst: Apple's documentation says that
  `DCAppAttestService.isSupported` is `false` on a Mac, "This includes Mac
  Catalyst apps, and iOS or iPadOS apps running on Apple silicon"
  (<https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported>,
  read 2026-11-29 for `docs/adapters/appattest.md`). A real Catalyst build on
  macOS 27.2.1 contradicts it: `isSupported` was `true` and the app
  attested (2026-12-10). The Mac registers as platform `macos` when the
  attestation carries Apple's macOS key policy; see
  [ADR 0003](0003-mac-catalyst-as-platform-macos.md).

Still open:

- App Attest during App Review (Apple's pages say nothing).
- Whether one topic-specific APNs key covers the app topic and its
  `push-type.liveactivity` topic.
- Whether a notification extension may raise the interruption level.
- Whether the Workers rate-limit binding is available on the Free plan.
- That a refused unsigned function URL call is never billed (the phase 0 gate
  tests it).
- The concurrency quota of the new AWS account in both regions.
- `GET /healthz` through the edge worker. The worker answers with its own
  body (`status` is `ok`, `degraded` or `down`, plus a `regions` member), not
  with the relay's body that the contract README, section 7.4, and
  `openapi.yaml` describe. Either the contract describes both or the worker
  writes the relay's shape. Proposal, not decided: the contract describes the
  worker's body as a second shape, because monitoring already reads it.
- Rules of the contract README that no vector pins yet (they were written from
  the relay's code, without a Go toolchain at hand): a `null` array element
  (`types`, `args`, an ignored member of the content plaintext); the second in
  which a ticket stops being renewable (`exp + 5184000`); the cap of 4096
  bytes for an answer; the answers of `POST /v1/challenge` and
  `POST /v1/register` as whole HTTP answers.

## Consequences

- The contract is larger than first planned: typed bodies, typed results and
  profile switches. In return MowDeck and an FCM gateway fit without a change
  to the core.
- Four languages implement parts of the contract (Go, .NET, Python, Swift).
  Language-neutral test vectors in `contract/` are the reference; every
  implementation runs them in CI.
- The edge worker carries a second signature check. The test vectors cover it.
- No request logs means failures are diagnosed from typed results and metrics
  only.
