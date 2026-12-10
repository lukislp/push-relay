# Adapter: Apple push gateway (`internal/adapters/apns`)

The gateway adapter turns a validated `core.Push` into one request to Apple's push service and the answer
into a typed `core.Result`. It imports the standard library and `internal/core` only, writes to no log and no
file, and keeps no per-request state. Nothing in it names an app: everything per app is in `apns.Config`.

Status: written against Apple's documentation (section "Sources" below). The automated tests use a local
fake of the provider. The deployed stack (README, "Status") has delivered pushes to a real device through
Apple's service, so the adapter has run against the real service; that was a manual end-to-end check, and
no test in this repository repeats it.

## Constructor and ports

```go
gw, err := apns.New(cfg apns.Config, keys apns.KeySource, clock apns.Clock, opts apns.Options)
res, err := gw.Deliver(ctx, push) // (core.Result, error)
```

- `apns.KeySource` is declared in the package: `Keys(ctx, keyType string) (map[string][]byte, error)`. The key
  types are `apns-production` and `apns-development` (`apns.KeyTypeProduction`, `apns.KeyTypeDevelopment`).
  The kid is the provider's 10-character key id; the bytes are the PEM text of the `.p8` file.
- `apns.Clock` is `Now() time.Time`.
- `Deliver` returns a nil error on every path; the result carries the verdict. When no provider token could be
  made (the key source failed, no key exists, the key is unusable) nothing has been written, so the result is
  `unavailable`, `handed_off: false` with a nil error. This is the rule of `ports.PushGateway`: a gateway that
  knows nothing was sent says so as a result; a non-nil error would mean "the gateway cannot say" and the
  application layer would answer `handed_off: true`, so a server would never retry an alert although no
  byte left the process. The failure itself stays visible through `Ready`, which returns the same error
  (`ErrKeysUnavailable`, `ErrNoKey`, `ErrKeyInvalid`) without key material.
- `Options` is for tests: `RootCAs` (trust a test CA; certificate verification is never switched off),
  `Endpoints` (host:port per environment) and `Transport` (inject faults).

### Configuration (`apns.Config`)

| Field | Meaning | Default |
| --- | --- | --- |
| `TeamID` | 10 upper-case letters or digits; claim `iss` | required |
| `BundleID` | topic of alert and background pushes | required |
| `Environments` | environments this gateway serves | required |
| `Fallback.BodyKey`, `Fallback.TitleKey` | `loc-key` and `title-loc-key` of the neutral alert text | body required |
| `LiveActivity.AttributesType` | `attributes-type` of a push-to-start | none: start is refused |
| `LiveActivity.TitleKeyPrefix/Suffix`, `BodyKeyPrefix/Suffix` | naming rule: title key = prefix + profile alert key + suffix, same for the body | none; title and body must differ |
| `LiveActivity.AlertSound` | sound name of an activity alert | none |
| `Timeouts` | `Dial` 5 s, `TLSHandshake` 5 s, `ResponseHeader` 10 s, `Overall` 20 s, `IdleConn` 90 s, `SendPing` 15 s, `Ping` 10 s, `FreshConnectionAfter` 30 s | as listed |
| `RateLimitRetryAfter` | retry time reported for `TooManyRequests` | 60 s |
| `TokenRenewAfter` | provider token renewal age, 20 to 55 minutes | 40 min |

### Configuration from the profile (`apns.ConfigFromProfile`)

The wiring does not fill `Config` by hand: `ConfigFromProfile(profile, platform)` takes the team, the bundle id and
the environments from the entry of that platform (`ios` or `macos`) in the profile and everything per app from its
`delivery_settings`, a flat map of strings that the relay's core carries without reading (contract README,
section 8). This file is the only place that gives the names a meaning:

| Setting | Becomes | Required |
| --- | --- | --- |
| `fallback_body_key` | `Fallback.BodyKey` | always |
| `fallback_title_key` | `Fallback.TitleKey` | no |
| `activity_attributes_type` | `LiveActivity.AttributesType` | when the profile lets a server start an activity by push; refused when it does not |
| `activity_title_key_prefix`, `activity_title_key_suffix`, `activity_body_key_prefix`, `activity_body_key_suffix` | the naming rule | when the profile lists alert keys: title and body keys must differ |
| `activity_alert_sound` | `LiveActivity.AlertSound` | no |

A name it does not know, a missing required setting and a setting the profile makes impossible (an activity
setting in a profile without Live Activities) are refused together, in one error that names the settings and
never their values. The wiring only raises the overall timeout of a delivery to 8 seconds, below the default
timeout of a function.

`Gateway.KeyTypes()` lists the provider key types the gateway asks for (one per environment it serves) and
`Gateway.Ready` reports whether it can sign for each of them, without any call to the provider; the health
route of a push function uses it. Decided by the owner on 2026-11-30: a push function reports not ready
(health `unavailable`) while its provider key is missing or unreadable.

### The port's list of refusals

A gateway's `rejected` is always "not delivered" and carries one of the reasons of
`ports.GatewayRefusals()`, which the application layer enforces (`relay.GatewayMayReturn`) and the port's
documentation lists. `ports_list_test.go` runs the classifier over every status from 100 to 599 with every
reason this package knows, and the gateway's own refusals over one defect each, and requires every result to
be on that list.

## Request mapping

| Push field | Provider request |
| --- | --- |
| `Environment` | host `api.push.apple.com:443` (production) or `api.sandbox.push.apple.com:443` (development) |
| `Token` (device token, or the activity token for a Live Activity) | path `/3/device/<token>`, hex validated again |
| `Type` | `apns-push-type`: `alert`, `background`, `liveactivity` |
| `Type`, `Config.BundleID` | `apns-topic`: bundle id; for Live Activity `<bundle id>.push-type.liveactivity` |
| `Type`, `Urgency` | `apns-priority`: alert always `10`; background always `5`; Live Activity `5` for `normal`, `10` for `time_sensitive` and `critical` (see "Priority" below) |
| `TTL`, clock | `apns-expiration`: `0` for a TTL of 0 (deliver once, do not store), else clock + TTL as Unix seconds |
| `Collapse` | `apns-collapse-id`, 1 to 64 characters of base64url; anything else is refused, never cut |
| `ID` (16 bytes) | `apns-id`: the bytes as a lower-case UUID, so a retry carries the same id |
| provider token | `authorization: bearer <token>` |

No other header is sent (not even `User-Agent`). The payload is built from explicit structs: member order is
fixed, output is compact, and no value is ever used as a member name.

### Priority

Apple, "Sending notification requests to APNs"
(https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns):

- `apns-priority`: "If you omit this header, APNs sets the notification priority to `10`. Specify `10` to
  send the notification immediately. Specify `5` to send the notification based on power considerations on
  the user's device."
- Push type `alert`: "If the notification requires immediate action from the user, set notification
  priority to `10`; otherwise use `5`."
- Push type `background`: "Always use priority `5`. Using priority `10` is an error."
- Live Activity: priority `5` or `10`; `5` "doesn't count toward the budget" of updates per hour (ActivityKit
  page).

Apple forbids `10` only for background pushes. For an alert the text recommends `5` when no immediate action
is needed, which would let the provider delay the push for power reasons. The relay's alerts are
user-visible notifications (reminders, alarms) that must not arrive minutes late, so the adapter always sends
alerts with `10`: the choice is the relay's, not Apple's rule. Urgency still drives the interruption level and
the sound of an alert, not the delivery priority. Live Activity updates keep the budget-friendly `5` for
`normal`: a server that needs a prompt Live Activity update (a phase change with an alert) must send it with
`time_sensitive`.

Decided by the owner on 2026-11-30:

- Alerts always go out with `apns-priority` `10`, whatever the urgency.
- Live Activity updates use priority `5` for `normal` and `10` for `time_sensitive` and `critical`, so a
  server sends timer phase changes as `time_sensitive`.
- A push function reports not ready (health `unavailable`) while its provider key is missing or unreadable
  (see `Gateway.Ready` above).

### Alert

```json
{"aps":{"alert":{"title-loc-key":"<Fallback.TitleKey>","loc-key":"<Fallback.BodyKey>"},"sound":"default",
 "thread-id":"<Alert.Group>","interruption-level":"active","mutable-content":1},"e":"<Alert.E>","kid":"<Alert.KID>"}
```

| Urgency | `interruption-level` | `sound` |
| --- | --- | --- |
| `normal` | `active` | `"default"` |
| `time_sensitive` | `time-sensitive` | `"default"` |
| `critical` | `critical` | `{"critical":1,"name":"default","volume":1}` (the documented dictionary for critical alerts; needs an approved entitlement in the app) |

`thread-id` is present only when a group is set. `e` and `kid` are top-level custom members next to `aps`, where
the notification extension reads them. The relay never decrypts `e`.

### Background

`{"aps":{"content-available":1}}` and nothing else.

### Live Activity

```json
{"aps":{"timestamp":<clock>,"event":"update|end|start","content-state":<State, as given>,
 "stale-date":<StaleAt>,"dismissal-date":<DismissAt>,
 "attributes-type":"<AttributesType>","attributes":<Attributes, as given>,
 "alert":{"title":{"loc-key":"...","loc-args":["25"]},"body":{"loc-key":"...","loc-args":["25"]},"sound":"..."}}}
```

`stale-date`, `dismissal-date` and `alert` appear only when set; `attributes-type` and `attributes` only for
`start`. `content-state` and `attributes` are embedded as the validated bytes; they must be one JSON object
each (trailing data or a second value is refused). The encoder writes U+2028 and U+2029 inside strings in
their escaped form, which is the same JSON value. `loc-args` are strings, as the provider documents; the
numeric tokens of the profile are passed through in their spelling. A `start` without an alert is refused
(the provider requires one), and so is a `start` when `AttributesType` is not configured.

### Size

The final payload is checked against `core.ProviderPayloadLimit` (4096 bytes). Beyond it the result is
`rejected` with the reason `too_large`; that is the nearest existing reason (the core has none named for the
provider's limit). Wrapper measured with the longest accepted configuration (64-character fallback keys),
the longest content, key id and group: 278 bytes (`normal`), 286 (`time_sensitive`), 313 (`critical`), against
the margin of 512 (`core.ProviderWrapperMargin`).

## Result mapping

`handed_off` is `false` only when the provider's answer says the push was not accepted and nothing suggests
it is on its way (a 4xx refusal, or a 503), or when the request provably never began to be written. A 500,
any unknown status, any unknown reason and any unreadable body report `true`: a server must not retry an
alert then.

| Status | Reason | Result | `handed_off` | Why |
| --- | --- | --- | --- | --- |
| 200 | (empty body) | `accepted` | | |
| 400 | `BadDeviceToken`, `DeviceTokenNotForTopic` | `token_invalid` | | unknown token, or a token of another environment or topic |
| 400 | `BadCollapseId`, `BadExpirationDate`, `BadPriority` | `rejected` / `bad_delivery` | | |
| 400 | `PayloadEmpty` | `rejected` / `bad_body` | | |
| 400 | `MissingDeviceToken` | `rejected` / `bad_token` | | |
| 400 | `BadTopic`, `MissingTopic`, `TopicDisallowed`, `InvalidPushType`, `BadMessageId`, `DuplicateHeaders` | `unavailable` | false | headers come from this adapter's configuration: a fault of the relay, not of the envelope; a refusal, nothing accepted |
| 400 | `IdleTimeout`, any other or missing reason | `unavailable` | true | unknown: may have been taken |
| 403 | `ExpiredProviderToken`, `InvalidProviderToken` | renew the token, retry once; then `unavailable` | false | the provider refused the credentials, not the push |
| 403 | `UnrelatedKeyIdInToken` | new connection, retry once; then `unavailable` | false | the connection is tied to another key |
| 403 | `BadCertificate`, `BadCertificateEnvironment`, `Forbidden`, `MissingProviderToken`, `BadEnvironmentKeyIdInToken`, any other | `unavailable` | false | credential or configuration fault of the relay |
| 404 | `BadPath` | `rejected` / `bad_token` | | |
| 405 | `MethodNotAllowed` | `unavailable` | false | |
| 410 | `Unregistered`, `ExpiredToken`, any | `token_invalid` | | the status alone says the token is no longer active |
| 413 | `PayloadTooLarge` | `rejected` / `too_large` | | |
| 429 | `TooManyRequests`, any other | `rate_limited`, retry after `RateLimitRetryAfter` | | the provider names no retry time |
| 429 | `TooManyProviderTokenUpdates` | `unavailable` | false | our own renewal rate; nothing accepted |
| 500 | `InternalServerError`, any | `unavailable` | true | the provider fails after it may have queued the push |
| 503 | `ServiceUnavailable`, `Shutdown`, any | `unavailable` | false | the provider says it is unavailable or shutting down |
| other | any | `unavailable` | true | unknown, including redirects (never followed) and other 2xx |

Transport failures (no answer):

| Failure | Result | `handed_off` |
| --- | --- | --- |
| no provider token could be made (key source failed, no key, key unusable, token signing failed): nothing was written, the error is nil | `unavailable` | false |
| connection refused, DNS failure, TLS failure (untrusted certificate, handshake aborted), caller context already done | `unavailable` | false |
| request failed before its headers were encoded | `unavailable` | false |
| any failure after the transport began writing the headers: timeout waiting for the answer, connection reset or closed, GOAWAY, cancelled context | `unavailable` | true |

"Began writing" is read from `httptrace` (`WroteHeaders`, `WroteRequest`). The HTTP/2 transport reports a
header write even when the write fails, so the rule errs on the side of `true`. A partial write of a request
cannot be processed by the provider, but the adapter does not rely on that.

## Provider token

- ES256 JWT: header `alg`, `kid` (Apple key id), claims `iss` (team id) and `iat` (clock, Unix seconds),
  signature in the 64-byte `r || s` form.
- The key is the PKCS#8 PEM of the `.p8` file: exactly one `PRIVATE KEY` block, nothing before or after it
  but white space, no PEM headers, a P-256 EC key inside. Anything else is `ErrKeyInvalid`, which never
  echoes input.
- Several kids for one key type: the highest kid in byte order signs (the repository's rotation rule in
  `infra/README.md`: the highest signs, the one below is still accepted at the provider). An unusable highest
  key is an error; the adapter does not fall back to a lower kid, because that would hide a broken rotation.
- Renewal: the provider wants a token not more often than every 20 minutes and rejects one older than 60.
  The adapter renews at an age of 40 minutes (configurable, 20 to 55): halfway into the window, so a clock
  that is a few minutes off still never renews early and never presents a token near the hour limit. The age
  is checked on every use, so after a long freeze the first push already gets a new token. A token whose age is
  negative (clock jumped back) is renewed too.
- A renewal that fails (the key source, normally the cloud parameter store, is down) does not take the gateway
  down while the token in hand is still valid at the provider. The cache keeps serving that token until it is 55
  minutes old, five minutes short of the provider's hour, and tries the key source again after 30 seconds, not on
  every push and every readiness check. A failure is remembered for those 30 seconds, so a key source that is
  down is asked once, not once per request. When no token is in hand, or it is older than 55 minutes, the
  failure reaches the caller as before: `unavailable`, `handed_off: false`, and `Ready` reports it. The cache
  does no I/O of its own: the key source and the clock are the ports it was given, and the tests use a fake of
  each.
- When the provider answers `ExpiredProviderToken` or `InvalidProviderToken` the token is renewed (key source
  read again) and the request is sent once more with the same `apns-id`. This is safe because both answers
  mean the push was not accepted. It is done once; a second refusal is `unavailable`. Concurrent pushes that
  were refused with the same token share one renewal. A forced renewal may come sooner than 20 minutes after
  the previous one; the provider only objects to that on the same connection (`TooManyProviderTokenUpdates`),
  which maps to `unavailable`, not handed off. When that second read of the key source fails, the first
  request has already reached the provider (it refused the token), so the answer is `unavailable`,
  `handed_off: true`, not "nothing sent".
- A change of the signing kid (rotation) replaces the connection pool, because the provider ties a connection to
  the first key it saw (`UnrelatedKeyIdInToken`).

## Connection health

One `http.Client` per environment, one long-lived HTTP/2 connection pool each. TLS 1.2 or later, ALPN `h2`
only, system roots, no proxy, redirects never followed, no `InsecureSkipVerify` anywhere in non-test code (a
test enforces it by parsing the sources).

What the standard library gives (Go 1.24 and later, `http.Transport.HTTP2` of type `http.HTTP2Config`):

- `SendPingTimeout`: after this long without receiving any frame on a connection, the transport sends a PING;
  `PingTimeout`: if no answer arrives in time, it closes the connection. Defaults here: 15 s and 10 s.
- `IdleConnTimeout`: closes pooled idle connections (90 s here).
- `CloseIdleConnections`.

What it does not give: a way to ask "is this connection alive" before a request is written. The ping runs on
a timer in the background. A process that was frozen and thawed has timers that did not run; when it resumes,
a request and an overdue timer race, and a request may be written on a connection the peer closed long ago.

What the adapter adds: it remembers when an environment was last used, by the injected clock (a wall clock,
which keeps counting while the process is frozen). When more than `FreshConnectionAfter` (30 s) have passed
it replaces the connection pool first (a new client; the old pool's idle connections are closed), so the next request dials a fresh connection (one handshake, no doubt). A request in flight keeps the pool it started on.

What stays ambiguous: a connection that dies within the 30 s window, or while in use, or a middlebox that
silently drops state. A request written on such a connection fails after the write and is reported as
`unavailable`, `handed_off: true`. The Apple documentation recommends reusing connections for hours and
pinging after an hour of inactivity; this adapter trades that for certainty after gaps, which suits a runtime
that is frozen between invocations. Set `FreshConnectionAfter` high to get the documented behaviour.

## Privacy

Device tokens appear only in the request path. No error, result or formatted value contains a device token,
the provider token or key bytes; `core.DeviceToken` already prints as `[redacted]`. Errors from a failing key
source are wrapped with `%w`, so their text is that adapter's responsibility. The package does not import
`log`, `log/slog` or `os`; the tests assert it, and assert that nothing reaches stdout, stderr or the default
loggers.

## Sources (opened 2026-11-29)

The Apple pages are rendered by script; the text was read from the documentation's own JSON feed
(`developer.apple.com/tutorials/data/documentation/...`), which carries the page content.

- https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns
- https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns
- https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns
- https://developer.apple.com/documentation/usernotifications/generating-a-remote-notification
- https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications
- https://developer.apple.com/documentation/usernotifications/unnotificationinterruptionlevel (critical, time sensitive)
- Go: `net/http` `HTTP2Config` (`SendPingTimeout`, `PingTimeout`) and `Transport.HTTP2` in the Go version of `go.mod`.
