# relay.v1

The wire contract between a push relay, the servers that push through it, and the apps that register
with it. **Status: draft. Nothing here is frozen.** The open questions are in
[ADR 0001](../../docs/adr/0001-relay-architecture-and-contract.md), section 12, and in the section
"Properties and open questions" at the end of this file.

This document is normative. The words MUST, MUST NOT and MAY are meant in the sense of RFC 2119. Where
this text and the Go implementation in `internal/core` disagree, one of them has a bug; the vectors in
[`vectors/`](vectors/) decide which. Every implementation (Go, .NET, Python, Swift, the edge worker) is
tested against the vectors and against nothing else.

| File | What it is |
| --- | --- |
| `README.md` | This text. |
| [`openapi.yaml`](openapi.yaml) | The five endpoints, request and response schemas, and the transport refusals (draft). |
| [`envelope.schema.json`](envelope.schema.json) | JSON Schema of the push envelope (structure only; see "What the schemas do not say"). |
| [`result.schema.json`](result.schema.json) | JSON Schema of the typed results. |
| [`profile.schema.json`](profile.schema.json) | JSON Schema of an app profile. |
| [`example-profile.json`](example-profile.json) | A profile for the fictional `example-app`. |
| [`vectors/`](vectors/) | Language-neutral test vectors, produced by `go run ./tools/vectors`. |

Licence: Apache-2.0 (see `REUSE.toml`).

## 1. Conventions

**Encodings.** `b64` is base64url (RFC 4648, section 5) **without padding**. A decoder MUST reject the
characters `=`, `+`, `/`, whitespace and line breaks, and MUST reject a string whose unused trailing bits
are not zero, so that one byte sequence has exactly one spelling. (Several common decoders skip line
breaks or ignore trailing bits silently; those are not acceptable here.) `hex` is lower-case hexadecimal.
A decoder of a token MAY accept upper case; the relay stores and returns lower case.

**Numbers and times.** Times are Unix seconds, integers. Every integer in a message MUST be written
without fraction, exponent, leading zeros or `-0`, and MUST lie within +-2^53 (so a JavaScript peer and a
Go peer read the same number). A member that is specified as an integer is rejected if it is written as
`1.0` or `1e2`.

**JSON.** Documents are UTF-8 JSON objects. A receiver MUST reject a document that:

1. is not valid UTF-8 (the byte sequences are not "repaired" into U+FFFD);
2. repeats an object key at any depth, after unescaping (`"a"` and `"a"` are the same key);
3. has a member name that is not defined for that object (unknown members are errors, never ignored);
4. spells a defined member name with other letter case (`App` is not `app`);
5. holds `null` anywhere: as the value of a member at any depth or as an element of an array (an absent
   member and a null member are not the same, and null is never accepted). Which reason the relay gives
   depends on where the `null` stands: a `null` member of the wrapper or of the registration is `malformed`
   (vectors `null_member`), a `null` element of `types` is `type_not_allowed`, one of `args` is `bad_body`;
6. has data after the first JSON value, or nests deeper than 16 levels. The top-level object is level 0;
   a value at level 17 or deeper is `malformed`. The limit applies to the whole document, so for an
   envelope it covers `state` and `attributes` too (6.3).

Rules 2 to 4 exist because the edge worker and the relay each verify the same signed bytes and must never
disagree about what they say. A parser that keeps the last of two equal keys and one that keeps the first
would read two different signers out of one envelope.

**Hashes of bodies are over the bytes as sent.** A signature or hash over a JSON document covers its exact
bytes. Nobody re-serialises JSON before signing or hashing. A client signs the bytes it sends.

**Syntax of identifiers.**

| Name | Syntax |
| --- | --- |
| `app` / `app_id` | 1 to 63 characters of `a-z`, `0-9`, `-`; not starting with `-`. |
| `kid` of a key ring (tickets, challenges, device references) | 1 to 16 characters of `A-Z a-z 0-9 _ -`. No dot. |
| `kid` of a content key | 1 to 32 characters of the same set. The app chooses it (section 9). |
| `server_id` | `b64(SHA-256(server public key))`: 43 characters. |
| push token | hexadecimal, an even number of characters; lower case when stored. A device token has 32 to 200 characters (16 to 100 bytes), a Live Activity token 32 to 256 (section 6.3). |
| `id` of an envelope | `b64` of exactly 16 bytes: 22 characters. |
| opaque `collapse`, `group` | `b64` of 1 to 32 bytes: 2 to 43 characters. |

## 2. Keys

The relay holds three key rings, one per purpose. A ring maps `kid` to a 32-byte key. The key that issues is
the highest `kid` in byte order among those whose activation time has come (below); **every** key in the
ring is accepted when verifying or opening, which is how a rotation overlaps. Rings of different purposes
never mix.

A `kid` can carry its activation time. `YYYYMMDDHH-n` is active from that full UTC hour, and `YYYYMMDD-n` (the
older form) from 00:00 UTC of that day. A `kid` that does not start with such a date is active at once. A
relay loads a `kid` as soon as it exists but issues with it only from its activation time, so every
instance can know a new key before any instance signs with it. A `kid` that starts with eight or ten digits
and a `-` but is not a real UTC day or hour is invalid, and so is the whole key set that holds it. The
syntax of a `kid` itself (1 to 16 characters of `A-Z a-z 0-9 _ -`) does not change.

| Ring | Algorithm | Used for | Rotation (ADR 0001, section 4; ADR 0002, section 3.2) |
| --- | --- | --- | --- |
| ticket | AES-256-GCM | sealing tickets | an old key is accepted for 97 days after its successor became active: a ticket lives 30 days and is renewable for 60 days after that, plus a margin of 7 days |
| challenge | HMAC-SHA-256 | authenticating challenges | an old key is accepted for one day after its successor became active (a challenge lives five minutes) |
| device reference | HMAC-SHA-256 | deriving `device_ref` | **not** with the ticket key: only on compromise; every reference then changes at the device's next renewal. Nothing is verified with it, so an old key is dropped one day after its successor became active |

A server has an Ed25519 key. Its identity is `server_id = b64(SHA-256(public key))`. The public key is 32
bytes, the raw RFC 8032 encoding. The server's private key never leaves the server. Rotating it is a new
identity: every device registers again.

## 3. Challenge

A challenge proves that the relay saw a registration request recently. It is stateless.

```
challenge = "c1." kid "." b64(payload) "." b64(mac)
payload   = nonce (16 bytes, random) || expiry (8 bytes, big-endian Unix seconds)
mac       = HMAC-SHA-256(key[kid], "c1" || 0x00 || kid || 0x00 || payload)
```

`payload` in the MAC input is the 24 raw bytes, not their base64 form. The lifetime is 300 seconds:
`expiry = issue time + 300`. A challenge string is at most 256 characters.

**Verification** runs these checks in this order and reports the first that fails, so a forged expiry is a
MAC failure and never an "expired":

1. *malformed*: not exactly four dot-separated parts, tag not `c1`, `kid` of invalid syntax, `payload` not
   24 bytes, `mac` not 32 bytes, or an encoding error;
2. *unknown kid*: `kid` is not in the ring;
3. *bad MAC*: the MAC does not verify. The comparison MUST be constant-time;
4. *expired*: `expiry` is at or before the current time (a challenge issued at T is valid through T+299).

None of these answers carries key material, the challenge or any part of the input.

Vectors: `vectors/challenge.json`.

## 4. Registration

### 4.1 Request

`POST /v1/register`. The body is a JSON **wrapper** of at most **16384 bytes** that carries the challenge,
the registration and the device's proof:

```json
{ "challenge": "c1.…", "request": "<b64 of the exact registration bytes>", "attestation": "<b64>" }
{ "challenge": "c1.…", "request": "<b64 of the exact registration bytes>", "assertion": "<b64>" }
```

| Member | Type | Meaning |
| --- | --- | --- |
| `challenge` | string | A challenge as `POST /v1/challenge` issued it (section 3). |
| `request` | `b64` | The registration document below, as the exact bytes the device hashed: 1 to 4096 bytes once decoded. |
| `attestation` | `b64` | The attestation object of a **first registration**: 1 to 8192 bytes once decoded. |
| `assertion` | `b64` | The assertion of a **renewal**: 1 to 2048 bytes once decoded. |

Exactly one of `attestation` and `assertion` is present, and it matches the registration: a registration that
carries a previous `ticket` needs an `assertion`, one without needs an `attestation`; anything else is
`rejected` / `malformed`. The wrapper follows the JSON rules of section 1 (no duplicate or unknown member, no
`null`). An over-long member is `rejected` / `too_large`, a member that is not strict `b64` is `malformed`.

Why a wrapper and not headers: an attestation object is several kilobytes, more than the header limits of the
runtimes this contract has to fit. Why the registration travels as `b64` of its exact bytes: the proof covers
those bytes (section 4.2), and a JSON string that is encoded and decoded again is not guaranteed to keep them.
The relay decodes `request` and hashes the decoded bytes; it never re-serialises them.

The registration document, the decoded `request`, is a JSON object of at most 4096 bytes:

| Member | Type | Meaning |
| --- | --- | --- |
| `app` | string | The app id. MUST equal the relay instance's app. |
| `platform` | string | `ios` or `macos`. MUST be a platform of the profile. |
| `env` | string | `production` or `development`. MUST be an environment the profile accepts for the platform. |
| `token` | string | The device's push token, hex. |
| `types` | array of strings | The push types the device wants: `alert`, `background`, `liveactivity`. 1 to 3, no duplicates, each allowed by the profile. `liveactivity` is also refused (`type_not_allowed`) for a platform without Live Activities: `macos`. |
| `server_id` | string | The identity of the app's server the ticket is bound to. |
| `ticket` | string, optional | The previous ticket, on renewal. |

The relay returns a `reason` (section 7.1) for the first member that fails, in the order above.

### 4.2 What the attestation covers

The device proves itself with an attestation (first registration on an install) or an assertion (renewal).
Both cover

```
hash = SHA-256( challenge string bytes || 0x0A || exact registration bytes )
```

The challenge is the string exactly as the relay issued it and the registration is the byte sequence
exactly as the device encoded it into `request`, that is the **decoded** `request`, not the wrapper. Nothing
is re-serialised or canonicalised: both sides hash the bytes they have. Because the hash covers the whole
registration, a captured attestation cannot be used for another token, type list or server.

*ADR 0001 says `canonical(body)`. This is the refinement: with exact bytes there is no canonical form to
agree on.*

Verifying the attestation or assertion itself is provider-specific and is not part of this contract's
core; the relay does it in an adapter. A relay MUST verify, before issuing a ticket, in this order and
answering the first failure: the wrapper (4.1), the challenge (section 3: `bad_challenge`, or
`challenge_expired` for an authentic challenge past its lifetime), the registration against the profile
(4.1), then the proof over `hash` (`bad_attestation` or `bad_assertion`). A relay issues a ticket only after
that proof verified in the same request; nothing is stored, and a proof it could not decide on (the
verifier's trust anchors were unavailable, say) is `unavailable` with `handed_off` false, never a ticket.

Vectors: `vectors/registration.json` (`parse` and `hash`), `vectors/register_request.json` (the wrapper).

### 4.3 Renewal

A renewal carries the old ticket in the registration and an assertion made with the attested key inside it.
The old ticket must open, be renewable (valid, or expired for less than 60 days, that is
`now < exp + 5184000`: from that second on the app attests again) and be for the same app, platform and
environment as the request; any other case is `ticket_invalid`, without saying which. The relay then verifies
the assertion against the attested key inside the old ticket (`bad_assertion` if it does not verify) and
answers a new ticket with a new lifetime. The relay accepts a renewal at any age of the old ticket; it does
not ask whether a renewal was due (4.5). A refused renewal changes nothing: the old ticket stays as valid
as it was.

**What may change in a renewal.** The `token` and the `server_id` of the registration may differ from the old
ticket's: a device gets a new token, and the app may switch servers. The attested key may not: the new ticket
carries the same key as the old one, taken from the old ticket, never from the request.

### 4.4 Answer

A successful registration or renewal answers `200` with

```json
{ "result": "accepted", "ticket": "t1.…", "device_ref": "…", "expires_at": 1798059000 }
```

`ticket` is the sealed ticket (section 5), `device_ref` the device reference of its server and token, and
`expires_at` the ticket's expiry in Unix seconds. Nothing else is returned, and no member of the request is
repeated. This answer has exactly these four members; its schema is `RegistrationAccepted` in `openapi.yaml`,
and it is not a shape of `result.schema.json`. A bare `{"result":"accepted"}` is never the answer to a
registration. Every other outcome is a typed result (section 7); the table shows which step yields which.

| Step | Failure | Answer |
| --- | --- | --- |
| wrapper | too large, not JSON, duplicate or unknown member, a missing member, not strict `b64`, both or neither proof | `rejected` / `too_large`, `malformed`, `duplicate_key`, `unknown_field` |
| challenge | malformed, unknown key, not authentic | `rejected` / `bad_challenge` |
| challenge | authentic but expired | `rejected` / `challenge_expired` |
| registration | any member invalid for the profile | `rejected` with the reasons of 4.1 |
| registration | a previous ticket without an assertion, or none with one | `rejected` / `malformed` |
| renewal ticket | cannot be opened, not renewable, other app, platform or environment | `ticket_invalid` |
| proof | attestation does not verify | `rejected` / `bad_attestation` |
| proof | assertion does not verify | `rejected` / `bad_assertion` |
| any | key ring not available, no verifier for the platform, verifier could not decide | `unavailable`, `handed_off` false |

The relay gives a registration no other result: never `token_invalid`, `ticket_expired` or `clock_skew`.
`rate_limited` comes from the edge worker only (7.3). `ticket_invalid` answers a renewal only; a first
registration carries no ticket and is never answered with it.

Accepted limit (ADR 0001): without a store the assertion counter cannot be tracked. A replay is bounded by
the five-minute challenge and yields a ticket for the same token and server.

### 4.5 What an app does with the answer

A *run* is one look of the app at its registration: at app start, at sign-in, or a check in between. The
answers are read by the rule of section 7.3.

| Answer to `POST /v1/register` | What the app does |
| --- | --- |
| The ticket answer (4.4) | Store `ticket`, `device_ref` and `expires_at` in place of what it held, and hand them with the content key to its server (section 9). |
| `ticket_invalid` (renewal) | Delete the stored ticket and register from the start (a new attested key, an attestation, no `ticket`) in the same run, once. The renewal MUST NOT be sent again: the same ticket gets the same answer. |
| `rejected` / `bad_assertion` (renewal) | Keep the stored ticket: it stays valid for pushes until it expires. The renewal MUST NOT be sent again with that key. The app SHOULD register from the start in the same run, once; if that is refused as well, it keeps the ticket and tries again no earlier than at its next start. |
| `rejected` / `bad_attestation` | Keep what it holds. No further attempt in this run. |
| `rejected` / `bad_challenge`, `challenge_expired` | The challenge is spent: the next attempt asks for a new one. The app MAY make that attempt in the same run, once. |
| `rejected`, any other reason | Keep what it holds. The same registration gets the same answer, so the app does not retry until an input changed (token, types, server, the app itself). |
| `rate_limited` | Keep what it holds; try again no earlier than `retry_after` seconds later. |
| `unavailable`, "no answer" | Keep what it holds; try again later, with backoff. A registration is idempotent (it yields a ticket for the same token and server), so trying again is always safe; `handed_off` has no meaning for a registration or a challenge, and the app ignores it. |

An answer to `POST /v1/challenge` that is not a challenge is handled by the last three rows.

**When the app renews.** At every app start, and when the ticket has reached its half-life (ADR 0001,
section 1). The answer does not carry the issue time; it follows from `exp = iat + 2592000` (section 5): the
half-life is `expires_at - 1296000`. An app that takes the middle between the moment it received the ticket
and `expires_at`, on its own clock, conforms as well: the two differ by the difference of the clocks, and the
relay accepts a renewal at any age of the ticket (4.3). A ticket with `now >= expires_at + 5184000` is not
sent for renewal: the app registers from the start.

## 5. Ticket and device reference

```
ticket  = "t1." kid "." b64( nonce (12 bytes) || AES-256-GCM(key[kid], payload, AAD = "t1" || 0x00 || kid) )
```

The GCM output is the ciphertext followed by the 16-byte tag. The nonce is 12 random bytes, fresh for every
ticket. A ticket string is at most 2048 characters. Servers and the edge treat a ticket as opaque.

`payload` is compact JSON:

| Member | Meaning |
| --- | --- |
| `v` | `1` |
| `app` | The app id. |
| `platform`, `env` | As in the registration. |
| `token` | The push token, lower-case hex. |
| `types` | The allowed push types. |
| `server_id` | The server the ticket is bound to. |
| `key` | `b64` of the attested public key (16 to 256 bytes). |
| `iat`, `exp` | Issue and expiry, Unix seconds. `exp = iat + 30 days` (2592000 s). |

The member order above is what the relay writes and what the seal vectors fix, so that a vector reproduces
byte for byte. A reader MUST NOT depend on the order. A reader applies the JSON rules of section 1 to the
payload as well.

**Opening** reports, in order: *malformed* (syntax, a blob shorter than 28 bytes), *unknown kid*, *invalid*
(authentication failed, or the payload is not a valid ticket), and then *expired* (`exp` at or before now).
An expired ticket is authentic, so the relay still has its content: it is returned together with the
*expired* status so the renewal rule of section 4.3 can be applied.

**Device reference.** `device_ref = b64(HMAC-SHA-256(K_ref, server_id || 0x00 || token))`, with the current key
of the device reference ring, the `server_id` the ticket is bound to, and the token in its canonical text. It lets
a server say "this device" without holding the token. Because the server id is an input, two servers of one app
get unrelated references for one device and cannot tell that they hold the same one. It is stable for one server,
one token and one key.

The reference key is **not** rotated with the ticket key; it is rotated only on compromise. The relay returns the
current reference with every ticket, so after a rotation every reference changes at the device's next renewal.
**A server MUST treat `device_ref` as a value that can change at any renewal** and MUST key its rows by its own
session or device identity, using `device_ref` only as a hint that is refreshed whenever a new ticket arrives.

The ticket is encrypted: the push token does not appear in it in any encoding.

Vectors: `vectors/ticket.json`, `vectors/device_ref.json`.

## 6. Envelope

`POST /v1/push`. The header `Relay-Signature` carries the signature. The body is a JSON object of at most
**8192 bytes**:

```json
{
  "app": "example-app",
  "body": { },
  "delivery": { "collapse": "<opaque b64, optional>", "ttl": 3600, "urgency": "normal" },
  "id": "<b64 of 16 random bytes>",
  "pub": "<b64 of the server's Ed25519 public key>",
  "ticket": "t1.k1.…",
  "ts": 1795467000,
  "type": "alert",
  "v": 1
}
```

**Member order.** The relay does not care in which order the members of a document appear: it
verifies the signature over the bytes it receives and reads the members from them, and an order is never
a reason to refuse an envelope. The vectors write every object with its members in ascending order of their
names (byte order), as the example above shows. A client library SHOULD emit that order, so that the
vectors reproduce byte for byte and two libraries produce the same bytes for the same input. A reader MUST
NOT depend on it.

All members except `delivery.collapse` are required. `v` is `1`. `ts` is the server's clock. `delivery.ttl`
is in seconds, 0 to 604800. `delivery.urgency` is `normal`, `time_sensitive` or `critical`, and MUST be one
the profile allows. When `delivery.collapse` is absent the relay uses `id` as the collapse value, so a
replayed envelope replaces the first notification at the provider instead of adding a second.

### 6.1 Signature

```
Relay-Signature = b64( Ed25519-Sign( server private key,
                       "relay.v1\n" || host || "\n" || exact body bytes ) )
```

`host` is the authority of the URL the client sent the request to (the relay instance's public name), as the
client writes it in that URL, **in lower case**, and **without a port when the port is the default one of
the scheme** (443 for `https`, the only scheme the relay is served over). A port that is not the default is
part of the host (`push.example.org:8443`). So a client that sends to `https://push.example.org:443/v1/push`
signs `push.example.org`, never `push.example.org:443`, and never `Push.Example.org`. The relay verifies
against its configured public host (`RELAY_PUBLIC_HOST`, written in exactly that form), never against a
request header, so a signature over the other spelling does not verify (`bad_signature`; vectors
`host_default_port_signed` and `host_upper_case_signed`). The host binds the signature to one relay
instance. It MUST consist of letters, digits and `. - : [ ]` only, so the `"\n"` that ends it cannot occur
inside it. The signature is 64 bytes.

An Ed25519 verifier MUST reject a signature whose scalar `S` is not smaller than the group order `L`
(RFC 8032, section 5.1.7). The vector `malleated_s` carries `S + L` and MUST NOT verify. Verifiers differ on
other edge cases (small-order keys, non-canonical `R`); a signer MUST NOT produce them, and this contract
does not rely on how a verifier treats them.

**The body is read in two steps.** The signature is made with the key named inside the signed body, so the
body has to be read to find `pub` before the signature can be checked, and nothing else in it can be trusted
until the check passes.

- *Step one, structure and key.* The body MUST be at most 8192 bytes, valid UTF-8, one JSON value and free
  of duplicate keys at every depth (section 1, rules 1, 2 and 6). Then the top-level member `pub` MUST be
  the `b64` of 32 bytes. Nothing else is read.
- *Step two, signature.* The `Relay-Signature` header MUST be the `b64` of 64 bytes and MUST verify over the
  signed message with that `pub`.

Only after step two holds is any other member read. The edge worker performs the same two steps (it needs
them for per-server rate limiting) and the relay performs them again.

### 6.2 Verification order

The relay checks in exactly this order. The first failure ends the check and is the answer, so an envelope
that is wrong in two ways reports the earlier failure. The vectors named `order_*` pin this.

| # | Check | Failure answer |
| --- | --- | --- |
| 1 | Size at most 8192 bytes | `rejected` / `too_large` |
| 2 | Valid UTF-8 and JSON, no duplicate key, `pub` is 32 bytes (6.1, step one) | `rejected` / `malformed`, `duplicate_key`, `bad_public_key` |
| 3 | Signature (6.1, step two) | `rejected` / `bad_signature` |
| 4 | The outer envelope: members known and of the right JSON type, `v` is 1 | `rejected` / `unknown_field`, `malformed`, `unsupported_version` |
| 5 | The ticket opens | `ticket_invalid` |
| 6 | `SHA-256(pub)` equals the ticket's `server_id` | `ticket_invalid` |
| 7 | The ticket is not expired | `ticket_expired` |
| 8 | `app` of the envelope equals the app of this instance | `rejected` / `app_mismatch` |
| 9 | `app` of the ticket equals `app` of the envelope, and its platform and environment are in the profile | `ticket_invalid` |
| 10 | `type` is allowed by the ticket **and** the profile | `rejected` / `type_not_allowed` |
| 11 | `delivery.urgency` is allowed by the profile | `rejected` / `urgency_not_allowed` |
| 12 | `ts` is within 120 seconds of the relay's clock, either way | `clock_skew`, carrying the relay time |
| 13 | `id` is 16 bytes in `b64` | `rejected` / `bad_id` |
| 14 | `delivery.ttl` and `delivery.collapse` are in range | `rejected` / `bad_delivery` |
| 15 | The typed body is valid for `type` (6.3) | `rejected` / `bad_body`, `bad_state`, `event_not_allowed`, `unknown_field` |

*Refinement of ADR 0001:* the ADR lists the comparison of `SHA-256(pub)` with the ticket's `server_id`
before "ticket key, expiry and `app`", but the `server_id` is inside the encrypted ticket, so the ticket has
to be opened first (steps 5 and 6). Steps 6 and 7 are ordered so that a ticket presented by the wrong server
reports `ticket_invalid`, never `ticket_expired`: an expired answer tells a server "keep the row, the app
renews it", which is wrong advice for a ticket that is not that server's.

The relay's only inputs are the request, the profile, the key rings and the clock. It keeps no state, so the
same signed envelope is accepted again until its `ts` leaves the window; the derived collapse value makes the
provider replace, not repeat, the notification.

### 6.3 Body by type

| `type` | `body` |
| --- | --- |
| `alert` | `kid` and `e`, optional `group`. |
| `background` | `{}` and nothing else. |
| `liveactivity` | `token`, `event`, `state`; `attributes` when and only when `event` is `start`; optional `stale_at`, `dismiss_at`, `alert`. |

**`alert`.** `kid` names the content key (content-key syntax, section 1). `e` is `b64(nonce || ciphertext ||
tag)` of the encrypted content (section 9); the relay never decrypts it, but checks that it can be one: the
decoded length is `12 + n * 256 + 16` for `n` from 1 to 10, that is 284 to 2588 bytes. `group`, if present, is
an opaque `b64` value of 1 to 32 bytes; it reveals no content category to the provider.

**`liveactivity`.**

- `token`: the Live Activity push token, hex, 32 to 256 characters. This is the target of the push.
- `event`: `update`, `end` or `start`. `start` is allowed only when the profile's `push_to_start` is true.
- `state`: an object that satisfies the profile's field specification for the content state (6.4).
  Required for every event.
- `attributes`: an object that satisfies the profile's attributes specification. Present exactly when
  `event` is `start`, absent otherwise.

`state` and `attributes` are embedded values: the relay checks them and hands them to the provider with the
bytes they have. Two rules follow for a client. (1) *Depth.* The whole envelope may nest at most 16 levels
below its top-level object (section 1, rule 6); `state` and `attributes` sit at level 2, so a value inside
them may reach level 16 and no deeper. A field specification (6.4) admits only scalar values, so with any
profile a nested object or array inside them is `bad_state`; the limit of 16 is a guard of the parser, not a
promise that nesting is usable. (2) *Integers and number spellings.* A client copies the number tokens of a
`state` or `attributes` it was given exactly as they were written and never re-encodes them (a parse into a
float and back changes `42` into `42.0` or `1e2`, which an `integer` field refuses with `bad_state`). The
integer rule of section 1 applies to every number: no fraction, exponent, leading zero or `-0` where an
integer is specified, and a magnitude of at most 2^53.
- `stale_at`, `dismiss_at`: Unix seconds, each within `[ts - 86400, ts + 2592000]`.
- `alert`: `{ "key": …, "args": […] }`. `key` MUST be a localisation key the profile lists; `args` MUST be an
  array of exactly the number of finite JSON numbers the profile declares for that key. Alert text is never
  carried: the strings ship in the app.

The Live Activity push authorises by ticket plus the token in the body, not by a ticket per activity
(ADR 0001, section 1). The token in the body is **not** bound to the ticket (an owner decision): any server that
holds a valid ticket can push to any activity token it can name. The tokens are long and random, so this takes a
token the server was given; the relay cannot tell whose token it is.

### 6.4 Field specification

The profile describes a Live Activity state (and the attributes of a push-to-start) as an ordered list of
fields. (ADR 0001 said "JSON Schema"; a field specification replaces it so that the relay's core needs no
dependency beyond the standard library of its language, and so that every implementation can read the
specification in an afternoon.) An object satisfies it when it has **no member the specification does not
name**, every required member is present, and each present member fits its field:

| `kind` | A value fits when | Specification members |
| --- | --- | --- |
| `integer` | a JSON integer (section 1) within `min` to `max`, inclusive | `min`, `max`: required |
| `number` | a finite JSON number, within `min` to `max` where those are given | `min`, `max`: optional |
| `boolean` | `true` or `false` | none |
| `enum` | a string equal to one of `values` | `values`: 1 to 64 unique non-empty strings |
| `free_text` | a string of at most `max_length` Unicode code points, with no control character (U+0000 to U+001F, U+007F) | `max_length`: 1 to 256 |

A `free_text` field is allowed only if the profile also names it in `free_text_fields`, and every name in
`free_text_fields` MUST be a `free_text` field. An empty list means a Live Activity can carry numbers,
booleans and enumerated strings only, which is what lets a privacy text list every free-text field by name.

### 6.5 Limits

The profile carries a request budget per urgency (`limits`). The relay's core does not count; the edge and
the adapters enforce it. The `rate_limited` answer carries `retry_after`.

Vectors: `vectors/signature.json` (steps 1 to 3 on their own), `vectors/envelope.json` (the whole order).

## 7. Results

Once the relay's core has run, it answers `200` with a typed result, a JSON object with the member `result`.
A request that is not a call of the contract at all is refused with a real HTTP status and no body, and the edge
worker adds two typed results with a real status (section 7.3). So a `200` always carries the verdict of the
relay's core; any other status is read by the rules of "Reading an answer" in section 7.3 (a `429` or `503`
with a typed body of its kind is a result, everything else is "no answer").

| `result` | Meaning | Extra members | What a server does |
| --- | --- | --- | --- |
| `accepted` | The provider accepted the push. | none | Nothing. |
| `token_invalid` | The provider no longer knows the token. | none | Delete the ticket and the content key for that device. |
| `ticket_expired` | The ticket is past its lifetime. | none | Keep the row; the app renews the ticket at its next start. |
| `ticket_invalid` | The ticket cannot be read or does not match this server or app. | none | Delete the ticket; the app registers again. |
| `rejected` | The envelope is malformed or not allowed. | `reason` | Do not retry the same envelope; fix the cause. |
| `clock_skew` | `ts` is outside the window. | `relay_time` (Unix seconds) | Fix the clock, or sign with `relay_time` as the new reference; retry once (see below). |
| `rate_limited` | A limit was reached. | `retry_after` (seconds, integer) | Retry after that time. |
| `unavailable` | The provider or the relay could not take the push. | `handed_off` (boolean) | Retry with backoff when `handed_off` is `false` (see 7.2). |

**Using `relay_time`.** A client MAY use the `relay_time` of a `clock_skew` answer to correct the `ts` of ONE
retry of the same request: it signs the request again (same `id`, same ciphertext, `ts` from `relay_time` plus
the time it waited, new signature) and sends it once. It MUST NOT keep an offset between its clock and the
relay's, and MUST NOT apply a correction to any other request: a stored offset would let one forged answer
move every later timestamp. A `relay_time` that differs from the client's own clock by more than 24 hours
(86400 seconds) is ignored: the answer is then handled as a `rejected` one, with no retry and no correction.
A second `clock_skew` is a fault of the server (7.2).

**7.1 Reasons.** `reason` is a fixed vocabulary; it never contains, quotes or hints at any part of the input.

| `reason` | Cause |
| --- | --- |
| `too_large` | The body exceeds its size limit. |
| `malformed` | Not valid JSON or UTF-8, or a member of the wrong JSON type, or a required member missing. |
| `duplicate_key` | An object repeats a key. |
| `unknown_field` | An object has a member the contract does not define. |
| `bad_public_key` | `pub` is missing or not 32 bytes of `b64`. |
| `bad_signature` | The signature header is missing, malformed, or does not verify. |
| `unsupported_version` | `v` is not 1. |
| `app_mismatch` | `app` is not the app this instance serves. |
| `type_not_allowed` | `type` is not allowed by the ticket and the profile. |
| `urgency_not_allowed` | `delivery.urgency` is not allowed by the profile. |
| `bad_id` | `id` is not 16 bytes of `b64`. |
| `bad_delivery` | `delivery.ttl` or `delivery.collapse` is out of range. |
| `bad_body` | The typed body is malformed for the type. |
| `bad_state` | A Live Activity `state` or `attributes` violates the field specification. |
| `event_not_allowed` | The Live Activity event is not allowed by the profile. |
| `bad_platform`, `bad_environment`, `bad_token`, `bad_server_id`, `bad_ticket` | A registration member is invalid or not accepted by the profile. |
| `bad_challenge` | The challenge of a registration is malformed, names an unknown key or is not authentic. |
| `challenge_expired` | The challenge is authentic but past its lifetime: ask for a new one. |
| `bad_attestation` | The attestation of a first registration does not verify. |
| `bad_assertion` | The assertion of a renewal does not verify. |

A relay writes no reason outside this table. A client reads a `rejected` whose `reason` it does not know as
"no answer" (7.3, rule 1), never as a refusal it understands. Once the contract is frozen, a reason is
therefore added only together with the request member, type or endpoint that causes it: a relay MUST NOT
answer a request that a client of an earlier state of this contract can send with a reason that state did not
list.

**7.2 Retry rules for servers** (ADR 0001, section 9).

- Never retry a `rejected`, `ticket_invalid`, `ticket_expired` or `token_invalid` answer: the same input gets
  the same answer.
- `clock_skew`: retry **once**, after correcting the clock. A second `clock_skew` is a server fault.
- `rate_limited`: retry no earlier than `retry_after` seconds after the answer.
- `unavailable` with `handed_off: false`: the push provably did not reach the provider; retry with
  exponential backoff.
- `unavailable` with `handed_off: true`, or no answer at all (timeout, connection reset, and every answer
  that section 7.3 does not let a client read as a result): the push may be on its way. An **`alert` MUST NOT
  be retried** in that case: it could show twice. A `background` or `liveactivity` push is idempotent and MAY
  be retried with backoff.
- The relay is best effort and has no SLA.

**7.3 Two kinds of answer.** The relay and the edge worker split their answers the same way, so a server
sees one contract whichever side answered.

1. *A decision the relay's core would make* is a typed result with HTTP `200` and the JSON of this section.
   That includes an oversized body: a body over the cap of its route (below) is `rejected` / `too_large`,
   exactly what the core says about an oversized envelope or wrapper, and nothing is read once the declared
   length already exceeds the cap. Two typed results of the edge carry a real status because they describe
   the edge, not the request: `rate_limited` (`429`, with `Retry-After`) and `unavailable` (`503`).
2. *A request that is not a call of the contract at all* gets a real HTTP status and **no body**, because
   the contract has no result for it. The relay gives these:

   | Status | Cause |
   | --- | --- |
   | 400 | The body could not be read, or `POST /v1/challenge` carries a body other than none or `{}`. |
   | 404 | No such route on this function: another path, another function's route, another app id. |
   | 405 | The route exists for another method; the `Allow` header names it. |
   | 415 | `POST` without exactly one `Content-Type` of `application/json` (`charset=utf-8` is allowed). |

   The edge worker gives `403` (plain http, a denied server), `404` and `405` in the same form.

   The `415` rule holds for every `POST`, a `POST /v1/challenge` without a body included: a client MUST send
   `Content-Type: application/json` with it. The edge worker adds the header to a request that has none
   before it forwards it; a client MUST NOT rely on that.

**Reading an answer** (normative; the same rule for the relay and the edge worker). A client reads the
answer to `POST /v1/push`, `POST /v1/register` and `POST /v1/challenge` by its status and body:

1. HTTP `200`: the body is the answer, if and only if it is exactly one of the shapes the endpoint gives
   (the table below) under the JSON rules of section 1. A `200` with any other body is "no answer", also
   when that body is a shape of `result.schema.json` that the endpoint does not give.

   | Endpoint | Shapes of a `200` |
   | --- | --- |
   | `POST /v1/push` | The eight typed results of `result.schema.json`. |
   | `POST /v1/register` | The ticket answer of 4.4 (`RegistrationAccepted` in `openapi.yaml`), with a `ticket`, a `device_ref` and an `expires_at` of their syntax; `ticket_invalid`; `rejected`; `rate_limited`; `unavailable`. |
   | `POST /v1/challenge` | `{"challenge":"c1.…"}` and no other member (`Challenge` in `openapi.yaml`), the string of the syntax of section 3; `rejected`; `rate_limited`; `unavailable`. |

   `rejected` is read with any reason of 7.1. `rate_limited` is a shape of the two registration endpoints
   although the relay does not write it for them today: the edge worker sends it, with `429` (rule 2).
2. HTTP `429` or `503` **whose body is a valid typed result of the kind the status names** (`429`:
   `rate_limited` with its `retry_after`; `503`: `unavailable` with its `handed_off`) MAY be read as that
   result. The edge worker sends these for its own limits and for failures it knows about, and an edge limit
   provably did not reach a provider; reading it lets a server retry an alert it would otherwise have to
   give up on. A `429` or `503` with another body, or none, is "no answer".
3. Every other status (including every other `4xx` and `5xx`, a redirect and a `2xx` that is not `200`), a
   transport failure, a timeout and an answer longer than the cap for answers (below) are "no answer": the
   push may or may not be on its way, and an alert is not retried (7.2). For a registration or a challenge
   "no answer" means "try again later" (4.5).

What is sent today. The edge worker answers `429` with `{"result":"rate_limited","retry_after":n}` and a
`Retry-After` header when a limit is reached, and `503` with `{"result":"unavailable","handed_off":h}` when its
limiter cannot answer (`h` false) or when no region gave an answer (`h` as the failover rule decides); both
conform. The relay never answers `429`: a provider's throttling reaches the server as a `200`
`rate_limited`. The relay answers `503` only to `GET /healthz`, with `{"status":"unavailable"}`, which is no
typed result and therefore "no answer" under rule 2; it answers `500` with
`{"result":"unavailable","handed_off":true}` for a fault inside the process, which is "no answer" under rule 3
(and means the same). So neither side needs a change to conform. To `POST /v1/challenge` the relay answers
`200` with a challenge, with `unavailable` (`handed_off` false) or with `rejected` / `too_large`; to
`POST /v1/register` it answers `200` with the ticket answer, `ticket_invalid`, `rejected` or `unavailable`
(`handed_off` false). It answers neither with `rate_limited`.

Body caps: `POST /v1/push` 8192 bytes, `POST /v1/register` 16384, `POST /v1/challenge` 1024. The edge worker
and the relay use the same figures. The relay reads a body only through a reader that stops at the cap.

Cap for answers: an answer to one of the three `POST` endpoints is at most **4096 bytes**, and a relay MUST
NOT write a longer one. The largest the relay writes is the ticket answer of 4.4, under 2200 bytes with a
ticket of the full 2048 characters. A client MAY stop reading at 4096 bytes and reads a longer answer as
"no answer". The figure does not bind `GET /v1/apps/{app_id}`.

Responses of the relay carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and
`Content-Type: application/json` when there is a body. No response repeats a token, a ticket, a key or any
member of the request.

**7.4 The other endpoints.**

- `POST /v1/challenge` takes no body or the two bytes `{}`, and needs the `Content-Type` of 7.3 in both
  cases. (The relay ignores white space around the body; a client sends none.) It answers `200` with
  `{"challenge":"c1.…"}`, or a typed `unavailable` with `handed_off` false when no challenge key is
  available. A client reads the answer by the rule of 7.3.
- `GET /v1/apps/{app_id}` answers `200` with the public part of the profile of the app the instance serves:
  `app_id`, `contract`, the accepted environments per platform, the allowed `types` and `urgency` levels, the
  `limits` and, when the profile has one, the `liveactivity` settings (field specifications, free-text
  fields, whether push-to-start is on, the alert keys with their argument counts). It holds no key, no team
  identifier and no bundle identifier. Any other app id is a `404` without a body (7.3).
- `GET /healthz` answers `{"status":"ok"}`, `{"status":"degraded"}` (a key ring could not be refreshed; the
  instance serves with the last good ring) with `200`, or `{"status":"unavailable"}` with `503` (no profile, or
  a key ring that was never loaded). It calls no provider and names no key.

Vectors: the `result` objects inside `vectors/*.json` are the exact JSON the relay writes.

## 8. Profile

The profile is reviewed configuration, deployed with an instance; it holds no user data. It is a JSON
document, validated strictly (section 1). [`profile.schema.json`](profile.schema.json) shows its shape and
[`example-profile.json`](example-profile.json) is a complete example. The relay checks, beyond the shape:
every urgency level the profile allows has a limit and no other has one; `liveactivity` is present exactly
when the type `liveactivity` is allowed; `attributes` is present exactly when `push_to_start` is true;
the `free_text` rule of 6.4 holds.

| Member | Meaning |
| --- | --- |
| `app_id` | The app this instance serves. |
| `platforms.ios`, `platforms.macos` | At least one of them. Each has `team_id` (10 upper-case letters or digits), `bundle_id`, `environments` (accepted token environments), `attest_environment`, and optionally `delivery_settings`. |
| `platforms.<platform>.delivery_settings` | Settings for the adapter that delivers pushes of the platform: a flat object of names to strings, at most 16 entries; a name is 1 to 32 characters of `a-z`, `0-9` and `_`, starting with a letter; a value is 1 to 128 printable ASCII characters without a space. The relay's core checks that shape and carries the map; it does not know what a name means. The delivering adapter defines the names it knows and needs, refuses to start with a name it does not know or without one it needs, and says so in an error that names the setting and never its value. |
| `types` | Allowed push types. |
| `urgency` | Allowed urgency levels. |
| `limits` | Per allowed urgency: `requests` per `window_seconds`. |
| `liveactivity.state` | The field specification of a content state. |
| `liveactivity.free_text_fields` | The fields that may carry free text. |
| `liveactivity.push_to_start` | Whether a server may start an activity by push. |
| `liveactivity.attributes` | The field specification of push-to-start attributes. |
| `liveactivity.alert_keys` | Allowed localisation keys, each with its number of numeric arguments (0 to 8). |

## 9. Content encryption

The alert content is end to end encrypted between a server and the device. The relay never sees the key and
never decrypts; it only checks the shape of `e` (6.3). This section is for the libraries of servers and apps.

- One AES-256-GCM key per device and server, 32 bytes, created by the app, named by a `kid`.
- **The `kid`.** The app chooses it when it creates the key: any string of the content-key syntax of
  section 1. Every new key gets a `kid` the device has not used before. A `kid` MUST NOT contain or be derived
  from a user, account or device identifier: it travels in clear in the envelope and in the provider's
  payload. An app SHOULD use the `b64` of 16 random bytes (22 characters). The relay checks the syntax and
  nothing else.
- **Replacing the key.** The app makes a new key on install, on a server switch and on sign-in (ADR 0001,
  section 4). The new key replaces the previous one on the device at that moment, before the new ticket is
  stored and whether or not the hand-over to the server succeeds: a server or an account the device has left
  MUST NOT keep a key the device still accepts. Until the server holds the new key, an alert encrypted with
  the previous one cannot be decrypted and shows the fallback; the app repeats the hand-over until it
  succeeds.
- **Leaving.** At sign-out, on a server switch and when the account is deleted, the app deletes the content
  key and the ticket from the device and asks its server, while the session is still valid, to delete its
  copies. An alert that arrives afterwards cannot be decrypted and shows the fallback. The next sign-in
  makes a new key and registers again. The relay has no part in this: a ticket cannot be revoked and stays
  usable by the server that holds it until it expires, so only the deleted key protects content.
- `e = b64( nonce (12 bytes, random, fresh per message) || ciphertext || tag (16 bytes) )`.
- Additional authenticated data: `app_id || 0x00 || type || 0x00 || kid`, where `type` is the push type
  (`alert`) and the three are the exact strings, UTF-8. The 0x00 bytes are separators; none of the three
  contains one.
- **The plaintext layout.** The plaintext is one compact JSON object with these members, and the app's
  notification extension reads exactly this:

  | Member | Type | Meaning |
  | --- | --- | --- |
  | `title` | string, optional | The title of the notification. |
  | `body` | string, optional | The body of the notification. |
  | `dest` | string, optional | The destination name: which page of the app a tap on the notification opens. |
  | `id` | string, **required** | The `id` of the envelope this content travels in: 22 characters of `b64` (16 bytes). |

  At least one of `title` and `body` is present. A reader ignores every other member (forward
  compatibility: a later writer may add one without breaking an older app), and refuses the plaintext when
  `id` is missing, is not a string or is not of the syntax of an envelope `id`, when neither `title` nor
  `body` is present, when `title` or `body` is present but not a string, or when the JSON rules of section 1
  are broken (invalid UTF-8, a duplicate member at any depth, a `null` member, more than 16 levels). A writer
  emits the members in ascending order of their names (`body`, `dest`, `id`, `title`), as the vectors do, and
  encodes strings with the minimal escapes (`"`, `\`, control characters), non-ASCII text as UTF-8.

  **`dest`.** `dest` is a short destination NAME, never a URL: 1 to 32 characters from `a-z`, `0-9` and `-`,
  starting with a letter. The app maps the name through its own allowlist; a name it does not know means
  "just open the app". Opening a page MUST NOT start an action. The relay never sees `dest`: it is inside
  the ciphertext, like the rest of the content. A reader that does not know `dest`, or finds one that is
  invalid (not a string, or outside the format), ignores `dest` only: it never refuses the whole alert
  because of it. A writer writes `dest` only when it has one, and never an invalid one. `dest` counts
  toward the padded size limit below. Older apps ignore it as an unknown member, so it needs no new
  contract version.
- **Padding.** The plaintext is padded with trailing spaces (0x20) to the next multiple of 256 bytes. Spaces
  after the closing brace are insignificant whitespace in JSON, so the padded text still parses to the same
  value, with no length prefix and no ambiguity. A compact plaintext that is already a multiple of 256 bytes
  gets no padding. The padded plaintext is at most **2560 bytes** (10 blocks of 256); an encrypter MUST refuse
  a longer one. `title` and `body` have no limit of their own (`dest` has its 32 characters): they share the 2560 bytes with `id` and the
  JSON syntax, and the length counts the bytes of the compact text (UTF-8, after escaping). The longest body
  a plaintext of `body` and `id` alone can carry is 2520 bytes of compact text.
- A decrypter authenticates first and parses the padded text as JSON second.
- The alert is sent with a neutral fallback text which the app's extension replaces after decryption. If the
  extension cannot decrypt, the fallback stays.
- Background pushes carry no content. Live Activity state is not encrypted, because the system renders it
  without app code; the profile limits what it may contain (6.4).

Vectors: `vectors/content.json`: `encrypt` holds contents a reader accepts (every one carries `id` and at
least one of `title` and `body`; one has an unknown member that is ignored; `with_dest` and `dest_longest` carry a valid `dest`; the
`dest_*_ignored` cases carry a `dest` of the wrong format or type that a reader ignores while it accepts the
rest; `maximum` is exactly 2560 bytes),
`decrypt_fail` holds ciphertexts that MUST NOT authenticate, and `reader_reject` holds ciphertexts that
authenticate but whose plaintext a reader MUST refuse (no `id`, an `id` of the wrong type or syntax, neither
`title` nor `body`, a member of the wrong type, `null`, a duplicate member).

## 10. Test vectors

`vectors/` holds nine files, each readable without Go. Every one starts with a `warning` member: **every key,
seed, token and nonce in them is TEST ONLY**, derived from a public label, and protects nothing.

| File | Content |
| --- | --- |
| `keys.json` | The test server keys and ids, the key rings (hex), the test host, and the reference time `t0`. All other files refer to it. |
| `signature.json` | Steps 1 to 3 of 6.2 on small bodies: valid, tampered body, tampered host, a host signed with the default port or in upper case, wrong key, `S + L`, bad encodings, duplicate `pub`, oversize. |
| `challenge.json` | Issue (fixed nonce, exact string) and verify (valid, expired, bad MAC, unknown kid, malformed). |
| `ticket.json` | Seal (fixed nonce, exact string and plaintext) and open (valid, expired, renewable or not, wrong ring, tampered, unknown kid, malformed). |
| `device_ref.json` | Key, server id, token, expected reference; the same token under two servers and under two keys. |
| `registration.json` | Registration bodies with the expected values or reasons, and the attestation hash. |
| `register_request.json` | The body of `POST /v1/register` (section 4.1): wrappers with the decoded registration, the proof and the attestation hash, and the wrappers that are refused. |
| `envelope.json` | Complete requests (host, signature header, body bytes, clock), with the expected neutral push or the expected result. Covers every row of 6.2 and pairs of flaws (`order_*`). |
| `content.json` | Content encryption: key, nonce, plaintext, exact `e`; cases that must fail to decrypt; cases that decrypt but a reader must refuse (the plaintext layout of section 9); an input an encrypter must refuse. |

How to use them: load `keys.json`; build the rings from `rings.*.keys_hex` with `current`; for each case,
feed the inputs to the function under test and compare with the expectation. Bodies are in `body` (a JSON
string, the exact bytes) or, when they are not valid UTF-8, in `body_b64`. `profile` names a file relative to
this directory. A `result` object is the exact JSON the relay writes for that answer.

Regenerate them with `go run ./tools/vectors`. A Go test fails if the checked-in files differ from the
generator's output, so the files cannot be edited by hand. The generator computes every value with its own
implementation of the formats (it does not import the relay's core), so a mistake in the core cannot hide
in the vectors.

## 11. What the schemas do not say

The JSON Schemas describe the shape of documents. They cannot state: no duplicate keys, exact-case member
names, the base64url strictness, the cross-member rules of the profile, or the checks of 6.2 that need a key
or a clock. Those are in this text and in the vectors; an implementation that relies on the schema alone is
wrong.

## 12. Properties and open questions

**Sizes: two different limits.** The envelope body is limited to 8192 bytes: that is the relay's own limit. The
4096-byte figure is the **provider's payload limit**, and it applies to the payload a gateway builds, not to the
envelope: the ticket and the envelope framing never reach the provider. The largest alert (padded content of
2560 bytes, 3451 characters of `e`, with the largest kid, group and collapse) with a ticket for the longest token
and key is about 5 KB as an envelope. The gateway MUST enforce the provider limit from the typed push (a later
change); the core guarantees that every valid push leaves a margin of 512 bytes under 4096 for the gateway's
wrapper (`ProviderWrapperMargin`), checked by a test that computes the largest alert a valid push can describe.

**Properties of this contract that a server and a privacy text must state plainly.**

1. *A ticket of another server or app is `ticket_invalid`*, whichever of the four causes applies (unreadable, bound to
   another server, issued for another app, environment not in the profile). The relay does not say which. Because
   the ticket is opened before `server_id` is compared, a server that presents a ticket that is not its own never
   learns that the ticket was merely expired.
2. *A bad signature is `rejected` with reason `bad_signature`*, as are a missing or malformed `pub` or header.
3. *Replays inside the window are not rejected.* A captured envelope is accepted again until its `ts` leaves the
   +-120 second window, and a captured challenge until it expires. The relay keeps no state. For an alert the
   derived `collapse` (the envelope `id`) makes the provider replace the first notification instead of showing a
   second; `background` and `liveactivity` pushes are idempotent.
4. *`delivery.urgency` is required.* An envelope without it is `malformed`; nothing defaults it to `normal`.
5. *The Live Activity token is not bound to the ticket* (section 6.3).
6. *Renewal.* Decided (section 4.3): the token and the `server_id` of a renewal may differ from the old ticket's,
   the attested key is the same (it comes from the old ticket) and the assertion must verify against it. The
   old ticket must be for the same app, platform and environment, and renewable.
7. *Registration is not replay-proof inside the challenge window.* A captured registration with its challenge
   and proof can be sent again until the challenge expires (five minutes); it yields a ticket for the same token
   and server (ADR 0001, section 5). Nothing is stored, so nothing can say "this challenge was used".
8. *Token syntax is a rule of the platform*, not of the relay: today `ios` tokens are hexadecimal (device tokens
   16 to 100 bytes, Live Activity tokens 16 to 128 bytes) and `macos` tokens are hexadecimal device tokens of
   16 to 100 bytes; `macos` has no Live Activity token, so it has no Live Activities. A further platform adds a rule and changes no ticket,
   registration or envelope format. A platform without a rule has no valid token.
9. *Ed25519 strictness.* A verifier MUST reject `S >= L` (the vector `malleated_s`). Other differences between
   libraries are not covered by this contract (section 6.1).