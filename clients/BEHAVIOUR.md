# Behaviour of the server-side client libraries

The rules every server-side client library for `relay.v1` (.NET today, Python and Swift later)
implements **identically**. The wire contract is [`contract/relay.v1/README.md`](../contract/relay.v1/README.md)
(called "the contract" below); this file does not restate it, it fixes what the contract leaves to the
client and says which parts of it a client must not get wrong. Where this file and the contract
disagree, the contract and its vectors win. MUST and MUST NOT are meant as in RFC 2119.

## 1. Exact bytes

1. A client signs the bytes it sends and sends the bytes it signed (contract section 1, "Hashes of
   bodies", and 6.1). The signed input is `"relay.v1\n" || host || "\n" || body`.
2. The result of serialising an envelope is an **immutable byte buffer plus the signature header
   value**. The transport accepts only that pair. There MUST be no code path that parses, edits or
   re-serialises the body between signing and sending.
3. `host` is the host the transport sends to, in the form written in the request (with a port if one
   is part of it). It is read from the transport, never configured twice. A host consists of letters,
   digits and `. - : [ ]` only; anything else is an argument error.
4. The signature is Ed25519 as in RFC 8032 (pure, deterministic), 64 bytes, `b64` without padding.

## 2. Serialisation

1. Compact JSON, UTF-8, no byte order mark, no insignificant white space, no duplicate keys, no
   `null`, integers as plain integers (contract section 1).
2. **Member order is fixed: the members of every object the library writes appear in ascending
   order of their names (byte order).** This is the order of the contract's vectors
   (`vectors/envelope.json`), so that a library can reproduce them byte for byte. The contract text
   does not fix an order for the envelope (see "Open questions" below); a library MUST NOT use the
   order of the README example.
   Envelope: `app, body, delivery, id, pub, ticket, ts, type, v`. Delivery: `collapse, ttl, urgency`.
   Alert body: `e, group, kid`. Live Activity body: `alert, attributes, dismiss_at, event, stale_at,
   state, token`; alert: `args, key`.
3. `state` and `attributes` are supplied by the caller as JSON text. The library validates them under
   the rules of contract section 1 (valid UTF-8 and JSON, one object, no duplicate key after
   unescaping, no `null`, depth at most 12, an integer is not `-0` and lies within +-2^53), then
   copies the tokens: member order, string spelling and number spelling are the caller's. Numbers
   are never parsed into a float and written back.
4. `id` is 16 random bytes, `b64`. `ts` is the clock's Unix seconds. `pub` is the `b64` of the 32-byte
   public key. `delivery.urgency` is required and never defaulted.

## 3. Limits checked locally, before sending

A violation is an argument error that never contains the offending value. The limits are those of the
contract; the section that defines each is named.

| Limit | Contract |
| --- | --- |
| Envelope at most 8192 bytes | 6 |
| App id, `kid`, ticket, token, `id`, `collapse`, `group` syntax | 1 |
| Ticket at most 2048 characters | 5 |
| `ttl` 0 to 604800; urgency one of the three | 6 |
| `e` decodes to `12 + n*256 + 16` bytes, `n` 1 to 10 | 6.3 |
| Live Activity token: hex, 16 to 128 bytes | 6.3 |
| `attributes` exactly when `event` is `start` | 6.3 |
| `stale_at`, `dismiss_at` within `[ts - 86400, ts + 2592000]` | 6.3 |
| Alert key syntax, at most 8 finite numeric arguments | 6.3 and the envelope schema |
| Padded content plaintext at most 2560 bytes | 9 |

Limits that depend on the relay's profile (field specifications, allowed urgencies, allowed types,
allowed alert keys) are NOT checked by a client; the relay answers them.

## 4. Content encryption

Exactly contract section 9, plus:

1. The nonce is 12 bytes from **one** call of the injected random source per message. A short read is
   an error; nothing partly random is used. A message that is refused for its size draws no nonce.
2. A retry re-signs the same request: same `id`, same ciphertext, new `ts` and signature. It never
   encrypts again, so a nonce is never used twice and the provider sees the same message
   (same collapse value).
3. The plaintext is the compact JSON object with the members `body`, `id`, `title` in this order,
   strings escaped minimally (`"`, `\`, control characters), non-ASCII written as UTF-8, then padded
   with spaces. A decrypter authenticates first and parses second, and treats a member that is absent
   as absent.
4. AAD is `app_id 0x00 type 0x00 kid`, UTF-8.

## 5. Results and actions

1. HTTP 200 with a body that is **exactly** one of the eight shapes of `result.schema.json`, parsed
   under the strict JSON rules of contract section 1 (unknown, duplicate, differently cased or `null`
   members, `1.0`, `1e2`, `-0`, a reason outside the vocabulary, trailing data, a byte order mark,
   invalid UTF-8: all invalid) is a result. Anything else is **no answer**, never success.
2. Every status other than 200, a redirect, a transport failure, a timeout and an answer longer than
   the response limit (4096 bytes) are **no answer** (contract 7.2). Redirects are never followed.
3. The library exposes the outcome as a closed set of cases (one per result, plus no answer) and,
   separately, the recommended server action as a closed set of cases. The mapping is one pure
   function of `(outcome, push type)`:

   | Outcome | Action | Contract |
   | --- | --- | --- |
   | `accepted` | none | 7 |
   | `token_invalid` | delete ticket and content key | 7 |
   | `ticket_expired` | keep the row, wait for the app to renew | 7 |
   | `ticket_invalid` | delete the ticket, wait for the app to register again | 7 |
   | `rejected` (reason) | do not retry the same envelope | 7, 7.1 |
   | `clock_skew` (relay time) | fix the clock, retry once | 7, 7.2 |
   | `rate_limited` (retry after) | retry after that many seconds | 7, 7.2 |
   | `unavailable`, `handed_off` false | retry with backoff | 7, 7.2 |
   | `unavailable`, `handed_off` true; no answer | `alert`: do not retry (may be delivered). `background`, `liveactivity`: retry with backoff | 7.2 |

## 6. Retry helper (optional; the default send never retries)

It follows contract 7.2 and nothing more: never retries `rejected`, `ticket_invalid`,
`ticket_expired`, `token_invalid`; `clock_skew` once, signed with the relay's time as the reference
(contract 7); waits `retry_after` for `rate_limited` (and gives up when it exceeds a cap);
`unavailable` with `handed_off: false` with exponential, jittered backoff; an `alert` whose
hand-off is uncertain is never retried. Attempts are bounded. Jitter comes from an injected random
source that is not the nonce source.

## 7. What a library never does

1. Log. No logger, no console, no trace, no file or environment access.
2. Put a ticket, a key, a push token, a signature input or plaintext into an exception message, a
   `ToString`/`repr`/`description` or a debugger view. Secret-holding types show only a redaction
   marker and the public `server_id` or `kid`.
3. Store tickets or keys, talk to Apple, or know an app beyond the app id it is given.
4. Weaken TLS or follow a redirect.

## 8. Vectors every library passes

Read in place from `contract/relay.v1/vectors/`; never copied.

| File | A library proves |
| --- | --- |
| `keys.json` | `server_id` and public key derive from each test seed |
| `signature.json` | valid signatures reproduce byte for byte; every other case is rejected by a test-only verifier with the listed reason (including `malleated_s`) |
| `content.json` | encryption reproduces `e` with the fixed nonce and the plaintext layout of section 4; decryption returns the content; every `decrypt_fail` case fails; the oversize plaintext is refused |
| `envelope.json` | every `valid: true` envelope is reproduced by the builders byte for byte (body and signature) from the values in it; every flaw a client can see locally is refused; every `result` object parses to its case |

`ticket.json`, `challenge.json`, `registration.json` and `device_ref.json` belong to the relay and
the app; a server library treats the ticket and `device_ref` as opaque strings of the right syntax.

## 9. Open questions of the contract

Questions a library had to answer by itself; each is a candidate for the contract text.

1. The member order of the envelope is not specified (README example and vectors differ). Ascending
   order was chosen because the vectors use it.
2. The members of the content plaintext: the contract names title, body, optional members and the
   envelope id; the `maximum` vector has a body only, and no optional member is named.
3. A status other than 200 that the edge produces (`429` with `Retry-After`, OpenAPI `EdgeLimit`)
   cannot have reached a provider, yet contract 7.2 treats every non-200 status as "may be on its
   way". Libraries follow 7.2 literally.
4. The textual form of the signed `host` when the port is the default one.
5. Whether `relay_time` may be adopted without a bound.
