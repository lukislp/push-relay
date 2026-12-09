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
3. `host` is the authority of the URL the transport sends to, **in lower case and without the port when
   it is 443**, the default of `https` (contract 6.1): `https://Push.Example.org:443/` signs
   `push.example.org`; a port that is not the default stays (`push.example.org:8443`). It is read from
   the transport, never configured twice. A host consists of letters, digits and `. - : [ ]` only;
   anything else is an argument error, and so is a host in upper case or with `:443`: the relay
   verifies against its configured host in the canonical form and a signature over another spelling
   never verifies, so the library refuses to sign it (the HTTP transport writes the canonical form
   itself, because a normalised URL already is one).
4. The signature is Ed25519 as in RFC 8032 (pure, deterministic), 64 bytes, `b64` without padding.

## 2. Serialisation

1. Compact JSON, UTF-8, no byte order mark, no insignificant white space, no duplicate keys, no
   `null`, integers as plain integers (contract section 1).
2. **Member order is fixed: the members of every object the library writes appear in ascending
   order of their names (byte order).** This is the order of the contract's vectors
   (`vectors/envelope.json`), so that a library can reproduce them byte for byte. The contract text
   does not require an order of the envelope but says a client library SHOULD emit this one (contract
   6, "Member order"); a library MUST NOT use the order of the README example.
   Envelope: `app, body, delivery, id, pub, ticket, ts, type, v`. Delivery: `collapse, ttl, urgency`.
   Alert body: `e, group, kid`. Live Activity body: `alert, attributes, dismiss_at, event, stale_at,
   state, token`; alert: `args, key`.
3. `state` and `attributes` are supplied by the caller as JSON text. The library validates them under
   the rules of contract section 1 (valid UTF-8 and JSON, one object, no duplicate key after
   unescaping, no `null` anywhere (an array element included), an integer is not `-0` and lies within
   +-2^53), then copies the tokens: member order, string spelling and number spelling are the
   caller's. Numbers are never parsed into a float and written back.
   **Depth:** the whole envelope has at most 16 levels, the top-level object being level 0 (a value at
   level 17 is `malformed`; contract 1, rule 6). `state` and `attributes` sit at level 2, so a value
   inside them may reach level 16, which is 14 levels below the object itself; the library counts
   exactly that, and a deeper value is an argument error. The content plaintext (section 4) is
   a document of its own and has the same 16 levels.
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
3. The plaintext is the compact JSON object with the members `body`, `dest`, `id`, `title` in this
   order (ascending, as contract 9 asks of a writer; `dest` only when the caller gave one), strings
   escaped minimally (`"`, `\`, control characters), non-ASCII written as UTF-8, then padded with
   spaces. The writer always writes both texts, an empty string included; contract 9 allows that, and
   a reader counts an empty string as present. A decrypter authenticates first and parses second, and
   treats a member that is absent as absent. It refuses the plaintext when `id` is missing or not of
   the syntax of an envelope `id`, when neither `title` nor `body` is present, when one of them is not
   a string, or when the JSON rules of contract 1 are broken; it ignores every other member. `dest`
   is a destination name (1 to 32 characters of `a-z`, `0-9`, `-`, starting with a letter): a writer
   refuses an invalid one before it draws a nonce; a reader that finds `dest` of the wrong type or
   format ignores `dest` only and returns the rest of the alert, never a refusal. `dest` counts toward
   the 2560 bytes.
4. AAD is `app_id 0x00 type 0x00 kid`, UTF-8.

## 5. Results and actions

1. HTTP 200 with a body that is **exactly** one of the eight shapes of `result.schema.json`
   (`POST /v1/push` gives all of them; contract 7.3, rule 1), with exactly their members, parsed
   under the strict JSON rules of contract section 1 (unknown, duplicate, differently cased or `null`
   members, `1.0`, `1e2`, `-0`, a reason outside the vocabulary of 7.1, trailing data, a byte order
   mark, invalid UTF-8: all invalid) is a result. `rejected` is read with any of the 24 reasons of
   7.1. Anything else is **no answer**, never success.
2. HTTP `429` whose body is a valid `rate_limited` result, and HTTP `503` whose body is a valid
   `unavailable` result, are read as that result (contract 7.3, rule 2); the edge worker sends them
   for its own limits, and they let a server retry an alert the edge provably did not hand on. A `429`
   or `503` with any other body, or none, is no answer, and so is a `429` with an `unavailable` body
   or a `503` with a `rate_limited` one. The body decides: a `Retry-After` header is never read, so it
   cannot override the `retry_after` of the body.
3. Every other status (every other `4xx` and `5xx`, a `2xx` that is not 200, a redirect), a transport
   failure, a timeout and an answer longer than the cap for answers, **4096 bytes** (contract 7.3,
   rule 3), are **no answer** (7.2). The cap holds whatever limit the transport itself was given.
   Redirects are never followed.
4. The library exposes the outcome as a closed set of cases (one per result, plus no answer) and,
   separately, the recommended server action as a closed set of cases. The mapping is one pure
   function of `(outcome, push type)`:

   | Outcome | Action | Contract |
   | --- | --- | --- |
   | `accepted` | none | 7 |
   | `token_invalid` | delete ticket and content key | 7 |
   | `ticket_expired` | keep the row, wait for the app to renew | 7 |
   | `ticket_invalid` | delete the ticket, wait for the app to register again | 7 |
   | `rejected` (reason) | do not retry the same envelope | 7, 7.1 |
   | `clock_skew` (relay time) | fix the clock, retry once with `ts` corrected (section 6) | 7, 7.2 |
   | `clock_skew`, relay time more than 24 h from the local clock | ignored, like `rejected`: no retry | 7 ("Using relay_time") |
   | `rate_limited` (retry after) | retry after that many seconds | 7, 7.2 |
   | `unavailable`, `handed_off` false | retry with backoff | 7, 7.2 |
   | `unavailable`, `handed_off` true; no answer | `alert`: do not retry (may be delivered). `background`, `liveactivity`: retry with backoff | 7.2 |

## 6. Retry helper (optional; the default send never retries)

It follows contract 7.2 and nothing more: never retries `rejected`, `ticket_invalid`,
`ticket_expired`, `token_invalid`; `clock_skew` once, with the correction below; waits `retry_after`
for `rate_limited` (and gives up when it exceeds a cap); `unavailable` with `handed_off: false` with
exponential, jittered backoff; an `alert` whose hand-off is uncertain is never retried. Attempts are
bounded. Jitter comes from an injected random source that is not the nonce source.

**The correction from `relay_time`** (contract 7, "Using relay_time"). This is the only use a client
makes of `relay_time`, and a library offers it as one named one-shot operation besides the retry
helper, so that a caller who does not want the helper can still use it:

1. It applies to ONE retry of the same request: same `id`, same ciphertext, `ts = relay_time` plus
   the local seconds waited between the answer and the signing, a new signature. The default send
   never does it.
2. No offset between the local clock and the relay's is stored, and the correction is applied to no
   other request and to no later attempt of the same one; a stored offset would let one forged
   answer move every later timestamp.
3. A `relay_time` more than 24 hours (86400 seconds; exactly 24 hours is still usable) from the local
   clock is ignored: the answer is handled like `rejected`, with no retry and no correction.
4. A second `clock_skew` is final (a fault of the server, 7.2).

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

## 9. Questions the contract has answered

Questions a library once had to answer by itself. The contract has settled each; the library follows
the answer, and this list only says where it is.

1. *The member order of the envelope.* Contract 6, "Member order": the relay does not care, the
   vectors write ascending order, and a client library SHOULD emit it. Section 2 does.
2. *The members of the content plaintext.* Contract 9, "The plaintext layout": `title` and `body`
   (each optional, at least one present), `dest` (optional destination name; a reader ignores an
   invalid one and keeps the rest), `id` (required, the envelope's `id`); a reader ignores every
   other member; a writer writes `body`, `dest`, `id`, `title` in ascending order. Section 4 does.
3. *A `429` or `503` of the edge.* Contract 7.3, rule 2: with a valid typed body of the kind the
   status names it is that result and an alert the edge did not hand on may be retried; any other
   body or none is no answer. Section 5 does.
4. *The signed `host` when the port is the default one.* Contract 6.1: lower case, no port when it is
   443. Section 1 does.
5. *Whether `relay_time` may be adopted without a bound.* Contract 7, "Using relay_time": for one
   retry only, never stored, and ignored when more than 24 hours from the local clock. Section 6 does.
6. *The cap for answers and the reasons of a `rejected`.* Contract 7.3 (4096 bytes) and 7.1 (24
   reasons, one outside the table is no answer). Section 5 does.
