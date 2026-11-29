import { parseStrictJson } from "./strict-json.js";
import type { JsonObject, JsonValue } from "./strict-json.js";
import { decodePublicKey, verifyEnvelopeSignature } from "./signature.js";
import type { ContractReason } from "./results.js";
import { MAX_ENVELOPE_BYTES, PUSH_TYPES, URGENCIES } from "./types.js";
import type { Urgency } from "./types.js";

/** What the worker reads of an envelope in order to route it. Everything else is the relay's business. */
export interface EnvelopeFacts {
  /** The envelope's `type` as written. The relay decides whether it is one it serves. */
  type: string;
  urgency: Urgency;
}

export type SignedEnvelope =
  | { ok: true; publicKey: Uint8Array; members: JsonObject }
  | { ok: false; reason: ContractReason };

function isObject(value: JsonValue | undefined): value is JsonObject {
  return value instanceof Map;
}

function oneOf<T extends string>(allowed: readonly T[], value: string): value is T {
  return (allowed as readonly string[]).includes(value);
}

/**
 * Steps one and two of the relay's verification (README 6.1 and 6.2, checks 1 to 3). The signature
 * is made with the key named inside the signed body, so the body is read to find `pub` before the
 * signature can be checked, and nothing else in it is read until the check has passed.
 *
 * Step one: at most 8192 bytes, valid UTF-8, one JSON value, no repeated key at any depth, a JSON
 * object whose `pub` is the base64url form of 32 bytes. Step two: the `Relay-Signature` header is
 * an Ed25519 signature over "relay.v1\n" || host || "\n" || the exact body bytes with that key.
 *
 * Every failure is `rejected` with the reason the relay would give: `too_large`, `malformed`,
 * `duplicate_key`, `bad_public_key` or `bad_signature`.
 */
export async function verifySignedEnvelope(input: {
  host: string;
  signatureHeader: string | null;
  body: Uint8Array;
}): Promise<SignedEnvelope> {
  if (input.body.length > MAX_ENVELOPE_BYTES) {
    return { ok: false, reason: "too_large" };
  }
  const parsed = parseStrictJson(input.body);
  if (!parsed.ok) {
    return { ok: false, reason: parsed.reason };
  }
  if (!isObject(parsed.value)) {
    return { ok: false, reason: "malformed" };
  }
  const members = parsed.value;
  const pub = members.get("pub");
  const publicKey = typeof pub === "string" ? decodePublicKey(pub) : null;
  if (publicKey === null) {
    return { ok: false, reason: "bad_public_key" };
  }
  const valid = await verifyEnvelopeSignature({
    publicKey,
    signatureHeader: input.signatureHeader,
    host: input.host,
    body: input.body,
  });
  return valid ? { ok: true, publicKey, members } : { ok: false, reason: "bad_signature" };
}

export type Routing = { ok: true; facts: EnvelopeFacts } | { ok: false; reason: ContractReason };

/**
 * Reads what the worker needs after the signature held: `type` (the retry class) and
 * `delivery.urgency` (the per-server bucket). It also compares `app` with this worker's app when
 * the envelope carries one, so one worker never forwards for a neighbour.
 *
 * The worker refuses only what it cannot route, plus a foreign `app`, and every refusal is the
 * reason the relay gives for the same flaw: `malformed` for a `type` that is not a string,
 * `app_mismatch`, and, when there is no usable level for `delivery.urgency`, `malformed` (no
 * `delivery` object, or no urgency, or one that is not a string: nothing defaults it to `normal`) or
 * `urgency_not_allowed` (a level the contract does not know). The relay ranks `type_not_allowed`
 * before the urgency, so when the urgency is unusable and the `type` is not one the contract knows,
 * the answer is `type_not_allowed`. A `type` the contract does not know with a usable urgency is
 * forwarded: the relay ranks it behind the ticket checks, and until then the worker treats the push
 * as an alert, the class that is never retried. Whether the ticket and the profile allow a known
 * type or level is the relay's decision, as is anything else, an unknown member or a missing `app`
 * included.
 */
export function readRouting(members: JsonObject, appId: string): Routing {
  const type = members.get("type");
  if (typeof type !== "string") {
    return { ok: false, reason: "malformed" };
  }
  const app = members.get("app");
  if (typeof app === "string" && app !== appId) {
    return { ok: false, reason: "app_mismatch" };
  }
  const delivery = members.get("delivery");
  const urgency = isObject(delivery) ? delivery.get("urgency") : undefined;
  if (typeof urgency === "string" && oneOf(URGENCIES, urgency)) {
    return { ok: true, facts: { type, urgency } };
  }
  if (!oneOf(PUSH_TYPES, type)) {
    return { ok: false, reason: "type_not_allowed" };
  }
  return { ok: false, reason: typeof urgency === "string" ? "urgency_not_allowed" : "malformed" };
}
