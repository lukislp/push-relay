import { PUSH_TYPES, URGENCIES } from "./types.js";
import type { PushType, Urgency } from "./types.js";

/** The only fields of an envelope the worker reads. Everything else is the relay's business. */
export interface EnvelopeFacts {
  /** Raw base64url text of the claimed public key. */
  pub: string;
  type: PushType;
  urgency: Urgency;
}

export type PrecheckFailure = "not_json" | "wrong_app" | "bad_pub" | "bad_type" | "bad_urgency";

export type Precheck = { ok: true; facts: EnvelopeFacts } | { ok: false; reason: PrecheckFailure };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function oneOf<T extends string>(allowed: readonly T[], value: unknown): value is T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value);
}

/**
 * Reads `app`, `pub`, `type` and `delivery.urgency` from the raw envelope. This is a routing
 * pre-check, not validation: the relay checks the envelope fully. A missing `delivery.urgency`
 * counts as `normal`, so the worker never invents a stricter rule than the relay.
 */
export function precheckEnvelope(raw: Uint8Array, appId: string): Precheck {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(raw));
  } catch {
    return { ok: false, reason: "not_json" };
  }
  if (!isRecord(parsed)) {
    return { ok: false, reason: "not_json" };
  }
  if (parsed.app !== appId) {
    return { ok: false, reason: "wrong_app" };
  }
  const pub = parsed.pub;
  if (typeof pub !== "string" || pub.length === 0 || pub.length > 64) {
    return { ok: false, reason: "bad_pub" };
  }
  const type = parsed.type;
  if (!oneOf(PUSH_TYPES, type)) {
    return { ok: false, reason: "bad_type" };
  }
  let urgency: Urgency = "normal";
  const delivery = parsed.delivery;
  if (delivery !== undefined) {
    if (!isRecord(delivery)) {
      return { ok: false, reason: "bad_urgency" };
    }
    const wanted = delivery.urgency;
    if (wanted !== undefined) {
      if (!oneOf(URGENCIES, wanted)) {
        return { ok: false, reason: "bad_urgency" };
      }
      urgency = wanted;
    }
  }
  return { ok: true, facts: { pub, type, urgency } };
}

