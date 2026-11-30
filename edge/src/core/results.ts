// The worker's own answers. There are two kinds, and they are kept apart on purpose.
//
// 1. Typed results (contract relay.v1, README section 7, result.schema.json). The worker answers
//    one when it makes, for the relay, a decision the relay's core would also make: the size of an
//    envelope, its strict structure, its public key, its signature, and the three members the worker
//    needs to route it. Like the relay, it answers HTTP 200 with the exact JSON shape and a reason
//    from the contract's fixed vocabulary, so a server sees one contract whichever side answered.
//    Two typed results carry a real HTTP status because they describe the edge, not the envelope:
//    `rate_limited` (429, with Retry-After) and `unavailable` (503). A server reads them by the rule
//    "Reading an answer" (README 7.3): a 429 or 503 whose body is a typed result of its kind may be read
//    as that result; every other non-200 status, and a 429 or 503 with another body, is "no answer".
//
// 2. Transport refusals: a request that is not a call of the contract at all (plain http, an unknown
//    path, a wrong method) or that comes from a denied server. They carry a real HTTP status and no
//    body, because the contract has no result for them.

/** The `reason` vocabulary of result.schema.json, verbatim. A test compares it with the schema. */
export const CONTRACT_REASONS = [
  "too_large",
  "malformed",
  "duplicate_key",
  "unknown_field",
  "bad_public_key",
  "bad_signature",
  "unsupported_version",
  "app_mismatch",
  "type_not_allowed",
  "urgency_not_allowed",
  "bad_id",
  "bad_delivery",
  "bad_body",
  "bad_state",
  "event_not_allowed",
  "bad_platform",
  "bad_environment",
  "bad_token",
  "bad_server_id",
  "bad_ticket",
] as const;

export type ContractReason = (typeof CONTRACT_REASONS)[number];

export interface Refusal {
  status: number;
  /** The JSON body, or null for a transport refusal. */
  body: Record<string, unknown> | null;
  headers: Record<string, string>;
}

export type TransportRefusal = "https_only" | "not_found" | "method_not_allowed" | "server_denied";

const TRANSPORT_STATUS: Record<TransportRefusal, number> = {
  https_only: 403,
  not_found: 404,
  method_not_allowed: 405,
  server_denied: 403,
};

/** A typed `rejected` result, HTTP 200 like the relay's own. */
export function rejected(reason: ContractReason): Refusal {
  return { status: 200, body: { result: "rejected", reason }, headers: {} };
}

/** A refusal with a real HTTP status and no body. */
export function refused(kind: TransportRefusal, extraHeaders: Record<string, string> = {}): Refusal {
  return { status: TRANSPORT_STATUS[kind], body: null, headers: extraHeaders };
}

/** `retryAfterSeconds` is the window of the limiter: the earliest a new window starts. */
export function rateLimited(retryAfterSeconds: number): Refusal {
  return {
    status: 429,
    body: { result: "rate_limited", retry_after: retryAfterSeconds },
    headers: { "retry-after": String(retryAfterSeconds) },
  };
}

export function unavailable(handedOff: boolean): Refusal {
  return {
    status: 503,
    body: { result: "unavailable", handed_off: handedOff },
    headers: {},
  };
}

export function toResponse(refusal: Refusal): Response {
  if (refusal.body === null) {
    return new Response(null, {
      status: refusal.status,
      headers: { "cache-control": "no-store", ...refusal.headers },
    });
  }
  return new Response(JSON.stringify(refusal.body), {
    status: refusal.status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      ...refusal.headers,
    },
  });
}
