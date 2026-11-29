// The worker's own refusals, written in the result vocabulary of ADR 0001 section 6 so a server
// sees one contract whether the worker or the relay answered.
//
// Assumption (see the PR description): the typed result is a JSON object with a `result` member.
// `reason` is an extra member for humans; servers must not depend on it.

export type RefusalResult = "rejected" | "rate_limited" | "unavailable";

export interface Refusal {
  status: number;
  body: Record<string, unknown>;
  headers: Record<string, string>;
}

export type RejectReason =
  | "https_only"
  | "not_found"
  | "method_not_allowed"
  | "body_too_large"
  | "not_json"
  | "wrong_app"
  | "bad_pub"
  | "bad_type"
  | "bad_urgency"
  | "bad_signature"
  | "server_denied";

const REJECT_STATUS: Record<RejectReason, number> = {
  https_only: 403,
  not_found: 404,
  method_not_allowed: 405,
  body_too_large: 413,
  not_json: 400,
  wrong_app: 400,
  bad_pub: 400,
  bad_type: 400,
  bad_urgency: 400,
  bad_signature: 401,
  server_denied: 403,
};

export function rejected(reason: RejectReason, extraHeaders: Record<string, string> = {}): Refusal {
  return {
    status: REJECT_STATUS[reason],
    body: { result: "rejected", reason },
    headers: extraHeaders,
  };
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
  return new Response(JSON.stringify(refusal.body), {
    status: refusal.status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      ...refusal.headers,
    },
  });
}
