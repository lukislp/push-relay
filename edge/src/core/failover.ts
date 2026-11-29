// Failover policy of ADR 0001 section 9, as pure functions.
//
// The secondary region is tried only when the request provably did not reach a provider, or when
// repeating it is harmless because the request is idempotent. An alert push is the one request
// that must never be repeated on an ambiguous failure: a second attempt could show the user two
// notifications.

/** What the worker knows about a request when it decides to retry. */
export type RetryClass =
  /** An alert push: not idempotent. */
  | "alert"
  /** Live Activity and background pushes, challenge, register and app info. */
  | "idempotent";

/** How one attempt against one region ended. */
export type AttemptOutcome =
  /** Connection failed before any byte of the request left: provably not handled. */
  | "connection_failure"
  /** The platform throttled the call (HTTP 429): the function never ran. */
  | "throttled"
  /** The platform refused the signed call (HTTP 401/403): the function never ran. */
  | "platform_refused"
  /** The relay answered `unavailable` with `handed_off: false`. */
  | "unavailable_not_handed_off"
  /** The relay answered `unavailable` with `handed_off: true`. */
  | "unavailable_handed_off"
  /** Our own deadline passed after the request was sent: it may have been handled. */
  | "timeout"
  /** The connection broke after sending, or the transport failed in an unknown way. */
  | "network_error"
  /** HTTP 5xx from the platform or the function: it may have run. */
  | "server_error"
  /** Any other answer, typed relay results included. Final. */
  | "delivered";

export const ATTEMPT_OUTCOMES: readonly AttemptOutcome[] = [
  "connection_failure",
  "throttled",
  "platform_refused",
  "unavailable_not_handed_off",
  "unavailable_handed_off",
  "timeout",
  "network_error",
  "server_error",
  "delivered",
];

/** Outcomes that prove the request was not handled. Safe to repeat for every class. */
const PROVABLY_NOT_HANDLED: ReadonlySet<AttemptOutcome> = new Set([
  "connection_failure",
  "throttled",
  "platform_refused",
  "unavailable_not_handed_off",
]);

/** Outcomes after which the request may have been handled. Repeated only if idempotent. */
const AMBIGUOUS: ReadonlySet<AttemptOutcome> = new Set(["timeout", "network_error", "server_error"]);

export type FailoverDecision = "retry_secondary" | "return";

export function decideFailover(input: {
  retryClass: RetryClass;
  outcome: AttemptOutcome;
  /** False when this attempt already was the last region. */
  hasNextRegion: boolean;
}): FailoverDecision {
  if (!input.hasNextRegion) {
    return "return";
  }
  if (PROVABLY_NOT_HANDLED.has(input.outcome)) {
    return "retry_secondary";
  }
  if (AMBIGUOUS.has(input.outcome) && input.retryClass === "idempotent") {
    return "retry_secondary";
  }
  return "return";
}

/**
 * The `handed_off` value of the `unavailable` result the worker answers when every attempt failed
 * without a usable relay answer. It is false only when a retry by the server is safe, so a server
 * that follows the contract ("retry with backoff when handed_off is false") cannot duplicate an
 * alert.
 */
export function handedOffAfterFailure(retryClass: RetryClass, outcome: AttemptOutcome): boolean {
  if (PROVABLY_NOT_HANDLED.has(outcome)) {
    return false;
  }
  if (AMBIGUOUS.has(outcome)) {
    return retryClass === "alert";
  }
  return true;
}

/** Maps a platform response (status and, for HTTP 200, the typed relay result) to an outcome. */
export function classifyResponse(status: number, relayResult: { result: string; handedOff: boolean } | null): AttemptOutcome {
  if (status === 429) {
    return "throttled";
  }
  if (status === 401 || status === 403) {
    return "platform_refused";
  }
  if (status >= 500) {
    return "server_error";
  }
  if (status === 200 && relayResult?.result === "unavailable") {
    return relayResult.handedOff ? "unavailable_handed_off" : "unavailable_not_handed_off";
  }
  return "delivered";
}
