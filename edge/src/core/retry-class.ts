import type { RetryClass } from "./failover.js";

/**
 * Only an alert is not idempotent; Live Activity and background pushes may be repeated. A type the
 * contract does not know is treated as an alert, the class that is never retried: the relay refuses
 * it, and until it does the worker assumes nothing that would allow a second attempt.
 */
export function envelopeRetryClass(type: string): RetryClass {
  return type === "background" || type === "liveactivity" ? "idempotent" : "alert";
}
