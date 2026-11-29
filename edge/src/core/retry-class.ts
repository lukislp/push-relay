import type { RetryClass } from "./failover.js";
import type { PushType } from "./types.js";

/** Only an alert is not idempotent; Live Activity and background pushes may be repeated. */
export function envelopeRetryClass(type: PushType): RetryClass {
  return type === "alert" ? "alert" : "idempotent";
}
