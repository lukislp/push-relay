// The route allowlist. Anything not listed here is answered by the worker itself and never
// reaches the relay.

import { MAX_ENVELOPE_BYTES } from "./types.js";

/** Which relay function serves a route. Health is answered by both regions' register function. */
export type Backend = "register" | "push";

export type RouteId = "challenge" | "register" | "push" | "app_info" | "health";

export interface Route {
  id: RouteId;
  method: "GET" | "POST";
  backend: Backend;
  /** Largest request body accepted, in bytes. 0 means the request must have no body. */
  maxBodyBytes: number;
}

/**
 * Body caps per route. A request over its cap is refused before anything else happens, as the
 * typed result `rejected` / `too_large` the relay itself gives.
 * - push: 8192 bytes, the relay's own envelope limit (`MaxEnvelopeBytes`). The 4096-byte figure of
 *   ADR 0001 is the provider's payload limit, which applies to the payload a gateway builds, not
 *   to the envelope: the largest valid alert is about 5 KB as an envelope.
 * - challenge: 1 KB. The request carries at most a few small fields.
 * - register: 16 KB. The register body is a wrapper `{"challenge","request","attestation"|
 *   "assertion"}`: an attestation object of up to about 8 KB as base64, the request of at most
 *   4096 bytes and a challenge of at most 256 characters make about 12.6 KB, so 16 KB leaves
 *   headroom without being generous. It equals the relay's own cap for that body
 *   (`core.MaxRegisterBytes`, 16384).
 * - app info and health: no body.
 */
export const BODY_CAPS = {
  challenge: 1024,
  register: 16 * 1024,
  push: MAX_ENVELOPE_BYTES,
  none: 0,
} as const;

const STATIC_ROUTES: Record<string, Route> = {
  "/v1/challenge": { id: "challenge", method: "POST", backend: "register", maxBodyBytes: BODY_CAPS.challenge },
  "/v1/register": { id: "register", method: "POST", backend: "register", maxBodyBytes: BODY_CAPS.register },
  "/v1/push": { id: "push", method: "POST", backend: "push", maxBodyBytes: BODY_CAPS.push },
  "/healthz": { id: "health", method: "GET", backend: "register", maxBodyBytes: BODY_CAPS.none },
};

const APP_INFO_PREFIX = "/v1/apps/";
const APP_ID_SEGMENT = /^[a-z0-9][a-z0-9-]{0,62}$/;

export type RouteMatch =
  | { kind: "match"; route: Route; path: string }
  | { kind: "not_found" }
  | { kind: "method_not_allowed"; allow: "GET" | "POST" };

/**
 * Decides what a request is. `appId` is the app this worker serves: asking for another app is a
 * plain 404, so one worker never answers for a neighbour. The query string is never part of the
 * decision and is not forwarded; callers pass only the pathname.
 */
export function matchRoute(method: string, pathname: string, appId: string): RouteMatch {
  const fixed = STATIC_ROUTES[pathname];
  let route: Route | undefined = fixed;
  let path = pathname;

  if (route === undefined && pathname.startsWith(APP_INFO_PREFIX)) {
    const segment = pathname.slice(APP_INFO_PREFIX.length);
    if (APP_ID_SEGMENT.test(segment) && segment === appId) {
      route = { id: "app_info", method: "GET", backend: "register", maxBodyBytes: BODY_CAPS.none };
      path = `${APP_INFO_PREFIX}${segment}`;
    }
  }

  if (route === undefined) {
    return { kind: "not_found" };
  }
  if (method !== route.method) {
    return { kind: "method_not_allowed", allow: route.method };
  }
  return { kind: "match", route, path };
}
