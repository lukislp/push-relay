import { declaredLengthExceeds, readCapped } from "./body.js";
import {
  classifyResponse,
  decideFailover,
  handedOffAfterFailure,
  type AttemptOutcome,
  type RetryClass,
} from "./failover.js";
import { envelopeRetryClass } from "./retry-class.js";
import { precheckEnvelope } from "./envelope.js";
import { pickHeaders, RESPONSE_HEADER_ALLOWLIST } from "./headers.js";
import { ipLimitKey, serverLimitKey } from "./limits.js";
import type { Deps, RateLimiter, UpstreamResult } from "./ports.js";
import { matchRoute } from "./routes.js";
import type { Route } from "./routes.js";
import { rateLimited, rejected, toResponse, unavailable } from "./results.js";
import type { Refusal } from "./results.js";
import { computeServerId, decodePublicKey, verifyEnvelopeSignature } from "./signature.js";
import type { AppConfig } from "./types.js";

/** Largest relay answer the worker will buffer. The relay's answers are small typed results. */
const MAX_UPSTREAM_BODY_BYTES = 64 * 1024;

/** Name of the header that tells the relay which public host the sender signed. */
export const RELAY_HOST_HEADER = "relay-host";

const NO_BODY_STATUSES = new Set([101, 204, 205, 304]);

function parseRelayResult(result: UpstreamResult): { result: string; handedOff: boolean } | null {
  if (result.kind !== "response" || result.status !== 200 || result.body.length > MAX_UPSTREAM_BODY_BYTES) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(result.body));
    if (typeof parsed !== "object" || parsed === null) {
      return null;
    }
    const record = parsed as Record<string, unknown>;
    if (typeof record.result !== "string") {
      return null;
    }
    // Anything but an explicit `false` is treated as handed off: the safe reading for an alert.
    return { result: record.result, handedOff: record.handed_off !== false };
  } catch {
    return null;
  }
}

function classify(result: UpstreamResult): AttemptOutcome {
  switch (result.kind) {
    case "connection_failure":
    case "timeout":
    case "network_error":
      return result.kind;
    case "response":
      return classifyResponse(result.status, parseRelayResult(result));
  }
}

function relayResponse(result: Extract<UpstreamResult, { kind: "response" }>): Response {
  const headers = pickHeaders(result.headers, RESPONSE_HEADER_ALLOWLIST);
  headers.set("cache-control", "no-store");
  const body = NO_BODY_STATUSES.has(result.status) || result.body.length === 0 ? null : result.body;
  return new Response(body, { status: result.status, headers });
}

async function withinLimit(limiter: RateLimiter, key: string): Promise<boolean | "unavailable"> {
  try {
    const { success } = await limiter.limit({ key });
    return success;
  } catch {
    // The limiter is a safety control: when it cannot answer, the request is not let through.
    return "unavailable";
  }
}

export function createHandler(config: AppConfig, deps: Deps): (request: Request) => Promise<Response> {
  const [primary, secondary] = config.regions;

  async function forward(
    route: Route,
    path: string,
    request: Request,
    host: string,
    body: Uint8Array | null,
    retryClass: RetryClass,
  ): Promise<Response> {
    const headers = pickHeaders(request.headers, config.forwardHeaders);
    headers.set(RELAY_HOST_HEADER, host);
    if (body !== null && !headers.has("content-type")) {
      headers.set("content-type", "application/json");
    }

    let outcome: AttemptOutcome = "network_error";
    let last: UpstreamResult = { kind: "network_error" };
    const regions = [primary, secondary];
    for (const [index, region] of regions.entries()) {
      last = await deps.upstream.send({
        region: region.name,
        origin: route.backend === "push" ? region.pushOrigin : region.registerOrigin,
        path,
        method: route.method,
        headers,
        body,
        timeoutMs: config.upstreamTimeoutMs,
      });
      outcome = classify(last);
      const decision = decideFailover({ retryClass, outcome, hasNextRegion: index < regions.length - 1 });
      if (decision === "return") {
        break;
      }
    }

    // A typed relay answer, `unavailable` included, goes back unchanged.
    if (last.kind === "response" && (outcome === "delivered" || outcome.startsWith("unavailable_"))) {
      return relayResponse(last);
    }
    return toResponse(unavailable(handedOffAfterFailure(retryClass, outcome)));
  }

  async function health(): Promise<Response> {
    const checks = await Promise.all(
      config.regions.map(async (region) => {
        const result = await deps.upstream.send({
          region: region.name,
          origin: region.registerOrigin,
          path: "/healthz",
          method: "GET",
          headers: new Headers(),
          body: null,
          timeoutMs: config.upstreamTimeoutMs,
        });
        return [region.name, result.kind === "response" && result.status >= 200 && result.status < 300] as const;
      }),
    );
    const regions: Record<string, "ok" | "unavailable"> = {};
    for (const [name, ok] of checks) {
      regions[name] = ok ? "ok" : "unavailable";
    }
    const primaryOk = checks[0]?.[1] === true;
    const allOk = checks.every(([, ok]) => ok);
    return new Response(JSON.stringify({ status: allOk ? "ok" : primaryOk ? "degraded" : "down", regions }), {
      status: primaryOk ? 200 : 503,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  }

  async function guardedPush(
    request: Request,
    host: string,
    raw: Uint8Array,
  ): Promise<{ refusal: Refusal } | { retryClass: RetryClass }> {
    const pre = precheckEnvelope(raw, config.appId);
    if (!pre.ok) {
      return { refusal: rejected(pre.reason) };
    }
    const publicKey = decodePublicKey(pre.facts.pub);
    if (publicKey === null) {
      return { refusal: rejected("bad_pub") };
    }
    // The signature comes first. Nothing below may touch a per-server bucket before it holds.
    const valid = await verifyEnvelopeSignature({
      publicKey,
      signatureHeader: request.headers.get("relay-signature"),
      host,
      body: raw,
    });
    if (!valid) {
      return { refusal: rejected("bad_signature") };
    }
    const serverId = await computeServerId(publicKey);
    if (config.denyList.has(serverId)) {
      return { refusal: rejected("server_denied") };
    }
    const verdict = await withinLimit(
      deps.limiters.server[pre.facts.urgency],
      serverLimitKey(config.appId, serverId),
    );
    if (verdict === "unavailable") {
      return { refusal: unavailable(false) };
    }
    if (!verdict) {
      return { refusal: rateLimited(config.limitPeriods.server[pre.facts.urgency]) };
    }
    return { retryClass: envelopeRetryClass(pre.facts.type) };
  }

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    if (url.protocol !== "https:") {
      return toResponse(rejected("https_only"));
    }

    const match = matchRoute(request.method, url.pathname, config.appId);
    if (match.kind === "not_found") {
      return toResponse(rejected("not_found"));
    }
    if (match.kind === "method_not_allowed") {
      return toResponse(rejected("method_not_allowed", { allow: match.allow }));
    }
    const { route, path } = match;

    // Size first, before the limiter or a single body byte is read.
    if (declaredLengthExceeds(request.headers.get("content-length"), route.maxBodyBytes)) {
      return toResponse(rejected("body_too_large"));
    }

    const ipVerdict = await withinLimit(deps.limiters.ip, ipLimitKey(deps.clientAddress(request)));
    if (ipVerdict === "unavailable") {
      return toResponse(unavailable(false));
    }
    if (!ipVerdict) {
      return toResponse(rateLimited(config.limitPeriods.ip));
    }

    if (route.id === "health") {
      return health();
    }

    const read = await readCapped(request.body, route.maxBodyBytes);
    if (!read.ok) {
      return toResponse(rejected("body_too_large"));
    }
    const body = route.method === "POST" ? read.bytes : null;

    const host = url.host;
    let retryClass: RetryClass = "idempotent";
    if (route.id === "push") {
      const guarded = await guardedPush(request, host, read.bytes);
      if ("refusal" in guarded) {
        return toResponse(guarded.refusal);
      }
      retryClass = guarded.retryClass;
    }
    return forward(route, path, request, host, body, retryClass);
  };
}
