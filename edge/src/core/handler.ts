import { declaredLengthExceeds, readCapped } from "./body.js";
import {
  classifyResponse,
  decideFailover,
  handedOffAfterFailure,
  type AttemptOutcome,
  type RetryClass,
} from "./failover.js";
import { envelopeRetryClass } from "./retry-class.js";
import { readRouting, verifySignedEnvelope } from "./envelope.js";
import { pickHeaders, RESPONSE_HEADER_ALLOWLIST } from "./headers.js";
import { ipLimitKey, publicRouteLimitKey, serverLimitKey } from "./limits.js";
import type { Deps, RateLimiter, UpstreamResult } from "./ports.js";
import { matchRoute } from "./routes.js";
import type { Route } from "./routes.js";
import { rateLimited, refused, rejected, toResponse, unavailable } from "./results.js";
import type { Refusal } from "./results.js";
import { computeServerId } from "./signature.js";
import type { AppConfig } from "./types.js";

/** Largest relay answer the worker will buffer. The relay's answers are small typed results. */
const MAX_UPSTREAM_BODY_BYTES = 64 * 1024;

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

async function withinLimit(limiter: RateLimiter, makeKey: () => Promise<string>): Promise<boolean | "unavailable"> {
  try {
    const { success } = await limiter.limit({ key: await makeKey() });
    return success;
  } catch {
    // The limiter (or the key hash it needs) is a safety control: when it cannot answer, the request
    // is not let through.
    return "unavailable";
  }
}

export function createHandler(config: AppConfig, deps: Deps): (request: Request) => Promise<Response> {
  const [primary, secondary] = config.regions;

  async function forward(
    route: Route,
    path: string,
    request: Request,
    body: Uint8Array | null,
    retryClass: RetryClass,
  ): Promise<Response> {
    const headers = pickHeaders(request.headers, config.forwardHeaders);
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
    const [credential, checks] = await Promise.all([
      deps.credentialFingerprint(),
      Promise.all(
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
      ),
    ]);
    const regions: Record<string, "ok" | "unavailable"> = {};
    for (const [name, ok] of checks) {
      regions[name] = ok ? "ok" : "unavailable";
    }
    const primaryOk = checks[0]?.[1] === true;
    const allOk = checks.every(([, ok]) => ok);
    // `credential` is the public fingerprint of the access key in use (ADR 0002 section 4.1), so the
    // key rotation can see which key the worker signs with. It carries no secret.
    return new Response(
      JSON.stringify({ status: allOk ? "ok" : primaryOk ? "degraded" : "down", credential, regions }),
      {
        status: primaryOk ? 200 : 503,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      },
    );
  }

  async function guardedPush(
    request: Request,
    host: string,
    raw: Uint8Array,
  ): Promise<{ refusal: Refusal } | { retryClass: RetryClass }> {
    // Steps one and two of the relay's verification: size, strict structure, the public key and the
    // signature, in that order and before anything else is read or any per-server bucket is touched.
    const signed = await verifySignedEnvelope({
      host,
      signatureHeader: request.headers.get("relay-signature"),
      body: raw,
    });
    if (!signed.ok) {
      return { refusal: rejected(signed.reason) };
    }
    const serverId = await computeServerId(signed.publicKey);
    if (config.denyList.has(serverId)) {
      return { refusal: refused("server_denied") };
    }
    // Only now, with the signature held, are the members the worker routes by read.
    const routing = readRouting(signed.members, config.appId);
    if (!routing.ok) {
      return { refusal: rejected(routing.reason) };
    }
    const { type, urgency } = routing.facts;
    const verdict = await withinLimit(deps.limiters.server[urgency], () =>
      serverLimitKey(deps.keyHasher, config.appId, serverId),
    );
    if (verdict === "unavailable") {
      return { refusal: unavailable(false) };
    }
    if (!verdict) {
      return { refusal: rateLimited(config.limitPeriods.server[urgency]) };
    }
    return { retryClass: envelopeRetryClass(type) };
  }

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    if (url.protocol !== "https:") {
      return toResponse(refused("https_only"));
    }

    const match = matchRoute(request.method, url.pathname, config.appId);
    if (match.kind === "not_found") {
      return toResponse(refused("not_found"));
    }
    if (match.kind === "method_not_allowed") {
      return toResponse(refused("method_not_allowed", { allow: match.allow }));
    }
    const { route, path } = match;

    // Size first, before the limiter or a single body byte is read.
    if (declaredLengthExceeds(request.headers.get("content-length"), route.maxBodyBytes)) {
      return toResponse(rejected("too_large"));
    }

    const ipVerdict = await withinLimit(deps.limiters.ip, () =>
      ipLimitKey(deps.keyHasher, deps.clientAddress(request)),
    );
    if (ipVerdict === "unavailable") {
      return toResponse(unavailable(false));
    }
    if (!ipVerdict) {
      return toResponse(rateLimited(config.limitPeriods.ip));
    }

    // The routes that need no signed envelope are the ones an anonymous caller can use to make the
    // relay run a function, so they get a second, tighter bucket where one is bound.
    const publicLimiter = deps.limiters.ipPublic;
    if (route.id !== "push" && publicLimiter !== undefined) {
      const publicVerdict = await withinLimit(publicLimiter, () =>
        publicRouteLimitKey(deps.keyHasher, deps.clientAddress(request)),
      );
      if (publicVerdict === "unavailable") {
        return toResponse(unavailable(false));
      }
      if (!publicVerdict) {
        return toResponse(rateLimited(config.limitPeriods.ipPublic));
      }
    }

    if (route.id === "health") {
      return health();
    }

    const read = await readCapped(request.body, route.maxBodyBytes);
    if (!read.ok) {
      return toResponse(rejected("too_large"));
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
    return forward(route, path, request, body, retryClass);
  };
}
