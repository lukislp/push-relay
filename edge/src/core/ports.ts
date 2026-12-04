import type { Urgency } from "./types.js";

/** A counter keyed by string. Same shape as the platform's rate limiting binding. */
export interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

/**
 * Turns a value that identifies someone (an address, a server id) into an opaque limiter key.
 * The adapter holds the secret; the same input always gives the same key while the secret stays.
 * `domain` separates the key spaces, so an address can never collide with a server id.
 */
export interface KeyHasher {
  hash(domain: "ip" | "server", parts: readonly string[]): Promise<string>;
}

/**
 * Names the access key the worker signs with, as a short public fingerprint (never the key, never
 * the secret). The adapter holds the access key id; `/healthz` shows the result.
 */
export type CredentialFingerprint = () => Promise<string>;

export interface Limiters {
  /** Unauthenticated traffic, keyed by client address. */
  ip: RateLimiter;
  /**
   * A tighter bucket per client address for the routes that cost the relay a function call without
   * a signed envelope (challenge, register, app info, health). Optional so a deployment that has not
   * bound it yet keeps working; the push route never uses it.
   */
  ipPublic?: RateLimiter;
  /** One bucket per urgency level; none is exempt. */
  server: Record<Urgency, RateLimiter>;
}

/** A request to one region of the relay, before it is signed by the adapter. */
export interface UpstreamRequest {
  region: string;
  origin: string;
  path: string;
  method: "GET" | "POST";
  /** Already reduced to the configured allowlist. */
  headers: Headers;
  body: Uint8Array | null;
  timeoutMs: number;
}

export type UpstreamResult =
  | { kind: "response"; status: number; headers: Headers; body: Uint8Array }
  /** The connection failed before the request was sent. */
  | { kind: "connection_failure" }
  /** The deadline passed after the request was sent. */
  | { kind: "timeout" }
  /** The transport failed in a way that does not prove the request was not handled. */
  | { kind: "network_error" };

export interface Upstream {
  send(request: UpstreamRequest): Promise<UpstreamResult>;
}

export interface Deps {
  limiters: Limiters;
  /** Makes every limiter key. No limiter ever sees a raw address or server id. */
  keyHasher: KeyHasher;
  upstream: Upstream;
  /** Fingerprint of the access key in use, shown by the edge `/healthz`. */
  credentialFingerprint: CredentialFingerprint;
  /** The address of the caller, used only as a limiter key. Null when the platform gave none. */
  clientAddress(request: Request): string | null;
}
