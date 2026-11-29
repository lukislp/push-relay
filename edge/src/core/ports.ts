import type { Urgency } from "./types.js";

/** A counter keyed by string. Same shape as the platform's rate limiting binding. */
export interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Limiters {
  /** Unauthenticated traffic, keyed by client address. */
  ip: RateLimiter;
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
  upstream: Upstream;
  /** The address of the caller, used only as a limiter key. Null when the platform gave none. */
  clientAddress(request: Request): string | null;
}
