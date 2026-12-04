import { ConfigError, parseConfig } from "../core/config.js";
import { selectCredentials } from "../core/credentials.js";
import type { CredentialFingerprint, KeyHasher, Limiters, RateLimiter } from "../core/ports.js";
import type { AppConfig } from "../core/types.js";
import { createCredentialFingerprint } from "./fingerprint.js";
import { createKeyHasher, MIN_SECRET_LENGTH } from "./keyed-hash.js";
import type { Credentials } from "./sigv4.js";

/** The bindings of one deployed worker. Everything per app arrives through this object. */
export interface Env {
  /** Per-app configuration (wrangler var). See docs/ops/cloudflare-setup.md. */
  APP_CONFIG: unknown;
  /**
   * The signing credential in one secret: JSON `{"access_key_id": "...", "secret_access_key": "..."}`.
   * Wins over the three legacy secrets below, which are read only while this one is absent
   * (ADR 0002 section 4.1).
   */
  AWS_CREDENTIALS?: string;
  /** Legacy signing credential, kept as a fallback until the combined secret is deployed. */
  AWS_ACCESS_KEY_ID?: string;
  AWS_SECRET_ACCESS_KEY?: string;
  AWS_SESSION_TOKEN?: string;
  /** Secret of the keyed hash behind every rate limit key (docs/ops/cloudflare-setup.md section 4). */
  RATE_LIMIT_KEY_SECRET: string;
  /** Rate limiting bindings; their counts and windows are set in the wrangler configuration. */
  RL_IP: RateLimiter;
  /**
   * Tighter per-address bucket for the routes that need no signed envelope. Optional: a worker
   * deployed before this binding existed keeps running on `RL_IP` alone.
   */
  RL_IP_PUBLIC?: RateLimiter;
  RL_SERVER_NORMAL: RateLimiter;
  RL_SERVER_TIME_SENSITIVE: RateLimiter;
  RL_SERVER_CRITICAL: RateLimiter;
}

export interface Runtime {
  config: AppConfig;
  limiters: Limiters;
  credentials: Credentials;
  credentialFingerprint: CredentialFingerprint;
  keyHasher: KeyHasher;
}

function isLimiter(value: unknown): value is RateLimiter {
  return typeof value === "object" && value !== null && typeof (value as RateLimiter).limit === "function";
}

/** Checks every binding once. A missing or malformed one is a deployment error, named plainly. */
export function loadRuntime(env: Env): Runtime {
  const problems: string[] = [];
  let config: AppConfig | undefined;
  try {
    config = parseConfig(env.APP_CONFIG);
  } catch (error) {
    problems.push(error instanceof Error ? error.message : "APP_CONFIG is invalid");
  }

  const selection = selectCredentials({
    combined: env.AWS_CREDENTIALS,
    accessKeyId: env.AWS_ACCESS_KEY_ID,
    secretAccessKey: env.AWS_SECRET_ACCESS_KEY,
    sessionToken: env.AWS_SESSION_TOKEN,
  });
  if (!selection.ok) {
    problems.push(...selection.problems);
  }
  if (typeof env.RATE_LIMIT_KEY_SECRET !== "string" || env.RATE_LIMIT_KEY_SECRET.length < MIN_SECRET_LENGTH) {
    problems.push(`secret RATE_LIMIT_KEY_SECRET is missing or shorter than ${String(MIN_SECRET_LENGTH)} characters`);
  }
  for (const name of ["RL_IP", "RL_SERVER_NORMAL", "RL_SERVER_TIME_SENSITIVE", "RL_SERVER_CRITICAL"] as const) {
    if (!isLimiter(env[name])) {
      problems.push(`rate limiting binding ${name} is missing`);
    }
  }
  if (problems.length > 0 || config === undefined || !selection.ok) {
    throw new ConfigError(problems);
  }

  const credentials: Credentials = selection.credentials;
  return {
    config,
    credentials,
    credentialFingerprint: createCredentialFingerprint(credentials.accessKeyId),
    keyHasher: createKeyHasher(env.RATE_LIMIT_KEY_SECRET),
    limiters: {
      ip: env.RL_IP,
      // Left out when not bound: the deployment then keeps the single per-address bucket.
      ...(isLimiter(env.RL_IP_PUBLIC) ? { ipPublic: env.RL_IP_PUBLIC } : {}),
      server: {
        normal: env.RL_SERVER_NORMAL,
        time_sensitive: env.RL_SERVER_TIME_SENSITIVE,
        critical: env.RL_SERVER_CRITICAL,
      },
    },
  };
}
