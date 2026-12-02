import { ConfigError, parseConfig } from "../core/config.js";
import type { KeyHasher, Limiters, RateLimiter } from "../core/ports.js";
import type { AppConfig } from "../core/types.js";
import { createKeyHasher, MIN_SECRET_LENGTH } from "./keyed-hash.js";
import type { Credentials } from "./sigv4.js";

/** The bindings of one deployed worker. Everything per app arrives through this object. */
export interface Env {
  /** Per-app configuration (wrangler var). See docs/ops/cloudflare-setup.md. */
  APP_CONFIG: unknown;
  /** Secrets of the signing credential. */
  AWS_ACCESS_KEY_ID: string;
  AWS_SECRET_ACCESS_KEY: string;
  AWS_SESSION_TOKEN?: string;
  /** Secret of the keyed hash behind every rate limit key (docs/ops/cloudflare-setup.md section 4). */
  RATE_LIMIT_KEY_SECRET: string;
  /** Rate limiting bindings; their counts and windows are set in the wrangler configuration. */
  RL_IP: RateLimiter;
  RL_SERVER_NORMAL: RateLimiter;
  RL_SERVER_TIME_SENSITIVE: RateLimiter;
  RL_SERVER_CRITICAL: RateLimiter;
}

export interface Runtime {
  config: AppConfig;
  limiters: Limiters;
  credentials: Credentials;
  keyHasher: KeyHasher;
}

const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;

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

  if (typeof env.AWS_ACCESS_KEY_ID !== "string" || !ACCESS_KEY_ID.test(env.AWS_ACCESS_KEY_ID)) {
    problems.push("secret AWS_ACCESS_KEY_ID is missing or malformed");
  }
  if (typeof env.AWS_SECRET_ACCESS_KEY !== "string" || env.AWS_SECRET_ACCESS_KEY.length < 16) {
    problems.push("secret AWS_SECRET_ACCESS_KEY is missing or malformed");
  }
  if (env.AWS_SESSION_TOKEN !== undefined && (typeof env.AWS_SESSION_TOKEN !== "string" || env.AWS_SESSION_TOKEN === "")) {
    problems.push("secret AWS_SESSION_TOKEN must be a non-empty string when set");
  }
  if (typeof env.RATE_LIMIT_KEY_SECRET !== "string" || env.RATE_LIMIT_KEY_SECRET.length < MIN_SECRET_LENGTH) {
    problems.push(`secret RATE_LIMIT_KEY_SECRET is missing or shorter than ${String(MIN_SECRET_LENGTH)} characters`);
  }
  for (const name of ["RL_IP", "RL_SERVER_NORMAL", "RL_SERVER_TIME_SENSITIVE", "RL_SERVER_CRITICAL"] as const) {
    if (!isLimiter(env[name])) {
      problems.push(`rate limiting binding ${name} is missing`);
    }
  }
  if (problems.length > 0 || config === undefined) {
    throw new ConfigError(problems);
  }

  const credentials: Credentials = {
    accessKeyId: env.AWS_ACCESS_KEY_ID,
    secretAccessKey: env.AWS_SECRET_ACCESS_KEY,
    ...(env.AWS_SESSION_TOKEN === undefined ? {} : { sessionToken: env.AWS_SESSION_TOKEN }),
  };
  return {
    config,
    credentials,
    keyHasher: createKeyHasher(env.RATE_LIMIT_KEY_SECRET),
    limiters: {
      ip: env.RL_IP,
      server: {
        normal: env.RL_SERVER_NORMAL,
        time_sensitive: env.RL_SERVER_TIME_SENSITIVE,
        critical: env.RL_SERVER_CRITICAL,
      },
    },
  };
}
