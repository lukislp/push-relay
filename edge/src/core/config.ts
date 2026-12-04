import { decodeBase64Url } from "./base64url.js";
import type { AppConfig, LimitPeriodSeconds, RegionConfig, Urgency } from "./types.js";
import { URGENCIES } from "./types.js";

/** Thrown for a configuration that cannot work. The message lists every problem found. */
export class ConfigError extends Error {
  constructor(problems: readonly string[]) {
    super(`invalid worker configuration: ${problems.join("; ")}`);
    this.name = "ConfigError";
  }
}

const APP_ID = /^[a-z0-9][a-z0-9-]{0,62}$/;
const HEADER_NAME = /^[a-z0-9-]+$/;
const REGION_NAME = /^[a-z]{2}(?:-[a-z]+)+-\d$/;
const DEFAULT_FORWARD_HEADERS = ["content-type", "relay-signature"];
const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * Headers an operator must never allow through, whatever the configuration says. The forwarding
 * itself is an allowlist; this list only stops a configuration mistake from re-opening a leak.
 */
const FORBIDDEN_PREFIXES = ["cf-", "x-forwarded-", "x-amz-", "x-real-"];
const FORBIDDEN_NAMES = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "forwarded",
  "host",
  "content-length",
  "true-client-ip",
  "user-agent",
  "referer",
  "origin",
  "via",
  "accept-language",
  "relay-host",
]);

export function isForbiddenForwardHeader(name: string): boolean {
  return FORBIDDEN_NAMES.has(name) || FORBIDDEN_PREFIXES.some((prefix) => name.startsWith(prefix));
}

type Raw = Record<string, unknown>;

function isRecord(value: unknown): value is Raw {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseOrigin(value: unknown, label: string, problems: string[]): string {
  if (typeof value !== "string") {
    problems.push(`${label} must be a string`);
    return "";
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    problems.push(`${label} is not a URL`);
    return "";
  }
  if (url.protocol !== "https:" || url.pathname !== "/" || url.search !== "" || url.hash !== "") {
    problems.push(`${label} must be an https origin without path or query`);
    return "";
  }
  if (url.username !== "" || url.password !== "") {
    problems.push(`${label} must not carry credentials`);
    return "";
  }
  return url.origin;
}

function parseRegion(value: unknown, label: string, problems: string[]): RegionConfig {
  if (!isRecord(value)) {
    problems.push(`${label} must be an object`);
    return { name: "", registerOrigin: "", pushOrigin: "" };
  }
  const name = value.name;
  if (typeof name !== "string" || !REGION_NAME.test(name)) {
    problems.push(`${label}.name must look like "eu-central-1"`);
  }
  return {
    name: typeof name === "string" ? name : "",
    registerOrigin: parseOrigin(value.register_origin, `${label}.register_origin`, problems),
    pushOrigin: parseOrigin(value.push_origin, `${label}.push_origin`, problems),
  };
}

function parsePeriod(value: unknown, label: string, problems: string[]): LimitPeriodSeconds {
  if (value === 10 || value === 60) {
    return value;
  }
  problems.push(`${label} must be 10 or 60 (the periods the rate limiting binding supports)`);
  return 60;
}

function parseDenyList(value: unknown, problems: string[]): Set<string> {
  const result = new Set<string>();
  if (value === undefined) {
    return result;
  }
  if (!Array.isArray(value)) {
    problems.push("deny_list must be an array");
    return result;
  }
  for (const entry of value) {
    // A server_id is base64url(SHA-256(key)): 32 bytes, 43 characters.
    const bytes = typeof entry === "string" ? decodeBase64Url(entry) : null;
    if (bytes?.length !== 32 || typeof entry !== "string") {
      problems.push("deny_list entries must be server_id values (43 base64url characters)");
    } else {
      result.add(entry);
    }
  }
  return result;
}

function parseForwardHeaders(value: unknown, problems: string[]): string[] {
  if (value === undefined) {
    return [...DEFAULT_FORWARD_HEADERS];
  }
  if (!Array.isArray(value)) {
    problems.push("forward_headers must be an array");
    return [];
  }
  const names: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || !HEADER_NAME.test(entry)) {
      problems.push("forward_headers entries must be lower-case header names");
    } else if (isForbiddenForwardHeader(entry)) {
      problems.push(`forward_headers must not contain "${entry}"`);
    } else {
      names.push(entry);
    }
  }
  return names;
}

function parseTimeout(value: unknown, problems: string[]): number {
  if (value === undefined) {
    return DEFAULT_TIMEOUT_MS;
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1000 || value > 25_000) {
    problems.push("upstream_timeout_ms must be an integer from 1000 to 25000");
    return DEFAULT_TIMEOUT_MS;
  }
  return value;
}

/**
 * Validates the per-app configuration. The shape is documented in docs/ops/cloudflare-setup.md.
 * The input may be the parsed object or its JSON text, so both a wrangler var and a secret work.
 */
export function parseConfig(input: unknown): AppConfig {
  const problems: string[] = [];
  let raw: unknown = input;
  if (typeof input === "string") {
    try {
      raw = JSON.parse(input);
    } catch {
      throw new ConfigError(["APP_CONFIG is not valid JSON"]);
    }
  }
  if (!isRecord(raw)) {
    throw new ConfigError(["APP_CONFIG is missing or not an object"]);
  }

  const appId = raw.app_id;
  if (typeof appId !== "string" || !APP_ID.test(appId)) {
    problems.push("app_id must be 1 to 63 characters of a-z, 0-9 and -");
  }

  const regionsRaw = raw.regions;
  let first: RegionConfig = { name: "", registerOrigin: "", pushOrigin: "" };
  let second: RegionConfig = first;
  if (!Array.isArray(regionsRaw) || regionsRaw.length !== 2) {
    problems.push("regions must list exactly two regions, primary first");
  } else {
    first = parseRegion(regionsRaw[0], "regions[0]", problems);
    second = parseRegion(regionsRaw[1], "regions[1]", problems);
    if (first.name !== "" && first.name === second.name) {
      problems.push("the two regions must differ");
    }
  }

  const periods = raw.limit_periods;
  const serverPeriods = {} as Record<Urgency, LimitPeriodSeconds>;
  let ipPeriod: LimitPeriodSeconds = 60;
  let ipPublicPeriod: LimitPeriodSeconds = 60;
  if (!isRecord(periods) || !isRecord(periods.server)) {
    problems.push("limit_periods must hold ip and server (one period per urgency)");
    for (const urgency of URGENCIES) {
      serverPeriods[urgency] = 60;
    }
  } else {
    ipPeriod = parsePeriod(periods.ip, "limit_periods.ip", problems);
    ipPublicPeriod =
      periods.ip_public === undefined ? ipPeriod : parsePeriod(periods.ip_public, "limit_periods.ip_public", problems);
    for (const urgency of URGENCIES) {
      serverPeriods[urgency] = parsePeriod(
        periods.server[urgency],
        `limit_periods.server.${urgency}`,
        problems,
      );
    }
  }

  const denyList = parseDenyList(raw.deny_list, problems);
  const forwardHeaders = parseForwardHeaders(raw.forward_headers, problems);
  const upstreamTimeoutMs = parseTimeout(raw.upstream_timeout_ms, problems);

  if (problems.length > 0 || typeof appId !== "string") {
    throw new ConfigError(problems);
  }
  return {
    appId,
    regions: [first, second],
    limitPeriods: { ip: ipPeriod, ipPublic: ipPublicPeriod, server: serverPeriods },
    denyList,
    forwardHeaders,
    upstreamTimeoutMs,
  };
}
