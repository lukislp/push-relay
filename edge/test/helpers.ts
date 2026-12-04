// Test helpers. Every key here is generated inside the test run and protects nothing (test only).

import { createCredentialFingerprint } from "../src/adapters/fingerprint.js";
import { createKeyHasher } from "../src/adapters/keyed-hash.js";
import { encodeBase64Url } from "../src/core/base64url.js";
import { parseConfig } from "../src/core/config.js";
import { createHandler } from "../src/core/handler.js";
import type { Deps, Limiters, RateLimiter, Upstream, UpstreamRequest, UpstreamResult } from "../src/core/ports.js";
import { computeServerId, signatureInput } from "../src/core/signature.js";
import type { AppConfig, PushType, Urgency } from "../src/core/types.js";

/** Test-only secret of the rate limit key hash. It protects nothing. */
export const TEST_HASH_SECRET = "test-only-rate-limit-secret-0123456789";
export const testHasher = createKeyHasher(TEST_HASH_SECRET);

/** Test-only access key id and secret. They are made up and open nothing. */
export const TEST_ACCESS_KEY_ID = "AKIDEXAMPLE0000000";
export const TEST_SECRET_ACCESS_KEY = "test-only-secret-not-a-real-key";
export const testFingerprint = createCredentialFingerprint(TEST_ACCESS_KEY_ID);

export const HOST = "push.example.test";
export const APP = "test-app";

export interface TestKey {
  privateKey: CryptoKey;
  publicKeyRaw: Uint8Array;
  publicKeyText: string;
  serverId: string;
}

export async function generateTestKey(): Promise<TestKey> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const publicKeyRaw = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  return {
    privateKey: pair.privateKey,
    publicKeyRaw,
    publicKeyText: encodeBase64Url(publicKeyRaw),
    serverId: await computeServerId(publicKeyRaw),
  };
}

export async function signWith(key: CryptoKey, host: string, body: Uint8Array): Promise<string> {
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, key, signatureInput(host, body));
  return encodeBase64Url(new Uint8Array(signature));
}

export function rawConfig(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    app_id: APP,
    regions: [
      {
        name: "eu-central-1",
        register_origin: "https://register-1.example.invalid",
        push_origin: "https://push-1.example.invalid",
      },
      {
        name: "eu-west-1",
        register_origin: "https://register-2.example.invalid",
        push_origin: "https://push-2.example.invalid",
      },
    ],
    limit_periods: { ip: 60, server: { normal: 60, time_sensitive: 10, critical: 60 } },
    deny_list: [],
    ...overrides,
  };
}

export function testConfig(overrides: Record<string, unknown> = {}): AppConfig {
  return parseConfig(rawConfig(overrides));
}

export interface FakeLimiter extends RateLimiter {
  calls: string[];
}

export function fakeLimiter(allow: boolean | ((key: string) => boolean) = true): FakeLimiter {
  const calls: string[] = [];
  return {
    calls,
    limit({ key }) {
      calls.push(key);
      return Promise.resolve({ success: typeof allow === "function" ? allow(key) : allow });
    },
  };
}

export interface FakeLimiters extends Limiters {
  ip: FakeLimiter;
  ipPublic?: FakeLimiter;
  server: Record<Urgency, FakeLimiter>;
}

export function fakeLimiters(): FakeLimiters {
  return {
    ip: fakeLimiter(),
    server: { normal: fakeLimiter(), time_sensitive: fakeLimiter(), critical: fakeLimiter() },
  };
}

export type Script = (request: UpstreamRequest, attempt: number) => UpstreamResult;

export interface FakeUpstream extends Upstream {
  requests: UpstreamRequest[];
}

export function jsonResult(status: number, body: unknown): UpstreamResult {
  return {
    kind: "response",
    status,
    headers: new Headers({ "content-type": "application/json", "x-amzn-requestid": "must-not-pass" }),
    body: new TextEncoder().encode(JSON.stringify(body)),
  };
}

export function fakeUpstream(script: Script = () => jsonResult(200, { result: "accepted" })): FakeUpstream {
  const requests: UpstreamRequest[] = [];
  return {
    requests,
    send(request) {
      requests.push(request);
      return Promise.resolve(script(request, requests.length - 1));
    },
  };
}

export interface Rig {
  handle: (request: Request) => Promise<Response>;
  limiters: FakeLimiters;
  upstream: FakeUpstream;
  config: AppConfig;
}

export function rig(
  options: { config?: Record<string, unknown>; script?: Script; address?: string | null; publicLimiter?: boolean } = {},
): Rig {
  const config = testConfig(options.config);
  const limiters = fakeLimiters();
  if (options.publicLimiter === true) {
    limiters.ipPublic = fakeLimiter();
  }
  const upstream = fakeUpstream(options.script);
  const address = options.address === undefined ? "203.0.113.7" : options.address;
  const deps: Deps = {
    limiters,
    keyHasher: testHasher,
    upstream,
    credentialFingerprint: testFingerprint,
    clientAddress: () => address,
  };
  return { handle: createHandler(config, deps), limiters, upstream, config };
}

export interface Envelope {
  type?: PushType;
  /** The level written into `delivery.urgency`; `"omit"` leaves it out, which the contract refuses. */
  urgency?: Urgency | "omit";
  app?: string;
  pub?: string;
  extra?: Record<string, unknown>;
}

export function envelopeBytes(key: TestKey, options: Envelope = {}): Uint8Array {
  const urgency = options.urgency ?? "normal";
  const delivery = urgency === "omit" ? { ttl: 3600 } : { urgency, ttl: 3600 };
  const value = {
    v: 1,
    app: options.app ?? APP,
    ticket: "t1.opaque",
    type: options.type ?? "alert",
    ts: 1795467000,
    id: "AAAAAAAAAAAAAAAAAAAAAA",
    pub: options.pub ?? key.publicKeyText,
    delivery,
    body: {},
    ...options.extra,
  };
  return new TextEncoder().encode(JSON.stringify(value));
}

/** A signed-looking envelope padded with trailing spaces (insignificant JSON whitespace) to exactly `size` bytes. */
export function paddedEnvelopeBytes(key: TestKey, size: number, options: Envelope = {}): Uint8Array {
  const base = envelopeBytes(key, options);
  if (base.length > size) {
    throw new Error("the envelope is larger than the requested size");
  }
  const bytes = new Uint8Array(size).fill(0x20);
  bytes.set(base);
  return bytes;
}

export async function pushRequest(
  key: TestKey,
  options: Envelope & { signWithKey?: CryptoKey; host?: string; signature?: string | null; body?: Uint8Array } = {},
): Promise<Request> {
  const body = options.body ?? envelopeBytes(key, options);
  const headers = new Headers({ "content-type": "application/json" });
  const signature =
    options.signature === undefined ? await signWith(options.signWithKey ?? key.privateKey, options.host ?? HOST, body) : options.signature;
  if (signature !== null) {
    headers.set("relay-signature", signature);
  }
  return new Request(`https://${HOST}/v1/push`, { method: "POST", headers, body });
}

export function post(path: string, body: BodyInit = "{}", headers: Record<string, string> = {}): Request {
  return new Request(`https://${HOST}${path}`, { method: "POST", body, headers });
}

export function get(path: string, headers: Record<string, string> = {}): Request {
  return new Request(`https://${HOST}${path}`, { method: "GET", headers });
}

