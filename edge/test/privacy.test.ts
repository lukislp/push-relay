import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createUpstream } from "../src/adapters/upstream.js";
import { ConfigError } from "../src/core/config.js";
import { createHandler } from "../src/core/handler.js";
import worker from "../src/index.js";
import type { Env } from "../src/adapters/env.js";
import wrangler from "../wrangler.json";
import {
  fakeLimiters,
  generateTestKey,
  pushRequest,
  rawConfig,
  testConfig,
  testFingerprint,
  testHasher,
  HOST,
  APP,
  TEST_HASH_SECRET,
} from "./helpers.js";
import { parseConfig } from "../src/core/config.js";

/** Every header that may legitimately exist on the request to the relay. Nothing else may. */
const ALLOWED_OUTGOING = new Set([
  "content-type",
  "relay-signature",
  "x-amz-date",
  "x-amz-content-sha256",
  "x-amz-security-token",
  "authorization",
]);

const IDENTIFYING = {
  "cf-connecting-ip": "203.0.113.7",
  "cf-ipcountry": "qq-country",
  "cf-ray": "abc123-FRA",
  "cf-visitor": '{"scheme":"qzx-visitor"}',
  "x-forwarded-for": "203.0.113.7",
  "x-forwarded-proto": "qzx-proto",
  "x-real-ip": "203.0.113.7",
  "true-client-ip": "203.0.113.7",
  forwarded: "for=203.0.113.7",
  "user-agent": "Some Client/1.0",
  cookie: "session=secret",
  referer: "https://elsewhere.example/",
  origin: "https://elsewhere.example",
  "accept-language": "qq-QQ",
  "x-custom-tracking": "abc",
  via: "1.1 proxy",
};

afterEach(() => {
  vi.restoreAllMocks();
});

function outgoingRig(config = testConfig()) {
  const seen: Request[] = [];
  const upstream = createUpstream({
    credentials: { accessKeyId: "AKIDEXAMPLE0000000", secretAccessKey: "test-only-secret-not-a-real-key" },
    fetchImpl: (request) => {
      seen.push(request);
      return Promise.resolve(new Response('{"result":"accepted"}', { headers: { "content-type": "application/json" } }));
    },
    now: () => new Date("2026-11-29T10:00:00Z"),
  });
  const handle = createHandler(config, {
    limiters: fakeLimiters(),
    keyHasher: testHasher,
    credentialFingerprint: testFingerprint,
    upstream,
    clientAddress: () => "203.0.113.7",
  });
  return { handle, seen };
}

describe("privacy: what reaches the relay", () => {
  it("forwards only allowlisted headers, whatever identifying headers the client sent", async () => {
    const key = await generateTestKey();
    const { handle, seen } = outgoingRig();
    const request = await pushRequest(key);
    for (const [name, value] of Object.entries(IDENTIFYING)) {
      request.headers.set(name, value);
    }
    await handle(request);
    expect(seen).toHaveLength(1);
    const names = [...(seen[0]?.headers.keys() ?? [])];
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) {
      expect(ALLOWED_OUTGOING.has(name), `unexpected header ${name}`).toBe(true);
    }
  });

  it("carries no client value anywhere in the outgoing request, headers and URL included", async () => {
    const key = await generateTestKey();
    const { handle, seen } = outgoingRig();
    const request = await pushRequest(key);
    for (const [name, value] of Object.entries(IDENTIFYING)) {
      request.headers.set(name, value);
    }
    await handle(request);
    const outgoing = seen[0];
    const haystack = [outgoing?.url, ...[...(outgoing?.headers ?? [])].flat()].join("\n");
    for (const value of Object.values(IDENTIFYING)) {
      expect(haystack).not.toContain(value);
    }
  });

  it("does not forward the query string of an app info request", async () => {
    const { handle, seen } = outgoingRig();
    await handle(new Request(`https://${HOST}/v1/apps/${APP}?ip=203.0.113.7`));
    expect(new URL(seen[0]?.url ?? "").search).toBe("");
  });

  it("never lets a client-supplied relay-host header reach the relay, even if the configuration listed it", async () => {
    const key = await generateTestKey();
    for (const config of [testConfig(), testConfig({ forward_headers: ["content-type", "relay-signature"] })]) {
      const { handle, seen } = outgoingRig(config);
      const request = await pushRequest(key);
      request.headers.set("relay-host", "evil.example.test");
      await handle(request);
      expect(seen[0]?.headers.has("relay-host")).toBe(false);
    }
    // The configuration itself refuses to list it (config.test.ts).
  });

  it("forwards extra headers only when the configuration lists them", async () => {
    const key = await generateTestKey();
    const { handle, seen } = outgoingRig(testConfig({ forward_headers: ["content-type", "relay-signature", "accept"] }));
    const request = await pushRequest(key);
    request.headers.set("accept", "application/json");
    request.headers.set("x-other", "no");
    await handle(request);
    expect(seen[0]?.headers.get("accept")).toBe("application/json");
    expect(seen[0]?.headers.has("x-other")).toBe(false);
  });

  it("does not follow redirects of the relay", async () => {
    const key = await generateTestKey();
    const { handle, seen } = outgoingRig();
    await handle(await pushRequest(key));
    expect(seen[0]?.redirect).toBe("manual");
  });
});

describe("privacy: nothing is logged", () => {
  it("writes nothing to the console on success, refusal or failure paths", async () => {
    const spies = (["log", "info", "warn", "error", "debug", "trace"] as const).map((method) =>
      vi.spyOn(console, method).mockImplementation(() => undefined),
    );
    const key = await generateTestKey();
    const other = await generateTestKey();
    const failing = createHandler(testConfig(), {
      limiters: fakeLimiters(),
      keyHasher: testHasher,
      credentialFingerprint: testFingerprint,
      upstream: { send: () => Promise.reject(new Error("boom 203.0.113.7")) },
      clientAddress: () => "203.0.113.7",
    });
    const { handle } = outgoingRig();
    await handle(await pushRequest(key));
    await handle(await pushRequest(key, { signWithKey: other.privateKey }));
    await handle(new Request(`https://${HOST}/nope`));
    await handle(new Request(`http://${HOST}/v1/push`, { method: "POST" }));
    await failing(await pushRequest(key)).catch(() => undefined);

    const fullEnv = {
      ...envWithSecrets(),
      APP_CONFIG: rawConfig(),
    };
    await worker.fetch(new Request(`https://${HOST}/nope`), fullEnv);
    for (const spy of spies) {
      expect(spy).not.toHaveBeenCalled();
    }
  });
});

describe("privacy: the wrangler configuration keeps nothing", () => {
  const keys = Object.keys(wrangler);

  it("turns observability and logpush off", () => {
    expect(wrangler.observability).toEqual({ enabled: false });
    expect(wrangler.logpush).toBe(false);
    expect(keys).not.toContain("tail_consumers");
  });

  it("declares no storage, queue, analytics or database binding", () => {
    const forbidden = [
      "kv_namespaces",
      "durable_objects",
      "d1_databases",
      "r2_buckets",
      "analytics_engine_datasets",
      "queues",
      "hyperdrive",
      "vectorize",
      "ai",
      "services",
      "pipelines",
      "workflows",
      "migrations",
      "triggers",
      "browser",
      "images",
    ];
    for (const key of forbidden) {
      expect(keys, key).not.toContain(key);
    }
  });

  it("uses only the keys this adapter needs", () => {
    const allowed = new Set([
      "$schema",
      "name",
      "main",
      "compatibility_date",
      "workers_dev",
      "preview_urls",
      "observability",
      "logpush",
      "vars",
      "ratelimits",
    ]);
    expect(keys.filter((key) => !allowed.has(key))).toEqual([]);
  });

  it("serves only the custom route, never a workers.dev address", () => {
    expect(wrangler.workers_dev).toBe(false);
    expect(wrangler.preview_urls).toBe(false);
  });

  it("holds a valid app configuration whose periods match the limiter bindings", () => {
    const config = parseConfig(wrangler.vars.APP_CONFIG);
    const periodOf = (name: string) => wrangler.ratelimits.find((entry) => entry.name === name)?.simple.period;
    expect(periodOf("RL_IP")).toBe(config.limitPeriods.ip);
    expect(periodOf("RL_IP_PUBLIC")).toBe(config.limitPeriods.ipPublic);
    expect(periodOf("RL_SERVER_NORMAL")).toBe(config.limitPeriods.server.normal);
    expect(periodOf("RL_SERVER_TIME_SENSITIVE")).toBe(config.limitPeriods.server.time_sensitive);
    expect(periodOf("RL_SERVER_CRITICAL")).toBe(config.limitPeriods.server.critical);
  });

  it("holds no secret value", () => {
    const text = JSON.stringify(wrangler);
    expect(text).not.toMatch(/AKIA[A-Z0-9]{12,}/);
    expect(text).not.toMatch(/secret/i);
  });
});

function envWithSecrets(): Env {
  return {
    ...(env as unknown as Env),
    AWS_ACCESS_KEY_ID: "AKIDEXAMPLE0000000",
    AWS_SECRET_ACCESS_KEY: "test-only-secret-not-a-real-key",
    RATE_LIMIT_KEY_SECRET: TEST_HASH_SECRET,
  };
}

describe("worker entry with the real bindings", () => {
  it("refuses to run with a clear error when secrets are missing", async () => {
    const broken = { ...(env as unknown as Env) };
    await expect(worker.fetch(new Request(`https://${HOST}/healthz`), broken)).rejects.toThrow(ConfigError);
    await expect(worker.fetch(new Request(`https://${HOST}/healthz`), broken)).rejects.toThrow(/AWS_ACCESS_KEY_ID/);
  });

  it("signs and sends a request to the function URL and strips client headers", async () => {
    const seen: Request[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      seen.push(input as Request);
      return Promise.resolve(new Response('{"result":"ok"}', { headers: { "content-type": "application/json" } }));
    });
    const request = new Request(`https://${HOST}/v1/challenge`, {
      method: "POST",
      body: "{}",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.7", "user-agent": "x" },
    });
    const response = await worker.fetch(request, envWithSecrets());
    expect(response.status).toBe(200);
    expect(seen).toHaveLength(1);
    const outgoing = seen[0];
    expect(outgoing?.url).toBe("https://register-primary.example.invalid/v1/challenge");
    expect(outgoing?.headers.get("authorization")).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE0000000\/\d{8}\/eu-central-1\/lambda\/aws4_request/);
    for (const name of outgoing?.headers.keys() ?? []) {
      expect(ALLOWED_OUTGOING.has(name), name).toBe(true);
    }
  });

  it("limits per IP through the real rate limiting binding", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(() => Promise.resolve(new Response("{}")));
    const statuses = new Set<number>();
    for (let i = 0; i < 90; i += 1) {
      const response = await worker.fetch(
        new Request(`https://${HOST}/v1/challenge`, { method: "POST", body: "{}", headers: { "cf-connecting-ip": "198.51.100.77" } }),
        envWithSecrets(),
      );
      statuses.add(response.status);
    }
    expect(statuses.has(429)).toBe(true);
    // Another address has its own bucket.
    const other = await worker.fetch(
      new Request(`https://${HOST}/v1/challenge`, { method: "POST", body: "{}", headers: { "cf-connecting-ip": "198.51.100.78" } }),
      envWithSecrets(),
    );
    expect(other.status).toBe(200);
  });
});

