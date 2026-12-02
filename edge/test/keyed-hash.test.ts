import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createKeyHasher } from "../src/adapters/keyed-hash.js";
import type { Env } from "../src/adapters/env.js";
import { ConfigError } from "../src/core/config.js";
import worker from "../src/index.js";
import { checkLogSettings } from "../check/log-settings.mjs";
import wrangler from "../wrangler.json";
import { HOST, TEST_HASH_SECRET, rawConfig, testHasher } from "./helpers.js";

describe("rate limit keys", () => {
  it("are stable for one secret and one input", async () => {
    expect(await testHasher.hash("ip", ["203.0.113.7"])).toBe(await testHasher.hash("ip", ["203.0.113.7"]));
  });

  it("differ per input, per domain and per secret", async () => {
    const other = createKeyHasher("another-test-only-secret-0123456789ab");
    const base = await testHasher.hash("ip", ["203.0.113.7"]);
    expect(await testHasher.hash("ip", ["203.0.113.8"])).not.toBe(base);
    expect(await testHasher.hash("server", ["203.0.113.7"])).not.toBe(base);
    expect(await other.hash("ip", ["203.0.113.7"])).not.toBe(base);
  });

  it("cannot be confused by moving a part boundary", async () => {
    expect(await testHasher.hash("server", ["ab", "c"])).not.toBe(await testHasher.hash("server", ["a", "bc"]));
  });

  it("are 128 bits of base64url and contain none of the input", async () => {
    const key = await testHasher.hash("ip", ["203.0.113.7"]);
    expect(key).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(key).not.toContain("203");
  });
});

describe("the worker without its rate limit secret", () => {
  function envWith(secret: unknown): Env {
    return {
      ...(env as unknown as Env),
      APP_CONFIG: rawConfig(),
      AWS_ACCESS_KEY_ID: "AKIDEXAMPLE0000000",
      AWS_SECRET_ACCESS_KEY: "test-only-secret-not-a-real-key",
      RATE_LIMIT_KEY_SECRET: secret as string,
    };
  }

  it("fails closed with a named error when the secret is missing", async () => {
    const request = () => new Request(`https://${HOST}/healthz`);
    await expect(worker.fetch(request(), envWith(undefined))).rejects.toThrow(ConfigError);
    await expect(worker.fetch(request(), envWith(undefined))).rejects.toThrow(/RATE_LIMIT_KEY_SECRET/);
  });

  it("refuses a secret that is too short", async () => {
    await expect(worker.fetch(new Request(`https://${HOST}/healthz`), envWith("short"))).rejects.toThrow(
      /RATE_LIMIT_KEY_SECRET/,
    );
  });

  it("serves requests once a long enough secret is set", async () => {
    const response = await worker.fetch(new Request(`https://${HOST}/nope`), envWith(TEST_HASH_SECRET));
    expect(response.status).toBe(404);
  });
});

describe("the wrangler template switches every log off, explicitly", () => {
  it("passes the same check the owner runs on the deployed copy", () => {
    expect(checkLogSettings(wrangler)).toEqual([]);
  });

  it("states the settings instead of relying on defaults", () => {
    expect(wrangler.observability).toEqual({ enabled: false });
    expect(wrangler.logpush).toBe(false);
    expect(Object.keys(wrangler)).not.toContain("tail_consumers");
  });

  it("holds no secret value, and the hash secret is never declared in the file", () => {
    expect(JSON.stringify(wrangler)).not.toContain("RATE_LIMIT_KEY_SECRET");
  });

  it("flags every way of switching a log back on", () => {
    const good = JSON.parse(JSON.stringify(wrangler)) as Record<string, unknown>;
    const bad: Record<string, unknown>[] = [
      { ...good, observability: { enabled: true } },
      { ...good, observability: { enabled: false, logs: { enabled: true } } },
      { ...good, observability: undefined },
      { ...good, logpush: true },
      { ...good, logpush: undefined },
      { ...good, tail_consumers: [{ service: "tail" }] },
      { ...good, workers_dev: true },
      { ...good, env: { production: { observability: { enabled: true } } } },
      { ...good, env: { production: { tail_consumers: [{ service: "tail" }] } } },
    ];
    for (const config of bad) {
      expect(checkLogSettings(config), JSON.stringify(config).slice(0, 80)).not.toEqual([]);
    }
    expect(checkLogSettings(null)).not.toEqual([]);
  });
});
