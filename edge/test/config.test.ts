import { describe, expect, it } from "vitest";
import { ConfigError, parseConfig } from "../src/core/config.js";
import { encodeBase64Url } from "../src/core/base64url.js";
import { rawConfig } from "./helpers.js";

function problems(raw: unknown): string {
  try {
    parseConfig(raw);
  } catch (error) {
    expect(error).toBeInstanceOf(ConfigError);
    return (error as Error).message;
  }
  throw new Error("expected a ConfigError");
}

describe("per-app configuration", () => {
  it("accepts a complete configuration, as an object or as JSON text", () => {
    const fromObject = parseConfig(rawConfig());
    const fromText = parseConfig(JSON.stringify(rawConfig()));
    expect(fromObject.appId).toBe("test-app");
    expect(fromText.regions[1].name).toBe("eu-west-1");
    expect(fromObject.forwardHeaders).toEqual(["content-type", "relay-signature"]);
    expect(fromObject.upstreamTimeoutMs).toBe(10_000);
  });

  it("names every problem at once, so one deployment attempt shows them all", () => {
    const message = problems({ app_id: "Bad App", regions: [] });
    expect(message).toContain("app_id");
    expect(message).toContain("regions");
    expect(message).toContain("limit_periods");
  });

  it("rejects a missing or non-object configuration and invalid JSON text", () => {
    expect(problems(undefined)).toContain("APP_CONFIG");
    expect(problems("{nope")).toContain("not valid JSON");
    expect(problems([])).toContain("APP_CONFIG");
  });

  it.each([
    ["http origin", { register_origin: "http://x.example.invalid" }],
    ["origin with a path", { register_origin: "https://x.example.invalid/v1" }],
    ["origin with credentials", { push_origin: "https://u:p@x.example.invalid" }],
    ["origin with a query", { push_origin: "https://x.example.invalid/?a=b" }],
    ["not a URL", { push_origin: "nonsense" }],
    ["bad region name", { name: "Frankfurt" }],
  ])("rejects a region with %s", (_label, patch) => {
    const raw = rawConfig();
    const regions = raw.regions as Record<string, unknown>[];
    regions[0] = { ...regions[0], ...patch };
    expect(() => parseConfig(raw)).toThrow(ConfigError);
  });

  it("rejects two identical regions", () => {
    const raw = rawConfig();
    const regions = raw.regions as Record<string, unknown>[];
    regions[1] = { ...regions[0] };
    expect(problems(raw)).toContain("must differ");
  });

  it("accepts only the limiter periods the platform supports", () => {
    expect(problems(rawConfig({ limit_periods: { ip: 30, server: { normal: 60, time_sensitive: 60, critical: 60 } } }))).toContain(
      "limit_periods.ip",
    );
    expect(problems(rawConfig({ limit_periods: { ip: 60, server: { normal: 60, time_sensitive: 60 } } }))).toContain(
      "limit_periods.server.critical",
    );
  });

  it("accepts a deny list of server_id values only", () => {
    const id = encodeBase64Url(new Uint8Array(32).fill(1));
    expect(parseConfig(rawConfig({ deny_list: [id] })).denyList.has(id)).toBe(true);
    expect(problems(rawConfig({ deny_list: ["short"] }))).toContain("deny_list");
    expect(problems(rawConfig({ deny_list: "x" }))).toContain("deny_list");
  });

  it.each([
    "cf-connecting-ip",
    "x-forwarded-for",
    "x-real-ip",
    "true-client-ip",
    "user-agent",
    "cookie",
    "authorization",
    "host",
    "cf-ipcountry",
    "relay-host",
  ])("refuses to forward %s even when the configuration asks for it", (name) => {
    expect(problems(rawConfig({ forward_headers: ["content-type", name] }))).toContain(name);
  });

  it("bounds the upstream timeout", () => {
    expect(problems(rawConfig({ upstream_timeout_ms: 10 }))).toContain("upstream_timeout_ms");
    expect(parseConfig(rawConfig({ upstream_timeout_ms: 5000 })).upstreamTimeoutMs).toBe(5000);
  });
});
