// The worker's typed answers against contract/relay.v1/result.schema.json, read from the contract.
//
// No schema library is added: the schema uses a handful of keywords, so a small validator below
// reads them, and it stops with an error on any keyword it does not know, so a later change to the
// schema cannot be waved through by a validator that ignores it.

import { describe, expect, it } from "vitest";
import { CONTRACT_REASONS, rateLimited, refused, rejected, toResponse, unavailable } from "../src/core/results.js";
import type { Refusal } from "../src/core/results.js";
import envelopeJson from "../../contract/relay.v1/vectors/envelope.json";
import signatureJson from "../../contract/relay.v1/vectors/signature.json";
import resultSchema from "../../contract/relay.v1/result.schema.json";
import { APP, HOST, generateTestKey, get, paddedEnvelopeBytes, post, pushRequest, rig } from "./helpers.js";

type Schema = Record<string, unknown>;

const ANNOTATIONS = new Set(["$schema", "$id", "title", "description"]);

function validate(schema: Schema, value: unknown): boolean {
  for (const keyword of Object.keys(schema)) {
    if (ANNOTATIONS.has(keyword)) {
      continue;
    }
    const arg = schema[keyword];
    switch (keyword) {
      case "oneOf": {
        const matches = (arg as Schema[]).filter((branch) => validate(branch, value));
        if (matches.length !== 1) {
          return false;
        }
        break;
      }
      case "type":
        if (!hasType(arg as string, value)) {
          return false;
        }
        break;
      case "const":
        if (value !== arg) {
          return false;
        }
        break;
      case "enum":
        if (!(arg as unknown[]).includes(value)) {
          return false;
        }
        break;
      case "minimum":
        if (typeof value !== "number" || value < (arg as number)) {
          return false;
        }
        break;
      case "required": {
        if (!isRecord(value) || !(arg as string[]).every((name) => name in value)) {
          return false;
        }
        break;
      }
      case "properties": {
        if (isRecord(value)) {
          for (const [name, sub] of Object.entries(arg as Record<string, Schema>)) {
            if (name in value && !validate(sub, value[name])) {
              return false;
            }
          }
        }
        break;
      }
      case "additionalProperties": {
        if (arg !== false) {
          throw new Error("the validator only understands additionalProperties: false");
        }
        const known = Object.keys((schema.properties ?? {}));
        if (isRecord(value) && Object.keys(value).some((name) => !known.includes(name))) {
          return false;
        }
        break;
      }
      default:
        throw new Error(`the validator does not know the schema keyword "${keyword}"`);
    }
  }
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasType(type: string, value: unknown): boolean {
  switch (type) {
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "boolean":
      return typeof value === "boolean";
    case "string":
      return typeof value === "string";
    default:
      throw new Error(`the validator does not know the type "${type}"`);
  }
}

const schema = resultSchema as Schema;
const conforms = (value: unknown): boolean => validate(schema, value);

describe("the schema validator", () => {
  it("accepts the results of the contract", () => {
    for (const ok of [
      { result: "accepted" },
      { result: "token_invalid" },
      { result: "ticket_expired" },
      { result: "ticket_invalid" },
      { result: "rejected", reason: "too_large" },
      { result: "clock_skew", relay_time: 1795467000 },
      { result: "rate_limited", retry_after: 0 },
      { result: "rate_limited", retry_after: 60 },
      { result: "unavailable", handed_off: false },
    ]) {
      expect(conforms(ok), JSON.stringify(ok)).toBe(true);
    }
  });

  it("refuses what the schema refuses, so a pass means something", () => {
    for (const bad of [
      {},
      { result: "other" },
      { result: "accepted", reason: "malformed" },
      { result: "rejected" },
      { result: "rejected", reason: "body_too_large" },
      { result: "rejected", reason: "wrong_app" },
      { result: "rejected", reason: "too_large", extra: 1 },
      { result: "rate_limited" },
      { result: "rate_limited", retry_after: "60" },
      { result: "rate_limited", retry_after: -1 },
      { result: "rate_limited", retry_after: 1.5 },
      { result: "unavailable" },
      { result: "unavailable", handed_off: "false" },
      { result: "clock_skew" },
      "rejected",
      null,
    ]) {
      expect(conforms(bad), JSON.stringify(bad)).toBe(false);
    }
  });

  it("holds for every result the relay's own vectors carry", () => {
    const answers = [
      ...(signatureJson.cases as { result?: unknown }[]),
      ...(envelopeJson.cases as { expect: { result?: unknown } }[]).map((c) => c.expect),
    ].flatMap((entry) => ("result" in entry && entry.result !== undefined ? [entry.result] : []));
    expect(answers.length).toBeGreaterThan(80);
    for (const answer of answers) {
      expect(conforms(answer), JSON.stringify(answer)).toBe(true);
    }
  });
});

describe("the worker's results", () => {
  it("uses exactly the reason vocabulary of the contract", () => {
    const reasons = (resultSchema.oneOf[1] as { properties: { reason: { enum: string[] } } }).properties.reason.enum;
    expect([...CONTRACT_REASONS]).toEqual(reasons);
  });

  it("builds a conforming body for every reason, rate limit and unavailable result", () => {
    for (const reason of CONTRACT_REASONS) {
      expect(conforms(rejected(reason).body), reason).toBe(true);
      expect(rejected(reason).status).toBe(200);
    }
    for (const seconds of [10, 60]) {
      expect(conforms(rateLimited(seconds).body)).toBe(true);
    }
    for (const handedOff of [true, false]) {
      expect(conforms(unavailable(handedOff).body)).toBe(true);
    }
  });

  it("gives a transport refusal a real status and no body at all", async () => {
    for (const [kind, status] of [
      ["https_only", 403],
      ["not_found", 404],
      ["method_not_allowed", 405],
      ["server_denied", 403],
    ] as const) {
      const refusal: Refusal = refused(kind);
      expect(refusal.status).toBe(status);
      expect(refusal.body).toBeNull();
      const response = toResponse(refusal);
      expect(await response.text()).toBe("");
      expect(response.headers.get("content-type")).toBeNull();
    }
  });
});

describe("every answer the handler itself gives", () => {
  interface Scenario {
    name: string;
    run: () => Promise<Response>;
    status: number;
    /** The typed result, or null for a transport refusal with no body. */
    expected: unknown;
  }

  async function scenarios(): Promise<Scenario[]> {
    const key = await generateTestKey();
    const other = await generateTestKey();
    const text = (value: string) => new TextEncoder().encode(value);
    const rigged = (options: Parameters<typeof rig>[0] = {}) => rig(options);
    return [
      { name: "push over the cap", status: 200, expected: { result: "rejected", reason: "too_large" }, run: async () => rigged().handle(await pushRequest(key, { body: paddedEnvelopeBytes(key, 8193) })) },
      { name: "register over the cap", status: 200, expected: { result: "rejected", reason: "too_large" }, run: () => rigged().handle(post("/v1/register", new Uint8Array(16 * 1024 + 1))) },
      { name: "not json", status: 200, expected: { result: "rejected", reason: "malformed" }, run: async () => rigged().handle(await pushRequest(key, { body: text("nope") })) },
      { name: "an array", status: 200, expected: { result: "rejected", reason: "malformed" }, run: async () => rigged().handle(await pushRequest(key, { body: text("[]") })) },
      { name: "duplicate key", status: 200, expected: { result: "rejected", reason: "duplicate_key" }, run: async () => rigged().handle(await pushRequest(key, { body: text('{"a":1,"a":2}') })) },
      { name: "no pub", status: 200, expected: { result: "rejected", reason: "bad_public_key" }, run: async () => rigged().handle(await pushRequest(key, { body: text("{}") })) },
      { name: "bad signature", status: 200, expected: { result: "rejected", reason: "bad_signature" }, run: async () => rigged().handle(await pushRequest(key, { signWithKey: other.privateKey })) },
      { name: "wrong app", status: 200, expected: { result: "rejected", reason: "app_mismatch" }, run: async () => rigged().handle(await pushRequest(key, { app: "someone-else" })) },
      { name: "no urgency", status: 200, expected: { result: "rejected", reason: "malformed" }, run: async () => rigged().handle(await pushRequest(key, { urgency: "omit" })) },
      { name: "unknown urgency", status: 200, expected: { result: "rejected", reason: "urgency_not_allowed" }, run: async () => rigged().handle(await pushRequest(key, { extra: { delivery: { urgency: "high" } } })) },
      { name: "unknown type and urgency", status: 200, expected: { result: "rejected", reason: "type_not_allowed" }, run: async () => rigged().handle(await pushRequest(key, { extra: { type: "sms", delivery: { urgency: "high" } } })) },
      {
        name: "ip limit",
        status: 429,
        expected: { result: "rate_limited", retry_after: 60 },
        run: () => {
          const r = rigged();
          r.limiters.ip.limit = () => Promise.resolve({ success: false });
          return r.handle(post("/v1/challenge"));
        },
      },
      {
        name: "server limit",
        status: 429,
        expected: { result: "rate_limited", retry_after: 60 },
        run: async () => {
          const r = rigged();
          r.limiters.server.normal.limit = () => Promise.resolve({ success: false });
          return r.handle(await pushRequest(key));
        },
      },
      {
        name: "limiter down",
        status: 503,
        expected: { result: "unavailable", handed_off: false },
        run: () => {
          const r = rigged();
          r.limiters.ip.limit = () => Promise.reject(new Error("down"));
          return r.handle(post("/v1/challenge"));
        },
      },
      { name: "both regions down, alert", status: 503, expected: { result: "unavailable", handed_off: true }, run: async () => rigged({ script: () => ({ kind: "timeout" }) }).handle(await pushRequest(key)) },
      { name: "both regions refuse the connection, alert", status: 503, expected: { result: "unavailable", handed_off: false }, run: async () => rigged({ script: () => ({ kind: "connection_failure" }) }).handle(await pushRequest(key)) },
      { name: "plain http", status: 403, expected: null, run: () => rigged().handle(new Request(`http://${HOST}/v1/challenge`, { method: "POST", body: "{}" })) },
      { name: "unknown path", status: 404, expected: null, run: () => rigged().handle(get("/nope")) },
      { name: "wrong method", status: 405, expected: null, run: () => rigged().handle(get("/v1/push")) },
      { name: "denied server", status: 403, expected: null, run: async () => rigged({ config: { deny_list: [key.serverId] } }).handle(await pushRequest(key)) },
      { name: "other app's info", status: 404, expected: null, run: () => rigged().handle(get(`/v1/apps/${APP}x`)) },
    ];
  }

  it("answers each with the exact shape and a reason of the contract", async () => {
    for (const scenario of await scenarios()) {
      const response = await scenario.run();
      expect(response.status, scenario.name).toBe(scenario.status);
      if (scenario.expected === null) {
        expect(await response.text(), scenario.name).toBe("");
        continue;
      }
      const answer: unknown = await response.json();
      expect(answer, scenario.name).toEqual(scenario.expected);
      expect(conforms(answer), scenario.name).toBe(true);
      expect(response.headers.get("content-type"), scenario.name).toBe("application/json");
    }
  });
});
