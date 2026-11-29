import { describe, expect, it } from "vitest";
import {
  ATTEMPT_OUTCOMES,
  classifyResponse,
  decideFailover,
  handedOffAfterFailure,
  type AttemptOutcome,
  type FailoverDecision,
  type RetryClass,
} from "../src/core/failover.js";
import type { UpstreamResult } from "../src/core/ports.js";
import { generateTestKey, jsonResult, pushRequest, rig, post } from "./helpers.js";

// The whole truth table: outcome -> [alert, idempotent], with a next region available.
const TABLE: Record<AttemptOutcome, [FailoverDecision, FailoverDecision]> = {
  connection_failure: ["retry_secondary", "retry_secondary"],
  throttled: ["retry_secondary", "retry_secondary"],
  platform_refused: ["retry_secondary", "retry_secondary"],
  unavailable_not_handed_off: ["retry_secondary", "retry_secondary"],
  unavailable_handed_off: ["return", "return"],
  timeout: ["return", "retry_secondary"],
  network_error: ["return", "retry_secondary"],
  server_error: ["return", "retry_secondary"],
  delivered: ["return", "return"],
};

describe("failover decision (ADR 0001 section 9)", () => {
  it("covers every outcome in the truth table", () => {
    expect(Object.keys(TABLE).sort()).toEqual([...ATTEMPT_OUTCOMES].sort());
  });

  for (const outcome of ATTEMPT_OUTCOMES) {
    const [alert, idempotent] = TABLE[outcome];
    it(`${outcome}: alert -> ${alert}, idempotent -> ${idempotent}`, () => {
      expect(decideFailover({ retryClass: "alert", outcome, hasNextRegion: true })).toBe(alert);
      expect(decideFailover({ retryClass: "idempotent", outcome, hasNextRegion: true })).toBe(idempotent);
    });

    it(`${outcome}: never tries a region that does not exist`, () => {
      for (const retryClass of ["alert", "idempotent"] as const) {
        expect(decideFailover({ retryClass, outcome, hasNextRegion: false })).toBe("return");
      }
    });
  }

  it("never retries an alert after a timeout", () => {
    expect(decideFailover({ retryClass: "alert", outcome: "timeout", hasNextRegion: true })).toBe("return");
  });

  it("retries on the secondary when the platform throttled", () => {
    expect(decideFailover({ retryClass: "alert", outcome: "throttled", hasNextRegion: true })).toBe("retry_secondary");
  });
});

describe("handed_off after a failed attempt", () => {
  const cases: [RetryClass, AttemptOutcome, boolean][] = [
    ["alert", "timeout", true],
    ["alert", "network_error", true],
    ["alert", "server_error", true],
    ["idempotent", "timeout", false],
    ["idempotent", "server_error", false],
    ["alert", "throttled", false],
    ["alert", "connection_failure", false],
    ["alert", "platform_refused", false],
    ["alert", "unavailable_not_handed_off", false],
  ];
  it.each(cases)("%s after %s answers handed_off %s", (retryClass, outcome, expected) => {
    expect(handedOffAfterFailure(retryClass, outcome)).toBe(expected);
  });
});

describe("response classification", () => {
  it.each([
    [429, null, "throttled"],
    [403, null, "platform_refused"],
    [401, null, "platform_refused"],
    [500, null, "server_error"],
    [502, null, "server_error"],
    [504, null, "server_error"],
    [200, { result: "accepted", handedOff: true }, "delivered"],
    [200, { result: "unavailable", handedOff: false }, "unavailable_not_handed_off"],
    [200, { result: "unavailable", handedOff: true }, "unavailable_handed_off"],
    [200, null, "delivered"],
    [400, null, "delivered"],
    [404, null, "delivered"],
  ] as const)("status %s with result %j is %s", (status, result, expected) => {
    expect(classifyResponse(status, result)).toBe(expected);
  });
});

describe("failover in the request flow", () => {
  function scripted(...results: UpstreamResult[]) {
    return (_request: unknown, attempt: number) => results[attempt] ?? { kind: "network_error" as const };
  }

  it("goes to the secondary region after the platform throttled the primary", async () => {
    const key = await generateTestKey();
    const r = rig({ script: scripted(jsonResult(429, {}), jsonResult(200, { result: "accepted" })) });
    const response = await r.handle(await pushRequest(key, { type: "alert" }));
    expect(await response.json()).toEqual({ result: "accepted" });
    expect(r.upstream.requests.map((q) => q.region)).toEqual(["eu-central-1", "eu-west-1"]);
    expect(r.upstream.requests.map((q) => q.origin)).toEqual([
      "https://push-1.example.invalid",
      "https://push-2.example.invalid",
    ]);
  });

  it("does not retry an alert after a timeout and tells the server it may have been handed off", async () => {
    const key = await generateTestKey();
    const r = rig({ script: scripted({ kind: "timeout" }, jsonResult(200, { result: "accepted" })) });
    const response = await r.handle(await pushRequest(key, { type: "alert" }));
    expect(r.upstream.requests).toHaveLength(1);
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ result: "unavailable", handed_off: true });
  });

  it("retries a Live Activity push after a timeout", async () => {
    const key = await generateTestKey();
    const r = rig({ script: scripted({ kind: "timeout" }, jsonResult(200, { result: "accepted" })) });
    const response = await r.handle(await pushRequest(key, { type: "liveactivity" }));
    expect(r.upstream.requests).toHaveLength(2);
    expect(await response.json()).toEqual({ result: "accepted" });
  });

  it("retries a background push after a network error", async () => {
    const key = await generateTestKey();
    const r = rig({ script: scripted({ kind: "network_error" }, jsonResult(200, { result: "accepted" })) });
    await r.handle(await pushRequest(key, { type: "background" }));
    expect(r.upstream.requests).toHaveLength(2);
  });

  it("retries registration routes after a 502", async () => {
    const r = rig({ script: scripted(jsonResult(502, {}), jsonResult(200, { result: "ok" })) });
    const response = await r.handle(post("/v1/register"));
    expect(r.upstream.requests).toHaveLength(2);
    expect(response.status).toBe(200);
  });

  it("retries an alert when the relay says unavailable with handed_off false", async () => {
    const key = await generateTestKey();
    const r = rig({
      script: scripted(jsonResult(200, { result: "unavailable", handed_off: false }), jsonResult(200, { result: "accepted" })),
    });
    const response = await r.handle(await pushRequest(key, { type: "alert" }));
    expect(r.upstream.requests).toHaveLength(2);
    expect(await response.json()).toEqual({ result: "accepted" });
  });

  it("returns the relay's own unavailable answer unchanged when it handed the push off", async () => {
    const key = await generateTestKey();
    const answer = { result: "unavailable", handed_off: true };
    const r = rig({ script: scripted(jsonResult(200, answer), jsonResult(200, { result: "accepted" })) });
    const response = await r.handle(await pushRequest(key, { type: "alert" }));
    expect(r.upstream.requests).toHaveLength(1);
    expect(await response.json()).toEqual(answer);
  });

  it("answers unavailable with handed_off false when both regions throttle", async () => {
    const key = await generateTestKey();
    const r = rig({ script: scripted(jsonResult(429, {}), jsonResult(429, {})) });
    const response = await r.handle(await pushRequest(key, { type: "alert" }));
    expect(r.upstream.requests).toHaveLength(2);
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ result: "unavailable", handed_off: false });
  });

  it("never passes a platform refusal body through to the caller", async () => {
    const r = rig({
      script: scripted(jsonResult(403, { Message: "internal detail" }), jsonResult(403, { Message: "internal detail" })),
    });
    const response = await r.handle(post("/v1/challenge"));
    expect(await response.text()).not.toContain("internal detail");
  });

  it("treats a missing handed_off as handed off", async () => {
    const key = await generateTestKey();
    const r = rig({ script: scripted(jsonResult(200, { result: "unavailable" }), jsonResult(200, { result: "accepted" })) });
    await r.handle(await pushRequest(key, { type: "alert" }));
    expect(r.upstream.requests).toHaveLength(1);
  });
});
