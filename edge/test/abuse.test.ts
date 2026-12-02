import { describe, expect, it } from "vitest";
import { createHandler } from "../src/core/handler.js";
import { URGENCIES } from "../src/core/types.js";
import { APP, HOST, generateTestKey, get, jsonResult, paddedEnvelopeBytes, post, pushRequest, rig, testFingerprint, testHasher } from "./helpers.js";
import type { TestKey } from "./helpers.js";

async function body(response: Response): Promise<Record<string, unknown>> {
  return response.json<Record<string, unknown>>();
}

describe("per-IP limit", () => {
  it("answers rate_limited with a retry time and forwards nothing once the IP bucket is exhausted", async () => {
    const r = rig();
    r.limiters.ip.limit = () => Promise.resolve({ success: false });
    const response = await r.handle(post("/v1/challenge"));
    expect(response.status).toBe(429);
    expect(await body(response)).toEqual({ result: "rate_limited", retry_after: 60 });
    expect(response.headers.get("retry-after")).toBe("60");
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("hands the limiter a keyed hash of the client address, never the address", async () => {
    const r = rig({ address: "198.51.100.9" });
    await r.handle(post("/v1/challenge"));
    expect(r.limiters.ip.calls).toEqual([await testHasher.hash("ip", ["198.51.100.9"])]);
    expect(r.limiters.ip.calls.join()).not.toContain("198.51.100.9");
  });

  it("fails closed when the key hash cannot be made", async () => {
    const r = rig();
    const handle = createHandler(r.config, {
      limiters: r.limiters,
      keyHasher: { hash: () => Promise.reject(new Error("no key")) },
      credentialFingerprint: testFingerprint,
      upstream: r.upstream,
      clientAddress: () => "198.51.100.9",
    });
    const response = await handle(post("/v1/challenge"));
    expect(response.status).toBe(503);
    expect(await body(response)).toEqual({ result: "unavailable", handed_off: false });
    expect(r.limiters.ip.calls).toEqual([]);
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("counts every route, health included, against the IP bucket", async () => {
    const r = rig();
    await r.handle(get("/healthz"));
    await r.handle(get(`/v1/apps/${APP}`));
    await r.handle(post("/v1/register"));
    expect(r.limiters.ip.calls).toHaveLength(3);
  });

  it("fails closed when the limiter itself throws", async () => {
    const r = rig();
    r.limiters.ip.limit = () => Promise.reject(new Error("limiter down"));
    const response = await r.handle(post("/v1/challenge"));
    expect(response.status).toBe(503);
    expect(await body(response)).toEqual({ result: "unavailable", handed_off: false });
    expect(r.upstream.requests).toHaveLength(0);
  });
});

describe("per-server limit", () => {
  it("never touches a server bucket when the signature does not verify", async () => {
    const victim = await generateTestKey();
    const attacker = await generateTestKey();
    const r = rig();
    // The attacker names the victim's public key but signs with their own key.
    const response = await r.handle(await pushRequest(victim, { signWithKey: attacker.privateKey }));
    expect(response.status).toBe(200);
    expect(await body(response)).toEqual({ result: "rejected", reason: "bad_signature" });
    for (const urgency of URGENCIES) {
      expect(r.limiters.server[urgency].calls).toEqual([]);
    }
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("never touches a server bucket when the signature header is missing or malformed", async () => {
    const victim = await generateTestKey();
    const r = rig();
    for (const signature of [null, "", "not base64 !!", "AAAA"]) {
      const response = await r.handle(await pushRequest(victim, { signature }));
      expect(await body(response)).toEqual({ result: "rejected", reason: "bad_signature" });
    }
    for (const urgency of URGENCIES) {
      expect(r.limiters.server[urgency].calls).toEqual([]);
    }
  });

  it("counts a verified envelope against a keyed hash of app_id plus server_id, never the raw id", async () => {
    const key = await generateTestKey();
    const r = rig();
    const response = await r.handle(await pushRequest(key));
    expect(response.status).toBe(200);
    expect(r.limiters.server.normal.calls).toEqual([await testHasher.hash("server", [APP, key.serverId])]);
    expect(r.limiters.server.normal.calls.join()).not.toContain(key.serverId);
  });

  it("answers rate_limited with the window of that urgency when the server bucket is exhausted", async () => {
    const key = await generateTestKey();
    const r = rig();
    r.limiters.server.time_sensitive.limit = () => Promise.resolve({ success: false });
    const response = await r.handle(await pushRequest(key, { urgency: "time_sensitive" }));
    expect(response.status).toBe(429);
    expect(await body(response)).toEqual({ result: "rate_limited", retry_after: 10 });
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("keeps a separate bucket per urgency level and exempts none", async () => {
    const key = await generateTestKey();
    for (const urgency of URGENCIES) {
      const r = rig();
      await r.handle(await pushRequest(key, { urgency }));
      for (const other of URGENCIES) {
        expect(r.limiters.server[other].calls).toHaveLength(other === urgency ? 1 : 0);
      }
    }
  });

  // The worker and the relay must never read two different things out of one signed body. The
  // relay refuses a repeated key at any depth, so the worker refuses it too, as `duplicate_key`,
  // before it checks the signature and before any bucket is touched.
  const duplicateBodies = (key: TestKey): [string, string][] => [
    [
      "an urgency written twice in delivery",
      `{"v":1,"app":"${APP}","type":"alert","pub":"${key.publicKeyText}",` +
        `"delivery":{"urgency":"normal","urgency":"critical"}}`,
    ],
    [
      "delivery written twice (the last would have named another bucket)",
      `{"v":1,"app":"${APP}","type":"alert","pub":"${key.publicKeyText}",` +
        `"delivery":{"urgency":"normal"},"delivery":{"urgency":"critical"}}`,
    ],
    ["pub written twice", `{"v":1,"app":"${APP}","type":"alert","pub":"${key.publicKeyText}","pub":"${key.publicKeyText}"}`],
    ["pub written once plainly and once with an escape", `{"pub":"${key.publicKeyText}","pu\\u0062":"${key.publicKeyText}"}`],
    ["a repeat deep inside an unread member", `{"pub":"${key.publicKeyText}","body":{"a":[{"x":1,"x":2}]}}`],
  ];

  it("refuses a body that repeats a key as duplicate_key, calls no limiter and sends nothing upstream", async () => {
    const key = await generateTestKey();
    for (const [label, text] of duplicateBodies(key)) {
      const r = rig();
      const response = await r.handle(await pushRequest(key, { body: new TextEncoder().encode(text) }));
      expect(response.status, label).toBe(200);
      expect(await body(response), label).toEqual({ result: "rejected", reason: "duplicate_key" });
      expect(r.limiters.server.normal.calls, label).toEqual([]);
      expect(r.limiters.server.time_sensitive.calls, label).toEqual([]);
      expect(r.limiters.server.critical.calls, label).toEqual([]);
      expect(r.upstream.requests, label).toHaveLength(0);
    }
  });

  it("refuses a repeated key before it checks the signature (an unsigned body says duplicate_key)", async () => {
    const key = await generateTestKey();
    const r = rig();
    const text = `{"pub":"${key.publicKeyText}","pub":"${key.publicKeyText}"}`;
    const response = await r.handle(await pushRequest(key, { body: new TextEncoder().encode(text), signature: "AAAA" }));
    expect(await body(response)).toEqual({ result: "rejected", reason: "duplicate_key" });
  });

  it("refuses an envelope without delivery.urgency as malformed and counts no bucket", async () => {
    const key = await generateTestKey();
    const r = rig();
    const response = await r.handle(await pushRequest(key, { urgency: "omit" }));
    expect(response.status).toBe(200);
    expect(await body(response)).toEqual({ result: "rejected", reason: "malformed" });
    for (const urgency of URGENCIES) {
      expect(r.limiters.server[urgency].calls).toEqual([]);
    }
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("refuses an envelope without delivery, or with a delivery that is not an object, as malformed", async () => {
    const key = await generateTestKey();
    for (const delivery of [undefined, null, "normal", ["normal"], 1]) {
      const r = rig();
      const response = await r.handle(await pushRequest(key, { extra: { delivery } }));
      expect(await body(response), JSON.stringify(delivery)).toEqual({ result: "rejected", reason: "malformed" });
      expect(r.upstream.requests).toHaveLength(0);
    }
  });

  it("refuses an urgency that is not a string as malformed and one the contract does not know as urgency_not_allowed", async () => {
    const key = await generateTestKey();
    for (const [urgency, reason] of [
      [null, "malformed"],
      [1, "malformed"],
      [["normal"], "malformed"],
      ["Normal", "urgency_not_allowed"],
      ["high", "urgency_not_allowed"],
      ["", "urgency_not_allowed"],
    ] as const) {
      const r = rig();
      const response = await r.handle(await pushRequest(key, { extra: { delivery: { urgency, ttl: 3600 } } }));
      expect(await body(response), JSON.stringify(urgency)).toEqual({ result: "rejected", reason });
      for (const level of URGENCIES) {
        expect(r.limiters.server[level].calls).toEqual([]);
      }
    }
  });

  it("refuses a type that is not a string as malformed", async () => {
    const key = await generateTestKey();
    for (const type of [1, null, ["alert"], { a: 1 }]) {
      const r = rig();
      const response = await r.handle(await pushRequest(key, { extra: { type } }));
      expect(await body(response), JSON.stringify(type)).toEqual({ result: "rejected", reason: "malformed" });
      expect(r.upstream.requests).toHaveLength(0);
    }
  });

  it("leaves a type the contract does not know to the relay, which ranks type_not_allowed behind the ticket checks", async () => {
    const key = await generateTestKey();
    for (const type of ["sms", "Alert", ""]) {
      const r = rig({ script: () => jsonResult(200, { result: "ticket_expired" }) });
      const response = await r.handle(await pushRequest(key, { extra: { type } }));
      expect(await body(response), type).toEqual({ result: "ticket_expired" });
      expect(r.upstream.requests, type).toHaveLength(1);
      expect(r.limiters.server.normal.calls, type).toHaveLength(1);
    }
  });

  it("answers type_not_allowed, the relay's earlier reason, when an unknown type comes with an urgency the worker cannot use", async () => {
    const key = await generateTestKey();
    for (const delivery of [{ urgency: "high" }, {}, { urgency: 1 }, "x"]) {
      const r = rig();
      const response = await r.handle(await pushRequest(key, { extra: { type: "sms", delivery } }));
      expect(await body(response), JSON.stringify(delivery)).toEqual({ result: "rejected", reason: "type_not_allowed" });
      expect(r.upstream.requests).toHaveLength(0);
    }
  });

  it("treats an unknown type as an alert: a timeout after the request was sent is not retried in the other region", async () => {
    const key = await generateTestKey();
    const r = rig({ script: () => ({ kind: "timeout" }) });
    const response = await r.handle(await pushRequest(key, { extra: { type: "sms" } }));
    expect(response.status).toBe(503);
    expect(await body(response)).toEqual({ result: "unavailable", handed_off: true });
    expect(r.upstream.requests).toHaveLength(1);
  });
});
describe("deny list", () => {
  it("refuses a denied server after its signature verified and before any bucket or upstream", async () => {
    const key = await generateTestKey();
    const r = rig({ config: { deny_list: [key.serverId] } });
    const response = await r.handle(await pushRequest(key));
    // A transport refusal: a real status and no typed result (the contract has none for a denial).
    expect(response.status).toBe(403);
    expect(await response.text()).toBe("");
    for (const urgency of URGENCIES) {
      expect(r.limiters.server[urgency].calls).toEqual([]);
    }
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("does not refuse other servers", async () => {
    const denied = await generateTestKey();
    const other = await generateTestKey();
    const r = rig({ config: { deny_list: [denied.serverId] } });
    expect((await r.handle(await pushRequest(other))).status).toBe(200);
  });
});

describe("size caps", () => {
  // A request over its cap is refused as the typed result the relay gives, `rejected` / `too_large`.
  const TOO_LARGE = { result: "rejected", reason: "too_large" };

  it("refuses a push body over 8192 bytes by its declared length before reading or limiting", async () => {
    const r = rig();
    const request = new Request(`https://${HOST}/v1/push`, {
      method: "POST",
      headers: { "content-length": "8193" },
      body: new Uint8Array(8193),
    });
    const response = await r.handle(request);
    expect(response.status).toBe(200);
    expect(await body(response)).toEqual(TOO_LARGE);
    expect(r.limiters.ip.calls).toEqual([]);
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("refuses an undeclared (streamed) body as soon as it passes the cap", async () => {
    const r = rig();
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(1024));
      },
    });
    const request = new Request(`https://${HOST}/v1/challenge`, {
      method: "POST",
      body: stream,
      duplex: "half",
    } as RequestInit);
    const response = await r.handle(request);
    expect(await body(response)).toEqual(TOO_LARGE);
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("accepts a push of exactly 8192 bytes and forwards it", async () => {
    const key = await generateTestKey();
    const r = rig();
    const exact = paddedEnvelopeBytes(key, 8192);
    expect(exact).toHaveLength(8192);
    const response = await r.handle(await pushRequest(key, { body: exact }));
    expect(await body(response)).toEqual({ result: "accepted" });
    expect(r.upstream.requests).toHaveLength(1);
    expect(r.upstream.requests[0]?.body).toEqual(exact);
  });

  it("refuses a push of 8193 bytes before the signature, any bucket or the relay", async () => {
    const key = await generateTestKey();
    const r = rig();
    const over = paddedEnvelopeBytes(key, 8193);
    // The signature is valid; a wrong one must not change the answer either.
    for (const request of [await pushRequest(key, { body: over }), await pushRequest(key, { body: over, signature: "AAAA" })]) {
      const response = await r.handle(request);
      expect(response.status).toBe(200);
      expect(await body(response)).toEqual(TOO_LARGE);
    }
    for (const urgency of URGENCIES) {
      expect(r.limiters.server[urgency].calls).toEqual([]);
    }
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("no longer applies the provider's 4096-byte payload limit to the envelope", async () => {
    // The largest valid alert is about 5 KB as an envelope (contract README, section 12).
    const key = await generateTestKey();
    for (const size of [4096, 4097, 5000]) {
      const r = rig();
      const response = await r.handle(await pushRequest(key, { body: paddedEnvelopeBytes(key, size) }));
      expect(await body(response), String(size)).toEqual({ result: "accepted" });
    }
  });

  it.each([
    ["/v1/challenge", 1024],
    ["/v1/register", 16 * 1024],
  ])("applies the cap of %s: %d bytes pass, one more is refused", async (path, cap) => {
    const r = rig();
    expect((await r.handle(post(path, new Uint8Array(cap)))).status).toBe(200);
    expect(r.upstream.requests).toHaveLength(1);
    const over = await r.handle(post(path, new Uint8Array(cap + 1)));
    expect(over.status).toBe(200);
    expect(await body(over)).toEqual(TOO_LARGE);
    expect(r.upstream.requests).toHaveLength(1);
  });

  it("applies a larger cap to register than to challenge", async () => {
    const r = rig();
    expect((await r.handle(post("/v1/challenge", new Uint8Array(1025)))).status).toBe(200);
    expect(r.upstream.requests).toHaveLength(0);
    expect((await r.handle(post("/v1/register", new Uint8Array(1025)))).status).toBe(200);
    expect(r.upstream.requests).toHaveLength(1);
  });
});
describe("method and path allowlist", () => {
  it.each([
    ["GET", "/"],
    ["GET", "/v1"],
    ["GET", "/v1/unknown"],
    ["POST", "/healthz/"],
    ["GET", "/v1/apps"],
    ["GET", "/v1/apps/"],
    ["GET", "/v1/apps/other-app"],
    ["GET", `/v1/apps/${APP}/extra`],
    ["GET", "/v1/push/"],
    ["POST", "//v1/push"],
    ["GET", "/V1/push"],
  ])("answers %s %s with 404 and never reaches the relay", async (method, path) => {
    const r = rig();
    const response = await r.handle(new Request(`https://${HOST}${path}`, { method }));
    expect(response.status).toBe(404);
    expect(await response.text()).toBe("");
    expect(r.upstream.requests).toHaveLength(0);
    expect(r.limiters.ip.calls).toEqual([]);
  });

  it.each([
    ["GET", "/v1/push", "POST"],
    ["PUT", "/v1/challenge", "POST"],
    ["DELETE", "/v1/register", "POST"],
    ["POST", "/healthz", "GET"],
    ["POST", `/v1/apps/${APP}`, "GET"],
    ["PATCH", "/v1/push", "POST"],
  ])("answers %s %s with 405 and an Allow header", async (method, path, allow) => {
    const r = rig();
    const response = await r.handle(new Request(`https://${HOST}${path}`, { method, body: method === "GET" ? null : "{}" }));
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe(allow);
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("answers HEAD and OPTIONS with 405", async () => {
    const r = rig();
    for (const method of ["HEAD", "OPTIONS"]) {
      const response = await r.handle(new Request(`https://${HOST}/v1/push`, { method }));
      expect(response.status).toBe(405);
    }
  });

  it("refuses plain http", async () => {
    const r = rig();
    const response = await r.handle(new Request(`http://${HOST}/v1/challenge`, { method: "POST", body: "{}" }));
    expect(response.status).toBe(403);
    expect(await response.text()).toBe("");
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("does not forward the query string", async () => {
    const r = rig();
    await r.handle(get(`/v1/apps/${APP}?probe=1&token=secret`));
    expect(r.upstream.requests[0]?.path).toBe(`/v1/apps/${APP}`);
  });
});

describe("routing to the relay functions", () => {
  it("sends challenge, register and app info to the register origin and push to the push origin", async () => {
    const key = await generateTestKey();
    const r = rig();
    await r.handle(post("/v1/challenge"));
    await r.handle(post("/v1/register"));
    await r.handle(get(`/v1/apps/${APP}`));
    await r.handle(await pushRequest(key));
    expect(r.upstream.requests.map((q) => [q.origin, q.path])).toEqual([
      ["https://register-1.example.invalid", "/v1/challenge"],
      ["https://register-1.example.invalid", "/v1/register"],
      ["https://register-1.example.invalid", `/v1/apps/${APP}`],
      ["https://push-1.example.invalid", "/v1/push"],
    ]);
  });

  it("answers health from both regions and reports a degraded secondary without failing", async () => {
    const r = rig({
      script: (request) => (request.origin.includes("register-2") ? { kind: "timeout" } : jsonResult(200, { status: "ok" })),
    });
    const response = await r.handle(get("/healthz"));
    expect(response.status).toBe(200);
    expect(await body(response)).toEqual({
      status: "degraded",
      credential: "tU2Px6jm",
      regions: { "eu-central-1": "ok", "eu-west-1": "unavailable" },
    });
  });

  it("answers health 503 when the primary is down", async () => {
    const r = rig({ script: (request) => (request.origin.includes("register-1") ? jsonResult(502, {}) : jsonResult(200, {})) });
    expect((await r.handle(get("/healthz"))).status).toBe(503);
  });

  it("answers an envelope for another app with rejected / app_mismatch, before any limiter", async () => {
    const key = await generateTestKey();
    const r = rig();
    const response = await r.handle(await pushRequest(key, { app: "someone-else" }));
    expect(await body(response)).toEqual({ result: "rejected", reason: "app_mismatch" });
    for (const urgency of URGENCIES) {
      expect(r.limiters.server[urgency].calls).toEqual([]);
    }
  });

  it("returns the relay's typed result unchanged and drops the platform's headers", async () => {
    const key = await generateTestKey();
    const r = rig({ script: () => jsonResult(200, { result: "token_invalid" }) });
    const response = await r.handle(await pushRequest(key));
    expect(response.status).toBe(200);
    expect(await body(response)).toEqual({ result: "token_invalid" });
    expect(response.headers.get("x-amzn-requestid")).toBeNull();
  });
});

