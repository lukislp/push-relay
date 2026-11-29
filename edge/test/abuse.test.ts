import { describe, expect, it } from "vitest";
import { URGENCIES } from "../src/core/types.js";
import { APP, HOST, generateTestKey, get, jsonResult, post, pushRequest, rig } from "./helpers.js";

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

  it("uses the client address only as the limiter key", async () => {
    const r = rig({ address: "198.51.100.9" });
    await r.handle(post("/v1/challenge"));
    expect(r.limiters.ip.calls).toEqual(["ip:198.51.100.9"]);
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
    expect(response.status).toBe(401);
    expect(await body(response)).toMatchObject({ result: "rejected" });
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
      expect(response.status).toBe(401);
    }
    for (const urgency of URGENCIES) {
      expect(r.limiters.server[urgency].calls).toEqual([]);
    }
  });

  it("counts a verified envelope against app_id plus server_id", async () => {
    const key = await generateTestKey();
    const r = rig();
    const response = await r.handle(await pushRequest(key));
    expect(response.status).toBe(200);
    expect(r.limiters.server.normal.calls).toEqual([`server:${APP}:${key.serverId}`]);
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

  it("with a duplicate key in the signed bytes, reads the last one (JSON.parse) and counts only that bucket", async () => {
    // The worker reads the envelope with JSON.parse, which keeps the LAST of two equal keys. The
    // relay rejects duplicate keys outright, so this reading only decides which bucket is
    // counted; it never changes what is delivered.
    const key = await generateTestKey();
    const duplicate = `{"v":1,"app":"${APP}","app":"${APP}","type":"alert","pub":"${key.publicKeyText}",` +
      `"delivery":{"urgency":"normal"},"delivery":{"urgency":"critical"}}`;
    const r = rig();
    const response = await r.handle(await pushRequest(key, { body: new TextEncoder().encode(duplicate) }));
    expect(response.status).toBe(200);
    expect(r.limiters.server.critical.calls).toHaveLength(1);
    expect(r.limiters.server.normal.calls).toEqual([]);
    expect(r.limiters.server.time_sensitive.calls).toEqual([]);
  });

  it("treats a missing delivery.urgency as normal", async () => {
    const key = await generateTestKey();
    const r = rig();
    await r.handle(await pushRequest(key));
    expect(r.limiters.server.normal.calls).toHaveLength(1);
  });
});

describe("deny list", () => {
  it("refuses a denied server after its signature verified and before any bucket or upstream", async () => {
    const key = await generateTestKey();
    const r = rig({ config: { deny_list: [key.serverId] } });
    const response = await r.handle(await pushRequest(key));
    expect(response.status).toBe(403);
    expect(await body(response)).toEqual({ result: "rejected", reason: "server_denied" });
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
  it("refuses a push body over 4 KB by its declared length before reading or limiting", async () => {
    const r = rig();
    const request = new Request(`https://${HOST}/v1/push`, {
      method: "POST",
      headers: { "content-length": "4097" },
      body: new Uint8Array(4097),
    });
    const response = await r.handle(request);
    expect(response.status).toBe(413);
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
    expect(response.status).toBe(413);
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("accepts a push of exactly 4 KB and refuses 4 KB plus one byte after reading", async () => {
    const key = await generateTestKey();
    const r = rig();
    const exact = new Uint8Array(4096);
    const refused = await r.handle(
      await pushRequest(key, { body: new Uint8Array(4097), signature: "AAAA" }),
    );
    expect(refused.status).toBe(413);
    // 4096 bytes of zeros is not JSON: it passes the size cap and fails later, as bad input.
    const passed = await r.handle(await pushRequest(key, { body: exact, signature: "AAAA" }));
    expect(passed.status).toBe(400);
  });

  it("applies a larger cap to register than to challenge, and none to routes without a body", async () => {
    const r = rig();
    expect((await r.handle(post("/v1/challenge", new Uint8Array(1025)))).status).toBe(413);
    expect((await r.handle(post("/v1/register", new Uint8Array(1025)))).status).toBe(200);
    expect((await r.handle(post("/v1/register", new Uint8Array(16 * 1024 + 1)))).status).toBe(413);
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
    expect(await body(response)).toMatchObject({ result: "rejected" });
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
    expect(await body(response)).toEqual({ result: "rejected", reason: "https_only" });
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
      regions: { "eu-central-1": "ok", "eu-west-1": "unavailable" },
    });
  });

  it("answers health 503 when the primary is down", async () => {
    const r = rig({ script: (request) => (request.origin.includes("register-1") ? jsonResult(502, {}) : jsonResult(200, {})) });
    expect((await r.handle(get("/healthz"))).status).toBe(503);
  });

  it("answers an envelope for another app with rejected, before any limiter", async () => {
    const key = await generateTestKey();
    const r = rig();
    const response = await r.handle(await pushRequest(key, { app: "someone-else" }));
    expect(await body(response)).toEqual({ result: "rejected", reason: "wrong_app" });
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

