// The shared vectors of contract relay.v1, read from contract/relay.v1/vectors/ itself. Nothing is
// copied: the worker is tested against the very files the relay is tested against, and against
// nothing else (contract README, introduction and section 10).
//
// The worker performs steps 1 to 3 of the relay's verification (size, strict structure and public
// key, signature) and reads three members to route an envelope. A vector whose answer those steps
// decide must get exactly that answer from the worker. Every other vector is decided by the relay
// (ticket, profile, clock, typed body), and the worker must forward it unchanged.

import { describe, expect, it } from "vitest";
import { decodeBase64Url } from "../src/core/base64url.js";
import { verifySignedEnvelope } from "../src/core/envelope.js";
import { computeServerId, decodePublicKey, hasCanonicalScalar, signatureInput } from "../src/core/signature.js";
import envelopeJson from "../../contract/relay.v1/vectors/envelope.json";
import keysJson from "../../contract/relay.v1/vectors/keys.json";
import signatureJson from "../../contract/relay.v1/vectors/signature.json";
import { URGENCIES } from "../src/core/types.js";
import { jsonResult, rig } from "./helpers.js";

interface Keys {
  host: string;
  server_a: { public_b64: string; server_id: string };
  server_b: { public_b64: string; server_id: string };
}

interface Result {
  result: string;
  reason?: string;
}

interface SignatureCase {
  name: string;
  host: string;
  body?: string;
  body_b64?: string;
  signature: string;
  valid: boolean;
  server_id?: string;
  result?: Result;
}

interface EnvelopeCase {
  name: string;
  host: string;
  body?: string;
  body_b64?: string;
  signature: string;
  expect: { valid: true } | { valid: false; result: Result };
}

const keys = keysJson as unknown as Keys;
const signatureCases = (signatureJson as unknown as { cases: SignatureCase[] }).cases;
const envelopeCases = (envelopeJson as unknown as { cases: EnvelopeCase[] }).cases;

function bodyOf(vector: { body?: string; body_b64?: string }): Uint8Array {
  if (vector.body_b64 !== undefined) {
    const decoded = decodeBase64Url(vector.body_b64);
    if (decoded === null) {
      throw new Error("a vector holds a body_b64 that is not canonical base64url");
    }
    return decoded;
  }
  return new TextEncoder().encode(vector.body ?? "");
}

describe("vectors: keys", () => {
  it.each([keys.server_a, keys.server_b])("derives server_id as base64url(SHA-256(public key)) for %j", async (server) => {
    const publicKey = decodePublicKey(server.public_b64);
    expect(publicKey).not.toBeNull();
    expect(await computeServerId(publicKey ?? new Uint8Array(0))).toBe(server.server_id);
  });
});

describe("vectors: signature.json (steps 1 to 3 on their own)", () => {
  it("holds cases, among them the malleated scalar", () => {
    expect(signatureCases.length).toBeGreaterThanOrEqual(15);
    expect(signatureCases.map((c) => c.name)).toContain("malleated_s");
  });

  for (const vector of signatureCases) {
    it(vector.name, async () => {
      const answer = await verifySignedEnvelope({
        host: vector.host,
        signatureHeader: vector.signature,
        body: bodyOf(vector),
      });
      if (vector.valid) {
        expect(answer.ok).toBe(true);
        if (answer.ok) {
          expect(await computeServerId(answer.publicKey)).toBe(vector.server_id);
          expect(vector.server_id).toBe(keys.server_a.server_id);
        }
      } else {
        expect(answer).toEqual({ ok: false, reason: vector.result?.reason });
        expect(vector.result?.result).toBe("rejected");
      }
    });
  }
});

describe("vectors: Ed25519 strictness (README 6.1, 'malleated_s')", () => {
  const valid = signatureCases.find((c) => c.name === "valid");
  const malleated = signatureCases.find((c) => c.name === "malleated_s");

  it("has both vectors", () => {
    expect(valid).toBeDefined();
    expect(malleated).toBeDefined();
  });

  it("the explicit scalar check refuses S + L and accepts the original S", () => {
    expect(hasCanonicalScalar(decodeBase64Url(valid?.signature ?? "") ?? new Uint8Array(0))).toBe(true);
    expect(hasCanonicalScalar(decodeBase64Url(malleated?.signature ?? "") ?? new Uint8Array(0))).toBe(false);
  });

  // Observed, not assumed: what the Workers runtime does with S + L when it is not stopped first.
  // If this ever turns true, the runtime got looser and only the explicit check above still holds.
  it("the Workers runtime itself already refuses S + L (WebCrypto Ed25519 verify)", async () => {
    const publicKey = decodePublicKey(keys.server_a.public_b64) ?? new Uint8Array(0);
    const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    const check = async (vector: SignatureCase | undefined): Promise<boolean> =>
      crypto.subtle.verify(
        { name: "Ed25519" },
        key,
        decodeBase64Url(vector?.signature ?? "") ?? new Uint8Array(0),
        signatureInput(vector?.host ?? "", bodyOf(vector ?? { body: "" })),
      );
    expect(await check(valid)).toBe(true);
    expect(await check(malleated)).toBe(false);
  });
});

// The vectors the worker decides itself, with the answer the relay gives. Steps 1 to 3 (size,
// strict structure and key, signature) and two members read for routing (an app that is not this
// instance's, an urgency the contract does not know). The relay ranks `type_not_allowed` behind the
// ticket checks, so an unknown type that can still be routed is forwarded, not judged by the worker.
const WORKER_DECIDES = new Set([
  "too_large",
  "not_json",
  "not_an_object",
  "invalid_utf8",
  "duplicate_key_top_level",
  "duplicate_key_nested",
  "duplicate_key_escaped",
  "pub_missing",
  "pub_wrong_length",
  "signature_body_tampered",
  "signature_host_tampered",
  "signature_by_other_key",
  "signature_empty",
  "envelope_for_other_app",
  "urgency_unknown",
  // An unknown type with an unknown urgency: the worker cannot route it and gives the earlier reason.
  "order_type_before_urgency",
  "order_size_before_signature",
  "order_signature_before_ticket",
]);

// `malformed` vectors that are step 4 (the outer envelope), which the relay decides.
const FORWARDED_MALFORMED = new Set(["version_as_string", "member_missing_ts", "body_null"]);

// Reasons that only steps 1 to 3 give: a vector with one of them must be one the worker decides.
const WORKER_ONLY_REASONS = new Set(["too_large", "duplicate_key", "bad_public_key", "bad_signature"]);

function envelopeRequest(vector: EnvelopeCase): Request {
  const headers = new Headers({ "content-type": "application/json", "relay-signature": vector.signature });
  return new Request(`https://${vector.host}/v1/push`, { method: "POST", headers, body: bodyOf(vector) });
}

describe("vectors: envelope.json classification", () => {
  it("names only vectors that exist, and none that is valid", () => {
    const byName = new Map(envelopeCases.map((c) => [c.name, c]));
    for (const name of [...WORKER_DECIDES, ...FORWARDED_MALFORMED]) {
      expect(byName.has(name), name).toBe(true);
    }
    for (const name of WORKER_DECIDES) {
      expect(byName.get(name)?.expect.valid, name).toBe(false);
    }
  });

  it("leaves no vector unclassified: a new vector of steps 1 to 3 or a new malformed one needs a decision here", () => {
    for (const vector of envelopeCases) {
      if (vector.expect.valid) {
        expect(WORKER_DECIDES.has(vector.name), vector.name).toBe(false);
        continue;
      }
      const reason = vector.expect.result.reason ?? "";
      if (WORKER_ONLY_REASONS.has(reason)) {
        expect(WORKER_DECIDES.has(vector.name), `${vector.name} (${reason}) must be decided by the worker`).toBe(true);
      }
      if (reason === "malformed") {
        expect(WORKER_DECIDES.has(vector.name) || FORWARDED_MALFORMED.has(vector.name), vector.name).toBe(true);
      }
    }
  });
});

describe("vectors: envelope.json through the worker", () => {
  it("holds the cases", () => {
    expect(envelopeCases.length).toBeGreaterThanOrEqual(90);
  });

  for (const vector of envelopeCases) {
    if (WORKER_DECIDES.has(vector.name)) {
      it(`${vector.name}: the worker answers what the relay answers, before any bucket or the relay`, async () => {
        const r = rig({ config: { app_id: "example-app" } });
        const response = await r.handle(envelopeRequest(vector));
        expect(response.status).toBe(200);
        expect(vector.expect.valid).toBe(false);
        expect(await response.json()).toEqual("result" in vector.expect ? vector.expect.result : null);
        for (const bucket of URGENCIES) {
          expect(r.limiters.server[bucket].calls, bucket).toEqual([]);
        }
        expect(r.upstream.requests).toHaveLength(0);
      });
    } else {
      it(`${vector.name}: the worker forwards it unchanged for the relay to decide`, async () => {
        const r = rig({
          config: { app_id: "example-app" },
          script: () => jsonResult(200, { result: "accepted" }),
        });
        const response = await r.handle(envelopeRequest(vector));
        expect(await response.json()).toEqual({ result: "accepted" });
        expect(r.upstream.requests).toHaveLength(1);
        const sent = r.upstream.requests[0];
        expect(sent?.body).toEqual(bodyOf(vector));
        expect(sent?.headers.get("relay-signature")).toBe(vector.signature);
        // A verified signature counts against exactly one per-server bucket.
        const counted = URGENCIES.reduce((sum, bucket) => sum + r.limiters.server[bucket].calls.length, 0);
        expect(counted).toBe(1);
      });
    }
  }
});
