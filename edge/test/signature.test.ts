import { describe, expect, it } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../src/core/base64url.js";
import { computeServerId, decodePublicKey, signatureInput, verifyEnvelopeSignature } from "../src/core/signature.js";
import vectors from "./vectors/relay-v1-signature.json";
import { HOST, generateTestKey, signWith } from "./helpers.js";

const body = new TextEncoder().encode('{"v":1,"app":"test-app"}');

describe("envelope signature", () => {
  it("accepts a signature over relay.v1, host and the exact body", async () => {
    const key = await generateTestKey();
    const signature = await signWith(key.privateKey, HOST, body);
    expect(await verifyEnvelopeSignature({ publicKey: key.publicKeyRaw, signatureHeader: signature, host: HOST, body })).toBe(true);
  });

  it("rejects a signature made with a different key", async () => {
    const key = await generateTestKey();
    const other = await generateTestKey();
    const signature = await signWith(other.privateKey, HOST, body);
    expect(await verifyEnvelopeSignature({ publicKey: key.publicKeyRaw, signatureHeader: signature, host: HOST, body })).toBe(false);
  });

  it("rejects a body modified by one byte", async () => {
    const key = await generateTestKey();
    const signature = await signWith(key.privateKey, HOST, body);
    const changed = new Uint8Array(body);
    changed[3] = (changed[3] ?? 0) ^ 1;
    expect(await verifyEnvelopeSignature({ publicKey: key.publicKeyRaw, signatureHeader: signature, host: HOST, body: changed })).toBe(false);
  });

  it("rejects a signature made for another host", async () => {
    const key = await generateTestKey();
    const signature = await signWith(key.privateKey, "push.other.test", body);
    expect(await verifyEnvelopeSignature({ publicKey: key.publicKeyRaw, signatureHeader: signature, host: HOST, body })).toBe(false);
  });

  it("rejects a signature without the relay.v1 domain prefix", async () => {
    const key = await generateTestKey();
    const bare = await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey, body);
    expect(
      await verifyEnvelopeSignature({
        publicKey: key.publicKeyRaw,
        signatureHeader: encodeBase64Url(new Uint8Array(bare)),
        host: HOST,
        body,
      }),
    ).toBe(false);
  });

  it.each([
    ["missing", null],
    ["empty", ""],
    ["not base64url", "###"],
    ["standard base64 with padding", "AAAA=="],
    ["too short", encodeBase64Url(new Uint8Array(63))],
    ["too long", encodeBase64Url(new Uint8Array(65))],
    ["64 zero bytes", encodeBase64Url(new Uint8Array(64))],
  ])("rejects a %s signature header", async (_label, header) => {
    const key = await generateTestKey();
    expect(await verifyEnvelopeSignature({ publicKey: key.publicKeyRaw, signatureHeader: header, host: HOST, body })).toBe(false);
  });

  it("rejects a public key of the wrong length", async () => {
    const key = await generateTestKey();
    const signature = await signWith(key.privateKey, HOST, body);
    for (const length of [0, 31, 33, 64]) {
      expect(
        await verifyEnvelopeSignature({ publicKey: new Uint8Array(length), signatureHeader: signature, host: HOST, body }),
      ).toBe(false);
    }
  });

  it("decodes only a 32 byte public key", () => {
    expect(decodePublicKey(encodeBase64Url(new Uint8Array(32)))).toHaveLength(32);
    expect(decodePublicKey(encodeBase64Url(new Uint8Array(31)))).toBeNull();
    expect(decodePublicKey("")).toBeNull();
  });

  it("builds the signature input exactly as relay.v1, a newline, the host, a newline and the body", () => {
    const text = new TextDecoder().decode(signatureInput("h.test", new TextEncoder().encode("BODY")));
    expect(text).toBe("relay.v1\nh.test\nBODY");
  });

  it("computes server_id as base64url of the SHA-256 of the raw public key", async () => {
    const key = new Uint8Array(32).fill(7);
    const expected = encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", key)));
    expect(await computeServerId(key)).toBe(expected);
    expect(expected).toHaveLength(43);
  });
});

describe("base64url", () => {
  it("round-trips and refuses non-canonical or padded text", () => {
    const bytes = new Uint8Array([251, 255, 0, 1]);
    expect(decodeBase64Url(encodeBase64Url(bytes))).toEqual(bytes);
    expect(decodeBase64Url("+/+/")).toBeNull();
    expect(decodeBase64Url("AA==")).toBeNull();
    // "AB" has non-zero trailing bits: a second spelling of the byte 0, refused.
    expect(decodeBase64Url("AB")).toBeNull();
    expect(decodeBase64Url("A")).toBeNull();
  });
});

describe("committed signature vectors (shared with the Go side later)", () => {
  for (const vector of vectors.vectors) {
    it(vector.name, async () => {
      const publicKey = decodeBase64Url(vector.public_key);
      const vectorBody = decodeBase64Url(vector.body);
      expect(publicKey).not.toBeNull();
      expect(vectorBody).not.toBeNull();
      if (publicKey === null || vectorBody === null) {
        return;
      }
      expect(await computeServerId(publicKey)).toBe(vector.server_id);
      const ok = await verifyEnvelopeSignature({
        publicKey,
        signatureHeader: vector.signature,
        host: vector.host,
        body: vectorBody,
      });
      expect(ok).toBe(vector.valid);
    });
  }
});
