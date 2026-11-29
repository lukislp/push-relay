import { describe, expect, it } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../src/core/base64url.js";
import {
  computeServerId,
  decodePublicKey,
  hasCanonicalScalar,
  isValidHost,
  signatureInput,
  verifyEnvelopeSignature,
} from "../src/core/signature.js";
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

describe("canonical Ed25519 scalar (RFC 8032, section 5.1.7)", () => {
  // The group order L, little-endian, as it appears in the last 32 bytes of a signature.
  const L = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0x10,
  ];

  function withScalar(scalar: number[]): Uint8Array {
    const signature = new Uint8Array(64);
    signature.set(scalar, 32);
    return signature;
  }

  it("accepts a scalar one below L and refuses L itself and anything above", () => {
    const below = [...L];
    below[0] = (below[0] ?? 0) - 1;
    expect(hasCanonicalScalar(withScalar(below))).toBe(true);
    expect(hasCanonicalScalar(withScalar(L))).toBe(false);
    const above = [...L];
    above[0] = (above[0] ?? 0) + 1;
    expect(hasCanonicalScalar(withScalar(above))).toBe(false);
    expect(hasCanonicalScalar(withScalar(new Array<number>(32).fill(0xff)))).toBe(false);
    expect(hasCanonicalScalar(withScalar(new Array<number>(32).fill(0)))).toBe(true);
  });

  it("looks at the high end of the scalar first", () => {
    const high = new Array<number>(32).fill(0);
    high[31] = 0x10;
    expect(hasCanonicalScalar(withScalar(high))).toBe(true); // 2^252 < L
    high[31] = 0x11;
    expect(hasCanonicalScalar(withScalar(high))).toBe(false);
  });

  it("refuses a signature of the wrong length", () => {
    expect(hasCanonicalScalar(new Uint8Array(63))).toBe(false);
    expect(hasCanonicalScalar(new Uint8Array(65))).toBe(false);
  });
});

describe("host syntax (README 6.1)", () => {
  it.each(["push.example.test", "push.example.test:8443", "[::1]:443", "a-b.c"])("accepts %s", (host) => {
    expect(isValidHost(host)).toBe(true);
  });

  it.each(["", "push.example.test\nx", "push example", "push/example", "push.example.test\u00e9", "a".repeat(256)])(
    "refuses %j",
    (host) => {
      expect(isValidHost(host)).toBe(false);
    },
  );

  it("refuses a valid signature over a host with a line break", async () => {
    const key = await generateTestKey();
    const host = "push.example.test\nx";
    const signature = await signWith(key.privateKey, host, body);
    expect(await verifyEnvelopeSignature({ publicKey: key.publicKeyRaw, signatureHeader: signature, host, body })).toBe(false);
  });
});