import { decodeBase64Url, encodeBase64Url } from "./base64url.js";

const DOMAIN_PREFIX = "relay.v1\n";
const PUBLIC_KEY_BYTES = 32;
const SIGNATURE_BYTES = 64;
const MAX_HOST_CHARS = 255;

/** The order of the Ed25519 group, RFC 8032 section 5.1. */
const GROUP_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;

const encoder = new TextEncoder();

/** The exact bytes a server signs: "relay.v1\n" || host || "\n" || raw body bytes. */
export function signatureInput(host: string, body: Uint8Array): Uint8Array {
  const prefix = encoder.encode(`${DOMAIN_PREFIX}${host}\n`);
  const input = new Uint8Array(prefix.length + body.length);
  input.set(prefix, 0);
  input.set(body, prefix.length);
  return input;
}

/**
 * RFC 8032 section 5.1.7 requires the scalar S (the last 32 bytes, little-endian) to be smaller than
 * the group order, so one signature has one encoding. The contract makes this a MUST for every
 * verifier (README 6.1, vector `malleated_s`). The Workers runtime refuses S + L on its own; the
 * explicit check keeps the worker at least as strict as the relay whatever runtime it runs on.
 */
export function hasCanonicalScalar(signature: Uint8Array): boolean {
  if (signature.length !== SIGNATURE_BYTES) {
    return false;
  }
  let scalar = 0n;
  for (let i = SIGNATURE_BYTES - 1; i >= 32; i -= 1) {
    scalar = (scalar << 8n) | BigInt(signature[i] ?? 0);
  }
  return scalar < GROUP_ORDER;
}

/**
 * A host is letters, digits and `. - : [ ]` only, so the "\n" that ends it in the signed message
 * cannot occur inside it (README 6.1). The relay refuses any other host as `bad_signature`.
 */
export function isValidHost(host: string): boolean {
  return host.length > 0 && host.length <= MAX_HOST_CHARS && /^[A-Za-z0-9.:[\]-]+$/.test(host);
}

/** Decodes the `pub` field: a 32 byte Ed25519 public key as base64url. */
export function decodePublicKey(text: string): Uint8Array | null {
  const bytes = decodeBase64Url(text);
  return bytes?.length === PUBLIC_KEY_BYTES ? bytes : null;
}

/** server_id = base64url(SHA-256(raw public key)), ADR 0001 section 4. */
export async function computeServerId(publicKey: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", publicKey);
  return encodeBase64Url(new Uint8Array(digest));
}

/**
 * Verifies the Ed25519 signature of a request. Any malformed input (header, key, length) is a
 * plain `false`: the caller must not tell the sender which part failed.
 */
export async function verifyEnvelopeSignature(input: {
  publicKey: Uint8Array;
  signatureHeader: string | null;
  host: string;
  body: Uint8Array;
}): Promise<boolean> {
  if (input.signatureHeader === null || input.publicKey.length !== PUBLIC_KEY_BYTES) {
    return false;
  }
  const signature = decodeBase64Url(input.signatureHeader);
  if (signature?.length !== SIGNATURE_BYTES || !hasCanonicalScalar(signature) || !isValidHost(input.host)) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey("raw", input.publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, signatureInput(input.host, input.body));
  } catch {
    return false;
  }
}
