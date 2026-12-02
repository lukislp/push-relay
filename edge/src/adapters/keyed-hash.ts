import { encodeBase64Url } from "../core/base64url.js";
import type { KeyHasher } from "../core/ports.js";

/** Bytes of the HMAC kept as the key: 128 bits is plenty to tell buckets apart and says nothing back. */
const KEY_BYTES = 16;

/** Shortest accepted secret. Shorter is a deployment error, not a weaker key. */
export const MIN_SECRET_LENGTH = 32;

const encoder = new TextEncoder();

/**
 * HMAC-SHA-256 over `domain NUL part NUL part ...`, truncated to 128 bits, base64url. The secret is
 * a Worker secret nobody else holds, so Cloudflare's rate limiting service sees keys it cannot
 * reverse to an address or a server id. Changing the secret only changes every key: counters start
 * from zero, nothing else depends on it.
 */
export function createKeyHasher(secret: string): KeyHasher {
  let key: Promise<CryptoKey> | undefined;
  const hmacKey = (): Promise<CryptoKey> => {
    key ??= crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return key;
  };
  return {
    async hash(domain, parts) {
      const message = encoder.encode([domain, ...parts].join("\0"));
      const mac = await crypto.subtle.sign("HMAC", await hmacKey(), message);
      return encodeBase64Url(new Uint8Array(mac).subarray(0, KEY_BYTES));
    },
  };
}
