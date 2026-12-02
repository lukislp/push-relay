import { encodeBase64Url } from "../core/base64url.js";
import type { CredentialFingerprint } from "../core/ports.js";

/** Characters of the digest shown. 48 bits tell the few access keys of one IAM user apart. */
export const FINGERPRINT_LENGTH = 8;

const encoder = new TextEncoder();

/**
 * The first 8 characters of base64url(SHA-256(access key id)) (ADR 0002 section 4.1). An access key
 * id is an identifier, not a secret, and a truncated hash of it names which of the user's keys the
 * worker signs with. The secret access key never enters this function.
 */
export async function fingerprintAccessKeyId(accessKeyId: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(accessKeyId));
  return encodeBase64Url(new Uint8Array(digest)).slice(0, FINGERPRINT_LENGTH);
}

/** Computed once per isolate, on first use. */
export function createCredentialFingerprint(accessKeyId: string): CredentialFingerprint {
  let value: Promise<string> | undefined;
  return () => {
    value ??= fingerprintAccessKeyId(accessKeyId);
    return value;
  };
}
