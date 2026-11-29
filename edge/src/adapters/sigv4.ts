// AWS Signature Version 4 for a request with a known body (no streaming, no presigning).
// Implemented here instead of pulled in as a dependency: it is about one screen of code, the
// worker then has no runtime dependency at all, and test/sigv4.test.ts pins it to AWS's
// published test vectors. Not for S3: the canonical path is encoded twice, as for every other
// service.

export interface Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface SignInput {
  method: string;
  url: URL;
  /** Headers to send and sign. `host` and `x-amz-*` are added here; do not pass them. */
  headers: Headers;
  body: Uint8Array;
  region: string;
  service: string;
  credentials: Credentials;
  now: Date;
  /** Send and sign `x-amz-content-sha256` too. AWS's own test vectors do not. */
  contentSha256Header?: boolean;
}

const encoder = new TextEncoder();

function hex(bytes: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}

async function hmac(key: ArrayBuffer | Uint8Array | string, data: string): Promise<ArrayBuffer> {
  const raw = typeof key === "string" ? encoder.encode(key) : key;
  const imported = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", imported, encoder.encode(data));
}

/** RFC 3986 percent-encoding as AWS defines it. */
function encodeRfc3986(text: string): string {
  return encodeURIComponent(text).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
}

function canonicalPath(url: URL): string {
  if (url.pathname === "" || url.pathname === "/") {
    return "/";
  }
  return url.pathname
    .split("/")
    .map((segment) => encodeRfc3986(segment))
    .join("/");
}

function canonicalQuery(url: URL): string {
  const pairs = [...url.searchParams.entries()].map(([name, value]) => [encodeRfc3986(name), encodeRfc3986(value)] as const);
  pairs.sort(([nameA, valueA], [nameB, valueB]) =>
    nameA === nameB ? (valueA < valueB ? -1 : valueA > valueB ? 1 : 0) : nameA < nameB ? -1 : 1,
  );
  return pairs.map(([name, value]) => `${name}=${value}`).join("&");
}

function formatAmzDate(now: Date): string {
  return now.toISOString().replace(/[-:]|\.\d{3}/g, "");
}

/**
 * Returns the headers to send: the given ones plus host, x-amz-date, an optional session token,
 * an optional x-amz-content-sha256 and Authorization.
 */
export async function signRequest(input: SignInput): Promise<Headers> {
  const amzDate = formatAmzDate(input.now);
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = await sha256Hex(input.body);

  const toSign = new Headers(input.headers);
  toSign.set("host", input.url.host);
  toSign.set("x-amz-date", amzDate);
  if (input.credentials.sessionToken !== undefined) {
    toSign.set("x-amz-security-token", input.credentials.sessionToken);
  }
  if (input.contentSha256Header === true) {
    toSign.set("x-amz-content-sha256", payloadHash);
  }

  const entries = [...toSign.entries()]
    .map(([name, value]) => [name.toLowerCase(), value.trim().replace(/\s+/g, " ")] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalHeaders = entries.map(([name, value]) => `${name}:${value}\n`).join("");
  const signedHeaders = entries.map(([name]) => name).join(";");

  const canonicalRequest = [
    input.method,
    canonicalPath(input.url),
    canonicalQuery(input.url),
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");

  const kDate = await hmac(`AWS4${input.credentials.secretAccessKey}`, dateStamp);
  const kRegion = await hmac(kDate, input.region);
  const kService = await hmac(kRegion, input.service);
  const kSigning = await hmac(kService, "aws4_request");
  const signature = hex(await hmac(kSigning, stringToSign));

  toSign.set(
    "authorization",
    `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  );
  // `host` is derived from the URL by the HTTP client; sending it explicitly is not allowed.
  return toSign;
}
