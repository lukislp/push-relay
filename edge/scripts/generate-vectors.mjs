// Generates test/vectors/relay-v1-signature.json: fixed Ed25519 vectors for the relay.v1
// envelope signature, so the Go relay (and the client libraries) can check the very same bytes.
//
// TEST ONLY. The seeds below are derived from public strings; the keys protect nothing.
// Ed25519 signatures are deterministic, so the file is reproducible: `pnpm vectors:check` fails
// when the committed file differs from what this script produces.
//
//   pnpm vectors          write the file
//   pnpm vectors:check    compare only

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const OUT = fileURLToPath(new URL("../test/vectors/relay-v1-signature.json", import.meta.url));
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

const b64url = (buffer) => Buffer.from(buffer).toString("base64url");

function keyPair(label) {
  const seed = createHash("sha256").update(`push-relay edge test vector (test only): ${label}`).digest();
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const publicKey = spki.subarray(spki.length - 32);
  return { privateKey, publicKey };
}

function signInput(privateKey, host, body) {
  const input = Buffer.concat([Buffer.from(`relay.v1\n${host}\n`, "utf8"), body]);
  return sign(null, input, privateKey);
}

function serverId(publicKey) {
  return b64url(createHash("sha256").update(publicKey).digest());
}

const first = keyPair("server one");
const second = keyPair("server two");

// The exact bytes are signed, so the vectors include a body that no JSON library would write back
// the same way: extra whitespace, a non-ASCII character and an escaped slash.
const bodies = {
  compact: Buffer.from(
    JSON.stringify({ v: 1, app: "example-app", type: "background", ts: 1795467000, pub: b64url(first.publicKey) }),
    "utf8",
  ),
  irregular: Buffer.from(
    `{ "v": 1,\n  "app": "example-app",  "type": "alert", "note": "caf\u00e9 \\/ \u2603",\n  "pub": "${b64url(second.publicKey)}" }\n`,
    "utf8",
  ),
};

const host = "push.example.test";

function vector(name, key, signedHost, signedBody, sentBody, sentHost, valid) {
  return {
    name,
    public_key: b64url(key.publicKey),
    server_id: serverId(key.publicKey),
    host: sentHost,
    body: b64url(sentBody),
    signature: b64url(signInput(key.privateKey, signedHost, signedBody)),
    valid,
  };
}

const vectors = [
  vector("valid, compact body", first, host, bodies.compact, bodies.compact, host, true),
  vector("valid, irregular body bytes", second, host, bodies.irregular, bodies.irregular, host, true),
  vector(
    "invalid, body modified by one byte after signing",
    first,
    host,
    bodies.compact,
    Buffer.concat([bodies.compact.subarray(0, -1), Buffer.from(" ")]),
    host,
    false,
  ),
  vector("invalid, signed for another host", first, "push.other.test", bodies.compact, bodies.compact, host, false),
  {
    ...vector("invalid, signature of another key", first, host, bodies.compact, bodies.compact, host, false),
    signature: b64url(signInput(second.privateKey, host, bodies.compact)),
  },
];

const document = {
  description:
    "relay.v1 envelope signature vectors. signature = Ed25519(\"relay.v1\\n\" || host || \"\\n\" || body bytes). " +
    "Fields are base64url without padding; body is the exact byte string. server_id = base64url(SHA-256(public key)).",
  test_only: "Keys derived from public strings. They protect nothing and must never be used for anything real.",
  vectors,
};

const text = `${JSON.stringify(document, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    process.stderr.write("test/vectors/relay-v1-signature.json is out of date: run `pnpm vectors`\n");
    process.exit(1);
  }
} else {
  writeFileSync(OUT, text);
}
