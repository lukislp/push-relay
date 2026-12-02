import { env } from "cloudflare:workers";
import { describe, expect, it, vi } from "vitest";
import { createCredentialFingerprint, fingerprintAccessKeyId } from "../src/adapters/fingerprint.js";
import type { Env } from "../src/adapters/env.js";
import { ConfigError } from "../src/core/config.js";
import { selectCredentials, type CredentialInputs } from "../src/core/credentials.js";
import worker from "../src/index.js";
import {
  HOST,
  TEST_ACCESS_KEY_ID,
  TEST_HASH_SECRET,
  TEST_SECRET_ACCESS_KEY,
  get,
  jsonResult,
  rawConfig,
  rig,
} from "./helpers.js";

// Every value here is made up for the test and opens nothing.
const NEW_KEY_ID = "AKIDEXAMPLE0000001";
const NEW_SECRET = "new-test-only-secret-0123456789abcdef";

function combined(value: unknown): string {
  return JSON.stringify(value);
}

function inputs(overrides: Partial<CredentialInputs> = {}): CredentialInputs {
  return { combined: undefined, accessKeyId: undefined, secretAccessKey: undefined, sessionToken: undefined, ...overrides };
}

const GOOD_COMBINED = combined({ access_key_id: NEW_KEY_ID, secret_access_key: NEW_SECRET });

describe("AWS_CREDENTIALS", () => {
  it("is read as one access key id and one secret", () => {
    expect(selectCredentials(inputs({ combined: GOOD_COMBINED }))).toEqual({
      ok: true,
      source: "combined",
      credentials: { accessKeyId: NEW_KEY_ID, secretAccessKey: NEW_SECRET },
    });
  });

  it("wins over the legacy pair, so one write swaps both values", () => {
    const result = selectCredentials(
      inputs({ combined: GOOD_COMBINED, accessKeyId: TEST_ACCESS_KEY_ID, secretAccessKey: TEST_SECRET_ACCESS_KEY }),
    );
    expect(result).toMatchObject({ ok: true, source: "combined", credentials: { accessKeyId: NEW_KEY_ID } });
  });

  it("does not look at a broken legacy pair once the combined secret is valid", () => {
    expect(selectCredentials(inputs({ combined: GOOD_COMBINED, accessKeyId: "x", secretAccessKey: 1 })).ok).toBe(true);
  });

  it("accepts insignificant whitespace and any member order", () => {
    const text = ` {\n "secret_access_key": "${NEW_SECRET}",\n "access_key_id": "${NEW_KEY_ID}"\n}\n`;
    expect(selectCredentials(inputs({ combined: text }))).toMatchObject({ ok: true, source: "combined" });
  });

  it.each<[string, unknown]>([
    ["an empty string", ""],
    ["text that is not JSON", "AKIDEXAMPLE0000001:secret"],
    ["truncated JSON", `{"access_key_id": "${NEW_KEY_ID}", "secret_access_key": "${NEW_SECRET}"`],
    ["a JSON array", "[]"],
    ["a JSON string", `"${NEW_KEY_ID}"`],
    ["null", "null"],
    ["not a string at all", { access_key_id: NEW_KEY_ID, secret_access_key: NEW_SECRET }],
    ["a missing id", combined({ secret_access_key: NEW_SECRET })],
    ["a missing secret", combined({ access_key_id: NEW_KEY_ID })],
    ["an id of the wrong shape", combined({ access_key_id: "akid-lower", secret_access_key: NEW_SECRET })],
    ["a short secret", combined({ access_key_id: NEW_KEY_ID, secret_access_key: "short" })],
    ["an id that is not a string", combined({ access_key_id: 12, secret_access_key: NEW_SECRET })],
    ["an extra member", combined({ access_key_id: NEW_KEY_ID, secret_access_key: NEW_SECRET, session_token: "x" })],
    [
      "a repeated member",
      `{"access_key_id": "${NEW_KEY_ID}", "access_key_id": "${TEST_ACCESS_KEY_ID}", "secret_access_key": "${NEW_SECRET}"}`,
    ],
  ])("is refused as %s, and the legacy pair is not used instead", (_name, value) => {
    const result = selectCredentials(
      inputs({ combined: value, accessKeyId: TEST_ACCESS_KEY_ID, secretAccessKey: TEST_SECRET_ACCESS_KEY }),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.problems).toHaveLength(1);
      expect(result.problems[0]).toMatch(/^secret AWS_CREDENTIALS is malformed \(/);
    }
  });

  it("never puts the secret or the id into a problem text", () => {
    const attempts = [
      `{"access_key_id": "${NEW_KEY_ID}", "secret_access_key": "${NEW_SECRET}"`,
      combined({ access_key_id: NEW_KEY_ID, secret_access_key: "short-xyz" }),
      combined({ access_key_id: "bad-id-value", secret_access_key: NEW_SECRET }),
      combined({ access_key_id: NEW_KEY_ID, secret_access_key: NEW_SECRET, extra: 1 }),
    ];
    for (const value of attempts) {
      const result = selectCredentials(inputs({ combined: value }));
      expect(result.ok).toBe(false);
      const text = JSON.stringify(result);
      for (const secret of [NEW_SECRET, NEW_KEY_ID, "short-xyz", "bad-id-value"]) {
        expect(text).not.toContain(secret);
      }
    }
  });

  it("refuses a session token next to it, which would belong to another key", () => {
    const result = selectCredentials(inputs({ combined: GOOD_COMBINED, sessionToken: "leftover-token" }));
    expect(result).toEqual({
      ok: false,
      problems: ["secret AWS_SESSION_TOKEN must not be set together with AWS_CREDENTIALS"],
    });
  });
});

describe("the legacy pair, while AWS_CREDENTIALS is missing", () => {
  it("still works", () => {
    expect(
      selectCredentials(inputs({ accessKeyId: TEST_ACCESS_KEY_ID, secretAccessKey: TEST_SECRET_ACCESS_KEY })),
    ).toEqual({
      ok: true,
      source: "pair",
      credentials: { accessKeyId: TEST_ACCESS_KEY_ID, secretAccessKey: TEST_SECRET_ACCESS_KEY },
    });
  });

  it("keeps an optional session token", () => {
    expect(
      selectCredentials(
        inputs({ accessKeyId: TEST_ACCESS_KEY_ID, secretAccessKey: TEST_SECRET_ACCESS_KEY, sessionToken: "token-1" }),
      ),
    ).toMatchObject({ ok: true, credentials: { sessionToken: "token-1" } });
  });

  it("names every problem with the pair and none of the values", () => {
    const result = selectCredentials(inputs({ accessKeyId: "bad", secretAccessKey: "short", sessionToken: "" }));
    expect(result).toEqual({
      ok: false,
      problems: [
        "secret AWS_ACCESS_KEY_ID is missing or malformed",
        "secret AWS_SECRET_ACCESS_KEY is missing or malformed",
        "secret AWS_SESSION_TOKEN must be a non-empty string when set",
      ],
    });
  });

  it("fails closed when nothing is set at all", () => {
    const result = selectCredentials(inputs());
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.problems.join(" ")).toMatch(/AWS_ACCESS_KEY_ID/);
    }
  });
});

describe("the credential fingerprint", () => {
  it("is the first 8 characters of base64url(SHA-256(access key id)), checked against node:crypto", async () => {
    // Vectors made with: createHash("sha256").update(id).digest("base64url").slice(0, 8)
    expect(await fingerprintAccessKeyId("AKIDEXAMPLE0000000")).toBe("tU2Px6jm");
    expect(await fingerprintAccessKeyId("AKIDEXAMPLE0000001")).toBe("WzHEYozi");
    expect(await fingerprintAccessKeyId("AKIAIOSFODNN7EXAMPLE")).toBe("Gl1Eotyh");
  });

  it("is deterministic and always 8 url-safe characters", async () => {
    for (let i = 0; i < 40; i += 1) {
      const id = `AKIDEXAMPLE${String(i).padStart(7, "0")}`;
      const first = await fingerprintAccessKeyId(id);
      expect(first).toMatch(/^[A-Za-z0-9_-]{8}$/);
      expect(await fingerprintAccessKeyId(id)).toBe(first);
    }
  });

  it("differs between keys", async () => {
    expect(await fingerprintAccessKeyId(TEST_ACCESS_KEY_ID)).not.toBe(await fingerprintAccessKeyId(NEW_KEY_ID));
  });

  it("holds no part of the id or the secret", async () => {
    const fingerprint = await fingerprintAccessKeyId(NEW_KEY_ID);
    expect(NEW_KEY_ID).not.toContain(fingerprint);
    expect(fingerprint).not.toContain(NEW_KEY_ID.slice(0, 4));
    expect(fingerprint).not.toContain(NEW_SECRET.slice(0, 4));
  });

  it("is computed once per isolate", async () => {
    const digest = vi.spyOn(crypto.subtle, "digest");
    const fingerprint = createCredentialFingerprint(NEW_KEY_ID);
    await fingerprint();
    await fingerprint();
    expect(digest).toHaveBeenCalledTimes(1);
    digest.mockRestore();
  });
});

describe("the edge /healthz", () => {
  it("shows the status, the fingerprint of the key in use and the regions, and nothing else", async () => {
    const r = rig({ script: () => jsonResult(200, { status: "ok" }) });
    const response = await r.handle(get("/healthz"));
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      status: "ok",
      credential: await fingerprintAccessKeyId(TEST_ACCESS_KEY_ID),
      regions: { "eu-central-1": "ok", "eu-west-1": "ok" },
    });
  });

  it("shows the fingerprint when the primary is down too, so a rollback can be told apart", async () => {
    const r = rig({ script: () => ({ kind: "timeout" }) });
    const response = await r.handle(get("/healthz"));
    expect(response.status).toBe(503);
    expect(await response.json()).toMatchObject({ status: "down", credential: "tU2Px6jm" });
  });

  it("never carries the access key id or a secret", async () => {
    const r = rig();
    const text = await (await r.handle(get("/healthz"))).text();
    expect(text).not.toContain(TEST_ACCESS_KEY_ID);
    expect(text).not.toContain(TEST_SECRET_ACCESS_KEY);
    expect(text).not.toMatch(/AKID|secret/i);
  });
});

describe("the worker entry with AWS_CREDENTIALS", () => {
  function envWith(overrides: Record<string, unknown>): Env {
    return {
      ...(env as unknown as Env),
      APP_CONFIG: rawConfig(),
      RATE_LIMIT_KEY_SECRET: TEST_HASH_SECRET,
      ...overrides,
    };
  }

  const healthz = () => new Request(`https://${HOST}/healthz`);

  async function fingerprintSeen(bindings: Env): Promise<string> {
    vi.spyOn(globalThis, "fetch").mockImplementation(() =>
      Promise.resolve(new Response('{"status":"ok"}', { headers: { "content-type": "application/json" } })),
    );
    try {
      const body = await (await worker.fetch(healthz(), bindings)).json<{ credential: string }>();
      return body.credential;
    } finally {
      vi.restoreAllMocks();
    }
  }

  it("signs and reports with the combined key", async () => {
    expect(await fingerprintSeen(envWith({ AWS_CREDENTIALS: GOOD_COMBINED }))).toBe(await fingerprintAccessKeyId(NEW_KEY_ID));
  });

  it("prefers the combined key over the pair, and uses the pair when it is missing", async () => {
    const pair = { AWS_ACCESS_KEY_ID: TEST_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY: TEST_SECRET_ACCESS_KEY };
    expect(await fingerprintSeen(envWith({ ...pair, AWS_CREDENTIALS: GOOD_COMBINED }))).toBe(
      await fingerprintAccessKeyId(NEW_KEY_ID),
    );
    expect(await fingerprintSeen(envWith(pair))).toBe(await fingerprintAccessKeyId(TEST_ACCESS_KEY_ID));
  });

  it("signs the call to the function URL with the combined key", async () => {
    const seen: Request[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      seen.push(input as Request);
      return Promise.resolve(new Response('{"status":"ok"}', { headers: { "content-type": "application/json" } }));
    });
    try {
      await worker.fetch(healthz(), envWith({ AWS_CREDENTIALS: GOOD_COMBINED }));
    } finally {
      vi.restoreAllMocks();
    }
    expect(seen.length).toBeGreaterThan(0);
    for (const request of seen) {
      expect(request.headers.get("authorization")).toContain(`Credential=${NEW_KEY_ID}/`);
    }
  });

  it("fails closed on a malformed value, even with a valid legacy pair, and never shows the value", async () => {
    const broken = envWith({
      AWS_CREDENTIALS: `{"access_key_id": "${NEW_KEY_ID}", "secret_access_key": "${NEW_SECRET}"`,
      AWS_ACCESS_KEY_ID: TEST_ACCESS_KEY_ID,
      AWS_SECRET_ACCESS_KEY: TEST_SECRET_ACCESS_KEY,
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    try {
      const error = await worker.fetch(healthz(), broken).then(
        () => null,
        (caught: unknown) => caught,
      );
      expect(error).toBeInstanceOf(ConfigError);
      const message = (error as ConfigError).message;
      expect(message).toMatch(/AWS_CREDENTIALS is malformed/);
      for (const secret of [NEW_SECRET, NEW_KEY_ID, TEST_SECRET_ACCESS_KEY, TEST_ACCESS_KEY_ID]) {
        expect(message).not.toContain(secret);
      }
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("fails closed when no credential is set at all", async () => {
    await expect(worker.fetch(healthz(), envWith({}))).rejects.toThrow(/AWS_ACCESS_KEY_ID/);
  });
});
