import { parseStrictJson } from "./strict-json.js";

/** The signing credential the worker uses for the relay's function URLs. */
export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

/** Which secret the credential came from. The combined secret wins over the legacy pair (ADR 0002 section 4.1). */
export type CredentialSource = "combined" | "pair";

/** The raw bindings. Anything may be missing or of the wrong type: nothing is trusted yet. */
export interface CredentialInputs {
  /** `AWS_CREDENTIALS`: JSON `{"access_key_id": "...", "secret_access_key": "..."}`. */
  combined: unknown;
  /** The legacy pair and the optional session token, read only when `combined` is absent. */
  accessKeyId: unknown;
  secretAccessKey: unknown;
  sessionToken: unknown;
}

export type CredentialSelection =
  | { ok: true; credentials: AwsCredentials; source: CredentialSource }
  | { ok: false; problems: string[] };

const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;
const MIN_SECRET_LENGTH = 16;
const COMBINED_MEMBERS = new Set(["access_key_id", "secret_access_key"]);

const encoder = new TextEncoder();

export function isAccessKeyId(value: unknown): value is string {
  return typeof value === "string" && ACCESS_KEY_ID.test(value);
}

export function isSecretAccessKey(value: unknown): value is string {
  return typeof value === "string" && value.length >= MIN_SECRET_LENGTH;
}

/**
 * Reads the combined secret. Every failure gives a fixed text: a message built from the parser's
 * error or from the value could carry part of the secret into an exception.
 */
function parseCombined(raw: unknown): CredentialSelection {
  const malformed = (why: string): CredentialSelection => ({
    ok: false,
    problems: [`secret AWS_CREDENTIALS is malformed (${why})`],
  });
  if (typeof raw !== "string") {
    return malformed("not a string");
  }
  // The strict scanner also refuses a repeated member, which JSON.parse would silently resolve.
  const parsed = parseStrictJson(encoder.encode(raw));
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value)) {
    return malformed("not one JSON object");
  }
  const members = parsed.value as ReadonlyMap<string, unknown>;
  for (const name of members.keys()) {
    if (!COMBINED_MEMBERS.has(name)) {
      return malformed("unexpected member");
    }
  }
  const accessKeyId = members.get("access_key_id");
  const secretAccessKey = members.get("secret_access_key");
  if (!isAccessKeyId(accessKeyId)) {
    return malformed("access_key_id is missing or not an access key id");
  }
  if (!isSecretAccessKey(secretAccessKey)) {
    return malformed("secret_access_key is missing or too short");
  }
  return { ok: true, credentials: { accessKeyId, secretAccessKey }, source: "combined" };
}

function parsePair(inputs: CredentialInputs): CredentialSelection {
  const problems: string[] = [];
  if (!isAccessKeyId(inputs.accessKeyId)) {
    problems.push("secret AWS_ACCESS_KEY_ID is missing or malformed");
  }
  if (!isSecretAccessKey(inputs.secretAccessKey)) {
    problems.push("secret AWS_SECRET_ACCESS_KEY is missing or malformed");
  }
  if (inputs.sessionToken !== undefined && (typeof inputs.sessionToken !== "string" || inputs.sessionToken === "")) {
    problems.push("secret AWS_SESSION_TOKEN must be a non-empty string when set");
  }
  if (problems.length > 0 || !isAccessKeyId(inputs.accessKeyId) || !isSecretAccessKey(inputs.secretAccessKey)) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    source: "pair",
    credentials: {
      accessKeyId: inputs.accessKeyId,
      secretAccessKey: inputs.secretAccessKey,
      ...(typeof inputs.sessionToken === "string" ? { sessionToken: inputs.sessionToken } : {}),
    },
  };
}

/**
 * Picks the signing credential. `AWS_CREDENTIALS` wins whenever it is present, and a present but
 * malformed one is an error: the worker never falls back to the pair behind a broken combined
 * secret, because that would sign with a key the rotation is about to delete without anyone
 * noticing (fail closed). Only a missing combined secret leaves the legacy pair in use.
 */
export function selectCredentials(inputs: CredentialInputs): CredentialSelection {
  if (inputs.combined === undefined) {
    return parsePair(inputs);
  }
  const combined = parseCombined(inputs.combined);
  if (combined.ok && inputs.sessionToken !== undefined) {
    // A session token belongs to one specific temporary key; next to the combined secret it would
    // be a leftover that makes every signed call fail.
    return { ok: false, problems: ["secret AWS_SESSION_TOKEN must not be set together with AWS_CREDENTIALS"] };
  }
  return combined;
}
