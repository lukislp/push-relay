import { describe, expect, it } from "vitest";
import { signRequest } from "../src/adapters/sigv4.js";

// Values of AWS's published SigV4 examples (the "aws-sig-v4-test-suite" requests get-vanilla,
// post-vanilla and post-x-www-form-urlencoded, and the IAM ListUsers example of the signing
// documentation). The credentials are AWS's public documentation placeholders.
const AWS_EXAMPLE = {
  accessKeyId: "AKIDEXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
};
const SUITE_TIME = new Date("2015-08-30T12:36:00Z");

async function authorization(input: {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  service: string;
  contentSha256Header?: boolean;
  sessionToken?: string;
}): Promise<{ authorization: string; headers: Headers }> {
  const headers = await signRequest({
    method: input.method,
    url: new URL(input.url),
    headers: new Headers(input.headers),
    body: new TextEncoder().encode(input.body ?? ""),
    region: "us-east-1",
    service: input.service,
    credentials: { ...AWS_EXAMPLE, ...(input.sessionToken === undefined ? {} : { sessionToken: input.sessionToken }) },
    now: SUITE_TIME,
    ...(input.contentSha256Header === undefined ? {} : { contentSha256Header: input.contentSha256Header }),
  });
  return { authorization: headers.get("authorization") ?? "", headers };
}

describe("SigV4 against AWS's published vectors", () => {
  it("get-vanilla", async () => {
    const { authorization: value } = await authorization({ method: "GET", url: "https://example.amazonaws.com/", service: "service" });
    expect(value).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
    );
  });

  it("post-vanilla", async () => {
    const { authorization: value } = await authorization({ method: "POST", url: "https://example.amazonaws.com/", service: "service" });
    expect(value).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
    );
  });

  it("post-x-www-form-urlencoded (a body and a signed content-type)", async () => {
    const { authorization: value } = await authorization({
      method: "POST",
      url: "https://example.amazonaws.com/",
      service: "service",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "Param1=value1",
    });
    expect(value).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a",
    );
  });

  it("IAM ListUsers (sorted query string, content-type header)", async () => {
    const { authorization: value } = await authorization({
      method: "GET",
      url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
      service: "iam",
      headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    });
    expect(value).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
    );
  });
});

describe("SigV4 for a function URL call", () => {
  it("signs the payload hash, the date and the session token, and sends the content hash header", async () => {
    const { headers } = await authorization({
      method: "POST",
      url: "https://abc123.lambda-url.eu-central-1.on.aws/v1/push",
      service: "lambda",
      headers: { "content-type": "application/json", "relay-signature": "sig" },
      body: '{"a":1}',
      contentSha256Header: true,
      sessionToken: "token",
    });
    expect(headers.get("x-amz-date")).toBe("20150830T123600Z");
    expect(headers.get("x-amz-security-token")).toBe("token");
    // SHA-256 of the exact body bytes {"a":1}.
    expect(headers.get("x-amz-content-sha256")).toBe("015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862");
    const auth = headers.get("authorization") ?? "";
    expect(auth).toContain("Credential=AKIDEXAMPLE/20150830/us-east-1/lambda/aws4_request");
    expect(auth).toContain(
      "SignedHeaders=content-type;host;relay-signature;x-amz-content-sha256;x-amz-date;x-amz-security-token",
    );
  });

  it("changes the signature when the body changes", async () => {
    const base = { method: "POST", url: "https://abc.lambda-url.eu-west-1.on.aws/v1/push", service: "lambda" };
    const a = await authorization({ ...base, body: "one", contentSha256Header: true });
    const b = await authorization({ ...base, body: "two", contentSha256Header: true });
    expect(a.authorization).not.toBe(b.authorization);
  });
});
