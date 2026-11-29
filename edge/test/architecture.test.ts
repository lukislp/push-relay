import { describe, expect, it } from "vitest";
import wrangler from "../wrangler.json";

const core = import.meta.glob("../src/core/*.ts", { query: "?raw", import: "default", eager: true });
const adapters = import.meta.glob("../src/adapters/*.ts", { query: "?raw", import: "default", eager: true });
const entry = import.meta.glob("../src/index.ts", { query: "?raw", import: "default", eager: true });

const coreFiles = Object.entries(core);
const allSource = [...coreFiles, ...(Object.entries(adapters)), ...(Object.entries(entry))];

function importsOf(source: string): string[] {
  return [...source.matchAll(/(?:from|import)\s*\(?\s*["']([^"']+)["']/g)].map((match) => match[1] ?? "");
}

describe("architecture: the core is pure", () => {
  it("finds the core modules (the other tests in this file would pass on an empty glob)", () => {
    expect(coreFiles.length).toBeGreaterThanOrEqual(10);
  });

  it("imports only sibling core modules", () => {
    for (const [file, source] of coreFiles) {
      for (const specifier of importsOf(source)) {
        expect(specifier, `${file} imports ${specifier}`).toMatch(/^\.\/[a-z0-9-]+\.js$/);
      }
    }
  });

  it("uses no Cloudflare runtime module and no AWS code", () => {
    for (const [file, source] of coreFiles) {
      expect(source, file).not.toMatch(/cloudflare:|@cloudflare|aws-sdk|@aws-sdk|aws4|sigv4|lambda-url/i);
    }
  });

  it("knows no app and no vendor-specific app name", () => {
    for (const [file, source] of allSource) {
      expect(source, file).not.toMatch(/studyatrium|mowdeck/i);
    }
    expect(JSON.stringify(wrangler)).not.toMatch(/studyatrium|mowdeck/i);
  });

  it("never branches on an app id", () => {
    for (const [file, source] of allSource) {
      expect(source, file).not.toMatch(/(?<!typeof\s)\b(?:appId|app_id|app)\s*(?:===|!==|==)\s*["'`]/);
      expect(source, file).not.toMatch(/case\s+["'][a-z-]+["']\s*:\s*\/\/\s*app/i);
    }
  });

  it("keeps the strict JSON scanner in the pure layer, with no import at all", () => {
    const scanner = coreFiles.find(([file]) => file.endsWith("/core/strict-json.ts"));
    expect(scanner, "src/core/strict-json.ts").toBeDefined();
    expect(importsOf(scanner?.[1] ?? "x")).toEqual([]);
  });

  it("reads a signed envelope only through the strict scanner, never with JSON.parse", () => {
    for (const name of ["envelope.ts", "strict-json.ts"]) {
      const entry = coreFiles.find(([file]) => file.endsWith(`/core/${name}`));
      expect(entry, name).toBeDefined();
      expect(entry?.[1], name).not.toMatch(/JSON\.parse/);
    }
    const envelope = coreFiles.find(([file]) => file.endsWith("/core/envelope.ts"));
    expect(envelope?.[1]).toMatch(/parseStrictJson/);
  });

  it("does not depend on the adapters", () => {
    for (const [file, source] of coreFiles) {
      expect(source, file).not.toMatch(/adapters/);
    }
  });
});

describe("architecture: nothing is stored or printed", () => {
  it("uses no storage API and no console", () => {
    for (const [file, source] of allSource) {
      expect(source, file).not.toMatch(/\bcaches\b|KVNamespace|DurableObject|D1Database|R2Bucket|AnalyticsEngine|localStorage|sessionStorage|indexedDB/);
      expect(source, file).not.toMatch(/\bconsole\./);
    }
  });
});


