import { describe, expect, it } from "vitest";
import { MAX_JSON_DEPTH, parseStrictJson } from "../src/core/strict-json.js";
import type { JsonValue } from "../src/core/strict-json.js";

const enc = new TextEncoder();

function read(text: string) {
  return parseStrictJson(enc.encode(text));
}

function reason(text: string): string {
  const result = read(text);
  return result.ok ? "ok" : result.reason;
}

function value(text: string): JsonValue {
  const result = read(text);
  if (!result.ok) {
    throw new Error(`expected valid JSON, got ${result.reason}: ${text}`);
  }
  return result.value;
}

describe("strict JSON: what is accepted", () => {
  it.each([
    "{}",
    "[]",
    "0",
    "-0",
    "1.5e+10",
    "-12.5E-3",
    '"x"',
    "true",
    "false",
    "null",
    ' \t\r\n{ "a" : [ 1 , 2 ] }\n ',
    '{"a":{"x":1},"b":{"x":2}}',
    '[{"a":1},{"a":2}]',
    '{"a":1,"A":2}',
    '{"":1,"a":2}',
    '{"a":[[],{}]}',
    '{"__proto__":1,"constructor":2,"toString":3}',
    '"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041"',
    '{"a":"\u00e9","b":"\ud83d\ude00"}',
    "12345678901234567890123456789",
  ])("accepts %j", (text) => {
    expect(reason(text)).toBe("ok");
  });

  it("returns the value with members in a Map, so __proto__ is only a member", () => {
    const parsed = value('{"__proto__":{"x":1},"a":[true,null,"s",2]}');
    expect(parsed).toBeInstanceOf(Map);
    const members = parsed as ReadonlyMap<string, JsonValue>;
    expect(members.has("__proto__")).toBe(true);
    expect(members.get("a")).toEqual([true, null, "s", 2]);
    expect(Object.getPrototypeOf(members)).toBe(Map.prototype);
  });

  it("reads the same names the document spells, escapes decoded", () => {
    const parsed = value('{"pu\\u0062":1}') as ReadonlyMap<string, JsonValue>;
    expect([...parsed.keys()]).toEqual(["pub"]);
  });
});

describe("strict JSON: duplicate keys, at any depth, after unescaping", () => {
  it.each([
    ['{"a":1,"a":2}', "same key twice"],
    ['{"a":1,"a":1}', "same key and value twice"],
    ['{"a":{"b":1,"b":2}}', "nested"],
    ['[{"a":1,"a":2}]', "inside an array"],
    ['{"x":[{"y":[{"z":1,"z":2}]}]}', "deep inside arrays and objects"],
    ['{"pub":1,"pu\\u0062":2}', "plain and escaped spelling"],
    ['{"pu\\u0062":1,"pub":2}', "escaped first, then plain"],
    ['{"\\u0070ub":1,"pu\\u0062":2}', "two different escapes of one name"],
    ['{"\u00e9":1,"\\u00e9":2}', "a non-ASCII letter, literal and escaped"],
    ['{"\ud83d\ude00":1,"\\ud83d\\ude00":2}', "a character outside the BMP, literal and as a surrogate pair"],
    ['{"\\ud800":1,"\\udfff":2}', "two lone surrogates (both read as U+FFFD, like the relay)"],
    ['{"\\ud800":1,"\ufffd":2}', "a lone surrogate and U+FFFD"],
    ['{"a\\/b":1,"a/b":2}', "an escaped solidus and a plain one"],
    ['{"a":1,"b":2,"c":3,"a":4}', "far apart"],
    ['{"":1,"":2}', "the empty name"],
  ])("refuses %s (%s) as duplicate_key", (text) => {
    expect(reason(text)).toBe("duplicate_key");
  });

  it("does not treat names that differ in letter case, or equal names in different objects, as repeats", () => {
    expect(reason('{"pub":1,"Pub":2,"PUB":3}')).toBe("ok");
    expect(reason('{"a":{"pub":1},"b":{"pub":2},"c":[{"pub":3},{"pub":4}]}')).toBe("ok");
  });

  it("does not compare an object's names with its own children's", () => {
    expect(reason('{"a":{"a":{"a":1}}}')).toBe("ok");
  });
});

describe("strict JSON: grammar", () => {
  it.each([
    "",
    " ",
    "\n",
    "{",
    "}",
    "[",
    "]",
    '{"a"}',
    '{"a":}',
    '{"a":1,}',
    '{,"a":1}',
    '{"a":1 "b":2}',
    '{"a" 1}',
    "{'a':1}",
    "{a:1}",
    "{1:1}",
    '{"a":1}}',
    "[1,]",
    "[,1]",
    "[1 2]",
    "[1}",
    '{"a":[1}',
    "01",
    "-",
    "+1",
    "1.",
    ".5",
    "1e",
    "1e+",
    "0x10",
    "NaN",
    "Infinity",
    "-Infinity",
    "tru",
    "True",
    "nul",
    "truefalse",
    '"abc',
    '"a\\xb"',
    '"\\u12G4"',
    '"\\u12"',
    '"\\ud83d\\u"',
    '"a\tb"',
    '"a\nb"',
    '"a\u0000b"',
    '"a\u001fb"',
    "{} {}",
    '{"a":1} x',
    "{}{}",
    "[] []",
    "1 2",
    "// c\n{}",
    "/* c */ {}",
    "{}\u0000",
    "\ufeff{}",
    "\u00a0{}",
    "\u2028{}",
    "{\u000b}",
  ])("refuses %j as malformed", (text) => {
    expect(reason(text)).toBe("malformed");
  });

  it("prefers a grammar error over a repeated key found earlier, as the relay validates the whole text first", () => {
    expect(reason('{"a":1,"a":2')).toBe("malformed");
    expect(reason('{"a":1,"a":2} x')).toBe("malformed");
    expect(reason('{"a":1,"a":2,}')).toBe("malformed");
  });

  it("finds a repeated key when the grammar is fine", () => {
    expect(reason('{"a":1,"a":2}  ')).toBe("duplicate_key");
    expect(reason('  {"a":1,"a":2}')).toBe("duplicate_key");
  });
});

describe("strict JSON: UTF-8", () => {
  it.each([
    ["a lone 0xFF byte", [0xff]],
    ["an overlong slash (C0 AF)", [0xc0, 0xaf]],
    ["an overlong NUL (C0 80)", [0xc0, 0x80]],
    ["a surrogate encoded in UTF-8 (ED A0 80)", [0xed, 0xa0, 0x80]],
    ["a code point above U+10FFFF (F4 90 80 80)", [0xf4, 0x90, 0x80, 0x80]],
    ["a truncated sequence (E2 82)", [0xe2, 0x82]],
    ["a stray continuation byte (80)", [0x80]],
  ])("refuses %s inside a string as malformed, without repairing it to U+FFFD", (_label, bytes) => {
    const document = new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, ...bytes, 0x22, 0x7d]); // {"a":"<bytes>"}
    expect(parseStrictJson(document)).toEqual({ ok: false, reason: "malformed" });
  });

  it("refuses an invalid byte in a member name and outside any string", () => {
    expect(parseStrictJson(new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]))).toEqual({ ok: false, reason: "malformed" });
    expect(parseStrictJson(new Uint8Array([0x7b, 0x7d, 0xff]))).toEqual({ ok: false, reason: "malformed" });
  });

  it("refuses a byte order mark instead of skipping it", () => {
    expect(parseStrictJson(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]))).toEqual({ ok: false, reason: "malformed" });
  });

  it("refuses invalid UTF-8 even where a repeated key comes first", () => {
    const bytes = new Uint8Array([...enc.encode('{"a":1,"a":2,"b":"'), 0xff, 0x22, 0x7d]);
    expect(parseStrictJson(bytes)).toEqual({ ok: false, reason: "malformed" });
  });

  it("accepts valid multi-byte UTF-8 in names and values", () => {
    expect(reason('{"\u00e9\u20ac\ud83d\ude00":"\u00e9\u20ac\ud83d\ude00"}')).toBe("ok");
  });
});

describe("strict JSON: depth", () => {
  // The relay checks the depth of every value, scalars included, with the document itself at
  // depth 0 (jsonutil.go, walkJSON): a value lying inside more than 16 containers is refused.
  const nest = (levels: number, inner: string) => "[".repeat(levels) + inner + "]".repeat(levels);

  it("accepts a scalar inside 16 containers and refuses one inside 17", () => {
    expect(MAX_JSON_DEPTH).toBe(16);
    expect(reason(nest(16, "1"))).toBe("ok");
    expect(reason(nest(17, "1"))).toBe("malformed");
  });

  it("accepts an empty container at depth 16 and refuses one at depth 17", () => {
    expect(reason(nest(17, ""))).toBe("ok");
    expect(reason(nest(18, ""))).toBe("malformed");
  });

  it("counts objects and arrays alike", () => {
    const objects = (levels: number) => '{"a":'.repeat(levels) + "1" + "}".repeat(levels);
    expect(reason(objects(16))).toBe("ok");
    expect(reason(objects(17))).toBe("malformed");
    expect(reason('{"a":' + nest(15, "1") + "}")).toBe("ok");
    expect(reason('{"a":' + nest(16, "1") + "}")).toBe("malformed");
  });

  it("refuses a very deep document without exhausting the stack", () => {
    expect(reason(nest(8192, ""))).toBe("malformed");
    expect(reason("[".repeat(100_000))).toBe("malformed");
  });

  it("reports a repeated key found before the too deep value, and the depth first when it comes first", () => {
    expect(reason('{"a":1,"a":2,"b":' + nest(17, "1") + "}")).toBe("duplicate_key");
    expect(reason('{"b":' + nest(17, "1") + ',"a":1,"a":2}')).toBe("malformed");
  });
});

describe("strict JSON: scale", () => {
  it("reads a body of the largest envelope size with many members quickly and exactly", () => {
    const members = Array.from({ length: 400 }, (_, i) => `"k${String(i)}":"${"x".repeat(10)}"`).join(",");
    const text = `{${members}}`;
    expect(read(text).ok).toBe(true);
    expect(reason(`{${members},"k399":1}`)).toBe("duplicate_key");
  });
});
