// The strict JSON reading of relay.v1 (contract README, section 1 "JSON" and section 6.1 step one).
//
// The edge worker and the relay verify the same signed bytes and must never disagree about what
// they say. The platform's own parser keeps the last of two equal keys and cannot report the
// repeat, so the worker reads the body with this scanner instead. It implements the rules of the relay's `checkStrictJSON`
// (internal/core/jsonutil.go) that decide step one:
//
//   - the bytes are valid UTF-8 (no repair into U+FFFD, and a byte order mark is not skipped);
//   - they are exactly one JSON value, in the grammar of RFC 8259, with nothing after it;
//   - no object repeats a key at any depth, compared after unescaping (`"pub"` and `"pub"` are
//     one key), and member names are compared exactly, letter case included;
//   - no value lies deeper than 16 containers.
//
// Failures are the contract's reasons: `malformed` or `duplicate_key`. Like the relay, a grammar
// error anywhere wins over a repeated key or a depth violation found earlier in the same document,
// because the relay validates the whole text before it walks it.
//
// The scanner is iterative, so a hostile document cannot exhaust the stack, and it has no
// dependency. It keeps no state between calls.

/** The deepest nesting accepted: a value inside more than this many containers is refused. */
export const MAX_JSON_DEPTH = 16;

export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;

/** An object keeps its members in a Map, so a member named `__proto__` is only a member. */
export type JsonObject = ReadonlyMap<string, JsonValue>;

export type StrictJsonFailure = "malformed" | "duplicate_key";

export type StrictJson = { ok: true; value: JsonValue } | { ok: false; reason: StrictJsonFailure };

/** Thrown inside the scanner for a grammar error; never escapes `parseStrictJson`. */
class SyntaxFailure extends Error {}

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const HEX4 = /[0-9a-fA-F]{4}/y;

const ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  "\\": "\\",
  "/": "/",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};

type Container =
  | { kind: "array"; items: JsonValue[] }
  | { kind: "object"; members: Map<string, JsonValue>; key: string };

function isWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

/**
 * Replaces each lone surrogate with U+FFFD. The relay's decoder does this to an escape such as
 * `\ud800`, so two keys that differ only in which lone surrogate they spell are one key there.
 */
function repairSurrogates(text: string): string {
  const replacement = String.fromCharCode(0xfffd);
  let result = "";
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        result += text.slice(i, i + 2);
        i += 1;
      } else {
        result += replacement;
      }
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      result += replacement;
    } else {
      result += text.charAt(i);
    }
  }
  return result;
}

class Scanner {
  private pos = 0;
  /** The first repeated key or depth violation in document order, reported if the grammar holds. */
  semantic: StrictJsonFailure | null = null;

  constructor(private readonly text: string) {}

  run(): JsonValue {
    const stack: Container[] = [];
    let root: JsonValue | undefined;
    let wantValue = true;

    const deliver = (value: JsonValue): void => {
      const top = stack[stack.length - 1];
      if (top === undefined) {
        root = value;
      } else if (top.kind === "array") {
        top.items.push(value);
      } else {
        top.members.set(top.key, value);
      }
    };

    for (;;) {
      this.skipWhitespace();
      if (wantValue) {
        wantValue = false;
        if (stack.length > MAX_JSON_DEPTH) {
          this.semantic ??= "malformed";
        }
        const code = this.peek();
        if (code === 0x7b) {
          // {
          this.pos += 1;
          this.skipWhitespace();
          const members = new Map<string, JsonValue>();
          if (this.peek() === 0x7d) {
            this.pos += 1;
            deliver(members);
          } else {
            stack.push({ kind: "object", members, key: this.readKey(members) });
            wantValue = true;
          }
        } else if (code === 0x5b) {
          // [
          this.pos += 1;
          this.skipWhitespace();
          if (this.peek() === 0x5d) {
            this.pos += 1;
            deliver([]);
          } else {
            stack.push({ kind: "array", items: [] });
            wantValue = true;
          }
        } else {
          deliver(this.readScalar());
        }
        continue;
      }

      // After a value: end of the document, a separator, or the closing bracket.
      const top = stack[stack.length - 1];
      if (top === undefined) {
        if (this.pos !== this.text.length) {
          throw new SyntaxFailure("data after the first value");
        }
        if (root === undefined) {
          throw new SyntaxFailure("no value");
        }
        return root;
      }
      const code = this.peek();
      if (code === 0x2c) {
        // ,
        this.pos += 1;
        this.skipWhitespace();
        if (top.kind === "object") {
          top.key = this.readKey(top.members);
        }
        wantValue = true;
      } else if (code === (top.kind === "array" ? 0x5d : 0x7d)) {
        this.pos += 1;
        stack.pop();
        deliver(top.kind === "array" ? top.items : top.members);
      } else {
        throw new SyntaxFailure("expected , or a closing bracket");
      }
    }
  }

  private peek(): number {
    return this.pos < this.text.length ? this.text.charCodeAt(this.pos) : -1;
  }

  private skipWhitespace(): void {
    while (this.pos < this.text.length && isWhitespace(this.text.charCodeAt(this.pos))) {
      this.pos += 1;
    }
  }

  /** Reads `"name" :` and records a repeat of a name already in `members`. */
  private readKey(members: ReadonlyMap<string, JsonValue>): string {
    if (this.peek() !== 0x22) {
      throw new SyntaxFailure("expected a member name");
    }
    const key = repairSurrogates(this.readString());
    this.skipWhitespace();
    if (this.peek() !== 0x3a) {
      throw new SyntaxFailure("expected :");
    }
    this.pos += 1;
    if (members.has(key)) {
      this.semantic ??= "duplicate_key";
    }
    return key;
  }

  private readString(): string {
    this.pos += 1; // the opening quote
    let result = "";
    let start = this.pos;
    for (;;) {
      if (this.pos >= this.text.length) {
        throw new SyntaxFailure("unterminated string");
      }
      const code = this.text.charCodeAt(this.pos);
      if (code === 0x22) {
        result += this.text.slice(start, this.pos);
        this.pos += 1;
        return result;
      }
      if (code < 0x20) {
        throw new SyntaxFailure("control character in a string");
      }
      if (code !== 0x5c) {
        this.pos += 1;
        continue;
      }
      result += this.text.slice(start, this.pos);
      const letter = this.text[this.pos + 1] ?? "";
      if (letter === "u") {
        HEX4.lastIndex = this.pos + 2;
        const digits = HEX4.exec(this.text);
        if (digits === null) {
          throw new SyntaxFailure("bad \\u escape");
        }
        result += String.fromCharCode(Number.parseInt(digits[0], 16));
        this.pos += 6;
      } else {
        const simple = ESCAPES[letter];
        if (simple === undefined) {
          throw new SyntaxFailure("bad escape");
        }
        result += simple;
        this.pos += 2;
      }
      start = this.pos;
    }
  }

  private readScalar(): JsonValue {
    const code = this.peek();
    if (code === 0x22) {
      return this.readString();
    }
    const rest = (word: string): boolean => this.text.startsWith(word, this.pos);
    if (rest("true")) {
      this.pos += 4;
      return true;
    }
    if (rest("false")) {
      this.pos += 5;
      return false;
    }
    if (rest("null")) {
      this.pos += 4;
      return null;
    }
    NUMBER.lastIndex = this.pos;
    const number = NUMBER.exec(this.text);
    if (number === null) {
      throw new SyntaxFailure("not a value");
    }
    this.pos += number[0].length;
    return Number(number[0]);
  }
}

/**
 * Reads `bytes` as one strict JSON value. A document that is not valid UTF-8 or not valid JSON is
 * `malformed`; one that repeats an object key (at any depth, after unescaping) is `duplicate_key`;
 * one with a value deeper than {@link MAX_JSON_DEPTH} containers is `malformed`.
 */
export function parseStrictJson(bytes: Uint8Array): StrictJson {
  let text: string;
  try {
    // `ignoreBOM: true` keeps a leading U+FEFF in the text, where the grammar then refuses it.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  const scanner = new Scanner(text);
  try {
    const value = scanner.run();
    return scanner.semantic === null ? { ok: true, value } : { ok: false, reason: scanner.semantic };
  } catch (error) {
    if (error instanceof SyntaxFailure) {
      return { ok: false, reason: "malformed" };
    }
    throw error;
  }
}
