export type BodyRead = { ok: true; bytes: Uint8Array } | { ok: false; reason: "too_large" };

/** Declared length check: a cheap early refusal before a single body byte is read. */
export function declaredLengthExceeds(headerValue: string | null, maxBytes: number): boolean {
  if (headerValue === null) {
    return false;
  }
  if (!/^\d+$/.test(headerValue)) {
    // A non-numeric length is not trusted; the streaming cap below still applies.
    return false;
  }
  return Number(headerValue) > maxBytes;
}

/** Reads a body but stops as soon as it is larger than `maxBytes`. The rest is cancelled. */
export async function readCapped(stream: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<BodyRead> {
  if (stream === null) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel();
      return { ok: false, reason: "too_large" };
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return { ok: true, bytes };
}
