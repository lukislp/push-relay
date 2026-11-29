// Header handling by allowlist: a header reaches the relay only if the configuration names it.
// New identifying headers that a proxy or platform invents tomorrow are therefore dropped by
// default.

/** Response headers handed back to the caller. Everything else the relay sends is dropped. */
export const RESPONSE_HEADER_ALLOWLIST: readonly string[] = ["content-type", "retry-after"];

export function pickHeaders(source: Headers, allowed: readonly string[]): Headers {
  const result = new Headers();
  for (const name of allowed) {
    const value = source.get(name);
    if (value !== null) {
      result.set(name, value);
    }
  }
  return result;
}
