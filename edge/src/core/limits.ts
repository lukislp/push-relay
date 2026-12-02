// Keys under which the limiters count. A key is the only thing a limiter ever sees, and the limiter
// is a Cloudflare service that holds its counters for a time this code does not control. So a key is
// never a raw address or a raw server id: it is a keyed hash made by the KeyHasher port, whose secret
// only the Worker holds.

import type { KeyHasher } from "./ports.js";

/** Per-IP key: a keyed hash of the address. The raw address is never handed to a limiter. */
export function ipLimitKey(hasher: KeyHasher, clientAddress: string | null): Promise<string> {
  return hasher.hash("ip", [clientAddress ?? "unknown"]);
}

/**
 * Per-server key: a keyed hash of the app and the server id. Only called for an envelope whose
 * signature verified, so a request that merely names a server's public key can never spend that
 * server's budget.
 */
export function serverLimitKey(hasher: KeyHasher, appId: string, serverId: string): Promise<string> {
  return hasher.hash("server", [appId, serverId]);
}
