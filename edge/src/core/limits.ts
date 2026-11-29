// Keys under which the limiters count. A key is the only thing a limiter ever sees.

/** Per-IP key. The IP is only ever a key: never logged, stored or forwarded. */
export function ipLimitKey(clientAddress: string | null): string {
  return `ip:${clientAddress ?? "unknown"}`;
}

/**
 * Per-server key. Only called for an envelope whose signature verified, so a request that merely
 * names a server's public key can never spend that server's budget.
 */
export function serverLimitKey(appId: string, serverId: string): string {
  return `server:${appId}:${serverId}`;
}
