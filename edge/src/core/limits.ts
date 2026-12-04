// Keys under which the limiters count. A key is the only thing a limiter ever sees, and the limiter
// is a Cloudflare service that holds its counters for a time this code does not control. So a key is
// never a raw address or a raw server id: it is a keyed hash made by the KeyHasher port, whose secret
// only the Worker holds.

import type { KeyHasher } from "./ports.js";

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseIpv4(text: string): number[] | null {
  const match = IPV4.exec(text);
  if (match === null) {
    return null;
  }
  const octets = match.slice(1).map(Number);
  return octets.every((octet) => octet <= 255) ? octets : null;
}

/** The eight 16-bit groups of an IPv6 address in any textual form, or null when it is not one. */
function parseIpv6(text: string): number[] | null {
  const zone = text.indexOf("%");
  const address = zone === -1 ? text : text.slice(0, zone);
  if (!address.includes(":")) {
    return null;
  }
  const halves = address.split("::");
  if (halves.length > 2) {
    return null;
  }
  const toGroups = (part: string): number[] | null => {
    if (part === "") {
      return [];
    }
    const groups: number[] = [];
    const pieces = part.split(":");
    for (const [index, piece] of pieces.entries()) {
      const tail = parseIpv4(piece);
      if (tail !== null) {
        // A dotted IPv4 tail is only valid as the last piece.
        if (index !== pieces.length - 1) {
          return null;
        }
        groups.push(((tail[0] ?? 0) << 8) | (tail[1] ?? 0), ((tail[2] ?? 0) << 8) | (tail[3] ?? 0));
      } else if (/^[0-9a-fA-F]{1,4}$/.test(piece)) {
        groups.push(Number.parseInt(piece, 16));
      } else {
        return null;
      }
    }
    return groups;
  };
  const head = toGroups(halves[0] ?? "");
  const rest = halves.length === 2 ? toGroups(halves[1] ?? "") : [];
  if (head === null || rest === null) {
    return null;
  }
  if (halves.length === 1) {
    return head.length === 8 ? head : null;
  }
  const missing = 8 - head.length - rest.length;
  // "::" stands for at least one group of zeros.
  return missing >= 1 ? [...head, ...new Array<number>(missing).fill(0), ...rest] : null;
}

/**
 * The part of a client address one limiter counts for. An IPv4 address counts as itself. An IPv6
 * address counts as its /64: an ordinary subscriber is handed a whole /64, so counting the full
 * address would give one client as many buckets as it likes. An IPv4-mapped IPv6 address
 * (`::ffff:a.b.c.d`) counts as the IPv4 address it carries. An address that does not parse is kept
 * as it is, and it is hashed like any other.
 */
export function ipCountingUnit(address: string): string {
  const v4 = parseIpv4(address);
  if (v4 !== null) {
    return address;
  }
  const groups = parseIpv6(address);
  if (groups === null) {
    return address;
  }
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [number, number, number, number, number, number, number, number];
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return `${String(g6 >> 8)}.${String(g6 & 0xff)}.${String(g7 >> 8)}.${String(g7 & 0xff)}`;
  }
  return `${[g0, g1, g2, g3].map((group) => group.toString(16)).join(":")}::/64`;
}

/** Per-IP key: a keyed hash of the counting unit of the address. The raw address is never handed to a limiter. */
export function ipLimitKey(hasher: KeyHasher, clientAddress: string | null): Promise<string> {
  return hasher.hash("ip", [clientAddress === null ? "unknown" : ipCountingUnit(clientAddress)]);
}

/**
 * Key of the tighter limiter that guards the routes which cost the relay a function call. The same
 * counting unit as `ipLimitKey`, in its own key space, because the two limiters never share a bucket.
 */
export function publicRouteLimitKey(hasher: KeyHasher, clientAddress: string | null): Promise<string> {
  return hasher.hash("ip", ["public", clientAddress === null ? "unknown" : ipCountingUnit(clientAddress)]);
}

/**
 * Per-server key: a keyed hash of the app and the server id. Only called for an envelope whose
 * signature verified, so a request that merely names a server's public key can never spend that
 * server's budget.
 */
export function serverLimitKey(hasher: KeyHasher, appId: string, serverId: string): Promise<string> {
  return hasher.hash("server", [appId, serverId]);
}
