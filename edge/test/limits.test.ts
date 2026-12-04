import { describe, expect, it } from "vitest";
import { ipCountingUnit, ipLimitKey } from "../src/core/limits.js";
import { parseConfig } from "../src/core/config.js";
import { generateTestKey, get, post, pushRequest, rawConfig, rig, testHasher } from "./helpers.js";

describe("the unit one IP limiter counts for", () => {
  it("keeps an IPv4 address as it is", () => {
    expect(ipCountingUnit("203.0.113.7")).toBe("203.0.113.7");
    expect(ipCountingUnit("198.51.100.9")).toBe("198.51.100.9");
  });

  it("counts every address of one /64 as one client, in every textual form", () => {
    const unit = ipCountingUnit("2001:db8:1234:5678:1:2:3:4");
    expect(unit).toBe("2001:db8:1234:5678::/64");
    for (const same of [
      "2001:db8:1234:5678:ffff:ffff:ffff:ffff",
      "2001:0db8:1234:5678:0000:0000:0000:0001",
      "2001:DB8:1234:5678::1",
      "2001:db8:1234:5678::",
      "2001:db8:1234:5678:0:0:0:1%eth0",
    ]) {
      expect(ipCountingUnit(same), same).toBe(unit);
    }
  });

  it("tells two different /64 prefixes apart", () => {
    expect(ipCountingUnit("2001:db8:1234:5678::1")).not.toBe(ipCountingUnit("2001:db8:1234:5679::1"));
    expect(ipCountingUnit("2001:db8:1234:5678::1")).not.toBe(ipCountingUnit("2001:db8:1235:5678::1"));
  });

  it("reads a compressed prefix with the same value as its full form", () => {
    expect(ipCountingUnit("2001:db8::1")).toBe(ipCountingUnit("2001:0db8:0000:0000:0000:0000:0000:0001"));
    expect(ipCountingUnit("::1")).toBe("0:0:0:0::/64");
    expect(ipCountingUnit("::")).toBe("0:0:0:0::/64");
  });

  it("counts an IPv4-mapped IPv6 address as the IPv4 address it carries", () => {
    expect(ipCountingUnit("::ffff:203.0.113.7")).toBe("203.0.113.7");
    expect(ipCountingUnit("::FFFF:cb00:7107")).toBe("203.0.113.7");
    expect(ipCountingUnit("0:0:0:0:0:ffff:203.0.113.7")).toBe("203.0.113.7");
  });

  it("keeps a value that is no address as it is, to be hashed like any other", () => {
    for (const odd of ["unknown", "", "1.2.3", "300.1.1.1", "2001:db8::1::2", "2001:db8:1:2:3:4:5:6:7", "g::1", "1:2:3:4:5:6:7:1.2.3.4"]) {
      expect(ipCountingUnit(odd), odd).toBe(odd);
    }
  });

  it("hashes the counting unit, so addresses of one /64 share a key and an IPv4 address keeps its own", async () => {
    const a = await ipLimitKey(testHasher, "2001:db8:1234:5678::1");
    const b = await ipLimitKey(testHasher, "2001:db8:1234:5678:dead:beef:0:2");
    expect(a).toBe(b);
    expect(await ipLimitKey(testHasher, "203.0.113.7")).toBe(await testHasher.hash("ip", ["203.0.113.7"]));
    expect(await ipLimitKey(testHasher, null)).toBe(await testHasher.hash("ip", ["unknown"]));
  });
});

describe("one IPv6 /64 against the router", () => {
  it("gives every address of a /64 the same bucket and never hands out the address", async () => {
    const calls: string[] = [];
    for (const address of ["2001:db8:aaaa:bbbb::1", "2001:db8:aaaa:bbbb::2", "2001:db8:aaaa:bbbb:1:2:3:4"]) {
      const r = rig({ address });
      await r.handle(post("/v1/challenge"));
      calls.push(...r.limiters.ip.calls);
    }
    expect(new Set(calls).size).toBe(1);
    expect(calls.join()).not.toContain("2001");
  });
});

describe("tighter per-address bucket of the unsigned routes", () => {
  it("is optional: a deployment without the binding counts only the general bucket", async () => {
    const r = rig();
    expect((await r.handle(post("/v1/challenge"))).status).toBe(200);
    expect(r.limiters.ipPublic).toBeUndefined();
  });

  it("is counted for challenge, register, app info and health, but never for push", async () => {
    const r = rig({ publicLimiter: true });
    await r.handle(post("/v1/challenge"));
    await r.handle(post("/v1/register"));
    await r.handle(get("/v1/apps/test-app"));
    await r.handle(get("/healthz"));
    expect(r.limiters.ipPublic?.calls).toHaveLength(4);
    await r.handle(await pushRequest(await generateTestKey()));
    expect(r.limiters.ipPublic?.calls).toHaveLength(4);
    expect(r.limiters.ip.calls).toHaveLength(5);
  });

  it("refuses with rate_limited and sends nothing upstream once the bucket is spent", async () => {
    const r = rig({ publicLimiter: true });
    if (r.limiters.ipPublic !== undefined) {
      r.limiters.ipPublic.limit = () => Promise.resolve({ success: false });
    }
    const response = await r.handle(post("/v1/register"));
    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({ result: "rate_limited", retry_after: 60 });
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("fails closed when the bucket cannot answer", async () => {
    const r = rig({ publicLimiter: true });
    if (r.limiters.ipPublic !== undefined) {
      r.limiters.ipPublic.limit = () => Promise.reject(new Error("down"));
    }
    expect((await r.handle(post("/v1/challenge"))).status).toBe(503);
    expect(r.upstream.requests).toHaveLength(0);
  });

  it("keys the bucket by a keyed hash in its own key space, never by the address", async () => {
    const r = rig({ publicLimiter: true, address: "198.51.100.9" });
    await r.handle(post("/v1/challenge"));
    expect(r.limiters.ipPublic?.calls).toEqual([await testHasher.hash("ip", ["public", "198.51.100.9"])]);
    expect(r.limiters.ipPublic?.calls[0]).not.toBe(r.limiters.ip.calls[0]);
  });

  it("takes its own window from the configuration and defaults to the window of the general bucket", () => {
    expect(parseConfig(rawConfig()).limitPeriods.ipPublic).toBe(60);
    const own = parseConfig(rawConfig({ limit_periods: { ip: 60, ip_public: 10, server: { normal: 60, time_sensitive: 10, critical: 60 } } }));
    expect(own.limitPeriods.ipPublic).toBe(10);
    expect(() =>
      parseConfig(rawConfig({ limit_periods: { ip: 60, ip_public: 30, server: { normal: 60, time_sensitive: 10, critical: 60 } } })),
    ).toThrow(/ip_public/);
  });
});
