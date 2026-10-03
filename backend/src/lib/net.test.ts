import { describe, it, expect, afterEach, beforeEach, afterAll } from "vitest";
import { getLanUrls, resolveServerUrl, backendPort, configuredPublicUrl, agentServerOrigins, isAllowedServerOrigin } from "./net.js";
import type { NetworkInterfaceInfo } from "node:os";

// .env (SERVER_URL=http://192.168.1.130:3001) leaks into process.env when any
// suite imports main.ts (dotenv/config) under fileParallelism:false. These
// tests assert Host-pinning / "unset" behavior, so isolate every case from
// the ambient env or they flake depending on suite order.
const savedEnv = { SERVER_URL: process.env.SERVER_URL, VMR_PUBLIC_URL: process.env.VMR_PUBLIC_URL };
beforeEach(() => {
  delete process.env.VMR_PUBLIC_URL;
  delete process.env.SERVER_URL;
});
afterAll(() => {
  if (savedEnv.SERVER_URL !== undefined) process.env.SERVER_URL = savedEnv.SERVER_URL;
  else delete process.env.SERVER_URL;
  if (savedEnv.VMR_PUBLIC_URL !== undefined) process.env.VMR_PUBLIC_URL = savedEnv.VMR_PUBLIC_URL;
  else delete process.env.VMR_PUBLIC_URL;
});

function nic(address: string, family: string = "IPv4", internal = false, extra: any = {}): NetworkInterfaceInfo {
  return { address, family: family as any, internal, netmask: "255.255.255.0", mac: "00:00:00:00:00:00", cidr: `${address}/24`, ...extra } as any;
}

describe("getLanUrls", () => {
  it("filters loopback, internal, link-local and IPv6; private first; dedupes", () => {
    const { urls, primary } = getLanUrls(3001, {
      lo: [nic("127.0.0.1", "IPv4", true)],
      eth0: [nic("192.168.1.17"), nic("fe80::1", "IPv6")],
      wifi: [nic("192.168.1.17"), nic("169.254.83.107")],
      pub: [nic("203.0.113.9")],
    } as any);
    const ips = urls.map(u => u.ip);
    expect(ips).toContain("192.168.1.17");
    expect(ips).toContain("203.0.113.9");
    expect(ips).not.toContain("127.0.0.1");
    expect(ips).not.toContain("169.254.83.107");
    expect(ips).not.toContain("fe80::1");
    expect(ips.filter(i => i === "192.168.1.17").length).toBe(1);
    expect(urls[0].ip).toBe("192.168.1.17"); // private first
    expect(primary).toBe("http://192.168.1.17:3001");
    expect(urls.find(u => u.ip === "192.168.1.17")!.iface).toBe("eth0");
  });

  it("falls back to localhost when no usable interface", () => {
    const { urls, primary } = getLanUrls(3001, { lo: [nic("127.0.0.1", "IPv4", true)] } as any);
    expect(urls).toEqual([]);
    expect(primary).toBe("http://localhost:3001");
  });

  it("demotes virtual/host-only NICs below physical LAN (VirtualBox OUI + names)", () => {
    const { urls, primary } = getLanUrls(3001, {
      // enumeration order puts the useless ones first, like on Windows
      "Ethernet 2": [nic("192.168.56.1", "IPv4", false, { mac: "0A:00:27:00:00:04" })],
      "vEthernet (WSL)": [nic("172.20.16.1", "IPv4", false, { mac: "00:15:5D:01:02:03" })],
      "Wi-Fi": [nic("192.168.1.14", "IPv4", false, { mac: "66:A5:4E:AF:D6:95" })],
    } as any);
    expect(urls.map(u => u.ip)).toEqual(["192.168.1.14", "192.168.56.1", "172.20.16.1"]);
    expect(primary).toBe("http://192.168.1.14:3001");
  });
});

describe("resolveServerUrl", () => {
  const req = (host: string, query: any = {}) => ({ protocol: "http", get: () => host, query });
  it("explicit ?serverUrl= wins (trailing slash trimmed)", () => {
    expect(resolveServerUrl(req("localhost:3001", { serverUrl: "http://192.168.1.17:3001/" }), 3001)).toBe("http://192.168.1.17:3001");
  });
  it("keeps a real hostname untouched", () => {
    expect(resolveServerUrl(req("vmr.corp.local:3001"), 3001)).toBe("http://vmr.corp.local:3001");
  });
  it("replaces loopback host with primary LAN url, never localhost", () => {
    for (const h of ["localhost:3000", "127.0.0.1:3001", "[::1]:3001"]) {
      const u = resolveServerUrl(req(h), 3001);
      expect(u).not.toMatch(/localhost|127\.0\.0\.1|\[::1\]/);
      expect(u).toMatch(/^http:\/\/\d+\.\d+\.\d+\.\d+:3001$/);
    }
  });
});

describe("backendPort", () => {
  it("defaults to 3001 on garbage", () => {
    const prev = process.env.PORT;
    process.env.PORT = "abc";
    expect(backendPort()).toBe(3001);
    if (prev === undefined) delete process.env.PORT; else process.env.PORT = prev;
  });
});

describe("configuredPublicUrl (S10: bundle URLs prefer configured origin over Host)", () => {
  afterEach(() => {
    delete process.env.VMR_PUBLIC_URL;
    delete process.env.SERVER_URL;
  });
  const req = (host: string, query: any = {}) => ({ protocol: "http", get: () => host, query });
  it("unset env keeps historical behavior (Host wins when non-loopback)", () => {
    expect(configuredPublicUrl()).toBeNull();
    expect(resolveServerUrl(req("vmr.corp.local:3001"), 3001)).toBe("http://vmr.corp.local:3001");
  });
  it("VMR_PUBLIC_URL pins the origin (Host ignored, loopback fallback bypassed)", () => {
    process.env.VMR_PUBLIC_URL = "https://vmr.example.com:3001/";
    expect(configuredPublicUrl()).toBe("https://vmr.example.com:3001");
    expect(resolveServerUrl(req("evil.example:3001"), 3001)).toBe("https://vmr.example.com:3001");
    expect(resolveServerUrl(req("localhost:3001"), 3001)).toBe("https://vmr.example.com:3001");
  });
  it("SERVER_URL is the legacy alias; VMR_PUBLIC_URL wins over it", () => {
    process.env.SERVER_URL = "http://10.9.9.9:3001";
    expect(resolveServerUrl(req("vmr.corp.local:3001"), 3001)).toBe("http://10.9.9.9:3001");
    process.env.VMR_PUBLIC_URL = "https://pinned.example:3001";
    expect(resolveServerUrl(req("vmr.corp.local:3001"), 3001)).toBe("https://pinned.example:3001");
  });
  it("explicit ?serverUrl= still wins over the configured URL", () => {
    process.env.VMR_PUBLIC_URL = "https://pinned.example:3001";
    expect(resolveServerUrl(req("h:3001", { serverUrl: "http://10.9.9.9:3001/" }), 3001)).toBe("http://10.9.9.9:3001");
  });
  it("garbage configured values read as unset (never a broken origin)", () => {
    for (const bad of ["not-a-url", "ftp://x/y", ""]) {
      process.env.VMR_PUBLIC_URL = bad;
      delete process.env.SERVER_URL;
      expect(configuredPublicUrl()).toBeNull();
    }
    expect(resolveServerUrl(req("vmr.corp.local:3001"), 3001)).toBe("http://vmr.corp.local:3001");
  });
  // P1 Task 33: the deployment contract (lib/deploy-contract.ts) refuses to BOOT a
  // production deployment whose public origin is plain http. This seam keeps every
  // reader fail-closed on its own, so nothing can hand the fleet or an installer a
  // plaintext origin in a TLS deployment even if it is reached before/without the
  // boot gate.
  it("production never hands out a plaintext configured origin", () => {
    const savedNodeEnv = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = "production";
      process.env.VMR_PUBLIC_URL = "http://vmr.example.com:3001";
      expect(configuredPublicUrl()).toBeNull();
      expect(agentServerOrigins()).toEqual([]); // fail closed, not downgraded
      expect(() => resolveServerUrl(req("vmr.corp.local:3001"), 3001)).toThrow(/not configured/i);
      process.env.VMR_PUBLIC_URL = "https://vmr.example.com:3001";
      expect(configuredPublicUrl()).toBe("https://vmr.example.com:3001");
      expect(agentServerOrigins()).toEqual(["https://vmr.example.com:3001"]);
    } finally {
      if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = savedNodeEnv;
    }
  });
});

// AG-007: agentServerOrigins is the ONE seam that hands server origins to an
// agent (heartbeat advertisement, /server-urls, installer failover list). It
// must be a single pinned set - never a mix of the configured origin and
// discovered LAN addresses, and never an http entry behind an https primary.
describe("agentServerOrigins (AG-007: the origin list an agent may be told about)", () => {
  const lanIfaces = {
    lo: [nic("127.0.0.1", "IPv4", true)],
    eth0: [nic("192.168.1.17")],
    eth1: [nic("10.9.9.4")],
  } as any;
  it("configured origin is the whole list (a configured origin is an allow-list of one)", () => {
    process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443";
    expect(agentServerOrigins(3001, lanIfaces)).toEqual(["https://vmr.example.com:8443"]);
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    expect(agentServerOrigins(3001, lanIfaces)).toEqual(["https://vmr.example.com:8443"]);
  });
  it("a TLS primary never yields an http LAN fallback", () => {
    process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443/ignored/path?q=1";
    const got = agentServerOrigins(3001, lanIfaces);
    expect(got.some(u => u.startsWith("http://"))).toBe(false);
  });
  it("unconfigured development keeps LAN discovery (loopback-only host still answers)", () => {
    expect(agentServerOrigins(3001, lanIfaces).every(u => u.startsWith("http://"))).toBe(true);
    const bare = agentServerOrigins(3001, { lo: [nic("127.0.0.1", "IPv4", true)] } as any);
    expect(bare).toEqual(["http://localhost:3001"]);
  });
  it("production without a configured origin hands out nothing (fail closed)", () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      expect(agentServerOrigins(3001, lanIfaces)).toEqual([]);
    } finally {
      if (prev === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prev;
    }
  });
});

// isAllowedServerOrigin is the server-side twin of the agent's Go gate: the
// exact-origin comparison (scheme + host + effective port) plus the
// TLS-primary rule. A spelling trick must never read as the pinned origin.
describe("isAllowedServerOrigin", () => {
  const configured = ["https://vmr.example.com:8443"];
  it("accepts the configured origin in any equivalent spelling", () => {
    for (const ok of ["https://vmr.example.com:8443", "https://VMR.Example.com:8443/", "https://vmr.example.com:8443/api/v1"]) {
      expect(isAllowedServerOrigin(ok, configured, "https")).toBe(true);
    }
  });
  it("rejects a different host, port, scheme or credentials", () => {
    for (const bad of [
      "https://evil.example.com:8443",
      "https://vmr.example.com:9443",
      "http://vmr.example.com:8443",
      "https://vmr.example.com:8443.evil.com",
      "https://user:pw@vmr.example.com:8443",
      "not a url",
      "file:///etc/passwd",
      null,
      42,
    ]) {
      expect(isAllowedServerOrigin(bad as any, configured, "https")).toBe(false);
    }
  });
  it("an https primary never admits an http candidate; an http primary keeps its http fallback", () => {
    expect(isAllowedServerOrigin("http://vmr.example.com:8443", ["http://vmr.example.com:8443"], "https")).toBe(false);
    expect(isAllowedServerOrigin("http://vmr.example.com:8443", ["http://vmr.example.com:8443"], "http")).toBe(true);
    // An http primary does not make an UNCONFIGURED https origin allowed.
    expect(isAllowedServerOrigin("https://other.example:8443", ["http://vmr.example.com:8443"], "http")).toBe(false);
    // Rotation up to a configured TLS entry stays legal behind an http primary.
    const mixed = ["http://a.example:3001", "https://b.example:8443"];
    expect(isAllowedServerOrigin("https://b.example:8443", mixed, "http")).toBe(true);
    expect(isAllowedServerOrigin("https://b.example:8443", mixed, "https")).toBe(true);
    // ...but the plaintext entry of a mixed list is dropped once the primary is TLS.
    expect(isAllowedServerOrigin("http://a.example:3001", mixed, "https")).toBe(false);
  });
});
