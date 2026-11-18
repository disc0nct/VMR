import { describe, it, expect, afterEach, beforeEach, afterAll } from "vitest";
import { getLanUrls, resolveServerUrl, backendPort, configuredPublicUrl, agentServerOrigins, agentServerAddresses, enrollmentAddresses, enrollmentServerUrls, enrollmentPayload, probeDefaultRouteAddress, isAllowedServerOrigin } from "./net.js";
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

  it("the default-route address ranks first even when a virtual switch is present", () => {
    // The operator's real case: an unplugged Ethernet adapter keeps its static
    // lease, a VMware switch keeps another, and the live link is Wi-Fi. Without
    // the hint the stale static address is primary and the installer bakes an
    // address the target host cannot reach.
    const ifaces = {
      lo: [nic("127.0.0.1", "IPv4", true)],
      eth0: [nic("192.168.1.130")],
      "VMware Network Adapter VMnet8": [nic("192.168.194.1")],
      "Wi-Fi": [nic("172.20.10.3")],
    } as any;
    const noHint = getLanUrls(3001, ifaces);
    expect(noHint.primary).toBe("http://192.168.1.130:3001");
    const hinted = getLanUrls(3001, ifaces, "172.20.10.3");
    expect(hinted.primary).toBe("http://172.20.10.3:3001");
    expect(hinted.urls.map(u => u.ip)).toEqual(["172.20.10.3", "192.168.1.130", "192.168.194.1"]);
    // ordering only — membership is identical
    expect(hinted.urls.map(u => u.ip).sort()).toEqual(noHint.urls.map(u => u.ip).sort());
  });

  it("an unknown or absent default-route hint changes nothing", () => {
    const ifaces = { eth0: [nic("192.168.1.17")], wifi: [nic("10.0.0.9")] } as any;
    const base = getLanUrls(3001, ifaces).urls.map(u => u.ip);
    expect(getLanUrls(3001, ifaces, "203.0.113.9").urls.map(u => u.ip)).toEqual(base);
    expect(getLanUrls(3001, ifaces, null).urls.map(u => u.ip)).toEqual(base);
    expect(getLanUrls(3001, ifaces, "").urls.map(u => u.ip)).toEqual(base);
  });

  it("a virtual adapter that owns the default route is never promoted", () => {
    // Full-tunnel VPN (Tailscale/WireGuard) makes the tunnel the default route.
    // Promoting that source address would hand the fleet an origin no LAN host
    // can reach — the same class of failure the ranking exists to avoid.
    const ifaces = {
      "Tailscale": [nic("100.101.102.103", "IPv4", false, { mac: "00:00:00:00:00:00" })],
      "Wi-Fi": [nic("192.168.1.14")],
    } as any;
    const hinted = getLanUrls(3001, ifaces, "100.101.102.103");
    expect(hinted.primary).toBe("http://192.168.1.14:3001");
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

// The probe is a separate concern from LAN enumeration: it answers "which of my
// adapters is the machine actually using", and its contract is that it can only
// ever RESOLVE (null when it cannot know). A rejection here would be a trap for
// the caller that feeds the ordering.
describe("probeDefaultRouteAddress", () => {
  it("settles within its budget and resolves either a dotted IPv4 or null", async () => {
    const t0 = Date.now();
    const ip = await probeDefaultRouteAddress(500);
    expect(Date.now() - t0).toBeLessThan(2000);
    if (ip !== null) expect(ip).toMatch(/^\d{1,3}(\.\d{1,3}){3}$/);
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

// The enrollment wizard needs the ADDRESSED form (ip + interface) to show an
// operator which NIC a target host can reach. It reads `addresses`, so an entry
// with an empty label is the "()" bug that made a Wi-Fi move look like no IP
// was detected. These assertions are deliberately about the LABEL being
// non-empty, because an empty one is what the UI rendered.
describe("agentServerAddresses (the addressed form the wizard renders)", () => {
  const lanIfaces = {
    lo: [nic("127.0.0.1", "IPv4", true)],
    eth0: [nic("192.168.1.17")],
  } as any;
  it("every discovered entry carries a non-empty ip and iface label", () => {
    const got = agentServerAddresses(3001, lanIfaces);
    expect(got.length).toBeGreaterThan(0);
    for (const a of got) {
      expect(a.url.startsWith("http://")).toBe(true);
      expect(a.ip).toBe("192.168.1.17");
      expect(a.iface).toBe("eth0");
    }
  });
  it("agrees with agentServerOrigins entry for entry (one seam, two shapes)", () => {
    expect(agentServerAddresses(3001, lanIfaces).map(a => a.url)).toEqual(agentServerOrigins(3001, lanIfaces));
  });
  it("a configured origin is labelled with its hostname, never a blank string", () => {
    process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443";
    try {
      const got = agentServerAddresses(3001, lanIfaces);
      expect(got).toEqual([{ url: "https://vmr.example.com:8443", ip: "vmr.example.com", iface: "configured" }]);
    } finally {
      delete process.env.VMR_PUBLIC_URL;
    }
  });
  it("a loopback-only host labels the fallback instead of leaving it blank", () => {
    const bare = agentServerAddresses(3001, { lo: [nic("127.0.0.1", "IPv4", true)] } as any);
    expect(bare).toEqual([{ url: "http://localhost:3001", ip: "localhost", iface: "loopback" }]);
  });
});

// The console enrollment list is NOT the agent allow-list: it may include
// discovered LAN addresses in development (a pinned SERVER_URL from a previous
// network otherwise strands installs after an Ethernet -> Wi-Fi move), but the
// bounds must hold: production never widens, an https origin never gains http.
describe("enrollmentAddresses (what the wizard may offer, and its bounds)", () => {
  const ifaces = {
    lo: [nic("127.0.0.1", "IPv4", true)],
    Ethernet: [nic("192.168.1.130")],
    "Wi-Fi": [nic("172.20.10.3")],
    "VMware Network Adapter VMnet8": [nic("192.168.194.1")],
  } as any;

  it("development offers the configured origin AND the discovered addresses", () => {
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    const got = enrollmentAddresses(3001, ifaces);
    const urls = got.map(a => a.url);
    expect(urls[0]).toBe("http://192.168.1.130:3001"); // no route hint: configured stays first
    expect(urls).toContain("http://172.20.10.3:3001");  // Wi-Fi is offerable
    expect(got.find(a => a.url === "http://192.168.1.130:3001")!.iface).toBe("configured");
    expect(got.find(a => a.url === "http://172.20.10.3:3001")!.iface).toBe("Wi-Fi");
    expect(new Set(urls).size).toBe(urls.length); // configured address is not duplicated
  });

  it("a stale configured lease sinks below the default-route address", () => {
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    const got = enrollmentAddresses(3001, ifaces, "172.20.10.3");
    expect(got[0].url).toBe("http://172.20.10.3:3001");
    expect(got[1].url).toBe("http://192.168.1.130:3001");
  });

  it("an https configured origin never gains plaintext LAN entries", () => {
    // Pin the environment: on a runner whose ambient NODE_ENV=production the
    // production branch returns the same single entry, so the https guard could
    // be deleted and this assertion would still pass.
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = "development";
    try {
      process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443";
      expect(enrollmentAddresses(3001, ifaces).map(a => a.url)).toEqual(["https://vmr.example.com:8443"]);
    } finally {
      if (prev === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prev;
    }
  });

  it("hides host-only/virtual switches while a physical adapter is present", () => {
    // Five options where two are real is how the operator picks the wrong one.
    const got = enrollmentAddresses(3001, ifaces).map(a => a.url);
    expect(got).toContain("http://172.20.10.3:3001");
    expect(got).not.toContain("http://192.168.194.1:3001"); // VMnet8
  });

  it("keeps a virtual adapter when it is the only one there is", () => {
    const onlyVirtual = {
      lo: [nic("127.0.0.1", "IPv4", true)],
      "VMware Network Adapter VMnet8": [nic("192.168.194.1")],
    } as any;
    // Hiding the last remaining entry would leave the wizard with nothing to
    // offer, which is worse than offering an imperfect one.
    expect(enrollmentAddresses(3001, onlyVirtual).map(a => a.url)).toEqual(["http://192.168.194.1:3001"]);
  });

  it("production is the pinned list (no widening, fail closed when unset)", () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443";
      expect(enrollmentAddresses(3001, ifaces).map(a => a.url)).toEqual(["https://vmr.example.com:8443"]);
      delete process.env.VMR_PUBLIC_URL;
      delete process.env.SERVER_URL;
      expect(enrollmentAddresses(3001, ifaces)).toEqual([]);
    } finally {
      if (prev === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prev;
    }
  });

  it("without a configured origin it is the discovered list, minus hidden virtual switches", () => {
    // No pinned origin: the widening list IS the LAN discovery. Virtual
    // switches are dropped only when a physical adapter exists (asserted above),
    // so compare against that filtered view rather than the raw enumeration.
    const physicalOnly = {
      lo: [nic("127.0.0.1", "IPv4", true)],
      Ethernet: [nic("192.168.1.130")],
      "Wi-Fi": [nic("172.20.10.3")],
    } as any;
    expect(enrollmentAddresses(3001, physicalOnly).map(a => a.url))
      .toEqual(agentServerAddresses(3001, physicalOnly).map(a => a.url));
    expect(enrollmentAddresses(3001, ifaces).map(a => a.url)).not.toContain("http://192.168.194.1:3001");
  });
});

// The HTTP payload is ONE ordering decision rendered two ways: `addresses` for
// the wizard, `urls` for every existing consumer. A regression that drops the
// preferred hint (which is the whole point of the hotfix) must fail here — the
// function-level tests above alone would not catch a route that forgets to pass
// the probe result through.
describe("enrollmentServerUrls (the /agent/server-urls payload)", () => {
  const ifaces = {
    lo: [nic("127.0.0.1", "IPv4", true)],
    Ethernet: [nic("192.168.1.130")],
    "Wi-Fi": [nic("172.20.10.3")],
  } as any;

  it("a preferred address moves primary, and urls/addresses agree", () => {
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    const stale = enrollmentServerUrls(3001, ifaces, null);
    expect(stale.primary).toBe("http://192.168.1.130:3001"); // configured first without a hint

    const live = enrollmentServerUrls(3001, ifaces, "172.20.10.3");
    expect(live.primary).toBe("http://172.20.10.3:3001");
    expect(live.urls[0]).toBe(live.primary);
    expect(live.addresses.map(a => a.url)).toEqual(live.urls);
    expect(live.urls).toContain("http://192.168.1.130:3001"); // stale lease still offered, just not primary
  });

  it("states `widening` itself, so the client never infers it from labels", () => {
    // The wizard must not decide "this server honours a custom origin" by
    // reading `iface`: a legacy `{urls: string[]}` payload has no labels, and
    // guessing there appends a parameter a pinned deployment answers 400 to.
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    const prev = process.env.NODE_ENV;
    try {
      delete process.env.NODE_ENV;               // unset is NOT production
      expect(enrollmentServerUrls(3001, ifaces, null).widening).toBe(true);
      process.env.NODE_ENV = "development";
      expect(enrollmentServerUrls(3001, ifaces, null).widening).toBe(true);
      process.env.NODE_ENV = "production";
      expect(enrollmentServerUrls(3001, ifaces, null).widening).toBe(false);
    } finally {
      if (prev === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prev;
    }
  });

  it("an empty list answers an empty primary rather than throwing", () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      delete process.env.VMR_PUBLIC_URL;
      delete process.env.SERVER_URL;
      const r = enrollmentServerUrls(3001, ifaces, null);
      expect(r).toEqual({ urls: [], addresses: [], primary: "", widening: false });
    } finally {
      if (prev === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prev;
    }
  });
});

// The route's whole decision. Before this function existed, the handler called
// `enrollmentServerUrls(..., await probeDefaultRouteAddress())` and DELETING the
// probe argument — the entire ordering feature — left every test green: the
// ordering function and the route were each covered, the line between them was
// not. The injectable probe is what makes that line testable without booting the
// app or mocking modules.
describe("enrollmentPayload (probe answer -> ordered payload)", () => {
  const ifaces = {
    lo: [nic("127.0.0.1", "IPv4", true)],
    Ethernet: [nic("10.7.7.7")],
    Wired: [nic("10.8.8.8")],
  } as any;

  it("orders the list by what the probe answers", async () => {
    process.env.SERVER_URL = "http://10.8.8.8:3001";
    const payload = await enrollmentPayload({ port: 3001, ifaces, probe: async () => "10.7.7.7" });
    // POSITIVE CONTROL: both entries are present, so "first" is about order.
    expect(payload.urls).toContain("http://10.8.8.8:3001");
    expect(payload.urls).toContain("http://10.7.7.7:3001");
    expect(payload.primary).toBe("http://10.7.7.7:3001");
    expect(payload.addresses[0].iface).toBe("Ethernet");
  });

  it("a probe that fails leaves the server's own order intact", async () => {
    process.env.SERVER_URL = "http://10.8.8.8:3001";
    const payload = await enrollmentPayload({ port: 3001, ifaces, probe: async () => { throw new Error("no route"); } });
    expect(payload.primary).toBe("http://10.8.8.8:3001");
  });

  it("production never runs the probe (there is one entry to order)", async () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443";
      let called = false;
      const payload = await enrollmentPayload({ port: 3001, ifaces, probe: async () => { called = true; return "10.7.7.7"; } });
      expect(called, "the probe ran in production where it cannot change anything").toBe(false);
      expect(payload.urls).toEqual(["https://vmr.example.com:8443"]);
      expect(payload.widening).toBe(false);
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
