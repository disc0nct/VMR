import { describe, it, expect } from "vitest";
import { getLanUrls, resolveServerUrl, backendPort } from "./net.js";
import type { NetworkInterfaceInfo } from "node:os";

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
