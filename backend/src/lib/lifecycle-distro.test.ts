import { describe, expect, it } from "vitest";
import { normalizeOs, ubuntuBaseForMint, OS_TOKENS, isRollingOsProduct } from "./lifecycle.js";

// Track A: all-distro fallback — new tokens beyond ubuntu/debian/rhel-family.
// Agent shape is os:"Linux" with PRETTY_NAME in osVersion and VERSION_ID in
// osBuild (collectors.go), plus structured ID fields via the 4th param.
const agentShape = (osVersion: string, osBuild: string) => normalizeOs("Linux", osVersion, osBuild);

describe("normalizeOs new distro tokens", () => {
  it("resolves Fedora 40", () => {
    expect(agentShape("Fedora Linux 40 (Workstation Edition)", "40 kernel 6.8.5-301.fc40.x86_64")).toEqual({ product: "fedora", cycle: "40" });
  });
  it("resolves openSUSE Leap 15.6", () => {
    expect(agentShape("openSUSE Leap 15.6", "15.6 kernel 6.4.0-150600.23.7-default")).toEqual({ product: "opensuse-leap", cycle: "15.6" });
  });
  it("resolves openSUSE Tumbleweed as rolling (snapshot date ignored)", () => {
    expect(agentShape("openSUSE Tumbleweed", "20240920 kernel 6.10.5-1-default")).toEqual({ product: "opensuse-tumbleweed", cycle: "rolling" });
  });
  it("resolves SLES 15 SP5", () => {
    expect(agentShape("SUSE Linux Enterprise Server 15 SP5", "15.5 kernel 5.14.21-150500.55.52-default")).toEqual({ product: "sles", cycle: "15.5" });
  });
  it("resolves Arch as rolling", () => {
    expect(agentShape("Arch Linux", "")).toEqual({ product: "arch", cycle: "rolling" });
  });
  it("resolves Alpine 3.20 (major.minor cycle)", () => {
    expect(agentShape("Alpine Linux v3.20", "3.20.3 kernel 6.6.43-1-lts")).toEqual({ product: "alpine", cycle: "3.20" });
  });
  it("resolves Linux Mint with its own token (Ubuntu base via helper)", () => {
    expect(agentShape("Linux Mint 21.2", "21.2 kernel 5.15.0-91-generic")).toEqual({ product: "linuxmint", cycle: "21.2" });
    expect(ubuntuBaseForMint("21.2", "jammy")).toBe("22.04");
    expect(ubuntuBaseForMint("21.2", "")).toBe("22.04");
  });
});

describe("normalizeOs structured ID fields", () => {
  it("prefers ID/versionId when provided", () => {
    expect(normalizeOs("Linux", "something odd", "", { id: "fedora", versionId: "40" })).toEqual({ product: "fedora", cycle: "40" });
    expect(normalizeOs("Linux", "something odd", "", { id: "arch" })).toEqual({ product: "arch", cycle: "rolling" });
    expect(normalizeOs("Linux", "something odd", "", { id: "linuxmint", versionId: "21.2" })).toEqual({ product: "linuxmint", cycle: "21.2" });
    expect(normalizeOs("Linux", "something odd", "", { id: "opensuse-tumbleweed", versionId: "20240920" })).toEqual({ product: "opensuse-tumbleweed", cycle: "rolling" });
  });
  it("mint codename resolves the Ubuntu base", () => {
    expect(ubuntuBaseForMint("22", "noble")).toBe("24.04");
    expect(ubuntuBaseForMint("20.3", "focal")).toBe("20.04");
    expect(ubuntuBaseForMint("99", "")).toBe("");
  });
  it("rolling products are flagged", () => {
    expect(isRollingOsProduct("opensuse-tumbleweed")).toBe(true);
    expect(isRollingOsProduct("arch")).toBe(true);
    expect(isRollingOsProduct("ubuntu")).toBe(false);
  });
});

describe("normalizeOs guards", () => {
  it("generic Linux with no distro token stays null", () => {
    expect(agentShape("some unknown distro", "1.0 kernel 5.15.0-91-generic")).toBeNull();
    expect(normalizeOs("Linux", "", "")).toBeNull();
  });
  it("arch word boundary never matches research/search", () => {
    expect(normalizeOs("Linux", "Research Lab 1.0", "")).toBeNull();
    expect(normalizeOs("Linux", "Search appliance 2.0", "")).toBeNull();
  });
});

describe("OS_TOKENS vocabulary", () => {
  it("matches the canonical fixed list", () => {
    expect([...OS_TOKENS]).toEqual([
      "ubuntu",
      "debian",
      "linuxmint",
      "rhel",
      "centos",
      "almalinux",
      "rocky-linux",
      "oracle-linux",
      "fedora",
      "opensuse-leap",
      "opensuse-tumbleweed",
      "sles",
      "arch",
      "alpine",
      "windows",
      "windows-server",
      "unknown",
    ]);
  });
});
