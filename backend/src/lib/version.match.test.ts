import { describe, it, expect } from "vitest";
import { matchesVuln, buildAliasIndex, candidateVulns, isVersionLess, compareVersions } from "./version.js";

const v = (aliases: string, fixedVersion?: string) => ({ cveId: "CVE-TEST", aliases, fixedVersion });

describe("matchesVuln token-boundary matching", () => {
  it("matches whole-token aliases", () => {
    expect(matchesVuln(v("xz,xz-utils", "5.4.5"), { name: "xz-utils", version: "5.4.1" })).toBe(true);
    expect(matchesVuln(v("nginx", "1.25.3"), { name: "nginx", version: "1.18.0" })).toBe(true);
    expect(matchesVuln(v("openssl,libssl", "3.0.12"), { name: "openssl", version: "3.0.2" })).toBe(true);
  });
  it("rejects loose substring hits (the libkf5windowsystem-data false positive)", () => {
    expect(matchesVuln(v("windows,win32k", "KB5040442"), { name: "libkf5windowsystem-data", version: "5.68.0" })).toBe(false);
    expect(matchesVuln(v("windows", "1.25.3"), { name: "windows-defaults", version: "1.1" })).toBe(true); // token 'windows' present
    expect(matchesVuln(v("chrome", "121"), { name: "google-chrome-stable", version: "120" })).toBe(true); // token 'chrome'
    expect(matchesVuln(v("xz", "5.4.5"), { name: "libxzmisc0", version: "5.4.1" })).toBe(false); // 'libxzmisc0' is not token 'xz'
  });
  it("alias + digit suffix matches (libssl1 ~ libssl)", () => {
    expect(matchesVuln(v("libssl", "3.0.12"), { name: "libssl1.1", version: "1.1.1" })).toBe(true);
    expect(matchesVuln(v("httpd", "2.4.59"), { name: "httpd2.4", version: "2.4.1" })).toBe(true);
  });
  it("provenance tags never match software", () => {
    // every trivy-ingested row carries alias "trivy" — the trivy package must not hit all of them
    expect(matchesVuln(v("somepkg,trivy", "9.9.9"), { name: "trivy", version: "0.69.1" })).toBe(false);
    expect(matchesVuln(v("osquery", "9.9.9"), { name: "osquery", version: "5.0.0" })).toBe(false);
  });
  it("product-family compounds never match the bare tool (the lxqt-sudo FP)", () => {
    // Live E2E: CVE-2021-3156 (sudo 1.8.x/1.9.x) matched LXQt's own sudo
    // frontend (0.14.x) because "sudo" is a whole token of "lxqt-sudo".
    expect(matchesVuln(v("sudo", "1.9.5p2"), { name: "lxqt-sudo", version: "0.14.1" })).toBe(false);
    expect(matchesVuln(v("sudo", "1.9.5p2"), { name: "lxqt-sudo", version: "0.14.1-0ubuntu1" })).toBe(false);
    // Same family guard for other desktop stacks:
    expect(matchesVuln(v("polkit", "0.105"), { name: "xfce-polkit", version: "0.3" })).toBe(false);
    expect(matchesVuln(v("terminal", "1.0"), { name: "gnome-terminal", version: "3.44" })).toBe(false);
    // ...but vendor/ecosystem qualifiers still match (same product):
    expect(matchesVuln(v("chrome", "121"), { name: "google-chrome-stable", version: "120" })).toBe(true);
    expect(matchesVuln(v("urllib3", "1.26.19"), { name: "python3-urllib3", version: "1.25.8" })).toBe(true);
    // ...and the bare tool itself still matches:
    expect(matchesVuln(v("sudo", "1.9.5p2"), { name: "sudo", version: "1.8.31" })).toBe(true);
  });
  it("version gate still applies", () => {
    expect(matchesVuln(v("nginx", "1.25.3"), { name: "nginx", version: "1.26.0" })).toBe(false);
    expect(matchesVuln(v("nginx"), { name: "nginx", version: "1.18.0" })).toBe(true); // no fixedVersion → flag
  });
});

describe("buildAliasIndex/candidateVulns equivalence (fast path == full scan)", () => {
  const vulns = [
    { cveId: "A", aliases: "openssl,libssl", fixedVersion: "3.0.12" },
    { cveId: "B", aliases: "windows,win32k", fixedVersion: "KB1" },
    { cveId: "C", aliases: "xz-utils,trivy", fixedVersion: "5.4.5" },
    { cveId: "D", aliases: "nginx", fixedVersion: "1.25.3" },
    { cveId: "E", aliases: "libssl1", fixedVersion: "9" },
    { cveId: "F", aliases: "linux-headers-5.15.0-46-generic,trivy", fixedVersion: "9999" },
  ];
  const names = ["openssl", "libssl1.1", "libkf5windowsystem-data", "windows-defaults", "xz-utils", "trivy", "osquery", "nginx1.18", "linux-image-6.8", "linux-headers-5.15.0-46-generic", "randompkg"];
  it("candidates are a superset of true matches for every package", () => {
    const idx = buildAliasIndex(vulns);
    for (const name of names) {
      const sw = { name, version: "1.0" };
      const full = vulns.filter((vu) => matchesVuln(vu, sw));
      const cand = candidateVulns(idx, name);
      for (const m of full) {
        if (!cand.includes(m)) throw new Error(`${m.cveId} matches ${name} but was not a candidate`);
      }
    }
  });
  it("provenance-only aliases produce no candidates", () => {
    const idx = buildAliasIndex([{ cveId: "P", aliases: "trivy", fixedVersion: "9.9.9" }]);
    expect(candidateVulns(idx, "trivy").length).toBe(0);
  });
});

describe("strict version comparison (epochs, tildes, distro suffixes)", () => {
  it("orders Debian epochs before any version content", () => {
    expect(isVersionLess("1.2.11", "1:0.9")).toBe(true);
    expect(isVersionLess("1:0.9", "1.2.11")).toBe(false);
    expect(isVersionLess("1:1.2.11.dfsg-2ubuntu1.4", "1:1.2.11.dfsg-2ubuntu1.5")).toBe(true);
    expect(isVersionLess("1:1.2.11.dfsg-2ubuntu1.5", "1:1.2.11.dfsg-2ubuntu1.5")).toBe(false);
  });
  it("orders tilde pre-releases BEFORE the same base version (FN guard)", () => {
    expect(isVersionLess("1.0~rc1", "1.0")).toBe(true);
    expect(isVersionLess("1.0", "1.0~rc1")).toBe(false);
    expect(isVersionLess("1.0~rc1", "1.0~rc2")).toBe(true);
    expect(isVersionLess("2.9.10+dfsg-5", "2.9.10+dfsg-5ubuntu0.20.04.1")).toBe(true);
  });
  it("dfsg/rebuild suffixes sort correctly", () => {
    expect(isVersionLess("1.2.11", "1.2.11.dfsg")).toBe(true);
    expect(isVersionLess("7.68.0-1ubuntu2.6", "7.68.0-1ubuntu2.25")).toBe(true);
  });
  it("matchesVuln honours epoch + tilde semantics", () => {
    expect(matchesVuln(v("zlib1g", "1:1.2.11.dfsg-2ubuntu1.6"), { name: "zlib1g", version: "1:1.2.11.dfsg-2ubuntu1.5" })).toBe(true);
    expect(matchesVuln(v("zlib1g", "1:1.2.11.dfsg-2ubuntu1.6"), { name: "zlib1g", version: "1:1.2.11.dfsg-2ubuntu1.6" })).toBe(false);
    expect(matchesVuln(v("pkg", "1.0"), { name: "pkg", version: "1.0~rc1" })).toBe(true);
  });
});
