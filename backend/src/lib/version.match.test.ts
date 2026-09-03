import { describe, it, expect } from "vitest";
import { matchesVuln } from "./version.js";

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
  it("version gate still applies", () => {
    expect(matchesVuln(v("nginx", "1.25.3"), { name: "nginx", version: "1.26.0" })).toBe(false);
    expect(matchesVuln(v("nginx"), { name: "nginx", version: "1.18.0" })).toBe(true); // no fixedVersion → flag
  });
});
