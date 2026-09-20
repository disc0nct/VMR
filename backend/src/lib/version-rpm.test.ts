import { describe, expect, it } from "vitest";
import { compareVersions, dialectForVendor, matchesVuln } from "./version.js";

const cmpRpm = (a: string, b: string) => compareVersions(a, b, "rpm");
const cmpArch = (a: string, b: string) => compareVersions(a, b, "arch");
const cmpApk = (a: string, b: string) => compareVersions(a, b, "apk");

describe("rpm dialect (NEVRA, dnf/yum/zypper)", () => {
  it("epoch beats everything", () => {
    expect(cmpRpm("1:2.0-1", "2.0-1")).toBeGreaterThan(0);
    expect(cmpRpm("2.0-1", "1:2.0-1")).toBeLessThan(0);
    expect(cmpRpm("0:1.0-1", "1.0-1")).toBe(0); // explicit epoch 0 == absent
  });
  it("tilde pre-release sorts before the base", () => {
    expect(cmpRpm("1.0~rc1-1", "1.0-1")).toBeLessThan(0);
    expect(cmpRpm("1.0-1", "1.0~rc1-1")).toBeGreaterThan(0);
  });
  it("release segment orders after the version", () => {
    expect(cmpRpm("1.0-1", "1.0-2")).toBeLessThan(0);
    expect(cmpRpm("1.0", "1.0-1")).toBeLessThan(0); // no release < any release
    expect(cmpRpm("4.9.3-1.el9", "4.9.4-1.el9")).toBeLessThan(0);
    expect(cmpRpm("4.9.4-1.el9", "4.9.4-2.el9")).toBeLessThan(0);
  });
  it("digit runs compare numerically with leading zeros stripped", () => {
    expect(cmpRpm("1.01-1", "1.1-1")).toBe(0);
    expect(cmpRpm("1.2-10", "1.2-9")).toBeGreaterThan(0);
  });
  it("dist tags ride in the release", () => {
    expect(cmpRpm("2.0-1.fc40", "2.0-2.fc40")).toBeLessThan(0);
    expect(cmpRpm("2.0-1.el9", "2.0-1.el9")).toBe(0);
  });
});

describe("vendor to rpm routing", () => {
  it("rpm/dnf/yum/zypper share the rpm dialect", () => {
    for (const v of ["rpm", "dnf", "yum", "zypper", "RPM", "DNF"]) {
      expect(dialectForVendor(v)).toBe("rpm");
    }
  });
  it("arch/pacman and apk/alpine route to their dialects", () => {
    expect(dialectForVendor("arch")).toBe("arch");
    expect(dialectForVendor("pacman")).toBe("arch");
    expect(dialectForVendor("apk")).toBe("apk");
    expect(dialectForVendor("alpine")).toBe("apk");
  });
  it("existing routes unchanged", () => {
    expect(dialectForVendor("pip")).toBe("pip");
    expect(dialectForVendor("npm")).toBe("npm");
    expect(dialectForVendor("windows-kb")).toBe("windows");
    expect(dialectForVendor("something-else")).toBe("debian");
  });
  it("rpm rows match via the rpm dialect (no dpkg misorder)", () => {
    const vuln = { cveId: "X", fixedVersion: "4.9.4-1.el9", aliases: "kernel" } as any;
    expect(matchesVuln(vuln, { name: "kernel", version: "4.9.3-1.el9", vendor: "rpm" } as any)).toBe(true);
    expect(matchesVuln(vuln, { name: "kernel", version: "4.9.4-1.el9", vendor: "rpm" } as any)).toBe(false);
    expect(matchesVuln(vuln, { name: "kernel", version: "4.9.4-1.el9", vendor: "dnf" } as any)).toBe(false);
  });
});

describe("arch pacman vercmp", () => {
  it("epoch + pkgver + pkgrel", () => {
    expect(cmpArch("1:1.0-1", "1.0-1")).toBeGreaterThan(0);
    expect(cmpArch("1.0-1", "1.0-2")).toBeLessThan(0);
    expect(cmpArch("1.0", "1.0-1")).toBeLessThan(0);
    expect(cmpArch("1.0-1", "1.0-1")).toBe(0);
  });
});

describe("apk semantics", () => {
  it("suffix rank alpha < beta < pre < rc < release < p", () => {
    expect(cmpApk("1.0_alpha1", "1.0_beta1")).toBeLessThan(0);
    expect(cmpApk("1.0_beta1", "1.0_pre1")).toBeLessThan(0);
    expect(cmpApk("1.0_pre1", "1.0_rc1")).toBeLessThan(0);
    expect(cmpApk("1.0_rc1", "1.0")).toBeLessThan(0);
    expect(cmpApk("1.0", "1.0_p1")).toBeLessThan(0);
  });
  it("revision orders after the base", () => {
    expect(cmpApk("1.0-r0", "1.0-r1")).toBeLessThan(0);
    expect(cmpApk("3.20.2-r0", "3.20.3-r0")).toBeLessThan(0);
  });
});
