import { describe, it, expect } from "vitest";
import { deriveFindingPackage, osPackageLabel, pkgCell, derivePackageForAction, firstFixedVersion, firstFixed } from "./finding-package";

// Mirror of backend/src/lib/finding-package.ts - the UI must show the SAME
// package identity as exports/verification (production readiness 2026-09-15:
// `e.pkg ?? ...` rendered an EMPTY cell when trivy sent pkg:"").
describe("frontend finding-package", () => {
  it("empty-string pkg falls through instead of rendering blank", () => {
    expect(deriveFindingPackage({ scanner: "trivy", pkg: "", target: "requirements.txt" })).toBe("requirements.txt");
    expect(pkgCell({ evidenceJson: { scanner: "trivy", pkg: "" } })).toBe("—");
  });
  it("software name wins", () => {
    expect(deriveFindingPackage({ software: { name: "curl" }, pkg: "other" })).toBe("curl");
  });
  it("windows-os and lifecycle evidence yield OS labels", () => {
    expect(deriveFindingPackage({ os: { product: "windows", release: "1507", fullBuild: "10.0.10240.17394" } })).toBe("Windows 10 1507 (10240)");
    expect(deriveFindingPackage({ lifecycle: { state: "eol", product: "windows", cycle: "7" } })).toBe("Microsoft Windows 7 (OS)");
  });
  it("string evidence (sqlite) and priorEvidence resolution", () => {
    expect(deriveFindingPackage('{"verified":true,"priorEvidence":{"software":{"name":"jinja2"}}}')).toBe("jinja2");
  });
  it("parses string or object findings via pkgCell", () => {
    expect(pkgCell({ evidenceJson: '{"software":{"name":"x"}}' })).toBe("x");
    expect(pkgCell({})).toBe("—");
  });
  it("osPackageLabel server release", () => {
    expect(osPackageLabel({ product: "windows-server", release: "2019", fullBuild: "10.0.17763.1" })).toBe("Windows Server 2019 (17763)");
  });
  it("derivePackageForAction: real packages only - no OS labels, no lockfile targets (closing QA P2-5)", () => {
    expect(derivePackageForAction({ software: { name: "requests", version: "2.19" } })).toBe("requests");
    expect(derivePackageForAction({ scanner: "trivy", pkg: "libssl1.1", target: "/" })).toBe("libssl1.1");
    expect(derivePackageForAction({ scanner: "trivy", pkg: "poetry.lock", target: "poetry.lock" })).toBe("");
    expect(derivePackageForAction({ os: { product: "windows", release: "7", fullBuild: "6.1.7601" }, pkg: "Windows 7 (7601)" })).toBe("");
    expect(derivePackageForAction({ lifecycle: { state: "eol" }, pkg: "Microsoft Windows 7 (OS)" })).toBe("");
    expect(derivePackageForAction({ verified: true, priorEvidence: { software: { name: "django" } } })).toBe("django");
    expect(pkgCell({ evidenceJson: { scanner: "trivy", pkg: "poetry.lock", target: "poetry.lock" } })).toBe("poetry.lock"); // DISPLAY keeps the target; ACTION does not
  });
  it("firstFixedVersion mirrors backend firstFixed (first entry wins, None/empty -> latest)", () => {
    expect(firstFixedVersion("2.0.6, 1.26.17")).toBe("2.0.6");
    expect(firstFixedVersion("None")).toBe("latest");
    expect(firstFixedVersion("none")).toBe("latest");
    expect(firstFixedVersion("")).toBe("latest");
    expect(firstFixedVersion(undefined)).toBe("latest");
    expect(firstFixedVersion("1.1.1f-1ubuntu2.8")).toBe("1.1.1f-1ubuntu2.8");
  });
  // Fix #3: canonical `firstFixed` mirrors the backend stream's alias; the
  // old name stays as a deprecated alias. Both must always agree.
  it("firstFixed alias parity: both names exist and agree on every shape", () => {
    expect(typeof firstFixed).toBe("function");
    for (const v of ["2.0.6, 1.26.17", "None", "none", "", undefined, "1.1.1f-1ubuntu2.8", "  KB5066587  ", null, 0]) {
      expect(firstFixed(v)).toBe(firstFixedVersion(v as any));
    }
    expect(firstFixed("2.0.6, 1.26.17")).toBe("2.0.6");
    expect(firstFixed("None")).toBe("latest");
  });
  // Fix #4: pkgCell contract — blank/unknown identity renders the em-dash
  // placeholder, never an empty cell. Backend readers must use
  // derivePackage(), never a ||-chain (see contract comment in lib).
  it("pkgCell renders em-dash for every blank identity shape", () => {
    expect(pkgCell({ evidenceJson: { scanner: "trivy", pkg: "", target: "/" } })).toBe("—");
    expect(pkgCell({ evidenceJson: "" })).toBe("—");
    expect(pkgCell({ evidenceJson: null })).toBe("—");
    expect(pkgCell(null)).toBe("—");
    expect(pkgCell(undefined)).toBe("—");
  });
});

