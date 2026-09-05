import { describe, expect, it } from "vitest";
import { classifyNvdSkips, normalizeNvd } from "./nvd-windows.js";
import fixture from "./nvd-windows.fixture.json" with { type: "json" };

describe("normalizeNvd", () => {
  it("extracts one patch per affected windows CPE match", () => {
    const rows = normalizeNvd((fixture as any).cves[0].cve);
    expect(rows).toHaveLength(1);
    expect(rows[0].vuln.cveId).toBe("CVE-2099-88888");
    expect(rows[0].vuln.cvss).toBe(9.8);
    expect(rows[0].vuln.advisoryUrl).toContain("msrc.microsoft.com");
    expect(rows[0].patches).toEqual([
      { os: "windows", pkg: "windows_10:1507", fixedVersion: "10.0.10240.19829" },
    ]);
  });
  it("skips matches without versionEndExcluding and reports the count", () => {
    const rows = normalizeNvd((fixture as any).cves[1].cve);
    expect(rows).toEqual([]);
    const skips = classifyNvdSkips((fixture as any).cves[1].cve);
    expect(skips.noFixed).toBe(1);
    expect(skips.unversioned).toBe(1);
  });
  it("counts the skipped x86 match on the first CVE without emitting it", () => {
    const skips = classifyNvdSkips((fixture as any).cves[0].cve);
    expect(skips).toEqual({ noFixed: 1, unversioned: 0 });
  });
});
