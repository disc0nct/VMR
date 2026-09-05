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
  it("emits the bare product for unversioned server matches", () => {
    const cve: any = {
      id: "CVE-2099-10001",
      descriptions: [{ lang: "en", value: "server fixture" }],
      metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5 } }] },
      references: [],
      configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:x64:*", versionEndExcluding: "10.0.17763.9999" }] }] }],
    };
    const rows = normalizeNvd(cve);
    expect(rows).toHaveLength(1);
    expect(rows[0].patches).toEqual([{ os: "windows", pkg: "windows_server_2019", fixedVersion: "10.0.17763.9999" }]);
    expect(classifyNvdSkips(cve)).toEqual({ noFixed: 0, unversioned: 0 });
  });
  it("still skips and counts desktop unversioned rows", () => {
    const cve: any = {
      id: "CVE-2099-10002",
      descriptions: [{ lang: "en", value: "desktop unversioned fixture" }],
      metrics: { cvssMetricV31: [{ cvssData: { baseScore: 5.0 } }] },
      references: [],
      configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:x64:*", versionEndExcluding: "10.0.10240.9999" }] }] }],
    };
    expect(normalizeNvd(cve)).toEqual([]);
    expect(classifyNvdSkips(cve)).toEqual({ noFixed: 0, unversioned: 1 });
  });
  it("prefers V40 over V31/V30/V2 and handles V40-only items", () => {
    const rows = normalizeNvd((fixture as any).cves[2].cve);
    expect(rows).toHaveLength(1);
    expect(rows[0].vuln.cveId).toBe("CVE-2099-44001");
    expect(rows[0].vuln.cvss).toBe(9.0);
  });
});
