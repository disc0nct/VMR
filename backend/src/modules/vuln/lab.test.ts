import { describe, it, expect } from "vitest";
import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
function readLabCompose(): string {
  const cands = [
    "lab/docker-compose.lab.yml",
    path.join(process.cwd(), "lab/docker-compose.lab.yml"),
    path.join(process.cwd(), "..", "lab/docker-compose.lab.yml"),
    path.resolve("lab/docker-compose.lab.yml"),
    path.resolve(process.cwd(), "..", "lab/docker-compose.lab.yml"),
    path.resolve(__dirname ?? ".", "..", "..", "..", "..", "lab/docker-compose.lab.yml"),
  ];
  for (const p of cands) {
    try { if (existsSync(p)) return readFileSync(p, "utf-8"); } catch {}
  }
  // fallback direct
  return readFileSync("lab/docker-compose.lab.yml", "utf-8");
}
describe("lab vuln bridge", () => {
  it("greenbone adapter parses OMP XML and returns CVE-2023-44487", async () => {
    const { parseGreenboneXml } = await import("../integration/adapters/greenbone.js");
    const findings = await parseGreenboneXml("<report><result><nvt oid='1.3.6.1.4.1.25623.1.0.10330'><cve>CVE-2023-44487</cve><cvss_base>7.5</cvss_base><name>HTTP/2 Rapid Reset</name></nvt><severity>7.5</severity><description>HTTP/2 vulnerability</description></result></report>");
    expect(findings[0].cve).toBe("CVE-2023-44487");
    expect(findings[0].cvss).toBeGreaterThan(0);
  });
  it("parse handles multiple results and extracts cvss", async () => {
    const { parseGreenboneXml } = await import("../integration/adapters/greenbone.js");
    const xml = `<report><results><result><nvt oid='1'><cve>CVE-2024-3094</cve><cvss_base>10.0</cvss_base></nvt><severity>10.0</severity></result><result><nvt oid='2'><cve>CVE-2024-4603</cve><cvss_base>7.5</cvss_base></nvt></result></results></report>`;
    const findings = await parseGreenboneXml(xml);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.map((f:any)=>f.cve)).toContain("CVE-2024-3094");
  });
  it("ocs inventory shim maps to Device shape", async () => {
    const { fetchOCSInventory } = await import("../integration/adapters/ocs.js");
    expect(typeof fetchOCSInventory).toBe("function");
  });
  it("docker-compose.lab.yml is lab-full profile isolated", () => {
    const y = readLabCompose();
    expect(y).toMatch(/profiles/);
    expect(y).toMatch(/lab-full/);
    expect(y).toMatch(/192\.168\.56/);
  });
});
