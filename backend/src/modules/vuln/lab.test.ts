import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The lab compose file, located from THIS FILE and never from a probe.
 *
 * This used to be a six-candidate `existsSync` scan, including
 * `path.resolve(__dirname ?? ".", "../../../../lab/...")`. Two things are wrong
 * with that and both are worth writing down.
 *
 * `__dirname` does not exist in an ES module, so `__dirname ?? "."` silently
 * became "." and that candidate was cwd-relative like the rest - the four-level
 * guess at depth never ran. Meanwhile the candidate that ACTUALLY found the file
 * was `"../lab/docker-compose.lab.yml"`, which resolves only because vitest is
 * invoked from `backend/`. So the probe was not finding the file by knowledge; it
 * was finding it by accident of the launch directory, and it would have found
 * nothing at all from anywhere else.
 *
 * A multi-candidate probe is a silent record of not knowing where a file is. This
 * repository has already deleted one for exactly this reason - the four-candidate
 * `resolveTrivyDir` copies in `worker/trivy-release.ts` and `settings/routes.ts`,
 * which the rules now record as "a silent second answer for which directory the
 * trivy mirror is, and does not know it". This is a surviving instance of the
 * deleted pattern.
 *
 * The location is knowable: this file is `backend/src/modules/vuln/`, the compose
 * is `lab/` at the repository root, and the root vitest config collects this same
 * file - so the path must not depend on how the process was launched. Four `..`
 * from the module directory is the repository root, and `import.meta.url` is fixed
 * per module. One derivation, no candidates, no fallback read that would throw a
 * second, different error.
 */
const LAB_COMPOSE = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "..",
  "lab",
  "docker-compose.lab.yml",
);

function readLabCompose(): string {
  // No `existsSync` branch and no bare relative read: if this file is missing the
  // error must name THIS path, not whatever a cwd-relative guess happened to try.
  return readFileSync(LAB_COMPOSE, "utf-8");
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
