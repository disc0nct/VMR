import { describe, it, expect } from "vitest";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

// cwd-independent: resolve repo root from this file's location (lab/ -> repo root)
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("lab adapters", () => {
  it("docker-compose.lab.yml defines gvm/wazuh/ocs/glpi/grafana", () => {
    const y = readFileSync(path.join(repoRoot, "lab", "docker-compose.lab.yml"), "utf-8");
    expect(y).toMatch(/greenbone/);
    expect(y).toMatch(/wazuh/);
    expect(y).toMatch(/ocsinventory/);
    expect(y).toMatch(/glpi/);
    expect(y).toMatch(/grafana/);
    // ensure lab-full profile isolation so default docker compose up is just pg+backend+frontend
    expect(y).toMatch(/profiles/);
    expect(y).toMatch(/lab-full/);
    // ensure private network 192.168.56.0/24 documented
    expect(y).toMatch(/192\.168\.56/);
  });
  it("greenbone adapter parses OMP XML and returns CVE-2023-44487", async () => {
    const { parseGreenboneXml } = await import("../backend/src/modules/integration/adapters/greenbone.js");
    const findings = await parseGreenboneXml("<report><result><nvt oid='1.3.6.1.4.1.25623.1.0.10330'><cve>CVE-2023-44487</cve></nvt></result></report>");
    expect(findings[0].cve).toBe("CVE-2023-44487");
  });
  it("ocs adapter exposes fetchOCSInventory shim", async () => {
    const mod = await import("../backend/src/modules/integration/adapters/ocs.js");
    expect(typeof mod.fetchOCSInventory).toBe("function");
  });
  it("lab Vagrantfile and provision scripts exist with vuln fixtures", async () => {
    expect(existsSync(path.join(repoRoot, "lab", "Vagrantfile"))).toBe(true);
    const vf = readFileSync(path.join(repoRoot, "lab", "Vagrantfile"), "utf-8");
    expect(vf).toMatch(/ubuntu-vuln/);
    expect(vf).toMatch(/win11-vuln/);
    // R5 wusa-success fixture: current Win10 on its own IP, autostart off,
    // reusing the generic Windows provision script (no new provisioner).
    expect(vf).toMatch(/win10-vuln/);
    expect(vf).toMatch(/192\.168\.56\.13/);
    expect(vf).toMatch(/autostart:\s*false/);
    expect(vf).toMatch(/win10-vuln[\s\S]{0,800}provision-win11\.ps1/);
    expect(vf).toMatch(/192\.168\.56/);
    // vuln versions
    expect(vf).toMatch(/3\.0\.2/);
    expect(readFileSync(path.join(repoRoot, "lab", "vulnerable", "provision-ubuntu.sh"), "utf-8")).toMatch(/openssl/);
    expect(readFileSync(path.join(repoRoot, "lab", "vulnerable", "provision-win11.ps1"), "utf-8")).toMatch(/7zip|chrome/i);
  });
  it("benchmark doc exists and compares OSS options", () => {
    const md = readFileSync(path.join(repoRoot, "docs", "benchmark-oss.md"), "utf-8");
    expect(md).toMatch(/OCS/);
    expect(md).toMatch(/GLPI/);
    expect(md).toMatch(/Trivy/);
    expect(md).toMatch(/OpenVAS|GVM/);
    expect(md).toMatch(/Wazuh/);
    expect(md).toMatch(/Osquery/);
    expect(md).toMatch(/Ansible/);
    expect(md).toMatch(/Tactical RMM/);
  });
});
