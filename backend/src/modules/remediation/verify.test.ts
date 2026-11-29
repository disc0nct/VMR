import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import crypto from "node:crypto";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { isVersionLess, compareVersions } from "../../lib/version.js";
import { isVersionFixed } from "./validation.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

async function createDevice(hostname: string) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
      const tenantId = tenant.id;
      const id = 'dev_verify_' + Math.random().toString(36).slice(2,6);
      const dev = await prisma.device.create({ data: { id, tenantId, hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'servers' } as any });
      return dev;
    } catch {}
  }
  return { id: 'dev_verify_' + Math.random().toString(36).slice(2,6), hostname } as any;
}

async function upsertSoftware(deviceId: string, sw: { name:string, version:string, cpe?:string }) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const existing = await prisma.software.findFirst({ where: { deviceId, name: sw.name } });
      if (existing) {
        await prisma.software.update({ where: { id: existing.id }, data: { version: sw.version, cpe: sw.cpe } });
        return;
      }
      await prisma.software.create({ data: { deviceId, name: sw.name, version: sw.version, cpe: sw.cpe, vendor: 'test' } as any });
      return;
    } catch {}
  }
}

async function cleanupDevice(deviceId: string) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
    // Sweep the reserved CVE-2099-00463 fixture (its "openssl" alias can
    // correlate onto REAL devices — findings first, vuln row is FK-referenced).
    try {
      const fv = await prisma.vulnerability.findMany({ where: { cveId: "CVE-2099-00463" }, select: { id: true } });
      if (fv.length) {
        const vids = fv.map((x: any) => x.id);
        await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vids } } });
        await prisma.vulnerability.deleteMany({ where: { id: { in: vids } } });
      }
    } catch {}
  }
}

describe("version.ts semantic compare (Task 6 foundation)", () => {
  it("compareVersions orders correctly", () => {
    expect(compareVersions("3.0.14", "3.0.12")).toBe(1);
    expect(compareVersions("3.0.2", "3.0.12")).toBe(-1);
    expect(compareVersions("1.18.0", "1.18.0")).toBe(0);
  });
  it("isVersionLess is semantic, not lexicographic", () => {
    // lexicographic would say "3.0.2" > "3.0.12" (because '2' > '1'), semantic must be less
    expect(isVersionLess("3.0.2", "3.0.12")).toBe(true);
    expect(isVersionLess("3.0.14", "3.0.12")).toBe(false);
    // ubuntu suffix case
    expect(isVersionLess("1.18.0", "1.25.3")).toBe(true);
  });
  it("isVersionFixed via validation.ts uses semantic (installed >= fixed)", () => {
    expect(isVersionFixed("3.0.14", "3.0.12")).toBe(true);
    expect(isVersionFixed("3.0.12", "3.0.12")).toBe(true);
    expect(isVersionFixed("3.0.2", "3.0.12")).toBe(false);
    expect(isVersionFixed("1.25.3", "1.18.0")).toBe(true);
    expect(isVersionFixed("1.18.0", "1.25.3")).toBe(false);
  });
});

describe("F08 scaffolding — files must exist & use semantic compare", () => {
  it("scan validation module exists with compareSoftware/validateRescan", async () => {
    const mod = await import("../scan/validation.js");
    const hasFn = typeof (mod as any).compareSoftware === "function" || typeof (mod as any).isVersionFixed === "function" || typeof (mod as any).validateRescan === "function" || typeof (mod as any).diffSoftware === "function";
    expect(hasFn).toBe(true);
  });
  it("remediation verify uses isVersionLess (not string >=)", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    // F-18 stage 10: the verify route lives in agent-verify-routes.ts now.
    const routesPath = path.join(import.meta.dirname, "agent-verify-routes.ts");
    const txt = fs.readFileSync(routesPath, "utf-8");
    expect(txt).toContain("isVersionLess");
    // should import from version.ts and use semantic compare
    expect(txt).toMatch(/isVersionLess|compareVersions/);
    // buggy string compare should be gone (at least not used for verify)
    // The old buggy line was: verified = sw.version >= targetVersion
    // After fix it should be: !isVersionLess(sw.version, targetVersion)
    expect(txt).not.toMatch(/verified\s*=\s*sw\.version\s*>=/);
  });
  it("evidence diff component and evidence store with S3 exist", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    // repo root = 4 levels above this file (remediation -> modules -> src -> backend -> root)
    const repoRoot = path.resolve(import.meta.dirname, "..", "..", "..", "..");
    expect(fs.existsSync(path.join(repoRoot, "frontend", "components", "evidence-diff.tsx"))).toBe(true);
    const evTxt = fs.readFileSync(path.join(repoRoot, "backend", "src", "modules", "report", "evidence.ts"), "utf-8");
    expect(evTxt).toContain("preHash");
    expect(evTxt).toContain("postHash");
    expect(evTxt).toContain("changed");
    expect(evTxt).toContain("verified");
  });
});

describe("verify endpoint (F08) — version >= fixedVersion", () => {
  it("verify passes when version >= fixedVersion", async () => {
    const dbOk = await isDbAvailable();
    if (!dbOk) {
      // fallback pure check: after fix isVersionFixed must handle correctly
      expect(isVersionFixed("3.0.14", "3.0.12")).toBe(true);
      return;
    }
    const dev = await createDevice("srv-verify-01");
    try {
      await upsertSoftware(dev.id, { name: "openssl", version: "3.0.2" });
      // create vuln and finding
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: "CVE-2099-00463" } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: "CVE-2099-00463", cvss: 7.5, kev: false, description: "OpenSSL", fixedVersion: "3.0.12", aliases: "openssl" } as any });
      else if (vuln.fixedVersion !== "3.0.12") await prisma.vulnerability.update({ where: { id: vuln.id }, data: { fixedVersion: "3.0.12" } });
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      const tenantId = tenant?.id || 't_default';
      const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
      const finding = await prisma.finding.create({
        data: {
          tenantId,
          deviceId: dev.id,
          vulnerabilityId: vuln.id,
          status: "open",
          riskScore: 80,
          evidenceJson: (isSqlite ? JSON.stringify({ software: { name: "openssl", version: "3.0.2" }, cpe: "openssl 3.0.2" }) : { software: { name: "openssl", version: "3.0.2" } }) as any,
          slaDue: new Date(Date.now()+86400000),
        } as any,
      });
      // create remediation task
      const params = { pkg: "openssl", targetVersion: "3.0.14" };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0,16);
      const { signCommand } = await import("../../lib/pki.js");
      const sig = signCommand(payloadHash);
      const task = await prisma.remediationTask.create({
        data: {
          tenantId,
          deviceId: dev.id,
          findingId: finding.id,
          action: "pkg_update",
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          payloadHash,
          signature: sig,
          status: "pending_approval",
          dryRun: false,
          rollbackJson: (isSqlite ? JSON.stringify({ preState: { pkg: "openssl", version: "3.0.2" } }) : { preState: { pkg: "openssl", version: "3.0.2" } }) as any,
        } as any,
      });
      // approve
      await request(app).post(`/api/v1/remediations/${task.id}/approve`).set("Authorization", bearer("Operator")).send({});
      // schedule
      const schedRes = await request(app).post(`/api/v1/remediations/${task.id}/schedule`).set("Authorization", bearer("Operator")).send({ windowId: "immediate", force: true });
      expect([200,201].includes(schedRes.status)).toBe(true);
      // result success
      await request(app).post(`/api/v1/remediations/${task.id}/result`).set("Authorization", bearer("Operator")).send({ exitCode: 0, stdout: "upgraded openssl to 3.0.14", preHash: "sha256:pre", postHash: "sha256:post", attestationSig: "ed25519:test" });
      // simulate agent upgraded software to 3.0.14
      await upsertSoftware(dev.id, { name: "openssl", version: "3.0.14" });
      const res = await request(app).post(`/api/v1/remediations/${task.id}/verify`).set("Authorization", bearer("Operator")).send({});
      expect(res.status).toBe(200);
      // after fix, finding should be verified_fixed
      const updatedFinding = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(updatedFinding?.status).toBe("verified_fixed");
      expect(res.body.verified).toBe(true);
      // verify response contains finding
      expect(res.body.finding?.status || updatedFinding?.status).toBe("verified_fixed");
      // Evidence diff stored.
      //
      // AG-003: the result above was posted by an OPERATOR with no device-signed
      // result proof, so the evidence row is honestly UNVERIFIED. This assertion
      // previously required `evidence.verified === true` here, which pinned the
      // defect I3 removes: the old predicate accepted any caller string as an
      // attestation, so a row with zero device proof read as verified.
      //
      // Note the remediation decision is UNCHANGED: `res.body.verified` is true
      // (line above) and the finding reaches verified_fixed, because that
      // decision is made from the post-fix software state, not from a
      // signature. Only the evidence row's own `verified` flag - which claims
      // DEVICE proof - is now false.
      const diffRes = await request(app).get(`/api/v1/reports/evidence/${dev.id}/${finding.id}/diff`).set("Authorization", bearer("Operator"));
      if (diffRes.status === 200) {
        expect(diffRes.body.evidence.changed).toBe(true);
        // The result above was posted by an OPERATOR with a FABRICATED
        // attestation string ("ed25519:test") and no device-signed result proof,
        // so the evidence row is honestly UNVERIFIED. This assertion used to
        // require `verified === true`, which pinned the defect I3 removes: the
        // old predicate accepted ANY non-empty caller string as an attestation,
        // and signed the pair with the server's own key when the caller supplied
        // none - so a row with zero device proof read as verified.
        //
        // The remediation decision is UNCHANGED and still asserted two lines
        // above: `res.body.verified` is true and the finding reaches
        // verified_fixed, because that decision is made from the post-fix
        // software state, not from a signature. Only the evidence row's own
        // `verified` flag - which claims DEVICE proof - is now false.
        //
        // The diff proves MUTATION, not remediation: that is exactly the
        // `changed` / `verified` split the row is built around.
        expect(diffRes.body.evidence.verified).toBe(false);
        // And it says why, rather than leaving a reader to infer provenance
        // from the shape of a signature string.
        expect(diffRes.body.evidence.verifiedReason).toMatch(/unverified/i);
        // The server's own marker is recorded instead, and it is deliberately
        // NOT an ed25519 string, so it can never be mistaken for device proof.
        expect(diffRes.body.evidence.attestationSig).toMatch(/^server-attestation:v1:/);
      }
      // cleanup
      await prisma.remediationTask.delete({ where: { id: task.id } });
      await prisma.finding.delete({ where: { id: finding.id } });
    } finally {
      await cleanupDevice(dev.id);
    }
  });

  it("verify fails when version < fixedVersion (semantic, not lex)", async () => {
    const dbOk = await isDbAvailable();
    if (!dbOk) {
      // pure check: 3.0.2 < 3.0.12 must be detected as not fixed
      expect(isVersionFixed("3.0.2", "3.0.12")).toBe(false);
      return;
    }
    const dev = await createDevice("srv-verify-02");
    try {
      await upsertSoftware(dev.id, { name: "openssl", version: "3.0.2" });
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: "CVE-2099-00463" } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: "CVE-2099-00463", cvss: 7.5, kev: false, description: "OpenSSL", fixedVersion: "3.0.12", aliases: "openssl" } as any });
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      const tenantId = tenant?.id || 't_default';
      const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
      const finding = await prisma.finding.create({
        data: {
          tenantId,
          deviceId: dev.id,
          vulnerabilityId: vuln.id,
          status: "open",
          riskScore: 80,
          evidenceJson: (isSqlite ? JSON.stringify({ software: { name: "openssl", version: "3.0.2" } }) : { software: { name: "openssl", version: "3.0.2" } }) as any,
          slaDue: new Date(Date.now()+86400000),
        } as any,
      });
      const params = { pkg: "openssl", targetVersion: "3.0.14" };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0,16);
      const { signCommand } = await import("../../lib/pki.js");
      const sig = signCommand(payloadHash);
      const task = await prisma.remediationTask.create({
        data: {
          tenantId,
          deviceId: dev.id,
          findingId: finding.id,
          action: "pkg_update",
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          payloadHash,
          signature: sig,
          status: "pending_approval",
          dryRun: false,
          rollbackJson: (isSqlite ? JSON.stringify({ preState: { pkg: "openssl", version: "3.0.2" } }) : { preState: { pkg: "openssl", version: "3.0.2" } }) as any,
        } as any,
      });
      await request(app).post(`/api/v1/remediations/${task.id}/approve`).set("Authorization", bearer("Operator")).send({});
      await request(app).post(`/api/v1/remediations/${task.id}/schedule`).set("Authorization", bearer("Operator")).send({ windowId: "immediate", force: true });
      await request(app).post(`/api/v1/remediations/${task.id}/result`).set("Authorization", bearer("Operator")).send({ exitCode: 0, stdout: "attempted upgrade but still 3.0.2", preHash: "sha256:pre2", postHash: "sha256:post2" });
      // DO NOT upgrade software, keep at 3.0.2 (which is < 3.0.12 and < 3.0.14)
      // This version is lexicographically > "3.0.12" so buggy string compare would say verified true
      const res = await request(app).post(`/api/v1/remediations/${task.id}/verify`).set("Authorization", bearer("Operator")).send({});
      expect(res.status).toBe(200);
      expect(res.body.verified).toBe(false);
      const updatedFinding = await prisma.finding.findUnique({ where: { id: finding.id } });
      // should NOT be verified_fixed
      expect(updatedFinding?.status).not.toBe("verified_fixed");
      await prisma.remediationTask.delete({ where: { id: task.id } });
      await prisma.finding.delete({ where: { id: finding.id } });
    } finally {
      await cleanupDevice(dev.id);
    }
  });

  it("verify passes when software removed only if evidence matches", async () => {
    const dbOk = await isDbAvailable();
    if (!dbOk) {
      expect(isVersionFixed("3.0.2", "3.0.12")).toBe(false);
      return;
    }
    const dev = await createDevice("srv-verify-03");
    try {
      // software initially present
      await upsertSoftware(dev.id, { name: "openssl", version: "3.0.2" });
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: "CVE-2099-00463" } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: "CVE-2099-00463", cvss: 7.5, kev: false, description: "OpenSSL", fixedVersion: "3.0.12", aliases: "openssl" } as any });
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      const tenantId = tenant?.id || 't_default';
      const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
      const finding = await prisma.finding.create({
        data: {
          tenantId,
          deviceId: dev.id,
          vulnerabilityId: vuln.id,
          status: "open",
          riskScore: 80,
          evidenceJson: (isSqlite ? JSON.stringify({ software: { name: "openssl", version: "3.0.2" } }) : { software: { name: "openssl", version: "3.0.2" } }) as any,
          slaDue: new Date(Date.now()+86400000),
        } as any,
      });
      const params = { pkg: "openssl", targetVersion: "latest" };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0,16);
      const { signCommand } = await import("../../lib/pki.js");
      const sig = signCommand(payloadHash);
      const task = await prisma.remediationTask.create({
        data: {
          tenantId,
          deviceId: dev.id,
          findingId: finding.id,
          action: "software_remove",
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          payloadHash,
          signature: sig,
          status: "pending_approval",
          dryRun: false,
          rollbackJson: (isSqlite ? JSON.stringify({ preState: { pkg: "openssl", version: "3.0.2", name: "openssl" } }) : { preState: { pkg: "openssl", version: "3.0.2", name: "openssl" } }) as any,
        } as any,
      });
      await request(app).post(`/api/v1/remediations/${task.id}/approve`).set("Authorization", bearer("Operator")).send({});
      await request(app).post(`/api/v1/remediations/${task.id}/schedule`).set("Authorization", bearer("Operator")).send({ windowId: "immediate", force: true });
      await request(app).post(`/api/v1/remediations/${task.id}/result`).set("Authorization", bearer("Operator")).send({ exitCode: 0, stdout: "removed openssl", preHash: "sha256:pre3", postHash: "sha256:post3" });
      // simulate removal: delete software
      await prisma.software.deleteMany({ where: { deviceId: dev.id, name: "openssl" } });
      const res = await request(app).post(`/api/v1/remediations/${task.id}/verify`).set("Authorization", bearer("Operator")).send({});
      expect(res.status).toBe(200);
      expect(res.body.verified).toBe(true);
      const updatedFinding = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(updatedFinding?.status).toBe("verified_fixed");
      await prisma.remediationTask.delete({ where: { id: task.id } });
      await prisma.finding.delete({ where: { id: finding.id } });
    } finally {
      await cleanupDevice(dev.id);
    }
  });
});
