import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
// BE-036: `if (!(await isDbAvailable())) return;` made these two cases report
// SUCCESS having asserted nothing, and `isDbAvailable()` returns false for two
// unrelated reasons — a misconfigured run (DATABASE_URL unset) and a transient
// `database is locked` under contention. One shape cannot be both, and treating
// a contended probe as "skip" is how a suite goes quietly green on a busy
// machine. `requireDb()` cannot return a boolean, so there is nothing to skip
// with.
import { requireDb } from "../../../tests/require-db.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = (sub?: string) => bearer('Operator', sub);
const analyst = (sub?: string) => bearer('Analyst', sub);
const admin = () => bearer('SuperAdmin');
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

async function mkFinding(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_fbulk_' + uid(), tenantId: tenant.id, hostname: 'fbulk-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  const cve = `CVE-2099-FB${tag}${uid().toUpperCase().slice(0, 4)}`;
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: cve, cvss: 7.5, description: 'bulk-test fixture', fixedVersion: '3.0.14', aliases: 'openssl' } as any,
  });
  const ev = { software: { name: 'openssl', version: '3.0.2' } };
  const finding: any = await prisma.finding.create({
    data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 60, evidenceJson: (isSqlite() ? JSON.stringify(ev) : ev) as any, slaDue: new Date(Date.now() + 86400000) } as any,
  });
  return { dev, vuln, finding };
}

async function cleanup(devId: string, vulnIds: string[]) {
  try { await prisma.software.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.delete({ where: { id: devId } }); } catch {}
  for (const v of vulnIds) try { await prisma.vulnerability.delete({ where: { id: v } }); } catch {}
}

describe("POST /api/v1/findings/bulk (optimized batch triage)", () => {
  it("bulk-dismisses N findings in ONE request with reason; audit chain stays valid", async () => {
    await requireDb('vuln/bulk.test.ts');
    const made: any[] = [];
    try {
      for (const tag of ["X1", "X2", "X3"]) made.push(await mkFinding(tag));
      const ids = made.map(m => m.finding.id);
      const r = await request(app).post("/api/v1/findings/bulk").set("Authorization", op())
        .send({ ids, action: "dismiss", reason: "False positive on lab fleet, confirmed via rescan" });
      expect(r.status).toBe(200);
      expect(r.body.results.filter((x: any) => x.ok).length).toBe(3);
      for (const m of made) {
        const f = await prisma.finding.findUnique({ where: { id: m.finding.id } });
        expect((f as any).status).toBe("dismissed");
      }
      const au = await request(app).get("/api/v1/audit?action=finding.triage").set("Authorization", admin());
      const mine = (au.body.events || []).filter((e: any) => ids.includes(e.targetId));
      expect(mine.length).toBe(3);
      // chain validity is only meaningful on the UNFILTERED chain (each event
      // seals the previous global event, not the previous filtered one)
      const full = await request(app).get("/api/v1/audit?limit=50").set("Authorization", admin());
      expect(full.body.chainValid).toBe(true);
    } finally {
      for (const m of made) await cleanup(m.dev.id, [m.vuln.id]);
    }
  });

  it("bulk-reopens dismissed findings; role guards hold", async () => {
    await requireDb('vuln/bulk.test.ts');
    const m = await mkFinding("R1");
    try {
      await request(app).post("/api/v1/findings/bulk").set("Authorization", op())
        .send({ ids: [m.finding.id], action: "dismiss", reason: "temporary dismissal for test" });
      // Analyst cannot dismiss (Operator+ only), but can reopen (triage)
      const m2 = await mkFinding("R2");
      try {
        const denied = await request(app).post("/api/v1/findings/bulk").set("Authorization", analyst())
          .send({ ids: [m2.finding.id], action: "dismiss", reason: "analyst attempt, long enough" });
        expect(denied.status).toBe(200);
        expect(denied.body.results[0].ok).toBe(false);
        const back = await request(app).post("/api/v1/findings/bulk").set("Authorization", analyst())
          .send({ ids: [m.finding.id], action: "reopen" });
        expect(back.status).toBe(200);
        expect(back.body.results[0].ok).toBe(true);
        const f = await prisma.finding.findUnique({ where: { id: m.finding.id } });
        expect((f as any).status).toBe("open");
      } finally {
        await cleanup(m2.dev.id, [m2.vuln.id]);
      }
    } finally {
      await cleanup(m.dev.id, [m.vuln.id]);
    }
  });

  it("bulk guards: Viewer 403, short reason 400, shape errors", async () => {
    const v = await request(app).post("/api/v1/findings/bulk").set("Authorization", bearer("Viewer")).send({ ids: ["x"], action: "reopen" });
    expect([401, 403]).toContain(v.status);
    expect((await request(app).post("/api/v1/findings/bulk").set("Authorization", op()).send({ ids: [], action: "reopen" })).status).toBe(400);
    expect((await request(app).post("/api/v1/findings/bulk").set("Authorization", op()).send({ ids: Array.from({ length: 101 }, (_, i) => "f" + i), action: "reopen" })).status).toBe(400);
    expect((await request(app).post("/api/v1/findings/bulk").set("Authorization", op()).send({ ids: ["x"], action: "vaporize" })).status).toBe(400);
    const m = await mkFinding("S1");
    try {
      const short = await request(app).post("/api/v1/findings/bulk").set("Authorization", op()).send({ ids: [m.finding.id], action: "dismiss", reason: "no" });
      expect(short.status).toBe(200);
      expect(short.body.results[0].ok).toBe(false);
    } finally {
      await cleanup(m.dev.id, [m.vuln.id]);
    }
  });
});
