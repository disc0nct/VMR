import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { normalizeActionParams } from "./routes.js";
import { requireDb } from '../../../tests/require-db.js';

/**
 * Field-test round 3 hardening (2026-09-14):
 *  1. param contract normalization (numeric port, pkg<->name aliases)
 *  2. per-host package-operation mutex (apt lock contention)
 *  3. stale-inventory verify must NOT permanently fail a success task
 *     (jinja2 race: task ended 'failed' while the finding became verified_fixed)
 *  4. pip/npm exit-0 with dependency ERROR lines -> needsAttention flag
 *  5. scan lifecycle auditability (requested/delivered/completed events)
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const sa = () => `Bearer ${jwt.sign({ sub: 'test-sa', email: 'sa@test.local', role: 'SuperAdmin', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function device(os = 'Linux', osVersion = '22.04') {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  return prisma.device.create({
    data: { id: 'dev_b1_' + uid(), tenantId: tenant.id, hostname: 'b1-' + uid(), os, osVersion, arch: 'x64', criticality: 2, group: 'ft-batch1' } as any,
  });
}
async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}
async function createApproveSchedule(deviceId: string, action: string, params: any, extra: any = {}) {
  const c = await request(app).post("/api/v1/remediations").set("Authorization", sa()).send({ deviceId, action, params });
  expect(c.status).toBe(201);
  const id = c.body.task.id;
  await request(app).post(`/api/v1/remediations/${id}/approve`).set("Authorization", sa()).send({});
  const s = await request(app).post(`/api/v1/remediations/${id}/schedule`).set("Authorization", sa()).send({ windowId: 'immediate', force: true, ...extra });
  return { id, sched: s };
}

describe("batch1: param normalization", () => {
  it("coerces numeric firewall port to string", () => {
    const p = normalizeActionParams('firewall_rule', { port: 8099, block: true });
    expect(p.port).toBe('8099');
  });
  it("aliases pkg<->name for package actions", () => {
    expect(normalizeActionParams('software_remove', { pkg: 'docutils' }).name).toBe('docutils');
    expect(normalizeActionParams('pip_update', { name: 'jinja2' }).pkg).toBe('jinja2');
    expect(normalizeActionParams('registry_set', { key: 'HKLM\\X' }).key).toBe('HKLM\\X'); // untouched
  });
});

describe("batch1: package-op mutex + stale verify + pip flag", () => {
  it("second package task on a busy device gets 409 PACKAGE_OP_BUSY; ignoreMutex overrides", async () => {
        await requireDb('batch1-hardening');
    const dev = await device();
    try {
      const a = await createApproveSchedule(dev.id, 'pkg_update', { pkg: 'alpha-pkg', targetVersion: '1.1' });
      expect(a.sched.status).toBe(200); // A now dispatched (no agent to finish it)
      const b = await createApproveSchedule(dev.id, 'pkg_update', { pkg: 'beta-pkg', targetVersion: '1.1' });
      expect(b.sched.status).toBe(409);
      expect(b.sched.body.code).toBe('PACKAGE_OP_BUSY');
      expect(b.sched.body.busyTaskId).toBe(a.id);
      const c = await createApproveSchedule(dev.id, 'pkg_update', { pkg: 'gamma-pkg', targetVersion: '1.1' }, { ignoreMutex: true });
      expect(c.sched.status).toBe(200);
    } finally { await cleanup(dev.id); }
  }, 20000);

  it("verify against stale (never-rescanned) inventory keeps the task success and reports stale", async () => {      await requireDb('batch1-hardening');
      const dev = await device();
      try {
        const vuln = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-B1X' + uid().toUpperCase(), cvss: 7.5, fixedVersion: '2.0' } as any });
        const sw = await prisma.software.create({ data: { deviceId: dev.id, name: 'b1pkg', version: '1.0' } as any });
        const finding = await prisma.finding.create({ data: { tenantId: dev.tenantId, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 70, evidenceJson: JSON.stringify({ software: { name: 'b1pkg', version: '1.0' } }) } as any });
      const c = await request(app).post("/api/v1/remediations").set("Authorization", sa()).send({ deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg: 'b1pkg', targetVersion: '2.0' } });
      const id = c.body.task.id;
      await request(app).post(`/api/v1/remediations/${id}/approve`).set("Authorization", sa()).send({});
      await request(app).post(`/api/v1/remediations/${id}/schedule`).set("Authorization", sa()).send({ windowId: 'immediate', force: true });
      await request(app).post(`/api/v1/remediations/${id}/result`).set("Authorization", sa()).send({ exitCode: 0, stdout: 'ok', preHash: 'sha256:a', postHash: 'sha256:b' });
      const v = await request(app).post(`/api/v1/remediations/${id}/verify`).set("Authorization", sa()).send({});
      expect(v.status).toBe(200);
      expect(v.body.verified).toBe(false);   // inventory still says 1.0
      expect(v.body.stale).toBe(true);       // no completed rescan after completion
      const after: any = await prisma.remediationTask.findUnique({ where: { id } });
      expect(after.status).toBe('success'); // NOT flipped to failed
      // A real completed scan newer than completion makes the next verify decisive again.
      await prisma.scan.create({ data: { deviceId: dev.id, status: 'completed', startedAt: new Date(), finishedAt: new Date(Date.now() + 5000) } as any });
      await prisma.software.update({ where: { id: sw.id }, data: { version: '2.0' } });
      const v2 = await request(app).post(`/api/v1/remediations/${id}/verify`).set("Authorization", sa()).send({});
      expect(v2.body.verified).toBe(true);
      expect(v2.body.stale).toBeFalsy();
      const after2: any = await prisma.remediationTask.findUnique({ where: { id } });
      expect(after2.status).toBe('verified');
    } finally {
      await cleanup(dev.id);
      try { await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: 'CVE-2099-B1X' } } }); } catch {}
    }
  }, 20000);

  it("pip_update success with dependency ERROR lines is flagged needsAttention", async () => {
        await requireDb('batch1-hardening');
    const dev = await device();
    try {
      const { id, sched } = await createApproveSchedule(dev.id, 'pip_update', { pkg: 'b1lib', targetVersion: '3.1.6' });
      expect(sched.status).toBe(200);
      const r = await request(app).post(`/api/v1/remediations/${id}/result`).set("Authorization", sa()).send({ exitCode: 0, stdout: 'Successfully installed b1lib-3.1.6\nERROR: flask 2.0.1 requires itsdangerous>=2.0, which is not installed.' });
      expect(r.status).toBe(200);
      expect(r.body.task.status).toBe('success');
      const rj = typeof r.body.task.resultJson === 'string' ? JSON.parse(r.body.task.resultJson) : r.body.task.resultJson;
      expect(rj.needsAttention).toBe('dependency-conflicts');
    } finally { await cleanup(dev.id); }
  });
});

describe("batch1: scan lifecycle audit", () => {
  it("trigger writes scan.requested; ingest closes with scan.completed", async () => {
        await requireDb('batch1-hardening');
    const dev = await device();
    try {
      const t = await request(app).post("/api/v1/scans/trigger").set("Authorization", sa()).send({ deviceId: dev.id });
      expect(t.status).toBe(201);
      const scanId = t.body.scans[0].id;
      const a1 = await request(app).get(`/api/v1/audit?action=scan.requested&limit=100`).set("Authorization", sa());
      expect(a1.body.events.some((e: any) => e.targetId === scanId)).toBe(true);
      // Simulated agent ingest completes the open scan + writes the audit event.
      await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", sa()).send({
        os: 'Linux', osVersion: '22.04', arch: 'x64', hostname: dev.hostname,
        collectors: { software: [{ name: 'b1scanpkg', version: '1.2.3' }], ports: [], services: [] },
        agentVersion: 'test',
      });
      const sc: any = await prisma.scan.findUnique({ where: { id: scanId } });
      expect(sc.status).toBe('completed');
      expect(sc.finishedAt).toBeTruthy();
      const a2 = await request(app).get(`/api/v1/audit?action=scan.completed&limit=100`).set("Authorization", sa());
      expect(a2.body.events.some((e: any) => e.targetId === scanId)).toBe(true);
    } finally { await cleanup(dev.id); }
  });
});
