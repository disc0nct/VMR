import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { prisma } from "../lib/prisma.js";
import { requireDb } from '../../tests/require-db.js';
import { app } from "../main.js";
import { sweepBacklogAutoRem } from "./auto-dispatch.js";

// GAP3 + GAP4 (production readiness 2026-09-15):
//  - POST /remediations/bulk-create turns a multi-selected set of findings into
//    approval-ready tasks in ONE action (pip/npm evidence routes to the right
//    manager; OS-level rows are honestly refused with a reason).
//  - sweepBacklogAutoRem() makes enabling auto-remediation RETROACTIVE: open
//    findings discovered BEFORE the toggle flipped (or by feeds that cannot
//    re-trigger) get the same gate stack, without audit spam (silent skip for
//    already-queued / recently-attempted pairs). The preview endpoint now
//    reports sweepActive so its "would create" claim is backed by machinery.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-op', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
let tenantId = '';
const deviceIds: string[] = [];

async function dev(group = 'ft-bulk') {
  let t = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!t) t = await prisma.tenant.create({ data: { name: 'default' } as any });
  tenantId = t.id;
  const d: any = await prisma.device.create({ data: { id: 'dev_b_' + uid(), tenantId, hostname: 'bulk-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group } as any });
  deviceIds.push(d.id);
  await prisma.agent.create({ data: { deviceId: d.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  return d;
}
async function find(d: any, cvePart: string, evidence: any, risk = 95) {
  const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-${cvePart}${uid().toUpperCase()}`, cvss: 9.1, fixedVersion: '2.0' } as any });
  const f: any = await prisma.finding.create({ data: { tenantId, deviceId: d.id, vulnerabilityId: v.id, status: 'open', riskScore: risk, evidenceKind: 'trivy', evidenceJson: JSON.stringify(evidence) } as any });
  return { v, f };
}
async function cleanup() {
  for (const id of deviceIds) {
    await prisma.remediationTask.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.finding.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.software.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.device.delete({ where: { id } }).catch(() => {});
  }
  deviceIds.length = 0;
}

describe('bulk-create from findings', () => {
  it('creates one pending_approval task per actionable finding, correct action per ecosystem, honest skips', async () => {
    await requireDb('worker/bulk-auto.test.ts');
    const d = await dev();
    try {
      const pipF = await find(d, 'BLK1', { software: { name: 'requests', version: '2.19', vendor: 'pip' } });
      const osF = await find(d, 'BLK2', { os: { product: 'windows', release: '1507', fullBuild: '10.0.10240.1' }, pkg: 'Windows 10 1507 (10240)' });
      const r = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', op()).send({ findingIds: [pipF.f.id, osF.f.id] });
      expect(r.status).toBe(200);
      expect(r.body.created.length).toBe(1);
      expect(r.body.created[0].action).toBe('pip_update');
      expect(String(r.body.created[0].status)).toBe('pending_approval');
      expect(r.body.skipped.length).toBe(1);
      expect(r.body.skipped[0].reason).toMatch(/OS-level|operating system/i);
      const t: any = await prisma.remediationTask.findFirst({ where: { findingId: pipF.f.id } });
      expect(t).toBeTruthy();
    } finally { await cleanup(); }
  }, 25000);

  it('coalesces same-package findings: one task, target raised to the max fix', async () => {
    await requireDb('worker/bulk-auto.test.ts');
    const d = await dev();
    const tag = uid();
    const pkg = 'coalpkg' + tag.toLowerCase();
    const mk = async (cvePart: string, fixed: string) => {
      const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-${cvePart}${tag.toUpperCase()}`, cvss: 8.0, fixedVersion: fixed } as any });
      const f: any = await prisma.finding.create({ data: { tenantId, deviceId: d.id, vulnerabilityId: v.id, status: 'open', riskScore: 80, evidenceJson: JSON.stringify({ software: { name: pkg, version: '1.0', vendor: 'pip' } }) } as any });
      return { v, f };
    };
    try {
      const a = await mk('COA1', '2.0');
      const b = await mk('COA2', '3.0');
      const r = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', op()).send({ findingIds: [a.f.id, b.f.id] });
      expect(r.status).toBe(200);
      // ONE task for the package (not two identical pip installs)...
      expect(r.body.created.length).toBe(1);
      expect(r.body.skipped.length).toBe(1);
      expect(String(r.body.skipped[0].reason)).toMatch(/coalesced/);
      // ...raised to the highest required fix so a single install fixes both.
      const t: any = await prisma.remediationTask.findFirst({ where: { deviceId: d.id, action: 'pip_update' } });
      expect(t).toBeTruthy();
      let params: any = t.paramsJson;
      try { params = typeof params === 'string' ? JSON.parse(params) : params; } catch {}
      expect(String(params.targetVersion)).toBe('3.0');
      // Same target twice more: still exactly one live task for the package.
      const c = await mk('COA3', '2.5');
      const r2 = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', op()).send({ findingIds: [c.f.id] });
      expect(r2.body.created.length).toBe(0);
      expect(String(r2.body.skipped[0].reason)).toMatch(/coalesced/);
      const n: number = await prisma.remediationTask.count({ where: { deviceId: d.id, action: 'pip_update' } });
      expect(n).toBe(1);
    } finally { await cleanup(); }
  }, 30000);
});

describe('backlog auto-remediation sweep', () => {
  it('retroactively queues an open finding discovered before auto-rem was enabled', async () => {
    await requireDb('worker/bulk-auto.test.ts');
    const d = await dev();
    try {
      const { f } = await find(d, 'SWP1', { software: { name: 'sweep-pkg' + uid(), version: '1.0' } });
      await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
      await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-bulk-sw' } } });
      await prisma.policy.create({ data: { tenantId, type: 'auto_remediate', name: 'ft-bulk-sw-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 60, allowActions: ['pkg_update'], requireApproval: true }) } as any });
      const out = await sweepBacklogAutoRem();
      expect(out.evaluated).toBeGreaterThanOrEqual(1);
      const t: any = await prisma.remediationTask.findFirst({ where: { findingId: f.id } });
      expect(t).toBeTruthy();
      expect(t.status).toBe('pending_approval'); // requireApproval=true parks for a human
      // second sweep: already queued -> silent skip, no duplicate, no audit spam
      const before = await prisma.auditEvent.count({ where: { action: 'remediation.auto_suppressed_recent' } }).catch(() => -1);
      await sweepBacklogAutoRem();
      const tCount: any = await prisma.remediationTask.count({ where: { findingId: f.id } });
      expect(tCount).toBe(1);
      const after = await prisma.auditEvent.count({ where: { action: 'remediation.auto_suppressed_recent' } }).catch(() => -1);
      if (before >= 0 && after >= 0) expect(after).toBe(before);
    } finally {
      await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'false' }, update: { value: 'false' } });
      await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-bulk-sw' } } });
      await cleanup();
    }
  }, 25000);

  it('routes pip evidence to pip_update (apt cannot fix it) when allowActions includes pip_update', async () => {
    await requireDb('worker/bulk-auto.test.ts');
    const d = await dev();
    try {
      const { f } = await find(d, 'PIP1', { software: { name: 'sqlparse', version: '0.5.5', vendor: 'pip' } });
      await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
      await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-bulk-sw' } } });
      await prisma.policy.create({ data: { tenantId, type: 'auto_remediate', name: 'ft-bulk-sw-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 60, allowActions: ['pkg_update', 'pip_update'], requireApproval: true }) } as any });
      await sweepBacklogAutoRem();
      const t: any = await prisma.remediationTask.findFirst({ where: { findingId: f.id } });
      expect(t).toBeTruthy();
      expect(t.action).toBe('pip_update');
    } finally {
      await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'false' }, update: { value: 'false' } });
      await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-bulk-sw' } } });
      await cleanup();
    }
  }, 25000);

  it('preview reports the sweep machinery and its real enabled-state (no over-claim)', async () => {
    await requireDb('worker/bulk-auto.test.ts');
    const r = await request(app).post('/api/v1/remediations/preview').set('Authorization', op()).send({});
    expect(r.status).toBe(200);
    expect(typeof r.body.sweepActive).toBe('boolean');
    expect(r.body.sweepActive).toBe(r.body.globalEnabled); // sweep is a no-op while auto-rem is off
  }, 20000);
});
