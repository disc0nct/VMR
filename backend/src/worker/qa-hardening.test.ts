import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { prisma } from "../lib/prisma.js";
import { findingIndexFields } from "../lib/finding-index.js";
import { requireDb } from '../../tests/require-db.js';
import { app } from "../main.js";
import { prevCronOccurrence } from "./scan-scheduler.js";
import { sweepBacklogAutoRem } from "./auto-dispatch.js";
import { agentBinaryFile } from "../lib/agent-binary.js";

describe('agentBinaryFile flavor router (round-5 Win7 bricking incident)', () => {
  const win7Legacy = { os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601.24560' };
  const win7Plain = { os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601' };
  const win10Ubr = { os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.10240]', osBuild: '10240.17394' };
  const win10Plain = { os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.19045]', osBuild: '19045' };
  const win81 = { os: 'Windows', osVersion: 'Microsoft Windows [Version 6.3.9600]', osBuild: '9600' };
  const named7 = { os: 'Windows', osVersion: 'Windows 7 Ultimate', osBuild: '' };
  const noInfo = { os: 'Windows', osVersion: '', osBuild: '' };
  it('UBR-dotted 7601.24560 still routes LEGACY (the regression that bricked Win7)', () => {
    expect(agentBinaryFile(win7Legacy)).toBe('vmr-agent-windows-amd64-win7.exe');
    expect(agentBinaryFile(win7Plain)).toBe('vmr-agent-windows-amd64-win7.exe');
    expect(agentBinaryFile(named7)).toBe('vmr-agent-windows-amd64-win7.exe');
  });
  it('Win10+ (with or without UBR) routes modern; Win8.1 stays legacy; unknown defaults modern', () => {
    expect(agentBinaryFile(win10Ubr)).toBe('vmr-agent-windows-amd64.exe');
    expect(agentBinaryFile(win10Plain)).toBe('vmr-agent-windows-amd64.exe');
    expect(agentBinaryFile(win81)).toBe('vmr-agent-windows-amd64-win7.exe');
    expect(agentBinaryFile(noInfo)).toBe('vmr-agent-windows-amd64.exe');
  });
  it('linux unchanged', () => {
    expect(agentBinaryFile({ os: 'Linux', arch: 'x86_64' })).toBe('vmr-agent-linux-amd64');
    expect(agentBinaryFile({ os: 'Linux', arch: 'aarch64' })).toBe('vmr-agent-linux-arm64');
  });
});

// QA-pass hardening (2026-09-15): tenant guard on bulk-create, permanent
// rejected-suppression + honest real-package + starvation rotation in the
// backlog sweep, double-dispatch guard in the core, dow-list parsing, and
// evidence-package validation on auto paths.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const tok = (role: string, tenantId: string) => `Bearer ${jwt.sign({ sub: `qa-${role.toLowerCase()}`, email: `${role.toLowerCase()}@${tenantId}.local`, role, tenantId , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const sa = () => tok('SuperAdmin', 't_default');
const uid = () => Math.random().toString(36).slice(2, 8);
let tenantA = '';
const deviceIds: string[] = [];
const cveIds: string[] = [];

async function device(tenantId: string, group = 'ft-qa') {
  const d: any = await prisma.device.create({ data: { id: 'dev_qa_' + uid(), tenantId, hostname: 'qa-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group } as any });
  deviceIds.push(d.id);
  await prisma.agent.create({ data: { deviceId: d.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  return d;
}
async function openFinding(d: any, tag: string, evidence: any, risk = 90, aliases?: string, evidenceKind: 'correlation' | 'trivy' = 'correlation') {
  const cve = `CVE-2099-QA${tag}${uid().toUpperCase()}`;
  cveIds.push(cve);
  const v: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.2, fixedVersion: '9.9', aliases } as any });
  const f: any = await prisma.finding.create({ data: { tenantId: d.tenantId, deviceId: d.id, vulnerabilityId: v.id, status: 'open', riskScore: risk, ...findingIndexFields(evidence), evidenceKind, evidenceJson: JSON.stringify(evidence) } as any });
  return { v, f, cve };
}
async function cleanup() {
  for (const id of deviceIds) {
    await prisma.remediationTask.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.finding.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.software.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.device.delete({ where: { id } }).catch(() => {});
  }
  if (cveIds.length) await prisma.vulnerability.deleteMany({ where: { cveId: { in: cveIds } } }).catch(() => {});
  deviceIds.length = 0; cveIds.length = 0;
  await prisma.platformSetting.update({ where: { key: 'auto_remediation_enabled' }, data: { value: 'false' } }).catch(() => {});
  await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-qa' } } }).catch(() => {});
}
async function armAuto(requireApproval = true) {
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
  await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-qa' } } });
  await prisma.policy.create({ data: { tenantId: tenantA, type: 'auto_remediate', name: 'ft-qa-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 50, allowActions: ['pkg_update'], requireApproval }) } as any });
}

describe('prevCronOccurrence dow lists/ranges (LOW-13)', () => {
  it('supports comma lists, ranges, and 7=Sunday', () => {
    const now = new Date('2026-09-15T12:00:00Z'); // Tuesday
    const list = prevCronOccurrence('0 2 * * 1,3,5', 'UTC', now);
    expect(list).toBeTruthy();
    expect([1, 3, 5]).toContain(list!.getUTCDay()); // Mon/Wed/Fri
    const range = prevCronOccurrence('30 3 * * 1-5', 'UTC', now);
    expect(range && range.getUTCDay() >= 1 && range.getUTCDay() <= 5).toBe(true);
    const sunday = prevCronOccurrence('0 4 * * 7', 'UTC', now);
    expect(sunday && sunday.getUTCDay()).toBe(0);
  });
});

describe('backlog sweep hardening (HIGH-2/3/4)', () => {
  it('a REJECTED auto task suppresses re-creation beyond 24h (human decision is permanent for the sweep)', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } }); tenantA = t!.id;
    const d = await device(tenantA);
    try {
      const { f, cve } = await openFinding(d, 'REJ', { software: { name: 'qapkg' + uid(), version: '1.0' } }, 90, undefined, 'trivy');
      // terminal REJECTED task older than 24h for this device+cve (finding still open)
      const old = new Date(Date.now() - 3 * 86400000);
      const tk: any = await prisma.remediationTask.create({ data: { tenantId: tenantA, deviceId: d.id, findingId: f.id, action: 'pkg_update', paramsJson: JSON.stringify({ pkg: 'x', cve }), payloadHash: 'p', signature: 's', status: 'rejected', dryRun: false, createdAt: old, updatedAt: old } as any });
      void tk;
      await armAuto();
      const out = await sweepBacklogAutoRem(Date.now() + 120000);
      expect(out.evaluated).toBeGreaterThanOrEqual(1);
      expect(out.processedIds).toContain(f.id);
      expect(out.rejectedDurable).toBeGreaterThanOrEqual(1);
      const tasks: any = await prisma.remediationTask.count({ where: { deviceId: d.id, findingId: f.id } });
      expect(tasks).toBe(1); // only the old rejected one - no resurrection
    } finally { await cleanup(); }
  }, 25000);

  it('trivy row whose pkg identity equals its scan TARGET is never swept into a doomed pkg_update', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } }); tenantA = t!.id;
    const d = await device(tenantA);
    try {
      // exactly what the backfill/stamp produces: pkg === target (a lockfile)
      const { f } = await openFinding(d, 'TGT', { scanner: 'trivy', pkg: 'poetry.lock', target: 'poetry.lock', installed: '1', fixed: '2' }, 90, undefined, 'trivy');
      await armAuto();
      const out = await sweepBacklogAutoRem(Date.now() + 120000);
      const tasks: any = await prisma.remediationTask.count({ where: { deviceId: d.id, findingId: f.id } });
      expect(tasks).toBe(0);
      expect(out.evaluated).toBeGreaterThanOrEqual(1);
      expect(out.processedIds).toContain(f.id);
      expect(out.blocked).toBeGreaterThanOrEqual(1);
    } finally { await cleanup(); }
  }, 25000);

  it('starvation rotation: permanently-pre-skipped top-risk rows do not block lower candidates', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } }); tenantA = t!.id;
    const d = await device(tenantA);
    try {
      // 3 blocker rows (npm vendor not in allowActions) with inflated risk + 1 eligible low-risk row
      for (let i = 0; i < 3; i++) await openFinding(d, 'BLK' + i, { software: { name: 'npm-blocker' + uid(), version: '1', vendor: 'npm' } }, 99, undefined, 'trivy');
      const { f } = await openFinding(d, 'LOW', { software: { name: 'lowpkg' + uid(), version: '1.0' } }, 51, undefined, 'trivy');
      await armAuto();
      // rotate enough sweeps to pass the first window even if blockers always sort first
      for (let i = 0; i < 3 && !(await prisma.remediationTask.count({ where: { findingId: f.id } })); i++) await sweepBacklogAutoRem(Date.now() + 120000);
      const created: any = await prisma.remediationTask.findFirst({ where: { findingId: f.id } });
      expect(created).toBeTruthy(); // rotation reached the eligible row despite blockers on top
    } finally { await cleanup(); }
  }, 25000);
});

describe('dispatch core reentrancy + bulk-create tenant + auto validation', () => {
  async function mkTask(d: any) {
    const c = await request(app).post('/api/v1/remediations').set('Authorization', sa()).send({ deviceId: d.id, action: 'pkg_update', params: { pkg: 'disp-pkg' + uid(), targetVersion: '2' } });
    const id = c.body.task.id;
    await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa()).send({});
    return id;
  }
  it('re-dispatch of a dispatched task is idempotent-safe: allowed, and the FIRST rollback snapshot is preserved (agent dedups by task id)', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const d = await device(t!.id);
    try {
      const id = await mkTask(d);
      const s1 = await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(s1.status).toBe(200);
      const t1: any = await prisma.remediationTask.findUnique({ where: { id } });
      const snap1 = typeof t1.rollbackJson === 'string' ? JSON.parse(t1.rollbackJson) : t1.rollbackJson;
      const s2 = await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(s2.status).toBe(200);
      const t2: any = await prisma.remediationTask.findUnique({ where: { id } });
      const snap2 = typeof t2.rollbackJson === 'string' ? JSON.parse(t2.rollbackJson) : t2.rollbackJson;
      expect(snap2?.preState?.snapshotAt).toBe(snap1?.preState?.snapshotAt); // baseline NOT re-snapshotted mid-flight
      expect(t2.status).toBe('dispatched');
    } finally { await cleanup(); }
  }, 25000);

  it('bulk-create refuses findings whose device belongs to ANOTHER tenant (HIGH-1)', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    let tb = await prisma.tenant.findFirst({ where: { name: 'qa-tenant-b' } });
    if (!tb) tb = await prisma.tenant.create({ data: { name: 'qa-tenant-b' } as any });
    const victim = await device(tb.id);
    const attackerT = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const { f } = await openFinding(victim, 'TEN', { software: { name: 'tenantpkg' + uid(), version: '1' } });
    try {
      const r = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', tok('Operator', attackerT!.id)).send({ findingIds: [f.id] });
      expect(r.status).toBe(200);
      expect(r.body.created.length).toBe(0);
      expect(r.body.skipped[0]?.reason).toMatch(/tenant/i);
      const tasks: any = await prisma.remediationTask.count({ where: { findingId: f.id } });
      expect(tasks).toBe(0);
    } finally {
      await cleanup();
      await prisma.tenant.delete({ where: { id: tb.id } }).catch(() => {});
    }
  }, 25000);

  it('auto trigger refuses shell-hostile evidence package names instead of queueing doomed tasks (MEDIUM-10)', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } }); tenantA = t!.id;
    const d = await device(tenantA);
    try {
      const { f } = await openFinding(d, 'SHL', { software: { name: 'evil;rm -rf/(x)', version: '1.0' } }, 90, undefined, 'trivy');
      await armAuto();
      const out = await sweepBacklogAutoRem(Date.now() + 120000);
      const created: any = await prisma.remediationTask.count({ where: { findingId: f.id } });
      expect(created).toBe(0);
      expect(out.evaluated).toBeGreaterThanOrEqual(1);
      expect(out.processedIds).toContain(f.id);
      expect(out.blocked).toBeGreaterThanOrEqual(1);
    } finally { await cleanup(); }
  }, 25000);

  it('q=% search returns ZERO rows (not the whole table) with an explanatory notice', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    const r = await request(app).get('/api/v1/findings?limit=5&q=%25').set('Authorization', sa());
    expect(r.status).toBe(200);
    expect(r.body.findings).toEqual([]);
    expect(r.body.total).toBe(0);
    expect(String(r.body.searchNotice || '')).toMatch(/wildcard/i);
    const ok = await request(app).get('/api/v1/findings?limit=1&q=CVE-2099-NOMATCHZZ').set('Authorization', sa());
    expect(ok.body.total).toBe(0);
    expect(ok.body.searchNotice).toBeUndefined();
  }, 20000);

  it('false_positive triage surfaces SAME-PACKAGE open siblings beyond an arbitrary 200-row window', async () => {
    await requireDb('worker/qa-hardening.test.ts');
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } }); tenantA = t!.id;
    const d = await device(t!.id);
    try {
      // 250 unrelated open findings FIRST: the old unfiltered take-200 slice
      // (live round-5 catch) never reached the siblings behind them.
      for (let i = 0; i < 250; i++) await openFinding(d, 'N' + i, { software: { name: 'noise' + i + uid(), version: '1.0' } }, 30);
      const sib1 = await openFinding(d, 'SIB1', { software: { name: 'packagex', version: '1.0' } });
      const sib2 = await openFinding(d, 'SIB2', { software: { name: 'packagex', version: '1.0' } });
      const decoy = await openFinding(d, 'DECOY', { software: { name: 'packagex-extra', version: '1.0' } });
      const target = await openFinding(d, 'SIBT', { software: { name: 'packagex', version: '1.0' } });
      const r = await request(app).post(`/api/v1/findings/${target.f.id}/triage`).set('Authorization', sa()).send({ status: 'false_positive', dismissedReason: 'proven backport FP' });
      expect(r.status).toBe(200);
      const ids = (r.body.siblings || []).map((s: any) => s.id);
      expect(ids).toContain(sib1.f.id);
      expect(ids).toContain(sib2.f.id);
      expect(ids).not.toContain(target.f.id);
      expect(ids).not.toContain(decoy.f.id); // packagex-extra is a DIFFERENT package
      const b = await request(app).post('/api/v1/findings/bulk').set('Authorization', sa()).send({ ids, action: 'false_positive', reason: 'inherited' });
      expect(b.status).toBe(200);
      expect(b.body.ok).toBe(ids.length);
      // closing QA P1-1: the FE sends triageStatus verbatim - 'dismissed' must alias too
      const b2 = await request(app).post('/api/v1/findings/bulk').set('Authorization', sa()).send({ ids: [decoy.f.id], action: 'dismissed', reason: 'alias' });
      expect(b2.status).toBe(200);
      expect(b2.body.failed).toBe(0);
      const chk: any = await prisma.finding.count({ where: { id: { in: ids }, status: 'false_positive' } });
      expect(chk).toBe(ids.length);
    } finally { await cleanup(); }
  }, 45000);
});
