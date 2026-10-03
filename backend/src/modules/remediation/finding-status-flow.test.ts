import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { checkOverdue } from "../../worker/slaChecker.js";
import { FINDING_REOPENABLE_STATUSES } from "../inventory/routes.js";
import { requireDb } from '../../../tests/require-db.js';

/**
 * Production-readiness batch S (2026-09-15):
 *  - finding lifecycle granularity: remediation_approved -> in_progress -> verified_fixed
 *  - resets: reject -> open, rollback -> open, verify-park -> failed + verify_failed task
 *  - false_positive / risk_accepted as first-class operator-terminal statuses:
 *    hidden by default, never reopened by scans, excluded from SLA/report math.
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const tok = (role: string) => `Bearer ${jwt.sign({ sub: `test-${role.toLowerCase()}`, email: `${role.toLowerCase()}@s.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const sa = () => tok('SuperAdmin');
const analyst = () => tok('Analyst');
const operator = () => tok('Operator');
const uid = () => Math.random().toString(36).slice(2, 8);

async function fixture(opts: { status?: string; slaPast?: boolean } = {}) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({ data: { id: 'dev_s_' + uid(), tenantId: tenant.id, hostname: 's-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'ft-s' } as any });
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-STA' + uid().toUpperCase(), cvss: 8.5, fixedVersion: '2.0', aliases: 'sapkg' + dev.id.slice(-6) } as any });
  const finding: any = await prisma.finding.create({
    data: {
      tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id,
      status: opts.status || 'open', riskScore: 85,
      slaDue: opts.slaPast ? new Date(Date.now() - 86400000) : new Date(Date.now() + 86400000 * 30),
      evidenceJson: JSON.stringify({ software: { name: 'sapkg' + dev.id.slice(-6), version: '1.0' } }),
    } as any,
  });
  return { dev, vuln, finding, pkg: 'sapkg' + dev.id.slice(-6) };
}
async function cleanup(deviceId: string) {
  try {
    await prisma.remediationTask.deleteMany({ where: { deviceId } });
    await prisma.finding.deleteMany({ where: { deviceId } });
    await prisma.software.deleteMany({ where: { deviceId } });
    const fs = await prisma.finding.findMany({ where: { deviceId } });
    void fs;
    await prisma.device.delete({ where: { id: deviceId } });
  } catch {}
}
async function findingStatus(id: string) {
  const f: any = await prisma.finding.findUnique({ where: { id } });
  return f?.status;
}

describe('finding lifecycle granularity', () => {
  it('approve -> remediation_approved; dispatch -> in_progress; verify -> verified_fixed; rollback -> open', async () => {
        await requireDb('finding-status-flow');
    const { dev, finding, pkg } = await fixture();
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', sa()).send({ deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' } });
      expect(c.status).toBe(201);
      const id = c.body.task.id;
      // create alone must NOT touch the finding
      expect(await findingStatus(finding.id)).toBe('open');
      await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa()).send({});
      expect(await findingStatus(finding.id)).toBe('remediation_approved');
      // AG-018: the dispatch-time snapshot records what the host HAD, read from
      // its own inventory, and that is the only thing a later rollback may
      // invert to. A host that has never reported the package has no baseline,
      // so the rollback at the end of this test would (correctly) be refused -
      // the fixture therefore has to be a host that reported its inventory,
      // which is the shape every real remediation target has.
      await prisma.software.create({ data: { deviceId: dev.id, name: pkg, version: '1.0' } as any }).catch(() => {});
      const s = await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(s.status).toBe(200);
      expect(await findingStatus(finding.id)).toBe('in_progress');
      // result success + upgraded inventory + a COMPLETED rescan (the stale
      // guard defers scan-based verdicts until fresh inventory is in) + verify
      await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', sa()).send({ exitCode: 0, stdout: 'upgraded', preHash: 'sha256:a', postHash: 'sha256:b' });
      await prisma.software.create({ data: { deviceId: dev.id, name: pkg, version: '2.5' } as any }).catch(() => {});
      await prisma.software.updateMany({ where: { deviceId: dev.id, name: pkg }, data: { version: '2.5' } });
      await prisma.scan.updateMany({ where: { deviceId: dev.id } as any, data: { status: 'completed', finishedAt: new Date() } as any }).catch(() => {});
      const v = await request(app).post(`/api/v1/remediations/${id}/verify`).set('Authorization', sa()).send({});
      expect(v.status).toBe(200);
      expect(v.body.verified).toBe(true);
      expect(await findingStatus(finding.id)).toBe('verified_fixed');
      // rollback after verification: finding reopens AND the inverse
      // compensating task is dispatched immediately -> in_progress (live undo)
      const rb = await request(app).post(`/api/v1/remediations/${id}/rollback`).set('Authorization', sa()).send({ reason: 's-test revert' });
      expect(rb.status).toBe(200);
      expect(await findingStatus(finding.id)).toBe('in_progress');
    } finally { await cleanup(dev.id); }
  }, 30000);

  it('reject of an approved-never-dispatched task resets the finding to open', async () => {
        await requireDb('finding-status-flow');
    const { dev, finding, pkg } = await fixture();
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', sa()).send({ deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' } });
      const id = c.body.task.id;
      await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa()).send({});
      expect(await findingStatus(finding.id)).toBe('remediation_approved');
      const rj = await request(app).post(`/api/v1/remediations/${id}/reject`).set('Authorization', sa()).send({ reason: 'not worth patching' });
      expect(rj.status).toBe(200);
      expect(await findingStatus(finding.id)).toBe('open');
    } finally { await cleanup(dev.id); }
  });

  it('dismissed / false_positive findings are never swept by automation', () => {
    expect(FINDING_REOPENABLE_STATUSES.has('dismissed')).toBe(false);
    expect(FINDING_REOPENABLE_STATUSES.has('false_positive')).toBe(false);
    expect(FINDING_REOPENABLE_STATUSES.has('risk_accepted')).toBe(false);
  });
});

describe('false_positive + risk_accepted statuses', () => {
  it('analyst may mark false_positive with a reason; row hidden by default, visible with includeDismissed', async () => {
        await requireDb('finding-status-flow');
    const { dev, finding } = await fixture();
    try {
      const r = await request(app).post(`/api/v1/findings/${finding.id}/triage`).set('Authorization', analyst()).send({ status: 'false_positive', dismissedReason: 'vendor backported the fix' });
      expect(r.status).toBe(200);
      expect(r.body.finding.status).toBe('false_positive');
      const list = await request(app).get(`/api/v1/findings?deviceId=${dev.id}&limit=100`).set('Authorization', sa());
      expect((list.body.findings || []).some((f: any) => f.id === finding.id)).toBe(false);
      const list2 = await request(app).get(`/api/v1/findings?deviceId=${dev.id}&limit=100&includeDismissed=true`).set('Authorization', sa());
      expect((list2.body.findings || []).some((f: any) => f.id === finding.id)).toBe(true);
    } finally { await cleanup(dev.id); }
  });

  it('risk_accepted requires Operator+ and a reason', async () => {
        await requireDb('finding-status-flow');
    const { dev, finding } = await fixture();
    try {
      const bad = await request(app).post(`/api/v1/findings/${finding.id}/triage`).set('Authorization', analyst()).send({ status: 'risk_accepted', dismissedReason: 'accepted' });
      expect(bad.status).toBe(403);
      const noReason = await request(app).post(`/api/v1/findings/${finding.id}/triage`).set('Authorization', operator()).send({ status: 'risk_accepted' });
      expect(noReason.status).toBe(400);
      const ok = await request(app).post(`/api/v1/findings/${finding.id}/triage`).set('Authorization', operator()).send({ status: 'risk_accepted', dismissedReason: 'compensating control in place' });
      expect(ok.status).toBe(200);
      expect(ok.body.finding.status).toBe('risk_accepted');
    } finally { await cleanup(dev.id); }
  });

  it('overdue SLA sweep skips operator-closed statuses', async () => {
        await requireDb('finding-status-flow');
    const fp = await fixture({ status: 'false_positive', slaPast: true });
    const ra = await fixture({ status: 'risk_accepted', slaPast: true });
    const op = await fixture({ status: 'open', slaPast: true });
    try {
      const { overdue } = await checkOverdue();
      const ids = overdue.map((o) => o.id);
      expect(ids).not.toContain(fp.finding.id);
      expect(ids).not.toContain(ra.finding.id);
      expect(ids).toContain(op.finding.id);
    } finally {
      await cleanup(fp.dev.id); await cleanup(ra.dev.id); await cleanup(op.dev.id);
    }
  });
});

describe('auto-verify park semantics', () => {
  it('a failed execution resets an in_progress finding to failed (no zombie in-progress)', async () => {
        await requireDb('finding-status-flow');
    const { dev, finding, pkg } = await fixture();
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', sa()).send({ deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' } });
      const id = c.body.task.id;
      await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa()).send({});
      await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(await findingStatus(finding.id)).toBe('in_progress');
      await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', sa()).send({ exitCode: 100, stdout: 'E: Version not found' });
      expect(await findingStatus(finding.id)).toBe('failed');
      // a later rescan that still sees the vuln reopens it (FINDING_REOPENABLE includes failed)
    } finally { await cleanup(dev.id); }
  }, 25000);

  it('inconclusive verifies park as verify_failed (not failed) and reset the finding', async () => {
        await requireDb('finding-status-flow');
    const { dev, finding, pkg } = await fixture();
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', sa()).send({ deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg, targetVersion: '9.9' } });
      const id = c.body.task.id;
      // put the task into the parking condition directly (attempts exhausted)
      await prisma.remediationTask.update({ where: { id }, data: { status: 'success', resultJson: JSON.stringify({ exitCode: 0, verificationAttempts: 2 }) } as any });
      const { autoVerifySuccessTasks } = await import('../../lib/auto-verify.js');
      await autoVerifySuccessTasks(dev.id);
      const t: any = await prisma.remediationTask.findUnique({ where: { id } });
      expect(t.status).toBe('verify_failed');
      expect(await findingStatus(finding.id)).toBe('failed');
      // and a verify_failed task is terminal: schedule must refuse
      const s = await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(s.status).toBe(409);
    } finally { await cleanup(dev.id); }
  });
});
