import { describe, it, expect } from 'vitest';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { sweepTimedOutTasks } from './task-timeouts.js';
import { MAX_AUTO_RETRIES } from '../modules/remediation/timeouts.js';

// fix15 behavioral pin: the retry/park decision counts terminal tasks in a
// 24h window ONLY (updatedAt >= since). Ancient history must neither park
// retries prematurely nor grant extra retries.
const uid = () => Math.random().toString(36).slice(2, 8);
const H = 60 * 60 * 1000;

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const tag = uid();
  const dev: any = await prisma.device.create({ data: { id: 'dev_tto_' + tag, tenantId: tenant.id, hostname: 'tto-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-TTO-${tag}`, cvss: 7.5, kev: false, description: 'timeout window probe' } as any });
  const finding: any = await prisma.finding.create({
    data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 50, slaDue: new Date(Date.now() + H), evidenceJson: JSON.stringify({ probe: true }) } as any,
  });
  return { dev, finding, vuln, tag };
}

async function mkTask(dev: any, finding: any, status: string, updatedAgoMs: number, params: any = { pkg: 'openssl' }) {
  const t: any = await prisma.remediationTask.create({
    data: { tenantId: dev.tenantId, deviceId: dev.id, findingId: finding.id, action: 'pkg_update', paramsJson: JSON.stringify(params), payloadHash: 'ph-' + uid(), signature: 'sig-' + uid(), status } as any,
  });
  await prisma.remediationTask.update({ where: { id: t.id }, data: { updatedAt: new Date(Date.now() - updatedAgoMs) } as any });
  return t;
}

async function cleanup(dev: any, finding: any, vuln: any) {
  await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
}

describe('task-timeouts 24h retry window (fix15)', () => {
  it('ancient terminal history does NOT park retries (windowed count)', async () => {
    if (!(await isDbAvailable())) return;
    expect(MAX_AUTO_RETRIES).toBeGreaterThanOrEqual(2);
    const { dev, finding, vuln } = await setup();
    try {
      // 3 ANCIENT failures (48h) — outside the window. Pre-fix code counted
      // them and parked (3 >= MAX); windowed code must retry.
      for (let i = 0; i < 3; i++) await mkTask(dev, finding, 'failed', 48 * H);
      const active = await mkTask(dev, finding, 'dispatched', 2 * H);
      const out = await sweepTimedOutTasks();
      expect(out.timedOut).toBeGreaterThanOrEqual(1);
      const failed = await prisma.remediationTask.findUnique({ where: { id: active.id } });
      expect(failed?.status).toBe('failed');
      const retry = await prisma.remediationTask.findMany({ where: { deviceId: dev.id, status: 'scheduled' } });
      expect(retry.length).toBeGreaterThanOrEqual(1);
      expect(out.retried).toBeGreaterThanOrEqual(1);
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);

  it('recent terminal history DOES park at the cap (no extra retries)', async () => {
    if (!(await isDbAvailable())) return;
    const { dev, finding, vuln } = await setup();
    try {
      // MAX_AUTO_RETRIES recent failures + the soon-to-fail active one =
      // retriesAlready (incl. just-failed) >= cap → parked, no retry row.
      for (let i = 0; i < MAX_AUTO_RETRIES; i++) await mkTask(dev, finding, 'failed', H);
      const before = await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } });
      const active = await mkTask(dev, finding, 'dispatched', 2 * H);
      await sweepTimedOutTasks();
      const after = await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } });
      expect(after).toBe(before);
      const failed = await prisma.remediationTask.findUnique({ where: { id: active.id } });
      expect(failed?.status).toBe('failed');
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);
});
