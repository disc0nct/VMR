// Tier-1 auto-remediation hardening — trigger-path integration tests.
// Exercises POST /devices/:id/inventory (the auto-rem trigger) against the
// real app + SQLite test DB:
//   - open-task dedup: a second inventory with the same vulnerable package
//     must NOT create a duplicate pending task
//   - device-health gate: a stale-heartbeat device gets NO auto task
//   - breaker endpoints: GET snapshot + SuperAdmin-only reset
// Tier-3 additions: freeze gate blocks auto-creation; digest endpoint shape.
import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const sa = () => bearer('SuperAdmin');
const uid = () => Math.random().toString(36).slice(2, 8);

// A CVE that is guaranteed present in the seeded vuln store and correlates
// via the alias index with an ordinary package name.
const CVE = 'CVE-2099-11111';
const PKG = 'dev_auto_rem_tier1';

async function setupAutoRem() {
  // global toggle + auto_remediate policy (requireApproval=false so tasks
  // land 'scheduled' — deterministic for the dedup assertions)
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, update: { value: 'true' }, create: { key: 'auto_remediation_enabled', value: 'true' } });
  const existing = await prisma.policy.findFirst({ where: { type: 'auto_remediate' } });
  if (existing) await prisma.policy.delete({ where: { id: existing.id } });
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  await prisma.policy.create({ data: { tenantId: tenant.id, type: 'auto_remediate', name: 'tier1-test', enabled: true, configJson: JSON.stringify({ riskThreshold: 10, requireApproval: false, allowActions: ['pkg_update'] }) } as any });
  // vulnerability the alias index can match
  const v = await prisma.vulnerability.upsert({
    where: { cveId: CVE },
    update: { fixedVersion: '9.9.9', aliases: PKG },
    create: { cveId: CVE, cvss: 9.8, kev: false, description: 'tier1 test vuln', publishedAt: new Date(), fixedVersion: '9.9.9', aliases: PKG } as any,
  });
  return v;
}

async function teardown() {
  await prisma.remediationTask.deleteMany({ where: { paramsJson: { contains: PKG } as any } });
  await prisma.finding.deleteMany({ where: { evidenceJson: { contains: PKG } as any } });
  await prisma.software.deleteMany({ where: { name: PKG } });
  await prisma.vulnerability.deleteMany({ where: { cveId: CVE } }).catch(() => {});
  const p = await prisma.policy.findFirst({ where: { name: 'tier1-test' } });
  if (p) await prisma.policy.delete({ where: { id: p.id } }).catch(() => {});
  const fz = await prisma.policy.findFirst({ where: { name: 'tier3-freeze' } });
  if (fz) await prisma.policy.delete({ where: { id: fz.id } }).catch(() => {});
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, update: { value: 'false' }, create: { key: 'auto_remediation_enabled', value: 'false' } });
}

async function createDeviceWithAgent(hostname: string, heartbeatAgeMs: number) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_ar_' + uid(), tenantId: tenant.id, hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 5, group: 'servers' } as any,
  });
  await prisma.agent.create({
    data: { deviceId: dev.id, version: '0.1.0', status: 'active', lastHeartbeat: new Date(Date.now() - heartbeatAgeMs) } as any,
  });
  return dev;
}

async function cleanupDevice(id: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.device.delete({ where: { id } }); } catch {}
}

async function postInventory(deviceId: string) {
  return request(app).post(`/api/v1/devices/${deviceId}/inventory`).set('Authorization', bearer('Operator')).send({
    hostname: 'ar-test',
    os: 'Linux',
    osVersion: '22.04',
    collectors: { software: [{ name: PKG, version: '1.0.0', vendor: 'test' }] },
  });
}

describe('auto-remediation trigger hardening (Tier 1)', () => {
  it('creates at most ONE open task per device+CVE across repeated inventories', async () => {
        await requireDb('auto-rem-hardening');
    await setupAutoRem();
    const dev = await createDeviceWithAgent('ar-dedup-' + uid(), 0);
    try {
      const r1 = await postInventory(dev.id);
      expect(r1.status).toBe(200);
      const r2 = await postInventory(dev.id);
      expect(r2.status).toBe(200);
      const r3 = await postInventory(dev.id);
      expect(r3.status).toBe(200);
      const tasks = await prisma.remediationTask.findMany({ where: { deviceId: dev.id, paramsJson: { contains: PKG } as any } });
      expect(tasks.length).toBeLessThanOrEqual(1);
      if (tasks.length === 1) {
        const s = String(tasks[0].status);
        expect(['pending_approval', 'scheduled']).toContain(s);
      }
    } finally {
      await cleanupDevice(dev.id);
      await teardown();
    }
  }, 60000);

  it('skips auto task creation for a stale-heartbeat device', async () => {
        await requireDb('auto-rem-hardening');
    await setupAutoRem();
    // 30 min old heartbeat — far past the 15 min online window
    const dev = await createDeviceWithAgent('ar-stale-' + uid(), 30 * 60 * 1000);
    try {
      const r = await postInventory(dev.id);
      expect(r.status).toBe(200);
      const tasks = await prisma.remediationTask.findMany({ where: { deviceId: dev.id } });
      expect(tasks.length).toBe(0);
      // the finding itself is still recorded (visibility preserved)
      const findings = await prisma.finding.findMany({ where: { deviceId: dev.id } });
      expect(findings.length).toBeGreaterThanOrEqual(1);
    } finally {
      await cleanupDevice(dev.id);
      await teardown();
    }
  }, 60000);

  it('breaker endpoints: snapshot shape + reset is SuperAdmin-only', async () => {
    const snap = await request(app).get('/api/v1/remediations/breaker').set('Authorization', sa());
    expect(snap.status).toBe(200);
    expect(snap.body).toHaveProperty('tripped');
    expect(snap.body).toHaveProperty('recentOutcomes');
    expect(Array.isArray(snap.body.consecutiveTop)).toBe(true);

    const operator = await request(app).post('/api/v1/remediations/breaker/reset').set('Authorization', bearer('Operator'));
    expect(operator.status).toBe(403);

    const reset = await request(app).post('/api/v1/remediations/breaker/reset').set('Authorization', sa());
    expect(reset.status).toBe(200);
    expect(reset.body.ok).toBe(true);
  });
});

describe('auto-remediation trigger hardening (Tier 3)', () => {
  it('change freeze blocks auto task creation (finding still recorded)', async () => {
        await requireDb('auto-rem-hardening');
    await setupAutoRem();
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const freeze = await prisma.policy.create({ data: {
      tenantId: tenant.id, type: 'freeze', name: 'tier3-freeze', enabled: true,
      configJson: JSON.stringify({ from: '2020-01-01', to: '2099-12-31', group: '*', reason: 'tier3 test freeze' }),
    } as any });
    const dev = await createDeviceWithAgent('ar-frozen-' + uid(), 0);
    try {
      const r = await postInventory(dev.id);
      expect(r.status).toBe(200);
      const tasks = await prisma.remediationTask.findMany({ where: { deviceId: dev.id } });
      expect(tasks.length).toBe(0);
      const findings = await prisma.finding.findMany({ where: { deviceId: dev.id } });
      expect(findings.length).toBeGreaterThanOrEqual(1);
    } finally {
      await cleanupDevice(dev.id);
      await teardown();
    }
  }, 60000);

  it('digest endpoint returns a shaped rollup', async () => {
    const r = await request(app).get('/api/v1/remediations/digest').set('Authorization', sa());
    expect(r.status).toBe(200);
    expect(r.body).toHaveProperty('since');
    for (const k of ['autoCreated', 'retried', 'timedOut', 'suppressed', 'ringWaiting', 'errors']) {
      expect(typeof r.body[k]).toBe('number');
    }
    expect(Array.isArray(r.body.needsAttention)).toBe(true);
    expect(r.body.breaker).toHaveProperty('tripped');
  });
});
