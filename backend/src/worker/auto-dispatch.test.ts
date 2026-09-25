import { describe, it, expect } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { prisma, isDbAvailable } from "../lib/prisma.js";
import { app } from "../main.js";
import { autoDispatchScheduled } from "./auto-dispatch.js";

// GAP1 (production readiness 2026-09-15): tasks parked in 'scheduled' were
// NEVER delivered - the agent only fetches 'dispatched' work, so "automatic"
// remediation stopped at queue insertion. The auto-dispatch worker now drives
// scheduled tasks through the SAME dispatchTaskCore gates as the manual
// button: window/blackout, freeze, blast-radius, precheck, mutex, manager/KB
// gates. Window-blocked work WAITS (audited once); doomed work fails honestly
// instead of piling up.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const sa = () => `Bearer ${jwt.sign({ sub: 'test-sa', email: 'sa@test.local', role: 'SuperAdmin', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const GROUP = 'ft-auto';

async function fixture(os = 'Linux') {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({ data: { id: 'dev_a_' + uid(), tenantId: tenant.id, hostname: 'auto-' + uid(), os, osVersion: os === 'Windows' ? '10.0.19045' : '22.04', arch: 'x64', criticality: 3, group: GROUP } as any });
  // Precheck honesty (fix25): dispatch requires fresh agent-reported disk.
  // Seed it so the worker reaches the window/mutex gates under test.
  try {
    const diskJson = JSON.stringify({ freeMb: 5000, at: new Date().toISOString() });
    await prisma.agent.upsert({ where: { deviceId: dev.id }, update: { diskJson } as any, create: { deviceId: dev.id, version: 'test', status: 'online', lastHeartbeat: new Date(), diskJson } as any });
  } catch {}
  return dev;
}
async function makeScheduledTask(dev: any, pkg: string) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', sa()).send({ deviceId: dev.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' } });
  expect(c.status).toBe(201);
  const id = c.body.task.id;
  const a = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa()).send({});
  expect(a.status).toBe(200);
  const t: any = await prisma.remediationTask.findUnique({ where: { id } });
  expect(String(t.status)).toBe('scheduled');
  return id;
}
async function status(id: string) {
  const t: any = await prisma.remediationTask.findUnique({ where: { id } });
  return t?.status;
}
async function auditCount(action: string, targetId: string) {
  const rows: any[] = await prisma.auditEvent.findMany({ where: { action, targetId } });
  return rows.length;
}
async function cleanup(devId: string) {
  try { await prisma.policy.deleteMany({ where: { type: 'maintenance_window', configJson: { contains: GROUP } as any } }); } catch {}
  await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  await prisma.device.delete({ where: { id: devId } }).catch(() => {});
}

describe('auto-dispatch worker', () => {
  it('dispatches a queued scheduled task (the missing final leg of auto-remediation)', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await fixture();
    try {
      const id = await makeScheduledTask(dev, 'autopkga');
      const out = await autoDispatchScheduled(Date.now() + 120000);
      expect(out.dispatched).toBeGreaterThanOrEqual(1);
      expect(await status(id)).toBe('dispatched');
      expect(await auditCount('remediation.auto_dispatched', id)).toBe(1);
    } finally { await cleanup(dev.id); }
  }, 25000);

  it('blackout day: waits without dispatching, audits the wait ONCE, dispatches when lifted', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await fixture();
    const today = new Date().toISOString().slice(0, 10);
    // Test isolation (same as tenant-window-enforcement.test.ts): test.db
    // inherits the live dev.db platform settings, and enforcement may be OFF
    // there. Pin it ON for this test, restore afterwards.
    let hadSetting = false;
    let prevSetting = '';
    try {
      const prev: any = await prisma.platformSetting.findUnique({ where: { key: 'maintenance_windows' } });
      hadSetting = !!prev;
      if (prev) prevSetting = String(prev.value);
      await prisma.platformSetting.upsert({ where: { key: 'maintenance_windows' }, update: { value: 'true' }, create: { key: 'maintenance_windows', value: 'true' } as any });
    } catch {}
    try {
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      await prisma.policy.create({ data: { tenantId: tenant!.id, type: 'maintenance_window', name: 'auto-test-win-' + uid(), enabled: true, configJson: JSON.stringify({ group: GROUP, cron: '0 2 * * *', timezone: 'UTC', durationHours: 4, blackouts: [today] }) } as any });
      const id = await makeScheduledTask(dev, 'autopkgb');
      let out = await autoDispatchScheduled(Date.now() + 120000);
      expect(out.blocked).toBeGreaterThanOrEqual(1);
      expect(await status(id)).toBe('scheduled');
      expect(await auditCount('remediation.auto_dispatch_wait', id)).toBe(1);
      out = await autoDispatchScheduled(Date.now() + 120000); // second tick: no duplicate audit spam
      expect(await status(id)).toBe('scheduled');
      expect(await auditCount('remediation.auto_dispatch_wait', id)).toBe(1);
      // lift the blackout -> next tick dispatches
      const pol: any = await prisma.policy.findFirst({ where: { configJson: { contains: today } as any } });
      if (pol) await prisma.policy.update({ where: { id: pol.id }, data: { configJson: JSON.stringify({ group: GROUP, cron: '0 2 * * *', timezone: 'UTC', durationHours: 4, blackouts: [] }) } as any });
      // blackout is only relevant when OUTSIDE the window; make sure we are
      // inside or policy-free now: remove policy entirely for determinism
      await prisma.policy.deleteMany({ where: { type: 'maintenance_window', configJson: { contains: GROUP } as any } }).catch(() => {});
      out = await autoDispatchScheduled(Date.now() + 120000);
      expect(await status(id)).toBe('dispatched');
    } finally {
      try {
        if (hadSetting) await prisma.platformSetting.upsert({ where: { key: 'maintenance_windows' }, update: { value: prevSetting }, create: { key: 'maintenance_windows', value: prevSetting } as any });
        else await prisma.platformSetting.delete({ where: { key: 'maintenance_windows' } }).catch(() => {});
      } catch {}
      await cleanup(dev.id);
    }
  }, 25000);

  it('doomed dispatch (host reported no package managers) FAILS the task honestly instead of retrying forever', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await fixture('Windows');
    try {
      const diskJson = JSON.stringify({ freeMb: 5000, at: new Date().toISOString() });
      await prisma.agent.upsert({ where: { deviceId: dev.id }, update: { managersJson: JSON.stringify({ winget: false, choco: false, dism: false }), diskJson } as any, create: { deviceId: dev.id, version: 'test', status: 'online', managersJson: JSON.stringify({ winget: false, choco: false, dism: false }), diskJson } as any });
      const id = await makeScheduledTask(dev, 'autopkgc');
      const out = await autoDispatchScheduled(Date.now() + 120000);
      expect(out.failedTerminal).toBeGreaterThanOrEqual(1);
      expect(await status(id)).toBe('failed');
      const t: any = await prisma.remediationTask.findUnique({ where: { id } });
      const rj = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson) : t.resultJson;
      expect(rj.errorCode).toBe('MANAGER_MISSING');
      // and it is NOT picked up again on later ticks (terminal)
      const out2 = await autoDispatchScheduled(Date.now() + 120000);
      expect(out2.failedTerminal).toBe(0);
    } finally { await cleanup(dev.id); }
  }, 25000);

  it('package-mutex busy host: task waits (stays scheduled), no false failure', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await fixture();
    try {
      // occupy the host with an in-flight dispatched package op
      await prisma.remediationTask.create({ data: { tenantId: dev.tenantId, deviceId: dev.id, action: 'pkg_update', paramsJson: JSON.stringify({ pkg: 'inflight', targetVersion: '1' }), payloadHash: 'sha256:x', signature: 'sig', status: 'dispatched', dryRun: false } as any });
      const id = await makeScheduledTask(dev, 'autopkgd');
      await autoDispatchScheduled(Date.now() + 120000);
      expect(await status(id)).toBe('scheduled');
      expect(await status(id)).not.toBe('failed');
    } finally { await cleanup(dev.id); }
  }, 25000);
});
