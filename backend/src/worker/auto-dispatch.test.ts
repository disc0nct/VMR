import { afterEach, beforeEach, describe, it, expect } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { prisma } from "../lib/prisma.js";
import { requireDb } from "../../tests/require-db.js";
import { app } from "../main.js";
import { autoDispatchScheduled, sweepBacklogAutoRem } from "./auto-dispatch.js";
// Namespace import on purpose: `resetBacklogSweepTraversal` did not exist
// before this fix, and a named import of a missing export would make the whole
// file unloadable - which would hide the behavioural failure this file exists to
// demonstrate behind an import error. Optional call, real assertions below.
import * as autoDispatchWorker from "./auto-dispatch.js";
const resetSweep = () => { (autoDispatchWorker as any).resetBacklogSweepTraversal?.(); };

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
    await requireDb('auto-dispatch: dispatches a queued scheduled task');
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
    await requireDb('auto-dispatch: blackout day waits then dispatches');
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
    await requireDb('auto-dispatch: doomed dispatch fails honestly');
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
    await requireDb('auto-dispatch: package-mutex busy host waits');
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

// ── P2 Task 16 / WK-009: the backlog walk is a keyset cursor, not an offset ──
//
// The defect: the rotating sweep advanced `skip: sweepOffset` by 25 once per
// tick over an order containing only `riskScore desc`. A POSITION is not a
// cursor, and two separate things then go wrong. Both are proven here against
// real rows, and the primary observable is deliberately the OUTCOME - a
// remediation task exists for the finding - because `sweepBacklogAutoRem` can
// only reach a finding by evaluating it, and evaluating an eligible finding is
// what creates the task.
//
//   1. RISK TIES. Risk is bucketed, so a real backlog is mostly equal
//      `riskScore` values. With no id tiebreaker the rows past the cursor inside
//      a tie block are unreachable by any keyset, and reachable by offset only
//      by accident of physical row order.
//   2. AN OFFSET THAT FALLS BEHIND ITS OWN CHURN. Each tick, fresh higher-risk
//      findings land above the walk. The offset advances 25 per tick while the
//      set grows faster than that, so the offset never catches the tail and the
//      lowest-risk rows are starved for as long as the churn lasts.
const SWEEP_TAG = 'ft-keyset';
const SWEEP_WINDOW_ROWS = 25; // mirrors SWEEP_WINDOW in worker/auto-dispatch.ts

type SweepFixture = { tenantId: string; deviceId: string; policyId: string; findingIds: string[] };

/**
 * `blocked` rows carry a blank package name, so the sweep reads them, counts
 * them as blocked, and leaves them `open` forever. That is what makes them a
 * stable candidate set: a delivered row must STAY in the set for the walk's
 * position to be meaningful, which is the whole point of the churn tests.
 */
async function seedRows(fx: SweepFixture, count: number, risk: number, blocked: boolean): Promise<string[]> {
  const ids: string[] = [];
  for (let i = 0; i < count; i++) {
    const tag = uid();
    const vuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-K${uid().toUpperCase()}X${tag.toUpperCase()}`, cvss: 9.9, fixedVersion: '2.0' } as any });
    const f: any = await prisma.finding.create({
      data: {
        tenantId: fx.tenantId, deviceId: fx.deviceId, vulnerabilityId: vuln.id, status: 'open', riskScore: risk,
        evidenceKind: 'trivy',
        evidenceJson: JSON.stringify({ software: { name: blocked ? '' : 'ks-pkg-' + tag, version: '1.0' } }),
      } as any,
    });
    ids.push(f.id);
  }
  return ids;
}

async function sweepFixture(count: number, risk: number, blocked = false): Promise<SweepFixture> {
  const tenant = await prisma.tenant.create({ data: { name: 'keyset-t-' + uid() } as any });
  const dev: any = await prisma.device.create({ data: { id: 'dev_ks_' + uid(), tenantId: tenant.id, hostname: 'ks-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: SWEEP_TAG } as any });
  await prisma.agent.create({ data: { deviceId: dev.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  const pol: any = await prisma.policy.create({ data: { tenantId: tenant.id, type: 'auto_remediate', name: SWEEP_TAG + '-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 60, allowActions: ['pkg_update'], requireApproval: true }) } as any });
  const findingIds = await seedRows({ tenantId: tenant.id, deviceId: dev.id, policyId: '', findingIds: [] }, count, risk, blocked);
  return { tenantId: tenant.id, deviceId: dev.id, policyId: pol.id, findingIds };
}

async function sweepFixtureCleanup(fx: SweepFixture) {
  await prisma.remediationTask.deleteMany({ where: { deviceId: fx.deviceId } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { deviceId: fx.deviceId } }).catch(() => {});
  await prisma.software.deleteMany({ where: { deviceId: fx.deviceId } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId: fx.deviceId } }).catch(() => {});
  await prisma.policy.deleteMany({ where: { id: fx.policyId } }).catch(() => {});
  await prisma.device.delete({ where: { id: fx.deviceId } }).catch(() => {});
  await prisma.tenant.delete({ where: { id: fx.tenantId } }).catch(() => {});
}

/** Findings the sweep actually reached: only a reached finding gets a task. */
async function sweptIds(findingIds: string[]): Promise<string[]> {
  const tasks = await prisma.remediationTask.findMany({ where: { findingId: { in: findingIds } }, select: { findingId: true } });
  return [...new Set(tasks.map((t: any) => String(t.findingId)))];
}

describe('backlog sweep keyset cursor (WK-009)', () => {
  let hadPrev = false;
  let prevValue = '';
  beforeEach(async () => {
    resetSweep();
    const prev: any = await prisma.platformSetting.findUnique({ where: { key: 'auto_remediation_enabled' } });
    hadPrev = !!prev;
    if (prev) prevValue = String(prev.value);
    await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
  });
  afterEach(async () => {
    resetSweep();
    if (hadPrev) await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: prevValue }, update: { value: prevValue } });
    else await prisma.platformSetting.delete({ where: { key: 'auto_remediation_enabled' } }).catch(() => {});
  });

  it('reaches the whole tied backlog while a high-risk flood lands on top of it every tick', async () => {
    await requireDb('auto-dispatch: WK-009 keyset flood');
    // 30 eligible rows, ALL at risk 96. The walk page is 25, so rows 26-30 sit
    // inside the same tie block as the cursor: only the id tiebreaker reaches
    // them, and an offset only reaches them by accident of row order.
    const fx = await sweepFixture(30, 96);
    try {
      const first = await sweepBacklogAutoRem();
      expect(first.evaluated).toBe(SWEEP_WINDOW_ROWS);
      // 60 fresh findings land above the walk on every tick for the next four.
      // Under `skip` the offset gains 25 rows a tick and loses ~60, so it never
      // reaches the tail again for as long as the flood lasts.
      for (let tick = 0; tick < 4; tick++) {
        await seedRows(fx, 60, 99, false);
        await sweepBacklogAutoRem();
      }
      // THE ASSERTION: every one of the 30 tied rows was evaluated, so every
      // one has the task its evaluation created. Before the fix, rows 26-30
      // were never evaluated and never got a task.
      const reached = await sweptIds(fx.findingIds);
      expect(reached.slice().sort()).toEqual(fx.findingIds.slice().sort());
      expect(reached).toHaveLength(30);
    } finally { await sweepFixtureCleanup(fx); }
  }, 180000);

  it('delivers a row inserted BEHIND the cursor on the very next tick', async () => {
    await requireDb('auto-dispatch: WK-009 insert behind the cursor');
    const fx = await sweepFixture(30, 96);
    let behindId = '';
    try {
      const first = await sweepBacklogAutoRem();
      expect(first.evaluated).toBe(SWEEP_WINDOW_ROWS);
      // Two mutations land after the cursor is established: a flood ABOVE it and
      // one new eligible row BELOW it. A keyset reads the row below on the next
      // tick because the predicate is a position in the ORDER, not in the set.
      await seedRows(fx, 60, 99, false);
      behindId = (await seedRows(fx, 1, 88, false))[0];
      const second = await sweepBacklogAutoRem();
      const reached = await sweptIds(fx.findingIds.concat([behindId]));
      expect(reached).toHaveLength(31);
      expect(reached).toContain(behindId);
      // The flood above the cursor is not reachable on this pass, and the run
      // says so rather than reporting a clean sweep.
      expect(second.deferred).toBeGreaterThan(0);
    } finally { await sweepFixtureCleanup(fx); }
  }, 120000);

  it('counts a row whose key jumped above the cursor as deferred, and the next pass reaches it', async () => {
    await requireDb('auto-dispatch: WK-009 deferred accounting');
    // Blocked rows, so the candidate set never shrinks and a pass's arithmetic
    // is exact: delivered + deferred == eligible.
    const fx = await sweepFixture(26, 70, true);
    let aboveId = '';
    try {
      const first = await sweepBacklogAutoRem();
      expect(first.evaluated).toBe(SWEEP_WINDOW_ROWS);
      // While the pass is open, a row's risk is recalculated ABOVE the cursor.
      // No forward walk can ever see it again on this pass.
      aboveId = (await seedRows(fx, 1, 99, true))[0];
      const second = await sweepBacklogAutoRem(); // finishes the pass
      expect(second.evaluated).toBe(1);
      expect(second.processedIds).not.toContain(aboveId);
      expect(second.deferred).toBe(1);
      // The tick that CLOSES a pass still belongs to that pass.
      expect(second.passes).toBe(first.passes as number);
      // The next pass restarts at the top of the risk order and delivers it.
      const third = await sweepBacklogAutoRem();
      expect(third.processedIds).toContain(aboveId);
      expect(third.passes).toBeGreaterThan(second.passes as number);
    } finally { await sweepFixtureCleanup(fx); }
  }, 120000);

  it('does not auto-remediate a correlation-only backlog row', async () => {
    await requireDb('auto-dispatch: weak-match backlog suppression');
    const fx = await sweepFixture(1, 96);
    try {
      await prisma.finding.update({ where: { id: fx.findingIds[0] }, data: { evidenceKind: 'correlation' } as any });
      const out = await sweepBacklogAutoRem();
      expect(out.evaluated).toBe(1);
      expect(out.blocked).toBe(1);
      expect(out.queued).toBe(0);
      expect(await sweptIds(fx.findingIds)).toHaveLength(0);
    } finally { await sweepFixtureCleanup(fx); }
  }, 60000);

  it('POSITIVE CONTROL: a scanner-confirmed backlog row still auto-remediates', async () => {
    await requireDb('auto-dispatch: trivy backlog positive control');
    const fx = await sweepFixture(1, 96);
    try {
      await prisma.finding.update({ where: { id: fx.findingIds[0] }, data: { evidenceKind: 'trivy' } as any });
      const out = await sweepBacklogAutoRem();
      expect(out.evaluated).toBe(1);
      expect(out.queued).toBe(1);
      expect(await sweptIds(fx.findingIds)).toHaveLength(1);
    } finally { await sweepFixtureCleanup(fx); }
  }, 60000);
});
