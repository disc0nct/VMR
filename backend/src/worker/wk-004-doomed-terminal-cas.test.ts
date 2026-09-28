/**
 * WK-004 — a doomed dispatch refusal must not stomp a task that a rival
 * dispatcher already moved out of `scheduled`.
 *
 * THE DEFECT, AS MEASURED. `dispatchTaskCore` returns a terminal 403/409 for a
 * doomed gate (no package manager, KB not catalogued, third-party fallback not
 * opted into) WITHOUT changing the row. `autoDispatchScheduled` then wrote the
 * failure with an UNCONDITIONAL primary-key update:
 *
 *     prisma.remediationTask.update({ where: { id: t.id }, data: { status: 'failed' } })
 *
 * so a manual "Dispatch now" or a second dispatcher that moved the row to
 * `dispatched` in that window had a live command — already handed to an agent —
 * stamped `failed` underneath it. The finding was reopened
 * (`promoteLinkedFinding(t, 'open', …)`), the circuit breaker was fed a failure
 * that never happened, and a `remediation.needs_attention` event was written for
 * work that was running. The 4xx branch a few lines below already used
 * `updateMany({ …, status: 'scheduled' })` for exactly this reason; this branch
 * was the one that did not, which is why `WK-004`'s evidence points at both.
 *
 * WHY A SEAM AND NOT A RACE. `__setAutoDispatchPreWriteHookForTests` fires after
 * the core has answered and before the worker writes, so the interleaving is
 * produced deterministically. Without it this test would be a coin flip.
 *
 * POSITIVE CONTROL, IN THE SAME FILE. The second test runs the identical
 * interleaving with the hook DISABLED and requires the task to reach `failed`,
 * `needs_attention` and `failedTerminal`. That is what makes the first test's
 * "the row stayed dispatched" a statement about the race and not about a sweep
 * that simply never got to the task — and it is what would fail if someone
 * "fixed" the row by deleting the terminal write.
 */
import { describe, it, expect, afterEach } from 'vitest';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { app } from '../main.js';
import { autoDispatchScheduled, __setAutoDispatchPreWriteHookForTests } from './auto-dispatch.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const sa = () => `Bearer ${jwt.sign({ sub: 'test-sa', email: 'sa@test.local', role: 'SuperAdmin', tenantId: 't_default', ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const GROUP = 'ft-wk004';

async function fixture() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({ data: { id: 'dev_wk004_' + uid(), tenantId: tenant.id, hostname: 'wk004-' + uid(), os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 3, group: GROUP } as any });
  // A Windows host that reports NO package manager: the MANAGER_MISSING gate,
  // which is a DOOMED_CODES member, is what the core refuses on.
  const diskJson = JSON.stringify({ freeMb: 5000, at: new Date().toISOString() });
  await prisma.agent.upsert({
    where: { deviceId: dev.id },
    update: { managersJson: JSON.stringify({ winget: false, choco: false, dism: false }), diskJson } as any,
    create: { deviceId: dev.id, version: 'test', status: 'online', managersJson: JSON.stringify({ winget: false, choco: false, dism: false }), diskJson } as any,
  });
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

const status = async (id: string) => (await prisma.remediationTask.findUnique({ where: { id }, select: { status: true } }))?.status;
const auditCount = async (action: string, targetId: string) =>
  (await prisma.auditEvent.findMany({ where: { action, targetId } })).length;

async function cleanup(devId: string) {
  await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  await prisma.device.delete({ where: { id: devId } }).catch(() => {});
}

describe('WK-004 — a doomed refusal is a compare-and-set, not an unconditional write', () => {
  afterEach(() => { __setAutoDispatchPreWriteHookForTests(null); });

  it('leaves a task alone when a rival dispatcher dispatched it after the core refused', async () => {
    await requireDb('wk-004/doomed-lost-race');
    const dev = await fixture();
    try {
      const id = await makeScheduledTask(dev, 'wk004pkg');

      // The rival. It runs in the seam — after `dispatchTaskCore` has answered
      // 409 MANAGER_MISSING and refused, before the worker writes anything.
      let raced = 0;
      __setAutoDispatchPreWriteHookForTests(async (info) => {
        if (info.taskId !== id) return;
        if (info.code !== 'MANAGER_MISSING') return;
        raced++;
        const moved = await prisma.remediationTask.updateMany({ where: { id, status: 'scheduled' }, data: { status: 'dispatched' } });
        expect(moved.count).toBe(1);
      });

      const out = await autoDispatchScheduled(Date.now() + 120000);

      // POSITIVE CONTROL: the core really did refuse with the doomed code, so
      // "the row is still dispatched" cannot be satisfied by the core having
      // dispatched it itself (which would make the assertion vacuous).
      expect(raced).toBe(1);

      // THE PROPERTY. The row a live dispatcher owns is not stamped `failed`.
      expect(await status(id)).toBe('dispatched');
      // …and the side effects that DESCRIBE a terminal failure are not written
      // for a failure that did not happen.
      expect(await auditCount('remediation.needs_attention', id)).toBe(0);
      // …and the pass says so, rather than reporting a clean `failedTerminal`.
      expect(out.failedTerminal).toBe(0);
      expect(out.lostRace).toBeGreaterThanOrEqual(1);
    } finally {
      __setAutoDispatchPreWriteHookForTests(null);
      await cleanup(dev.id);
    }
  }, 40000);

  it('POSITIVE CONTROL: with no rival, the same refusal still fails the task honestly', async () => {
    await requireDb('wk-004/doomed-no-race');
    const dev = await fixture();
    try {
      const id = await makeScheduledTask(dev, 'wk004ctl');
      // The hook fires and does NOTHING: the task is still `scheduled` when the
      // worker writes. This is the case the terminal branch exists for, and it
      // is what would break if the fix were "skip the doomed write entirely".
      let sawDoomed = 0;
      __setAutoDispatchPreWriteHookForTests((info) => {
        if (info.taskId === id && info.code === 'MANAGER_MISSING') sawDoomed++;
      });

      const out = await autoDispatchScheduled(Date.now() + 120000);

      expect(sawDoomed).toBe(1);
      expect(out.failedTerminal).toBeGreaterThanOrEqual(1);
      expect(await status(id)).toBe('failed');
      expect(await auditCount('remediation.needs_attention', id)).toBe(1);
      const t: any = await prisma.remediationTask.findUnique({ where: { id } });
      const rj = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson) : t.resultJson;
      expect(rj.errorCode).toBe('MANAGER_MISSING');
      // Nothing was refused-but-lost in this pass for OUR row.
      expect(out.lostRace).toBe(0);
    } finally {
      __setAutoDispatchPreWriteHookForTests(null);
      await cleanup(dev.id);
    }
  }, 40000);
});
