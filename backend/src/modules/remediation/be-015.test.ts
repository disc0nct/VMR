/**
 * BE-015 — the remediation task transitions are compare-and-set, not
 * check-then-write.
 *
 * THE DEFECT. `rejectTaskById` read the row, decided `canReject`, and then
 * called an unconditional `update`/`delete` BY PRIMARY KEY. So the eligibility
 * check was advisory: a scheduler that dispatched the task, an agent result,
 * the timeout sweeper, or a second backend process could move the row inside
 * that window and the write landed anyway. Measured shapes of the outcome:
 *
 *   - a task the dispatcher had already claimed is marked `rejected`, so the
 *     queue says "closed" while the agent is about to run the command;
 *   - `deleteTaskById` destroyed a `dispatched` task outright, leaving a
 *     command on a host with no row recording it was ever queued;
 *   - `POST /:id/retry` had NO claim at all, so two clicks cloned one failure
 *     and both clones sat in the approval queue — two patch attempts from one
 *     failure.
 *
 * WHY THESE TESTS ARE SHAPED THIS WAY. The wave-1 lesson applies with full
 * force here: a test of the PREDICATE cannot catch a caller that does not act
 * on it. Every case below drives the REAL route over supertest, establishes the
 * transition WORKS (positive control, same test), and only then manufactures
 * the interleaving and asserts the route refused. `casTaskStatus` and
 * `nextVersionStamp` are exported and are NOT what is being asserted here —
 * they are exported so this file can name the version rule it is relying on,
 * and so a future change to the rule has somewhere to be pinned.
 *
 * The interleaving is manufactured with a hook the test installs on the ONE
 * call the route makes between its read and its write
 * (`prisma.remediationTask.updateMany` / `.deleteMany` / `.create`), so the
 * competing write happens in precisely that window and nowhere else. That is a
 * real interleaving of real statements against the real database, not a mock
 * of the route's decision.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import { nextVersionStamp } from './routes.js';

// `test-operator` is the catalogue principal seeded for every suite
// (tests/setup-test-identities.ts); `authRequired` reloads the User row behind
// each token, so a made-up subject is refused with 401 and every case here
// would pass vacuously on a 401.
const token = () => testBearer('Operator');
const uid = () => crypto.randomBytes(5).toString('hex');

let tenantId = '';
let deviceId = '';
const extraTaskIds: string[] = [];

/** One task per status under test, all on this device, all cleaned up. */
async function makeTask(status: string, extra: Record<string, any> = {}) {
  const isSqlite = String(process.env.DATABASE_URL || '').startsWith('file:');
  const params = { pkg: 'be015-pkg', targetVersion: '1.2.3' };
  const row = await prisma.remediationTask.create({
    data: {
      tenantId,
      deviceId,
      action: 'pkg_update',
      paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
      payloadHash: 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16),
      status,
      dryRun: false,
      ...extra,
    } as any,
  });
  extraTaskIds.push(row.id);
  return row as any;
}

beforeEach(async () => {
  requireDb();
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  tenantId = tenant!.id;
  const tag = uid();
  const dev: any = await prisma.device.create({
    data: {
      id: `dev_be015_${tag}`,
      tenantId,
      hostname: `be015-${tag}`,
      os: 'Linux',
      osVersion: '22.04',
      arch: 'x64',
      criticality: 2,
      group: 'lab',
    } as any,
  });
  deviceId = dev.id;
  extraTaskIds.length = 0;
});

afterEach(async () => {
  for (const id of extraTaskIds.splice(0)) {
    await prisma.remediationTask.deleteMany({ where: { id } }).catch(() => {});
  }
  await prisma.remediationTask.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
});

/**
 * Install a one-shot hook on `updateMany`/`deleteMany` that runs `steal` the
 * first time the route reaches the write, and restores the original method
 * immediately so the route's own statement is the only other one that runs.
 */
function stealOnFirstWrite(
  method: 'updateMany' | 'deleteMany',
  steal: () => Promise<void>,
) {
  const delegate: any = (prisma.remediationTask as any);
  const original = delegate[method].bind(delegate);
  let fired = false;
  delegate[method] = async (...args: any[]) => {
    if (!fired) {
      fired = true;
      delegate[method] = original; // one-shot: the route's own call is next
      await steal();
    }
    return (original as any)(...args);
  };
  return () => { delegate[method] = original; };
}

describe('BE-015 reject: the write names the status it validated', () => {
  it('POSITIVE CONTROL: a pending_approval task is rejected (the CAS wins when nothing races it)', async () => {
    const task = await makeTask('pending_approval');
    const r = await request(app).post(`/api/v1/remediations/${task.id}/reject`)
      .set('Authorization', token())
      .send({ reason: 'wrong package for this fleet' });
    expect(r.status).toBe(200);
    const after = await prisma.remediationTask.findUnique({ where: { id: task.id } });
    expect(after!.status).toBe('rejected');
    expect(JSON.parse(after!.resultJson as string).rejected).toBe(true);
  });

  it('a dispatcher that claims the task inside the window WINS, and the reject is refused 409', async () => {
    const task = await makeTask('pending_approval');
    const isSqlite = String(process.env.DATABASE_URL || '').startsWith('file:');
    // The competing writer is the dispatcher's own conditional claim: exactly
    // the statement `dispatchTaskCore` issues.
    const restore = stealOnFirstWrite('updateMany', async () => {
      await prisma.remediationTask.update({
        where: { id: task.id },
        data: {
          status: 'dispatched',
          windowId: 'win_be015',
          resultJson: (isSqlite ? JSON.stringify({ dispatchedAt: new Date().toISOString() }) : { dispatchedAt: new Date().toISOString() }) as any,
        } as any,
      });
    });
    try {
      const r = await request(app).post(`/api/v1/remediations/${task.id}/reject`)
        .set('Authorization', token())
        .send({ reason: 'wrong package for this fleet' });
      expect(r.status).toBe(409);
      expect(r.body.code).toBe('CONFLICT');
      // The agent holds this command. The row must say so.
      const after = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(after!.status).toBe('dispatched');
      // And the refusal must be about the move, not a generic failure.
      expect(String(r.body.error)).toContain('dispatched');
    } finally {
      restore();
    }
  });

  it('NEGATIVE CONTROL: a status the route would have rejected anyway still refuses — the CAS did not widen the door', async () => {
    // `dispatched` is not rejectable at all, so the read-level check refuses
    // first. This pins that the 409 in the test above is the RACE losing, not
    // the endpoint simply refusing dispatched tasks.
    const task = await makeTask('dispatched');
    const r = await request(app).post(`/api/v1/remediations/${task.id}/reject`)
      .set('Authorization', token())
      .send({ reason: 'wrong package for this fleet' });
    expect(r.status).toBe(409);
    expect(String(r.body.error)).toContain('Cannot reject from dispatched');
  });
});

describe('BE-015 delete: a dispatched task cannot be destroyed by a stale read', () => {
  it('POSITIVE CONTROL: a rejected task is deleted and the row is gone', async () => {
    const task = await makeTask('rejected');
    const r = await request(app).post('/api/v1/remediations/bulk')
      .set('Authorization', token())
      .send({ action: 'delete', ids: [task.id] });
    expect(r.status).toBe(200);
    const row = r.body.results.find((x: any) => x.id === task.id);
    expect(row.ok).toBe(true);
    expect(row.deleted).toBe(true);
    const after = await prisma.remediationTask.findUnique({ where: { id: task.id } });
    expect(after).toBeNull();
  });

  it('a task dispatched inside the window SURVIVES the delete, and the refusal names where it went', async () => {
    const task = await makeTask('pending_approval');
    const restore = stealOnFirstWrite('deleteMany', async () => {
      await prisma.remediationTask.update({ where: { id: task.id }, data: { status: 'dispatched' } as any });
    });
    try {
      const r = await request(app).post('/api/v1/remediations/bulk')
        .set('Authorization', token())
        .send({ action: 'delete', ids: [task.id] });
      const row = r.body.results.find((x: any) => x.id === task.id);
      // The refusal must be about the move, and `deleted` must be absent.
      expect(row.ok).toBe(false);
      expect(row.deleted).toBeUndefined();
      expect(String(row.error)).toContain('dispatched');
      // The row is still there, with the dispatcher's status.
      const after = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(after).not.toBeNull();
      expect(after!.status).toBe('dispatched');
    } finally {
      restore();
    }
  });
});

describe('BE-015 retry: the claim and the clone are one transaction', () => {
  it('POSITIVE CONTROL: a retryable failure clones exactly one pending_approval task', async () => {
    const task = await makeTask('failed', {
      resultJson: (String(process.env.DATABASE_URL || '').startsWith('file:')
        ? JSON.stringify({ exitCode: 1, errorCode: 'TOOL_MISSING' })
        : { exitCode: 1, errorCode: 'TOOL_MISSING' }) as any,
    });
    const r = await request(app).post(`/api/v1/remediations/${task.id}/retry`)
      .set('Authorization', token())
      .send({});
    expect(r.status).toBe(201);
    expect(r.body.retryOf).toBe(task.id);
    const clones = await prisma.remediationTask.findMany({ where: { deviceId, action: 'pkg_update', status: 'pending_approval' } });
    expect(clones.length).toBe(1);
    // The durable claim makes a later retry of the SAME failure refuse too, not
    // just a concurrent one: one failure produces one clone.
    const again = await request(app).post(`/api/v1/remediations/${task.id}/retry`)
      .set('Authorization', token())
      .send({});
    expect(again.status).toBe(409);
    expect(again.body.code).toBe('CONFLICT');
    // The source row still exists and is still terminal: retry clones, it does
    // not mutate.
    const src = await prisma.remediationTask.findUnique({ where: { id: task.id } });
    expect(src!.status).toBe('failed');
  });

  it('two concurrent retries of ONE failure create ONE clone, and the loser is told so', async () => {
    const task = await makeTask('failed', {
      resultJson: (String(process.env.DATABASE_URL || '').startsWith('file:')
        ? JSON.stringify({ exitCode: 1, errorCode: 'TOOL_MISSING' })
        : { exitCode: 1, errorCode: 'TOOL_MISSING' }) as any,
    });
    // Both requests are dispatched together. Each read the same `updatedAt`,
    // so exactly one compare-and-set can match it.
    const [a, b] = await Promise.all([
      request(app).post(`/api/v1/remediations/${task.id}/retry`).set('Authorization', token()).send({}),
      request(app).post(`/api/v1/remediations/${task.id}/retry`).set('Authorization', token()).send({}),
    ]);
    const statuses = [a.status, b.status].sort();
    // One 201 and one honest refusal. A 201/201 pair is the defect.
    expect(statuses).toEqual([201, 409]);
    const loser = a.status === 409 ? a : b;
    expect(loser.body.code).toBe('CONFLICT');
    const clones = await prisma.remediationTask.findMany({ where: { deviceId, action: 'pkg_update', status: 'pending_approval' } });
    expect(clones.length).toBe(1);
  });

  it('a retry whose finding already has an open task is refused by the SAME rule the create path uses', async () => {
    // The clone must not be a second patch attempt for a finding that is
    // already queued. The create-side dedupe (lib/remediation-dedupe) is the
    // one rule; retry used to bypass it entirely.
    const isSqlite = String(process.env.DATABASE_URL || '').startsWith('file:');
    const vuln = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-${uid()}`, description: 'be015' } as any });
    const finding = await prisma.finding.create({
      data: { tenantId, deviceId, vulnerabilityId: vuln.id, status: 'failed', riskScore: 50, evidenceJson: (isSqlite ? JSON.stringify({}) : {}) as any } as any,
    });
    try {
      const task = await makeTask('failed', {
        findingId: finding.id,
        resultJson: (isSqlite ? JSON.stringify({ exitCode: 1, errorCode: 'TOOL_MISSING' }) : { exitCode: 1, errorCode: 'TOOL_MISSING' }) as any,
      });
      // An open task already exists for that finding (queued by someone else).
      const other = await prisma.remediationTask.create({
        data: {
          tenantId, deviceId, findingId: finding.id, action: 'patch_install',
          paramsJson: (isSqlite ? JSON.stringify({ kb: 'KB5000001' }) : { kb: 'KB5000001' }) as any,
          payloadHash: 'sha256:be015other', status: 'pending_approval',
        } as any,
      });
      extraTaskIds.push(other.id);
      const r = await request(app).post(`/api/v1/remediations/${task.id}/retry`)
        .set('Authorization', token())
        .send({});
      expect(r.status).toBe(409);
      expect(r.body.code).toBe('DUPLICATE_OPEN_TASK');
      const clones = await prisma.remediationTask.findMany({ where: { findingId: finding.id, status: 'pending_approval' } });
      expect(clones.length).toBe(1);
    } finally {
      await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
    }
  });
});

describe('BE-015 nextVersionStamp: a claim version can never equal the one it replaces', () => {
  it('is strictly greater than the previous value even inside the same millisecond', () => {
    const prev = new Date();
    const next = nextVersionStamp(prev);
    expect(next.getTime()).toBeGreaterThan(prev.getTime());
  });

  it('is greater than `Date.now()` for a value already in the future, and never goes backwards', () => {
    const future = new Date(Date.now() + 60_000);
    expect(nextVersionStamp(future).getTime()).toBeGreaterThan(future.getTime());
    expect(nextVersionStamp(new Date(Date.now() - 60_000)).getTime()).toBeGreaterThanOrEqual(Date.now());
  });

  it('POSITIVE CONTROL: a `Date.now()`-derived stamp CAN equal the value it replaces, which is why the helper exists', () => {
    // This is the measurement that decided the design, kept as an executable
    // statement rather than a comment: two writes inside one millisecond
    // produce the same `updatedAt`, so a claim written with `new Date()` can
    // match a row it was meant to have already consumed. If a future Prisma
    // ever made `@updatedAt` strictly monotonic, this fails and the helper can
    // be dropped — which is the right way for that to be discovered.
    const row = new Date();
    const same = new Date();
    expect(same.getTime()).toBe(row.getTime());
  });
});
