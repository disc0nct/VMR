import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * P1 Task 6 / BE-007 - one remediation task binds ONE host and ONE finding, and
 * they must be the same identity.
 *
 * `RemediationTask.findingId` used to be an unconstrained scalar, so the API
 * accepted `{ deviceId: A, findingId: <a finding on device B> }` with a 201.
 * Every lifecycle transition after that (approve, result, verify, rollback,
 * reject, cancel, retry, and the timeout/auto-dispatch workers) drove the
 * finding named by the id - so the whole state machine could move ANOTHER
 * HOST's queue: `remediation_approved` on B while A executed, `failed` on B for
 * A's crash, `verified_fixed` on B because A's package version moved, `open` on
 * B because A was rolled back.
 *
 * These are behavioural tests: real tenants, real devices, real findings, real
 * HTTP requests through the real app. Nothing here asserts on source text.
 */
const isSqlite = (): boolean => (process.env.DATABASE_URL || '').startsWith('file:');

interface Fx {
  tenantA: string;
  tenantB: string;
  userA: string;
  userB: string;
  devA1: string;
  devA2: string;
  devB: string;
  vulnA: string;
  vulnA2: string;
  vulnB: string;
  /** finding on devA1 (tenant A) - the correctly bound one */
  findingA1: string;
  /** finding on devA2 (tenant A) - same tenant, DIFFERENT device */
  findingA2: string;
  /** finding on devB (tenant B) - foreign device AND foreign tenant */
  findingB: string;
  /** device matches devA1 but the row claims tenant B - a drifted/legacy row */
  findingDrifted: string;
}

let fx: Fx;
let opA: string;
let opB: string;
const createdVulnIds: string[] = [];
const createdTaskIds: string[] = [];
const createdFindingIds: string[] = [];

function pkg(tag: string): string {
  return `t6pkg${tag}`;
}

/** One tenant, one host, one CVE, one finding - the shapes the tests bind. */
async function seed(): Promise<void> {
  const n = () => randomUUID().slice(0, 8);
  fx = {
    tenantA: `t6-tenant-a-${n()}`,
    tenantB: `t6-tenant-b-${n()}`,
    userA: `t6-user-a-${n()}`,
    userB: `t6-user-b-${n()}`,
    devA1: `t6-dev-a1-${n()}`,
    devA2: `t6-dev-a2-${n()}`,
    devB: `t6-dev-b-${n()}`,
    vulnA: `t6-vuln-a-${n()}`,
    vulnA2: `t6-vuln-a2-${n()}`,
    vulnB: `t6-vuln-b-${n()}`,
    findingA1: `t6-finding-a1-${n()}`,
    findingA2: `t6-finding-a2-${n()}`,
    findingB: `t6-finding-b-${n()}`,
    findingDrifted: `t6-finding-drift-${n()}`,
  };
  await prisma.tenant.createMany({ data: [{ id: fx.tenantA, name: fx.tenantA }, { id: fx.tenantB, name: fx.tenantB }] });
  // Real User rows with a real session version: since P1 Task 3 a token is only
  // honoured when the row behind it exists, is enabled, and agrees on `ver`.
  await ensureTestUser(fx.userA, 'Operator', { tenantId: fx.tenantA });
  await ensureTestUser(fx.userB, 'Operator', { tenantId: fx.tenantB });
  opA = `Bearer ${testToken({ sub: fx.userA, role: 'Operator', tenantId: fx.tenantA })}`;
  opB = `Bearer ${testToken({ sub: fx.userB, role: 'Operator', tenantId: fx.tenantB })}`;
  await prisma.device.createMany({
    data: [
      { id: fx.devA1, tenantId: fx.tenantA, hostname: 't6-a1', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 't6' },
      { id: fx.devA2, tenantId: fx.tenantA, hostname: 't6-a2', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 't6' },
      { id: fx.devB, tenantId: fx.tenantB, hostname: 't6-b', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 't6' },
    ] as any,
  });
  await prisma.vulnerability.createMany({
    data: [
      { id: fx.vulnA, cveId: `CVE-2099-T6${n()}A`, cvss: 8.0, fixedVersion: '2.0', aliases: pkg('a') },
      { id: fx.vulnA2, cveId: `CVE-2099-T6${n()}B`, cvss: 8.0, fixedVersion: '2.0', aliases: pkg('b') },
      { id: fx.vulnB, cveId: `CVE-2099-T6${n()}C`, cvss: 8.0, fixedVersion: '2.0', aliases: pkg('c') },
    ] as any,
  });
  createdVulnIds.push(fx.vulnA, fx.vulnA2, fx.vulnB);
  const rows = [
    { id: fx.findingA1, tenantId: fx.tenantA, deviceId: fx.devA1, vulnerabilityId: fx.vulnA, status: 'open' },
    { id: fx.findingA2, tenantId: fx.tenantA, deviceId: fx.devA2, vulnerabilityId: fx.vulnA2, status: 'open' },
    { id: fx.findingB, tenantId: fx.tenantB, deviceId: fx.devB, vulnerabilityId: fx.vulnB, status: 'open' },
    // The drift case: device devA1 belongs to tenant A, but the row says tenant B.
    { id: fx.findingDrifted, tenantId: fx.tenantB, deviceId: fx.devA1, vulnerabilityId: fx.vulnB, status: 'open' },
  ];
  for (const r of rows) {
    await prisma.finding.create({
      data: {
        ...r,
        riskScore: 80,
        slaDue: new Date(Date.now() + 86400000),
        evidenceJson: (isSqlite() ? JSON.stringify({ software: { name: pkg('a'), version: '1.0' } }) : { software: { name: pkg('a'), version: '1.0' } }) as any,
      } as any,
    });
    createdFindingIds.push(r.id);
  }
}

async function drop(): Promise<void> {
  if (!fx) return;
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: { in: [fx.devA1, fx.devA2, fx.devB] } } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId: { in: [fx.devA1, fx.devA2, fx.devB] } } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId: { in: [fx.devA1, fx.devA2, fx.devB] } } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: { in: [fx.devA1, fx.devA2, fx.devB] } } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { id: { in: createdFindingIds } } }); } catch {}
  try { await prisma.vulnerability.deleteMany({ where: { id: { in: createdVulnIds } } }); } catch {}
  try { await prisma.device.deleteMany({ where: { id: { in: [fx.devA1, fx.devA2, fx.devB] } } }); } catch {}
  try { await prisma.user.deleteMany({ where: { id: { in: [fx.userA, fx.userB] } } }); } catch {}
  try { await prisma.tenant.deleteMany({ where: { id: { in: [fx.tenantA, fx.tenantB] } } }); } catch {}
  createdVulnIds.length = 0;
  createdFindingIds.length = 0;
  createdTaskIds.length = 0;
}

function createTask(token: string, deviceId: string, body: Record<string, unknown>) {
  return request(app).post('/api/v1/remediations').set('Authorization', token).send({ deviceId, ...body });
}

async function status(id: string): Promise<string> {
  const row: any = await prisma.finding.findUnique({ where: { id }, select: { status: true } });
  return String(row?.status || '');
}

async function taskCountFor(findingId: string): Promise<number> {
  return prisma.remediationTask.count({ where: { findingId } });
}

/** Approve -> dispatch, the two transitions every flow below starts from. */
async function approveAndDispatch(token: string, taskId: string): Promise<void> {
  const a = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', token).send({});
  expect(a.status, `approve failed: ${JSON.stringify(a.body)}`).toBe(200);
  const s = await request(app).post(`/api/v1/remediations/${taskId}/schedule`).set('Authorization', token).send({ windowId: 'immediate', force: true });
  expect([200, 201], `schedule failed: ${JSON.stringify(s.body)}`).toContain(s.status);
}

beforeEach(async () => {
    await requireDb('finding-binding');
  await seed();
});
afterEach(async () => { await drop(); });

describe('task/finding identity is validated at create', () => {
  it('refuses a finding that belongs to another device of the SAME tenant', async () => {
        await requireDb('finding-binding');
    const res = await createTask(opA, fx.devA1, { findingId: fx.findingA2, action: 'pkg_update', params: { pkg: pkg('a'), targetVersion: '2.0' } });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('FINDING_DEVICE_MISMATCH');
    expect(await taskCountFor(fx.findingA2)).toBe(0);
    expect(await status(fx.findingA2)).toBe('open');
  });

  it('refuses a findingId that names no finding at all', async () => {
        await requireDb('finding-binding');
    const ghost = `t6-ghost-${randomUUID()}`;
    const res = await createTask(opA, fx.devA1, { findingId: ghost, action: 'pkg_update', params: { pkg: pkg('a'), targetVersion: '2.0' } });
    expect(res.status).toBe(404);
    expect(res.body.code).toBe('NOT_FOUND');
    expect(await prisma.remediationTask.count({ where: { findingId: ghost } })).toBe(0);
  });

  it('refuses a finding whose row disagrees with its own device about the tenant', async () => {
        await requireDb('finding-binding');
    const res = await createTask(opA, fx.devA1, { findingId: fx.findingDrifted, action: 'pkg_update', params: { pkg: pkg('a'), targetVersion: '2.0' } });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('FINDING_TENANT_MISMATCH');
    expect(await taskCountFor(fx.findingDrifted)).toBe(0);
  });

  it('still creates the task for the device own finding, and carries the relation', async () => {
        await requireDb('finding-binding');
    const res = await createTask(opA, fx.devA1, { findingId: fx.findingA1, action: 'pkg_update', params: { pkg: pkg('a'), targetVersion: '2.0' } });
    expect(res.status).toBe(201);
    createdTaskIds.push(String(res.body.task.id));
    expect(res.body.task.findingId).toBe(fx.findingA1);
    expect(res.body.task.deviceId).toBe(fx.devA1);
    expect(await status(fx.findingA1)).toBe('open');
    // And the relation is honoured downstream: approval promotes THAT finding.
    await approveAndDispatch(opA, String(res.body.task.id));
    expect(await status(fx.findingA1)).toBe('in_progress');
  });

  it('a cross-tenant caller still gets 404 and creates nothing', async () => {
        await requireDb('finding-binding');
    // Control from the plan: the device guard answers first, so this must not
    // become a 400 that would disclose that the finding exists.
    const res = await createTask(opB, fx.devA1, { findingId: fx.findingA1, action: 'pkg_update', params: { pkg: pkg('a'), targetVersion: '2.0' } });
    expect(res.status).toBe(404);
    expect(await taskCountFor(fx.findingA1)).toBe(0);
    expect(await status(fx.findingA1)).toBe('open');
  });

  it('treats a blank findingId as "no finding" rather than an empty reference', async () => {
        await requireDb('finding-binding');
    const res = await createTask(opA, fx.devA1, { findingId: '   ', action: 'script_run_sandboxed', params: { script: 'echo t6' } });
    expect(res.status).toBe(201);
    createdTaskIds.push(String(res.body.task.id));
    const row: any = await prisma.remediationTask.findUnique({ where: { id: String(res.body.task.id) }, select: { findingId: true } });
    expect(row.findingId).toBeNull();
  });
});

describe('a task rebound to a foreign finding cannot drive that finding', () => {
  /**
   * The create guard stops a bad BINDING from being made. It cannot stop a row
   * that is already mis-bound - a pre-migration row, a direct write, a restored
   * backup. So the compare-and-set on every later promotion must carry the
   * task's target device too, and refuse to move a finding the task never
   * targeted. These tests rewrite the row's findingId directly (that IS the
   * legacy/tampered state) and then interleave the real transitions.
   */
  async function misboundTask(): Promise<string> {
    const res = await createTask(opA, fx.devA1, { findingId: fx.findingA1, action: 'pkg_update', params: { pkg: pkg('a'), targetVersion: '2.0' } });
    expect(res.status).toBe(201);
    const id = String(res.body.task.id);
    createdTaskIds.push(id);
    await prisma.remediationTask.update({ where: { id }, data: { findingId: fx.findingA2 } });
    return id;
  }

  it('a failing result does not mark the foreign finding failed', async () => {
        await requireDb('finding-binding');
    const id = await misboundTask();
    await approveAndDispatch(opA, id);
    expect(await status(fx.findingA2)).toBe('open');
    const r = await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', opA).send({ exitCode: 100, stdout: 'E: Version not found' });
    expect(r.status).toBe(200);
    expect(await status(fx.findingA2), 'the foreign finding must not inherit this task failure').toBe('open');
  }, 30000);

  it('a verification cannot mark the foreign finding verified_fixed', async () => {
        await requireDb('finding-binding');
    const id = await misboundTask();
    await approveAndDispatch(opA, id);
    // Host A really did get the upgrade: a version-compare verdict WOULD verify
    // if the finding were allowed to be this task's.
    await prisma.software.create({ data: { deviceId: fx.devA1, name: pkg('a'), version: '2.5' } as any });
    const r = await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', opA).send({ exitCode: 0, stdout: 'installed', preHash: 'sha256:a', postHash: 'sha256:b' });
    expect(r.status).toBe(200);
    // A completed rescan after completion, so the stale-inventory guard defers
    // rather than parking the verdict (same shape finding-status-flow.test.ts uses).
    await prisma.scan.create({ data: { deviceId: fx.devA1, status: 'completed', finishedAt: new Date() } as any });
    const v = await request(app).post(`/api/v1/remediations/${id}/verify`).set('Authorization', opA).send({});
    expect(v.status).toBe(200);
    expect(v.body.verified).toBe(false);
    expect(v.body.evidence?.method).toBe('finding-device-mismatch');
    expect(await status(fx.findingA2), 'the foreign finding must not be marked fixed by another host upgrade').toBe('open');
  }, 30000);

  it('a rollback does not reopen the foreign finding', async () => {
        await requireDb('finding-binding');
    const id = await misboundTask();
    // AG-018: a rollback inverts an OBSERVED pre-execution state, and the
    // server only ever observes one from the host's own software inventory. A
    // host that has never reported this package has no baseline, so the route
    // refuses (422 ROLLBACK_NO_BASELINE) rather than deriving an inverse from
    // the REQUESTED `targetVersion` - which is the version it just installed.
    // This test is about the mis-bound finding, so the host is given the
    // pre-existing inventory row that makes a rollback possible at all, and the
    // undo below is a real one.
    await prisma.software.create({ data: { deviceId: fx.devA1, name: pkg('a'), version: '1.0' } as any });
    await approveAndDispatch(opA, id);
    await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', opA).send({ exitCode: 0, stdout: 'installed', preHash: 'sha256:a', postHash: 'sha256:b' });
    // Put the foreign finding in a state the rollback WOULD reopen.
    await prisma.finding.update({ where: { id: fx.findingA2 }, data: { status: 'verified_fixed' } });
    const rb = await request(app).post(`/api/v1/remediations/${id}/rollback`).set('Authorization', opA).send({ reason: 't6 undo on the wrong host' });
    expect(rb.status).toBe(200);
    expect(await status(fx.findingA2), 'a rollback of A must not reopen B').toBe('verified_fixed');
  }, 30000);

  it('a rejection does not reopen the foreign finding', async () => {
        await requireDb('finding-binding');
    const id = await misboundTask();
    await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', opA).send({});
    await prisma.finding.update({ where: { id: fx.findingA2 }, data: { status: 'remediation_approved' } });
    const rj = await request(app).post(`/api/v1/remediations/${id}/reject`).set('Authorization', opA).send({ reason: 'not for this host' });
    expect(rj.status).toBe(200);
    expect(await status(fx.findingA2), 'rejecting A work must not release B finding').toBe('remediation_approved');
  }, 30000);

  it('a cancel does not reopen the foreign finding', async () => {
        await requireDb('finding-binding');
    const id = await misboundTask();
    await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', opA).send({});
    await prisma.finding.update({ where: { id: fx.findingA2 }, data: { status: 'in_progress' } });
    const c = await request(app).post(`/api/v1/remediations/${id}/cancel`).set('Authorization', opA).send({ reason: 'stop, wrong host' });
    expect(c.status).toBe(200);
    expect(await status(fx.findingA2), 'cancelling A work must not release B finding').toBe('in_progress');
  }, 30000);
});

describe('the finding relation is a real constraint, not a convention', () => {
  it('rejects a task row whose findingId names no finding', async () => {
        await requireDb('finding-binding');
    const ghost = `t6-ghost-${randomUUID()}`;
    await expect(
      prisma.remediationTask.create({
        data: {
          tenantId: fx.tenantA, deviceId: fx.devA1, findingId: ghost, action: 'pkg_update',
          paramsJson: JSON.stringify({ pkg: 'x' }), payloadHash: 'sha256:t6', status: 'pending_approval', dryRun: false,
        } as any,
      }),
    ).rejects.toMatchObject({ code: 'P2003' });
  });

  it('deleting a finding detaches the task (SetNull) instead of deleting history', async () => {
        await requireDb('finding-binding');
    const res = await createTask(opA, fx.devA1, { findingId: fx.findingA1, action: 'pkg_update', params: { pkg: pkg('a'), targetVersion: '2.0' } });
    expect(res.status).toBe(201);
    const id = String(res.body.task.id);
    createdTaskIds.push(id);
    // A finding row is deleted for ordinary product reasons (host removed and
    // cascaded, dedup/heal reapers). Remediation history must survive that.
    await prisma.finding.delete({ where: { id: fx.findingA1 } });
    const row: any = await prisma.remediationTask.findUnique({ where: { id }, select: { findingId: true } });
    expect(row).toBeTruthy();
    expect(row.findingId).toBeNull();
  });

  it('applied the finding/task relation migration AFTER the session-version and enrollment-claim history', async () => {
        await requireDb('finding-binding');
    const rows: any[] = await prisma.$queryRawUnsafe('SELECT migration_name FROM _prisma_migrations WHERE finished_at IS NOT NULL');
    const applied = rows.map((r) => String(r.migration_name)).sort();
    const mine = '20260925030000_finding_task_relation';
    expect(applied).toContain(mine);
    expect(applied).toContain('20260925010000_session_version');
    expect(applied).toContain('20260925020000_enrollment_claim');
    expect(applied.indexOf(mine)).toBeGreaterThan(applied.indexOf('20260925020000_enrollment_claim'));
    expect(applied.indexOf(mine)).toBeGreaterThan(applied.indexOf('20260925010000_session_version'));
  });
});
