import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 8);
/**
 * An Operator is a write role, which the bulk-create door requires.
 *
 * `testBearer`, not a hand-rolled `jwt.sign`. My first version signed its own token with
 * `process.env.JWT_SECRET || '<default>'` and a subject with no `User` row, and every request came
 * back `AUTH_REQUIRED` / "Session no longer valid (user removed)" - the exact failure
 * `tests/jwt-test-helper.ts` documents: the verifier binds a token to the stored session version, so
 * a test cannot invent a principal out of thin air. The row has to exist.
 */
const auth = testBearer('Operator');

/**
 * WK-008, and this is the SECOND half of the row — the auto path was claimed and proven by the
 * previous wave, and the remainder was the bulk-create door.
 *
 * The defect as filed: `POST /remediations/bulk-create` read `openDup` OUTSIDE the transaction that
 * created the task, so two operators pressing Remediate over the same finding both saw no open task
 * and both created one — two patch attempts and two conflicting verification outcomes against one
 * host for one finding. `POST /remediations`, the single-create door, never had this hole: it runs
 * `createTaskGuarded`, whose check and insert share one transaction.
 *
 * WHAT MAKES THIS CASE INTERESTING AND WHAT MAKES IT FAIL: a sequential test cannot see a TOCTOU.
 * The two bulk requests are started together so that both reach the outer filter before either
 * commits. If the fix is removed, both create.
 */
const ACTOR = { sub: 'wk008-bulk-operator', email: 'wk008-bulk@vmr.local', role: 'Analyst' };

async function requireDbUnused() { /* the shared helper is used instead */ }

describe('WK-008: bulk-create closes the dedup read INSIDE the creating transaction', () => {
  let tmp: string;
  let tenantId = '';
  const seeded: { deviceId: string; cveIds: string[] } = { deviceId: '', cveIds: [] };

  beforeAll(async () => {
    tmp = mkdtempSync(join(tmpdir(), 'wk008-bulk-'));
    const t: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    tenantId = t ? t.id : (await prisma.tenant.create({ data: { name: 'default' } as any })).id;
  }, 120_000);

  afterAll(async () => {
    try { rmSync(tmp, { recursive: true, force: true }); } catch {}
  }, 60_000);

  /**
   * A finding with NO remediation task, so the dedup question is genuinely open. Shapes copied from
   * `closed-finding-create.test.ts`, which drives this same door successfully.
   *
   * `evidenceJson` with a `software` block is REQUIRED here and was the reason my first fixture was
   * refused with `no package evidence` — the route derives the package from the finding's evidence, not
   * from a `Software` row. My first version created the `Software` row and left the evidence empty,
   * which is a plausible-looking fixture that the route correctly rejects.
   */
  async function seedFinding(): Promise<{ id: string; deviceId: string }> {
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: `dev_wk008_${tag}`, tenantId, hostname: `wk008-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    seeded.deviceId = dev.id;
    const cve = `CVE-2099-WK8-${tag}`;
    seeded.cveIds.push(cve);
    const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 7.5 } as any });
    const finding: any = await prisma.finding.create({
      data: {
        deviceId: dev.id,
        tenantId,
        vulnerabilityId: vuln.id,
        status: 'open',
        riskScore: 60,
        evidenceJson: JSON.stringify({ software: { name: 'openssl', version: '3.0.1', vendor: 'debian' } }),
      } as any,
    });
    return { id: finding.id, deviceId: dev.id };
  }

  it('two concurrent bulk-creates for one finding produce ONE task and report the other as skipped', async () => {
    await requireDb('WK-008: concurrent bulk create');
    const f = await seedFinding();

    // Both requests are launched together. Each processes the SAME single finding, so the only
    // thing standing between "one task" and "two tasks" is whether the dedup read happens inside
    // the creating transaction.
    const body = { findingIds: [f.id], action: 'pkg_update' };
    const [a, b] = await Promise.all([
      request(app).post('/api/v1/remediations/bulk-create').set('Authorization', auth).send(body),
      request(app).post('/api/v1/remediations/bulk-create').set('Authorization', auth).send(body),
    ]);

    expect([a.status, b.status].every((s) => s < 500), `a bulk create failed outright: ${a.status} ${JSON.stringify(a.body)} / ${b.status} ${JSON.stringify(b.body)}`).toBe(true);

    const tasks = await prisma.remediationTask.count({ where: { findingId: f.id } });
    // THE INVARIANT. Without the fix this reads 2, and the host is handed two patch attempts for
    // one finding — which is the row's own description of the blast radius.
    expect(
      tasks,
      `two concurrent bulk creates produced ${tasks} remediation tasks for one finding — duplicate patch ` +
        'commands, duplicate mutex contention, and conflicting verification outcomes for one finding',
    ).toBe(1);

    // AND THE REFUSAL IS REPORTED, not silent. A bulk create that quietly drops a finding is
    // indistinguishable from one where the finding was ineligible, and the operator cannot learn
    // that a task already exists.
    const bodies = [a, b].map((r) => r.body || {});
    const totalCreated = bodies.reduce((n, r: any) => n + ((r.created || []).length), 0);
    const totalSkipped = bodies.reduce((n, r: any) => n + ((r.skipped || []).length), 0);
    expect(totalCreated, `expected exactly one response to report a created task, got ${totalCreated}`).toBe(1);
    expect(totalSkipped, `expected the losing response to report a skip naming the existing task, got ${totalSkipped}`).toBe(1);
    const skipReason = bodies.flatMap((r: any) => r.skipped || []).map((s: any) => String(s.reason || '')).join(' | ');
    expect(
      skipReason,
      `the skip reason does not name the concurrent claim, so an operator cannot tell this from an ` +
        `ineligible finding: ${JSON.stringify(skipReason)}`,
    ).toMatch(/already queued/i);

    // And the refusal arm wrote NO event. The audit arm returns null on the refusal path, and this is
    // the assertion that it does — scoped to THIS finding's one task, because my first version counted
    // every `remediation.created` in the shared test database and read 148 rows written by other files.
    const taskRow: any = await prisma.remediationTask.findFirst({ where: { findingId: f.id } });
    expect(taskRow?.id, 'the single task has no id, so the event assertion below would be vacuous').toBeTruthy();
    const eventsForTask = await (prisma as any).auditEvent.count({
      where: { action: 'remediation.created', targetType: 'remediation', targetId: taskRow.id },
    });
    expect(eventsForTask, 'a remediation.created event does not name the task that was created').toBe(1);
    // EXACTLY one, and there is exactly one task. If the losing request had also written an event it
    // would have had no `targetId` to write against - which is the point of the union returning null
    // for the audit arm.
  }, 120_000);

  it('POSITIVE CONTROL: a sequential second bulk-create is skipped, so the guard is live on the ordinary path', async () => {
    // Without this, "no duplicate task" is satisfied by a route that never creates anything — the
    // absence and the fix look identical from outside.
    await requireDb('WK-008: sequential bulk create');
    const f = await seedFinding();
    const body = { findingIds: [f.id], action: 'pkg_update' };

    const first = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', auth).send(body);
    expect((first.body?.created || []).length, `the first bulk create queued nothing, so the guard proves nothing: ${JSON.stringify(first.body)}`).toBe(1);

    const second = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', auth).send(body);
    expect((second.body?.created || []).length, 'the second sequential bulk create queued another task').toBe(0);
    expect((second.body?.skipped || []).length, 'the second sequential bulk create did not report a skip').toBe(1);

    const tasks = await prisma.remediationTask.count({ where: { findingId: f.id } });
    expect(tasks).toBe(1);
  }, 120_000);
});
