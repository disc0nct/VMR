/**
 * WK-007 — a timed-out attempt must not demote a finding that live remediation
 * work is already sitting on.
 *
 * THE DEFECT, AS MEASURED. `sweepTimedOutTasks()` fails the old task and CREATES
 * THE RETRY IN ONE TRANSACTION, then demotes the linked finding in a post-commit
 * side effect that re-reads nothing. The demotion was
 * `updateMany({ id, deviceId, status: { in: ['in_progress',
 * 'remediation_approved'] } })` — a predicate with no clause about the retry the
 * same function just created. Manual dispatch has no 30-second settle
 * restriction, and the auto-dispatch tick only skips retries younger than 30s
 * while the re-sign `await` between them is easily longer, so a retry dispatched
 * inside that window had its finding flipped to `failed` underneath it. The
 * result is `failed` next to a live `dispatched` task, and SLA display, the
 * breaker, operator decisions and verification all read that row.
 *
 * WHAT IS ASSERTED, AND WHY EACH HALF IS NEEDED.
 *
 *   test 1 is the row's interleaving. It carries its own POSITIVE CONTROL: the
 *   timed-out row is genuinely `failed`, the retry genuinely exists, and the
 *   post-commit seam genuinely observed that retry's id. Without those three, a
 *   sweep that never reached the row would satisfy "the finding was not
 *   demoted" — the absence a negative test is made of.
 *
 *   test 2 is the other direction, and it is what stops the fix from being
 *   "delete the demotion". With the retry cap already spent there is NO live
 *   work, the demotion MUST fire, and the finding must end up `failed`. A
 *   `none: {}` predicate with no upper bound would leave a genuinely orphaned
 *   promoted finding promoted forever.
 *
 * NEITHER TEST IS A TEXT ASSERTION, and neither observes a predicate in
 * isolation: both drive the real `sweepTimedOutTasks()` against a real database
 * and read the finding row back.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { prisma } from '../lib/prisma.js';
import {
  sweepTimedOutTasks,
  __setTaskTimeoutPostCommitHookForTests,
} from './task-timeouts.js';
import { MAX_AUTO_RETRIES } from '../modules/remediation/timeouts.js';
import { requireDb } from '../../tests/require-db.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const H = 60 * 60 * 1000;

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const tag = uid();
  const dev: any = await prisma.device.create({
    data: { id: 'dev_wk007_' + tag, tenantId: tenant.id, hostname: 'wk007-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-WK007-${tag}`, cvss: 7.5, kev: false, description: 'wk007 probe' } as any });
  // PROMOTED, which is the only state a demotion can act on.
  const finding: any = await prisma.finding.create({
    data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'in_progress', riskScore: 95, evidenceJson: JSON.stringify({ probe: true }) } as any,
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
  await prisma.auditEvent.deleteMany({ where: { targetId: finding.id, action: 'remediation.timeout_finding_retained' } }).catch(() => {});
  await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
}

const findingStatus = async (id: string): Promise<string | undefined> =>
  (await prisma.finding.findUnique({ where: { id }, select: { status: true } }))?.status;

describe('WK-007 — the timeout demotion is withheld while a retry is live', () => {
  afterEach(() => { __setTaskTimeoutPostCommitHookForTests(null); });

  it('leaves the finding promoted when the retry this sweep created is live', async () => {
    await requireDb('wk-007/retry-live');
    const { dev, finding, vuln } = await setup();
    const observed: Array<{ taskId: string; retryId: string | null }> = [];
    try {
      const active = await mkTask(dev, finding, 'dispatched', 2 * H);
      expect(await findingStatus(finding.id)).toBe('in_progress');

      // The seam sits exactly where the row's window is: after the retry
      // transaction has COMMITTED, before the demotion runs. The fixture does
      // what an operator pressing "Dispatch now" (or the auto-dispatch tick
      // whose 30s settle filter has already elapsed) does — it moves the retry
      // to `dispatched`.
      __setTaskTimeoutPostCommitHookForTests(async (info) => {
        if (info.taskId !== active.id) return;
        observed.push({ taskId: info.taskId, retryId: info.retryId });
        if (info.retryId) {
          await prisma.remediationTask.update({ where: { id: info.retryId }, data: { status: 'dispatched' } } as any);
        }
      });

      const out = await sweepTimedOutTasks();

      // ── POSITIVE CONTROL. The sweep really did claim the row, really did
      // fail it, and really did create the retry the seam then dispatched. If
      // any of these is false, "the finding was not demoted" below is
      // satisfied by a sweep that never looked at anything.
      expect(out.timedOut).toBeGreaterThanOrEqual(1);
      const failedRow = await prisma.remediationTask.findUnique({ where: { id: active.id }, select: { status: true } });
      expect(failedRow?.status).toBe('failed');
      expect(observed.length).toBe(1);
      const retryId = observed[0].retryId;
      expect(retryId).toBeTruthy();
      const retryRow = await prisma.remediationTask.findUnique({ where: { id: String(retryId) }, select: { status: true } });
      expect(retryRow?.status).toBe('dispatched');

      // ── THE PROPERTY. A live `dispatched` retry exists, so the finding is
      // NOT flipped to `failed` behind it.
      expect(await findingStatus(finding.id)).toBe('in_progress');
      expect(out.demotionSkipped).toBeGreaterThanOrEqual(1);

      // ── THE OBSERVABLE. A withheld demotion nobody can see is not a safety
      // property, so the sweep records it durably and names what blocked it.
      const audit = await prisma.auditEvent.findFirst({
        where: { action: 'remediation.timeout_finding_retained', targetId: finding.id },
        select: { afterJson: true },
      });
      expect(audit).toBeTruthy();
      const after = typeof audit!.afterJson === 'string' ? JSON.parse(audit!.afterJson as string) : (audit!.afterJson as any);
      expect(after.retryId).toBe(retryId);
      expect(after.liveTaskId).toBe(retryId);
      expect(after.liveTaskStatus).toBe('dispatched');
    } finally {
      __setTaskTimeoutPostCommitHookForTests(null);
      await cleanup(dev, finding, vuln);
    }
  }, 30000);

  it('still demotes when there is genuinely no live work (the cap is spent)', async () => {
    await requireDb('wk-007/no-live-work');
    const { dev, finding, vuln } = await setup();
    try {
      // The retry cap is already spent inside the 24h window, so this sweep
      // PARKS rather than creating a retry. With no live task the demotion is
      // the correct outcome and must still happen — this is the half that makes
      // "withhold when live" different from "never demote".
      for (let i = 0; i < MAX_AUTO_RETRIES; i++) await mkTask(dev, finding, 'failed', H);
      const active = await mkTask(dev, finding, 'dispatched', 2 * H);
      let parkedThisRow = false;
      __setTaskTimeoutPostCommitHookForTests((info) => {
        if (info.taskId !== active.id) return;
        // The transaction decided NOT to create a retry, so the seam must see
        // a null retryId. That is the precondition the demotion relies on.
        if (info.retryId === null) parkedThisRow = true;
      });

      const out = await sweepTimedOutTasks();

      expect(out.timedOut).toBeGreaterThanOrEqual(1);
      expect(parkedThisRow).toBe(true);
      const failedRow = await prisma.remediationTask.findUnique({ where: { id: active.id }, select: { status: true } });
      expect(failedRow?.status).toBe('failed');
      const live = await prisma.remediationTask.count({ where: { findingId: finding.id, status: { in: ['pending_approval', 'scheduled', 'dispatched', 'executing'] } } });
      expect(live).toBe(0);
      expect(await findingStatus(finding.id)).toBe('failed');
      // And no retention record was written, because nothing was withheld.
      const audit = await prisma.auditEvent.count({ where: { action: 'remediation.timeout_finding_retained', targetId: finding.id } });
      expect(audit).toBe(0);
    } finally {
      __setTaskTimeoutPostCommitHookForTests(null);
      await cleanup(dev, finding, vuln);
    }
  }, 30000);
});
