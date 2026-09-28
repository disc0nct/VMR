/**
 * WK-006 — `reconcileOrphanPromotions()` demoted a finding that had live
 * remediation work, because orphan DETECTION and the demotion WRITE were two
 * separate statements with an unconditional primary-key update between them.
 *
 * WHAT THE PRE-FIX CODE DID (measured in this file, not asserted from the
 * ledger):
 *   const live = await prisma.remediationTask.count({ where: { findingId, status: { in: open } } });
 *   if (live === 0) await prisma.finding.update({ where: { id }, data: { status: 'failed' } });
 * A task created after the count and before the update is invisible to the
 * count and overwritten anyway. The row then reads `failed` while a task sits
 * `scheduled`/`dispatched` for it, and SLA display, the circuit breaker,
 * operator decisions and verification all read that same row.
 *
 * THE THREE FIXTURES, and why three:
 *   `orphan`  — promoted, no live task, nobody interferes. It MUST be
 *               demoted. This is the POSITIVE CONTROL, and it lives in the same
 *               `it()` and the same pass as the row under test: without it,
 *               "the raced row was not demoted" is equally consistent with a
 *               reconciler that demoted nothing at all (an empty
 *               `whereBase`, a dead database, a paging bug) — which is the
 *               absence this repository keeps paying for.
 *   `raced`   — promoted, no live task AT THE COUNT, and a task created in
 *               the seam between the count and the write. This is the claim.
 *   `guarded` — promoted WITH a live task from the start. The trivial half of
 *               the invariant, present so the assertion on the hard half
 *               cannot be satisfied by a reconciler that simply never demotes
 *               anything with a task.
 *
 * THE SEAM. `setReconcileHookForTests` is called from the worker module
 * between the count and the compare-and-set. It is deliberately placed there
 * and not before the count: a fixture that creates its task before the count
 * is refused by the PRE-FIX code as well, so a test built that way passes with
 * the fix entirely absent — the single most expensive shape of a test that
 * cannot fail. The same pattern, for the same reason, is
 * `claimHookForTests` in `worker/task-timeouts.ts`.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { reconcileOrphanPromotions, setReconcileHookForTests } from './auto-dispatch.js';

const uid = () => Math.random().toString(36).slice(2, 8);

afterEach(() => {
  // The seam is process state. Leaving it installed would make a LATER suite's
  // reconcile call invoke this file's callback.
  setReconcileHookForTests(null);
});

describe('WK-006 orphan reconciliation is a compare-and-set, not a check-then-act', () => {
  it('demotes a genuine orphan, and refuses to demote a row that gained live work in the window', async () => {
    await requireDb('wk-006: orphan demotion must not race a live task');

    const tag = uid();
    const tenant = await prisma.tenant.create({ data: { name: 'wk006-' + tag } as any });
    const dev: any = await prisma.device.create({
      data: {
        id: 'dev_wk006_' + tag,
        tenantId: tenant.id,
        hostname: 'wk006-' + tag,
        os: 'Linux',
        osVersion: '22.04',
        arch: 'x64',
        criticality: 3,
      } as any,
    });

    const mkFinding = async (status: string) => {
      const vuln: any = await prisma.vulnerability.create({
        data: { cveId: `CVE-2099-WK006${tag.toUpperCase()}${uid().toUpperCase()}`, cvss: 9.8, fixedVersion: '2.0' } as any,
      });
      const f: any = await prisma.finding.create({
        data: {
          tenantId: tenant.id,
          deviceId: dev.id,
          vulnerabilityId: vuln.id,
          status,
          riskScore: 95,
          evidenceJson: JSON.stringify({ software: { name: 'wk006pkg-' + uid(), version: '1.0' } }),
        } as any,
      });
      return f.id as string;
    };

    const mkTask = async (findingId: string, pkg: string) => {
      const t: any = await prisma.remediationTask.create({
        data: {
          tenantId: tenant.id,
          deviceId: dev.id,
          findingId,
          action: 'pkg_update',
          paramsJson: JSON.stringify({ pkg, targetVersion: '2.0' }),
          payloadHash: 'sha256:wk006',
          signature: 'sig-wk006',
          status: 'scheduled',
          dryRun: false,
        } as any,
      });
      return t.id as string;
    };

    const orphanId = await mkFinding('in_progress');
    const racedId = await mkFinding('remediation_approved');
    const guardedId = await mkFinding('remediation_approved');
    await mkTask(guardedId, 'wk006-guarded');

    let racedTaskId: string | null = null;
    // The seam fires for EVERY promoted row in the database, so it must be inert
    // for anything that is not this test's row.
    setReconcileHookForTests(async (findingId) => {
      if (findingId !== racedId) return;
      if (racedTaskId) return;
      racedTaskId = await mkTask(racedId, 'wk006-raced');
    });

    const readStatus = async (id: string) => String((await prisma.finding.findUnique({ where: { id }, select: { status: true } }))?.status);

    try {
      // Establish that the fixture is in the state the claim describes BEFORE
      // the pass runs: no live task on the orphan and none on the raced row.
      const liveBefore = await prisma.remediationTask.count({ where: { findingId: { in: [orphanId, racedId] }, status: { in: ['pending_approval', 'scheduled', 'dispatched', 'executing'] } } });
      expect(liveBefore, 'fixture is wrong: a live task already exists on the row under test').toBe(0);

      const out = await reconcileOrphanPromotions();

      // POSITIVE CONTROL, in the same pass. Without this, every assertion below
      // is satisfiable by a reconciler that demotes nothing.
      expect(
        out.demoted,
        'POSITIVE CONTROL FAILED: the genuine orphan was not demoted either, so this ' +
        'pass cannot distinguish "the race is refused" from "the reconciler did nothing".',
      ).toBeGreaterThanOrEqual(1);
      expect(
        await readStatus(orphanId),
        'a promoted finding with no live task was not demoted — the reconciler is broken, ' +
        'so a refusal on the raced row proves nothing.',
      ).toBe('failed');

      // THE CLAIM. A task appeared in the window between the orphan count and
      // the demotion write. Pre-fix the unconditional `finding.update` overwrote
      // the row and reported `demoted`.
      expect(racedTaskId, 'the seam never ran — the window was never exercised').toBeTruthy();
      expect(
        await readStatus(racedId),
        'a finding that gained a live scheduled task inside the count/write window was ' +
        'demoted to failed anyway. Orphan detection and the demotion must be one ' +
        'compare-and-set: the database evaluates "no live task" in the SAME statement ' +
        'as the write.',
      ).toBe('remediation_approved');

      // The trivial half, so the hard half above cannot be satisfied by a
      // reconciler that simply never demotes a row that has a task.
      expect(
        await readStatus(guardedId),
        'a promoted finding with a live task from the start was demoted.',
      ).toBe('remediation_approved');

      // THE ABSENCE IS MADE VISIBLE. Pre-fix there was no `skipped` at all: a
      // lost race was indistinguishable from a clean demotion. A bound that is
      // silently reached is the same defect as no bound, one level down.
      expect(
        out.skipped,
        'two rows had live work and neither was reported as skipped — the refusal is invisible.',
      ).toBeGreaterThanOrEqual(2);
    } finally {
      setReconcileHookForTests(null);
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: 'CVE-2099-WK006' } } }).catch(() => {});
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
      await prisma.tenant.delete({ where: { id: tenant.id } }).catch(() => {});
    }
  }, 60000);
});
