import { beforeEach, describe, expect, it } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { sweepBacklogAutoRem } from './auto-dispatch.js';
import * as autoDispatchWorker from './auto-dispatch.js';

/**
 * The sweep's `whereBase` includes `status: { in: ['open', 'triaged'] }` — and the
 * production comment at `auto-dispatch.ts:259-264` says why, at length: an
 * analyst-triaged finding is STILL ACTIONABLE, and with `requireApproval:false`
 * policies this auto-dispatches triaged findings deliberately.
 *
 * **Until this test, that intent was guarded by a source grep, and the grep was
 * satisfied by the comment that states the same intent.** `'triaged'` occurs three
 * times in `auto-dispatch.ts`: twice in comments (`:259`, `:262`) and once in the
 * only line that executes (`:265`). Removing `'triaged'` from `:265` left `tsc` at
 * exit 0, the static grep suite green, `auto-dispatch.test.ts` 7/7 and
 * `policy-scope.test.ts` 5/5. **`'triaged'` appeared ZERO times in
 * `auto-dispatch.test.ts`**, so a sweep that silently stopped dispatching every
 * analyst-triaged finding would have passed the entire backend suite.
 *
 * That is an absence-shaped defect, and it was reachable: an operator triages a
 * finding, the policy says auto-remediate, and nothing is dispatched — with no
 * error anywhere, because the sweep reports what it evaluated, not what it should
 * have evaluated.
 *
 * THE POSITIVE CONTROL IS IN THIS FILE, because "the triaged row got no task" is
 * only evidence of anything if an identical OPEN row in the same fixture DOES get
 * one. Both rows are created here, in the same tick, on the same device, under the
 * same policy. If the sweep is working, open gets a task and triaged gets a task;
 * if `triaged` fell out of the predicate, open still gets one and the test names
 * the exact regression.
 */
const resetSweep = () => {
  (autoDispatchWorker as any).resetBacklogSweepTraversal?.();
};
const uid = () => Math.random().toString(36).slice(2, 8);

describe('backlog sweep includes analyst-TRIAGED findings (the intent the comment states)', () => {
  beforeEach(() => {
    resetSweep();
  });

  it('dispatches a triaged finding and an open one alike, in the same tick', async () => {
    await requireDb('auto-dispatch: triaged findings are still actionable');

    const tenant = await prisma.tenant.create({ data: { name: 'triaged-t-' + uid() } as any });
    // The device/policy shape is COPIED from the working `sweepFixture` in
    // auto-dispatch.test.ts:198-204 rather than written from memory. A first draft
    // used `os: 'linux'` and a `config: { minRisk }` object and Prisma rejected both
    // — the policy column is `configJson` as a JSON string, the threshold key is
    // `riskThreshold` (auto-dispatch.ts:255), and the device needs osVersion/arch/
    // criticality. Restating a fixture instead of reusing it is how a test ends up
    // exercising nothing.
    const dev: any = await prisma.device.create({
      data: {
        id: 'dev_trg_' + uid(),
        tenantId: tenant.id,
        hostname: 'trg-' + uid(),
        os: 'Linux',
        osVersion: '22.04',
        arch: 'x64',
        criticality: 3,
      } as any,
    });
    await prisma.agent.create({
      data: { deviceId: dev.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any,
    }).catch(() => {});
    const policy: any = await prisma.policy.create({
      data: {
        tenantId: tenant.id,
        type: 'auto_remediate',
        name: 'trg-policy-' + uid(),
        enabled: true,
        // `riskThreshold` is the key the sweep reads (auto-dispatch.ts:255) and
        // `pkg_update` is the action the per-row gate compares against
        // (auto-dispatch.ts:327 default, :339 SAFE_PKG_RE). `requireApproval:false`
        // is the configuration the production comment names: triage is not an
        // approval gate, so triaged findings are dispatched.
        configJson: JSON.stringify({ riskThreshold: 60, allowActions: ['pkg_update'], requireApproval: false }),
      } as any,
    });

    const mk = async (status: string) => {
      const tag = uid();
      // `fixedVersion` is present because the working fixture has it: a row with no
      // known fix is not a remediation candidate, and the per-row gate blocks it
      // BEFORE status ever matters. A first draft omitted it and the positive
      // control caught the consequence.
      const vuln: any = await prisma.vulnerability.create({
        data: { cveId: `CVE-2099-TRG${uid().toUpperCase()}X${tag.toUpperCase()}`, cvss: 9.9, fixedVersion: '2.0' } as any,
      });
      const f: any = await prisma.finding.create({
        data: {
          tenantId: tenant.id,
          deviceId: dev.id,
          vulnerabilityId: vuln.id,
          status,
          riskScore: 96,
          evidenceKind: 'trivy',
          evidenceJson: JSON.stringify({ software: { name: 'trg-pkg-' + tag, version: '1.0' } }),
        } as any,
      });
      return f.id as string;
    };

    const openId = await mk('open');
    const triagedId = await mk('triaged');

    // `sweepBacklogAutoRem` returns an EMPTY outcome — `evaluated: 0` — unless
    // `isAutoRemediationEnabled()` is true (`auto-dispatch.ts:236`), which reads the
    // `auto_remediation_enabled` platform setting and requires the literal string
    // 'true'. Without this the sweep silently does nothing and the test fails on
    // "evaluated nothing at all" rather than on the claim. A first draft hit exactly
    // that, and it is the same absence shape as the defect under test: a sweep that
    // reports zero because a gate was closed, indistinguishable from zero work.
    const prev = await prisma.platformSetting.findUnique({ where: { key: 'auto_remediation_enabled' } });
    await prisma.platformSetting.upsert({
      where: { key: 'auto_remediation_enabled' },
      create: { key: 'auto_remediation_enabled', value: 'true' },
      update: { value: 'true' },
    } as any);

    try {
      const first = await sweepBacklogAutoRem();
      expect(first.evaluated, 'the sweep evaluated nothing at all').toBeGreaterThan(0);

      const tasks = await prisma.remediationTask.findMany({
        where: { findingId: { in: [openId, triagedId] } },
        select: { findingId: true },
      });
      const reached = new Set(tasks.map((t: any) => String(t.findingId)));

      // THE POSITIVE CONTROL. Without this, "no task for the triaged row" would be
      // equally consistent with "the sweep dispatched nothing", and the assertion
      // below would pass for the wrong reason.
      expect(
        reached.has(openId),
        'POSITIVE CONTROL FAILED: the OPEN finding got no task either, so this test ' +
        'cannot distinguish "triaged is excluded" from "the sweep is broken". ' +
        'The claim under test is only decidable with a working control beside it.',
      ).toBe(true);

      // THE CLAIM. `auto-dispatch.ts:265` states this in a comment; this asserts it.
      expect(
        reached.has(triagedId),
        'a TRIAGED finding was NOT dispatched. The sweep\'s whereBase is documented at ' +
        '`status: { in: [\'open\', \'triaged\'] }` as including triaged on purpose - ' +
        'an analyst triaged it, so it is still actionable and triage is not an ' +
        'approval gate. The open control row beside it WAS dispatched, so the ' +
        'sweep is working and the predicate has lost its triaged arm.',
      ).toBe(true);
    } finally {
      // Restore the platform setting FIRST: leaving auto-remediation globally
      // enabled would change what every later suite in this lane does.
      if (prev) {
        await prisma.platformSetting.upsert({
          where: { key: 'auto_remediation_enabled' },
          create: { key: 'auto_remediation_enabled', value: String(prev.value) },
          update: { value: String(prev.value) },
        } as any).catch(() => {});
      } else {
        await prisma.platformSetting.delete({ where: { key: 'auto_remediation_enabled' } }).catch(() => {});
      }
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: 'CVE-2099-TRG' } } }).catch(() => {});
      await prisma.agent.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.policy.deleteMany({ where: { id: policy.id } }).catch(() => {});
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
      await prisma.tenant.delete({ where: { id: tenant.id } }).catch(() => {});
    }
  }, 60000);
});
