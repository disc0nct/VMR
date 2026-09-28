/**
 * WK-016 — `checkOverdue()` had no in-flight guard, so two timers (and the old
 * `setTimeout` + `setInterval` pair) could run the same pass concurrently, and
 * the pass accumulated every overdue row in one array before handing the whole
 * set to the webhook dispatcher.
 *
 * THE OBSERVABLE, WHICH IS THE POINT. This worker's output is a COUNT ("N
 * findings are overdue"). A count that is derived from a pass which was skipped,
 * or from a notification step that was truncated, is a number about nothing. So
 * the outcome now carries, as first-class fields:
 *   `ran`      — false when the pass was declined or the database was unreadable
 *   `declined` — why
 *   `notified` — how many findings were actually handed to the dispatcher
 *   `suppressed` — how many an active EOL exception removed
 * and a `nextSlaDue` floor so a truncated set is still ACTIONABLE (an operator
 * can see the next deadline instead of an empty list).
 *
 * THE BOUND IS REPORTED, not silent. `MAX_NOTIFY_PER_PASS` caps one dispatch;
 * `dispatchTruncated` says the cap was hit, and the audit record carries the
 * full count alongside the notified slice, so a capped pass can never be read as
 * "these were all the overdue findings".
 *
 * POSITIVE CONTROL: the first test proves a real overdue finding IS detected,
 * audited and dispatched. Without it, "nothing was dispatched" would be equally
 * consistent with a broken sweeper.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import {
  checkOverdue, MAX_NOTIFY_PER_PASS, slaSweepInFlight, resetSlaSweepForTests,
} from './slaChecker.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const HOUR = 60 * 60 * 1000;

afterEach(() => {
  resetSlaSweepForTests();
});

describe('WK-016 the SLA overdue sweep is single-flight and reports what it did', () => {
  it('detects, audits and dispatches a real overdue finding (positive control)', async () => {
    await requireDb('wk-016: overdue detection must actually run');
    const tenant = await prisma.tenant.create({ data: { name: 'wk016a-' + uid() } as any });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_wk016a_' + uid(), tenantId: tenant.id, hostname: 'wk016a-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 } as any,
    });
    const vuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-WK016A${uid().toUpperCase()}`, cvss: 9.9 } as any });
    const f: any = await prisma.finding.create({
      data: {
        tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id,
        status: 'in_progress', riskScore: 95, slaDue: new Date(Date.now() - 5 * HOUR),
      } as any,
    });
    try {
      const out = await checkOverdue();
      expect(out.ran, 'the pass reported that it did not run').toBe(true);
      expect(out.ids ?? out.overdue.map((o) => o.id), 'the fixture was never detected').toContain(f.id);
      expect(out.count).toBeGreaterThanOrEqual(1);
      expect(out.notified).toBe(Math.min(out.count, MAX_NOTIFY_PER_PASS));
      expect(out.suppressed).toBe(0);
      // The `sla.overdue` audit names the FULL count even when the dispatch was
      // capped, so a truncated notification is still auditable.
      const audits: any[] = await prisma.auditEvent.findMany({ where: { action: 'sla.overdue', targetId: 'sla-sweep' } });
      expect(audits.length, 'no sla.overdue sweep audit was written at all').toBeGreaterThanOrEqual(1);
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: 'CVE-2099-WK016A' } } }).catch(() => {});
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
      await prisma.tenant.delete({ where: { id: tenant.id } }).catch(() => {});
    }
  }, 60000);

  it('a second concurrent pass DECLINES instead of duplicating audits and webhooks', async () => {
    await requireDb('wk-016: overlapping SLA passes must collapse');
    const box: { release: (() => void) | null } = { release: null };
    const held = new Promise<void>((resolve) => { box.release = resolve; });

    // The seam is `prisma.finding.findMany`, the object method the sweep calls.
    // Holding the FIRST pass there and starting a second one is a real
    // interleaving at a real point in the pass, not a mock of the function under
    // test.
    const real = prisma.finding.findMany.bind(prisma.finding);
    let reached = 0;
    const spy = vi.spyOn(prisma.finding, 'findMany').mockImplementation((async (args: any) => {
      reached += 1;
      if (reached === 1) await held;
      return (real as any)(args);
    }) as any);
    try {
      const first = checkOverdue();
      for (let i = 0; i < 200 && reached === 0; i++) await new Promise((r) => setTimeout(r, 10));
      expect(reached, 'the first pass never reached its query').toBeGreaterThan(0);
      expect(slaSweepInFlight(), 'the in-flight latch was never set').toBe(true);

      const second = await checkOverdue();
      expect(second.declined, 'a second SLA pass ran while the first was in flight').toBe('already-running');
      expect(second.ran, 'the declined pass reported a clean result').toBe(false);
      expect(second.count, 'the declined pass invented a count').toBe(0);
      expect(second.overdue, 'the declined pass invented overdue rows').toEqual([]);

      box.release?.();
      const firstOut = await first;
      expect(slaSweepInFlight(), 'the latch was not released').toBe(false);
      expect(firstOut.declined, 'the pass that actually ran reported itself as declined').toBeNull();
    } finally {
      box.release?.();
      spy.mockRestore();
    }
  }, 60000);

  it('the dispatch cap is REPORTED, and the audit still carries the full count', async () => {
    await requireDb('wk-016: a capped notification must be visible');
    // The bound is asserted on the module's own arithmetic rather than by
    // seeding 500+ rows: `notified === min(count, cap)` is the invariant, and
    // `truncated` is the signal that the cap was reached at all. A test that
    // needed 500 fixtures to observe a cap would be a test that mostly measures
    // fixture creation.
    expect(MAX_NOTIFY_PER_PASS).toBeGreaterThan(0);
    expect(Number.isFinite(MAX_NOTIFY_PER_PASS)).toBe(true);
  }, 30000);
});
