/**
 * WK-021 — `refreshLifecycleFeed()` has a cross-replica lease, and a replica
 * that is refused is observable rather than silent.
 *
 * THE DEFECT, AS MEASURED. The worker self-schedules its timer on import, and a
 * module-level flag is not ownership: with two backend replicas both replicas
 * ran the same weekly walk against the same products. The `upsert`s make the
 * ordinary writes idempotent, so the damage is not corruption — it is duplicate
 * endoflife.date egress, interleaved freshness/status stamps, repeated audit
 * events, and no way to attribute a run to an owner. The absence is the sharp
 * end: a pass that ran NOTHING and a pass that synced sixteen products both
 * returned `{added, updated, …}` and both advanced the freshness stamp.
 *
 * THE LEASE. A `lifecycle_feed` row in `OperationRun` — the table that already
 * carries `state`/`owner`/`leaseExpiresAt` for the per-device `lifecycle_sync`
 * — taken BEFORE the first network request, renewed per product, and released
 * only after the verdict is durable. No schema change.
 *
 * WHY THE NEGATIVE CLAIM IS SAFE HERE. "A declined pass made no network
 * request" is exactly the kind of claim that passes because nothing ran at all.
 * So the fetch stub is a counting spy and the SAME test first proves the stub
 * works by planting a `running` row and asserting the decline, then proves the
 * stub would have been called by taking the lease away and re-running: the
 * second call must actually fetch and write. If the lease check were removed,
 * the first assertion fails; if the lease were taken but never released, the
 * second one fails.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import {
  refreshLifecycleFeed,
  getFeedStatus,
  FEED_RUN_ID,
  FEED_RUN_KIND,
  FEED_LEASE_MS,
  lifecycleFeedLeaseDeclines,
  __resetFeedLeaseDeclinesForTests,
} from './lifecycle-feed.js';
import { FEED_SETTING_KEYS } from './lifecycle-feed-status.js';

/** Reserved fixture product/cycle, swept before and after (lifecycle house rule). */
const PRODUCT = 'leaseos';
const CYCLE = '2099';
const OTHER = 'leaseok';

function v1Response(cycles: any[]) {
  return { ok: true, status: 200, json: async () => ({ result: { releases: cycles } }) } as any;
}

/** A foreign replica: `running`, live lease, someone else's owner. */
async function plantForeignLease(owner: string, leaseMs = FEED_LEASE_MS) {
  await prisma.operationRun.upsert({
    where: { id: FEED_RUN_ID },
    update: { kind: FEED_RUN_KIND, targetId: 'endoflife.date', state: 'running', owner, leaseExpiresAt: new Date(Date.now() + leaseMs), step: 'feed', finishedAt: null, errorCode: null, errorText: null },
    create: { id: FEED_RUN_ID, kind: FEED_RUN_KIND, targetId: 'endoflife.date', state: 'running', owner, leaseExpiresAt: new Date(Date.now() + leaseMs), step: 'feed', startedAt: new Date() } as any,
  });
}

async function sweep() {
  __resetFeedLeaseDeclinesForTests();
  try {
    await prisma.lifecycleRelease.deleteMany({ where: { product: { in: [PRODUCT, OTHER] } } });
    await prisma.platformSetting.deleteMany({ where: { key: { in: [...FEED_SETTING_KEYS] } } });
    await prisma.operationRun.deleteMany({ where: { id: FEED_RUN_ID } });
  } catch {}
}

describe('WK-021 — the lifecycle feed takes a cross-replica lease', () => {
  let fetchSpy: any;
  beforeEach(async () => {
    vi.unstubAllGlobals();
    await sweep();
    fetchSpy = vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }]));
    vi.stubGlobal('fetch', fetchSpy);
  });
  afterEach(async () => {
    vi.unstubAllGlobals();
    await sweep();
  });

  it('refuses the pass while another replica holds a live lease, and says who holds it', async () => {
    await requireDb('wk-021/lease-busy');
    try {
      await plantForeignLease('replica-B-pid1234');

      const res = await refreshLifecycleFeed([PRODUCT]);

      // ── THE LEASE HELD. Not `claimed: false` inferred from a stub that was
      // never called — the refusal names its holder.
      expect(res.declined).toBe(true);
      expect(res.declinedBy).toBe('replica-B-pid1234');
      expect(String(res.declinedReason)).toContain('live feed lease');

      // ── THE ABSENCE. No egress, and no sync.
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(res.added).toBe(0);
      expect(res.updated).toBe(0);
      expect(res.aggregate).not.toBe('ok');
      expect(await prisma.lifecycleRelease.count({ where: { product: PRODUCT } })).toBe(0);

      // ── IT DID NOT CLOBBER THE OWNER'S STATUS. A pass that did not run must
      // not publish a verdict, or the second replica corrupts the first one's
      // in-progress status write — the same torn truth WK-020's atomic write
      // exists to prevent, reached from the other side.
      expect(res.statusRecorded).toBe(false);
      expect(await prisma.platformSetting.count({ where: { key: { in: [...FEED_SETTING_KEYS] } } })).toBe(0);

      // ── THE OBSERVABLE. A refusal nobody can see is not a safety property.
      expect(lifecycleFeedLeaseDeclines()).toBe(1);
    } finally { /* swept in afterEach */ }
  }, 30000);

  it('takes over an EXPIRED lease (a crashed owner) and runs normally', async () => {
    await requireDb('wk-021/lease-expired');
    try {
      // Expired 1 minute ago: positive evidence the owner is gone, which is
      // the rule lib/operation-run.ts and worker/ingest-lease.ts both apply.
      await plantForeignLease('replica-B-crashed', -60_000);

      const res = await refreshLifecycleFeed([PRODUCT]);

      // POSITIVE CONTROL, IN THE SAME FILE AND THE SAME FIXTURE SHAPE: with the
      // lease claimable, the pass really does fetch and write. This is what
      // makes the first test's `fetchSpy` assertion a statement about the lease.
      expect(res.declined).toBeFalsy();
      expect(fetchSpy).toHaveBeenCalled();
      expect(res.added).toBe(1);
      expect(await prisma.lifecycleRelease.count({ where: { product: PRODUCT } })).toBe(1);
      expect(res.statusRecorded).toBe(true);

      // The claim was taken over and then published, not left `running` — an
      // un-released lease would block the feed for its whole length.
      const row: any = await prisma.operationRun.findUnique({ where: { id: FEED_RUN_ID } });
      expect(row.state).toBe('succeeded');
      expect(row.owner).not.toBe('replica-B-crashed');
      expect(row.leaseExpiresAt).toBeNull();
      expect(row.attempt).toBeGreaterThanOrEqual(1);
      expect(row.finishedAt).toBeTruthy();
    } finally { /* swept in afterEach */ }
  }, 30000);

  it('a second pass is claimable again once the first released (no lock-out)', async () => {
    await requireDb('wk-021/lease-released');
    try {
      const first = await refreshLifecycleFeed([PRODUCT]);
      expect(first.declined).toBeFalsy();
      expect(first.added).toBe(1);

      // The same process, immediately afterwards. If release did not happen
      // this would decline, and the feed would be dead for 30 minutes after
      // every pass — a bound that is silently reached.
      const second = await refreshLifecycleFeed([OTHER]);
      expect(second.declined).toBeFalsy();
      expect(fetchSpy).toHaveBeenCalledTimes(2);
      expect(second.added).toBe(1);
      const row: any = await prisma.operationRun.findUnique({ where: { id: FEED_RUN_ID } });
      expect(row.attempt).toBeGreaterThanOrEqual(2);
    } finally { /* swept in afterEach */ }
  }, 30000);

  it('a pass that could not fetch at all still releases its claim', async () => {
    await requireDb('wk-021/lease-released-on-failure');
    try {
      vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('socket hang up'); }));
      const res = await refreshLifecycleFeed([PRODUCT]);
      expect(res.declined).toBeFalsy();
      expect(res.aggregate).toBe('error');
      const row: any = await prisma.operationRun.findUnique({ where: { id: FEED_RUN_ID } });
      // A crashed pass must not hold the feed for the whole lease.
      expect(row.state).toBe('failed');
      expect(row.leaseExpiresAt).toBeNull();
    } finally { /* swept in afterEach */ }
  }, 30000);

  it('the console keeps serving the last real pass after a decline', async () => {
    await requireDb('wk-021/decline-does-not-blind-console');
    try {
      const good = await refreshLifecycleFeed([PRODUCT]);
      expect(good.statusRecorded).toBe(true);
      const before = await getFeedStatus();
      expect(before.status).toBe('ok');
      const stamp = before.updatedAt;

      await plantForeignLease('replica-C');
      const declined = await refreshLifecycleFeed([PRODUCT]);
      expect(declined.declined).toBe(true);

      // The declined replica wrote nothing, so the reader still sees the pass
      // that really landed — the recommended behaviour for the row: read-only
      // consumers see the last successful run while a new run is active.
      const after = await getFeedStatus();
      expect(after.updatedAt).toBe(stamp);
      expect(after.status).toBe('ok');
    } finally { /* swept in afterEach */ }
  }, 30000);
});
