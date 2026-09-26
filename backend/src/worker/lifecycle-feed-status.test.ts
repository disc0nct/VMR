/**
 * Lifecycle-feed status contract — pure derivation + per-product durability.
 *
 * These lock the RULE (audit WK-020): a pass that synced something while
 * another product failed is `degraded`, never `ok`, and the failed product set
 * is durable. The wiring that proves the worker feeds real outcomes into this
 * rule lives in lifecycle-feed.test.ts.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  DETAIL_MAX,
  FEED_SETTING_KEYS,
  buildDetail,
  deriveFeedStatus,
  mergeProductStates,
  parseProductStates,
  parseRunState,
  persistFeedStatus,
  productClean,
  productFailed,
  type FeedCounts,
  type ProductOutcome,
} from './lifecycle-feed-status.js';
import { prisma } from '../lib/prisma.js';

const COUNTS = (over: Partial<FeedCounts> = {}): FeedCounts => ({ added: 0, updated: 0, pinned: 0, disagreements: 0, ...over });

function ok(product: string, rows = 1): ProductOutcome {
  return { product, rows, writeFailures: 0, error: null };
}

function failed(product: string, error = 'upstream'): ProductOutcome {
  return { product, rows: 0, writeFailures: 0, error };
}

describe('lifecycle-feed status derivation', () => {
  it('every product clean and rows written is ok', () => {
    const d = deriveFeedStatus([ok('windows'), ok('debian')], COUNTS({ added: 1, updated: 1 }));
    expect(d.aggregate).toBe('ok');
    expect(d.failed).toBe(0);
    expect(d.synced).toBe(true);
    expect(d.detail).toContain('1 added');
    expect(d.detail).toContain('1 updated');
  });

  // The audit finding, stated as the rule: added+updated > 0 was enough to
  // record `ok`, so fifteen failed products rendered as a healthy feed.
  it('one failed product alongside a successful one is degraded, not ok', () => {
    const d = deriveFeedStatus([ok('windows'), failed('debian')], COUNTS({ added: 1 }), 'upstream');
    expect(d.aggregate).toBe('degraded');
    expect(d.failed).toBe(1);
    expect(d.total).toBe(2);
    expect(d.failedProducts).toEqual(['debian']);
    expect(d.detail).toContain('debian');
    expect(d.detail).toContain('1/2 products failed');
  });

  // Per-cycle write errors used to be logged and dropped, so a product whose
  // every write failed still looked clean.
  it('a product whose cycle writes failed counts as failed even though it synced', () => {
    const half: ProductOutcome = { product: 'debian', rows: 1, writeFailures: 1, error: 'cycle write: locked' };
    const d = deriveFeedStatus([ok('windows'), half], COUNTS({ added: 1 }));
    expect(d.aggregate).toBe('degraded');
    expect(d.failedProducts).toEqual(['debian']);
    expect(d.writeFailures).toBe(1);
    expect(d.detail).toContain('1 cycle writes failed');
  });

  it('a pass that synced nothing is error and keeps the firstError in the detail', () => {
    const d = deriveFeedStatus([failed('debian', 'fetch failed: 502'), failed('rhel', 'fetch failed: 502')], COUNTS(), 'fetch failed: 502');
    expect(d.aggregate).toBe('error');
    expect(d.failed).toBe(2);
    expect(d.synced).toBe(false);
    expect(d.detail).toContain('0 synced, 2 failed');
    expect(d.detail).toContain('502');
  });

  it('a pass that synced nothing and recorded no error is still error, never ok', () => {
    expect(deriveFeedStatus([ok('debian', 0)], COUNTS()).aggregate).toBe('error');
  });

  it('productClean/productFailed treat a cycle-write failure as not clean', () => {
    expect(productClean(ok('a'))).toBe(true);
    expect(productFailed(failed('a'))).toBe(true);
    expect(productClean({ product: 'a', rows: 3, writeFailures: 1, error: null })).toBe(false);
    expect(productFailed({ product: 'a', rows: 3, writeFailures: 0, error: null })).toBe(false);
  });
});

describe('lifecycle-feed detail budget', () => {
  // PlatformSetting.value is a short string; a truncated tail that lost the
  // failure count would recreate the "something is wrong but we cannot say
  // what" state this change exists to remove.
  it('keeps the failure count and at least one product name inside the 200-char budget', () => {
    const products = [
      'ubuntu', 'debian', 'linuxmint', 'rhel', 'centos', 'almalinux', 'rocky-linux',
      'oracle-linux', 'fedora', 'opensuse-leap', 'opensuse-tumbleweed', 'sles',
      'arch', 'alpine', 'windows-server', 'windows',
    ];
    const outcomes = [ok('survivor', 1), ...products.map((p) => failed(p))];
    const d = deriveFeedStatus(outcomes, COUNTS({ added: 1 }));
    expect(d.aggregate).toBe('degraded');
    expect(d.failed).toBe(16);
    expect(d.total).toBe(17);
    expect(d.detail.length).toBeLessThanOrEqual(DETAIL_MAX);
    expect(d.detail).toContain('16/17 products failed');
    expect(d.detail).toContain('ubuntu');
    // The names that did not fit are counted, not silently dropped — a detail
    // that reads as a complete list when it is not one is the same lie.
    expect(d.detail).toMatch(/\+\d+ more$/);
  });

  it('falls back to the bare count when no name can fit', () => {
    const names = Array.from({ length: 40 }, (_, i) => `an-extremely-long-product-name-${i}`);
    const d = buildDetail(
      {
        aggregate: 'degraded',
        failed: 40,
        total: 40,
        added: 9999,
        updated: 9999,
        pinned: 9999,
        disagreements: 9999,
        failedProducts: names,
        writeFailures: 0,
        synced: true,
      },
      null
    );
    expect(d.length).toBeLessThanOrEqual(DETAIL_MAX);
    expect(d).toContain('40/40 products failed');
  });
});

describe('lifecycle-feed per-product durability', () => {
  const run = { runId: 'lf_run1', at: '2026-09-26T10:00:00.000Z' };

  it('records ok/lastSuccessAt for a clean product and a bounded error for a failed one', () => {
    const merged = mergeProductStates({}, [ok('debian'), failed('rhel', 'x'.repeat(400))], run);
    expect(merged.debian.ok).toBe(true);
    expect(merged.debian.lastSuccessAt).toBe(run.at);
    expect(merged.debian.runId).toBe('lf_run1');
    expect(merged.rhel.ok).toBe(false);
    expect(merged.rhel.lastSuccessAt).toBeNull();
    expect((merged.rhel.error ?? '').length).toBeLessThanOrEqual(200);
  });

  // A feed that breaks every week must not reset its own staleness clock: the
  // last clean success has to survive, otherwise per-product staleness always
  // reads "just now" exactly when the feed is down.
  it('carries lastSuccessAt forward when a previously clean product fails', () => {
    const first = mergeProductStates({}, [ok('debian')], { runId: 'lf_a', at: '2026-09-01T00:00:00.000Z' });
    const second = mergeProductStates(first, [failed('debian', '502')], { runId: 'lf_b', at: '2026-09-26T00:00:00.000Z' });
    expect(second.debian.ok).toBe(false);
    expect(second.debian.lastSuccessAt).toBe('2026-09-01T00:00:00.000Z');
    expect(second.debian.at).toBe('2026-09-26T00:00:00.000Z');
    expect(second.debian.runId).toBe('lf_b');
  });

  it('advances lastSuccessAt on recovery', () => {
    const first = mergeProductStates({}, [ok('debian')], { runId: 'lf_a', at: '2026-09-01T00:00:00.000Z' });
    const second = mergeProductStates(first, [ok('debian')], { runId: 'lf_b', at: '2026-09-26T00:00:00.000Z' });
    expect(second.debian.lastSuccessAt).toBe('2026-09-26T00:00:00.000Z');
  });

  it('does not forget a product a scoped refresh never looked at', () => {
    const first = mergeProductStates({}, [ok('debian'), ok('rhel')], { runId: 'lf_a', at: '2026-09-01T00:00:00.000Z' });
    const second = mergeProductStates(first, [failed('debian', '502')], { runId: 'lf_b', at: '2026-09-26T00:00:00.000Z' });
    expect(second.rhel).toBeDefined();
    expect(second.rhel.lastSuccessAt).toBe('2026-09-01T00:00:00.000Z');
  });
});

describe('lifecycle-feed status read guards', () => {
  it('degrades a corrupt product map to empty instead of throwing', () => {
    expect(parseProductStates('not json')).toEqual({});
    expect(parseProductStates(null)).toEqual({});
    expect(parseProductStates('{"debian":"oops"}')).toEqual({});
    expect(parseProductStates('{"debian":{"ok":true,"rows":1}}')).toEqual({ debian: { ok: true, rows: 1 } });
  });

  it('degrades a corrupt run record to null', () => {
    expect(parseRunState('{')).toBeNull();
    expect(parseRunState('{"nope":1}')).toBeNull();
    expect(parseRunState('{"runId":"lf_1","startedAt":"a","finishedAt":"b","status":"ok","failed":0,"total":1}')).toMatchObject({ runId: 'lf_1' });
  });

  it('the settings key set includes the per-product and run keys', () => {
    expect([...FEED_SETTING_KEYS]).toContain('lifecycle_feed_products');
    expect([...FEED_SETTING_KEYS]).toContain('lifecycle_feed_run');
    expect([...FEED_SETTING_KEYS]).toContain('lifecycle_feed_status');
  });
});

// The abort path calls persistFeedStatus from inside refreshLifecycleFeed's own
// catch, so a throw here would escape as a rejected promise and break the
// module's "never break the caller" contract. The read of the previous map is
// inside the try for exactly this reason.
describe('persistFeedStatus never throws', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('swallows a failing settings read', async () => {
    vi.spyOn(prisma.platformSetting, 'findUnique').mockImplementation((() => {
      throw new Error('database is locked');
    }) as any);
    const decision = deriveFeedStatus([ok('debian')], COUNTS({ added: 1 }));
    await expect(
      persistFeedStatus({
        decision,
        run: { runId: 'lf_x', startedAt: 'a', finishedAt: 'b', status: decision.aggregate, failed: 0, total: 1 },
        outcomes: [ok('debian')],
        now: 'b',
      })
    ).resolves.toBeUndefined();
  });

  it('swallows a failing settings write', async () => {
    vi.spyOn(prisma.platformSetting, 'findUnique').mockImplementation((() => Promise.resolve(null)) as any);
    vi.spyOn(prisma, '$transaction').mockImplementation((() => Promise.reject(new Error('transaction aborted'))) as any);
    const decision = deriveFeedStatus([ok('debian')], COUNTS({ added: 1 }));
    await expect(
      persistFeedStatus({
        decision,
        run: { runId: 'lf_x', startedAt: 'a', finishedAt: 'b', status: decision.aggregate, failed: 0, total: 1 },
        outcomes: [ok('debian')],
        now: 'b',
      })
    ).resolves.toBeUndefined();
  });
});
