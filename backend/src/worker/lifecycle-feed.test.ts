import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { refreshLifecycleFeed, getFeedStatus, FEED_PRODUCTS, FEED_SETTING_KEYS } from './lifecycle-feed.js';
import {
  KEY_DETAIL,
  KEY_PRODUCTS,
  KEY_RUN,
  KEY_STATUS,
  KEY_UPDATED_AT,
  clearUnrecordedFeedStatus,
} from './lifecycle-feed-status.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';

// Reserved fixtures (lifecycle house convention): product testos only, cycle
// 2099 — swept beforeEach + afterEach, never touching seeded rows.
// PRODUCT and PRODUCT_OK must not be substrings of one another: a failed feed
// is simulated by matching the product slug in the request URL, and a shared
// prefix would fail BOTH products and turn every partial-failure case into a
// total-failure one (which passes for the wrong reason).
const PRODUCT = 'testos';
const PRODUCT_OK = 'feedok';
const CYCLE = '2099';
/** "Last week's pass", used to prove a stale `ok` is not served over a failure. */
const PREV_AT = '2026-01-01T00:00:00.000Z';

function v1Response(cycles: any[]) {
  return { ok: true, status: 200, json: async () => ({ result: { releases: cycles } }) } as any;
}

function targetsProduct(url: any, product: string): boolean {
  return String(url).includes(product);
}

/**
 * The database is a PRECONDITION of this file, not an option.
 *
 * This used to be `if (!(await isDbAvailable())) return;` in thirteen test
 * bodies, which meant the same file was simultaneously too flaky (it failed
 * when the DB WAS available) and vacuous (it "passed" when it was not, having
 * asserted nothing) — a test that cannot fail, reported as evidence. An
 * unavailable database is a broken environment, so it is now a loud failure at
 * the top of every case.
 */
async function requireDb(): Promise<void> {
  expect(
    await isDbAvailable(),
    'worker/lifecycle-feed requires a writable test database: an unavailable DB is a broken environment, not a pass'
  ).toBe(true);
}

/**
 * Best-effort cleanup ONLY. It deliberately does not assert anything: a sweep
 * failure must never be what makes a test red, and the test bodies are where
 * the DB precondition is enforced. It also drops the in-process unrecorded
 * marker, which is module-global by design (it exists to reach the operator's
 * console in the worker's own process) and would otherwise leak into the next
 * case in this file.
 */
async function sweep() {
  // Optional call on purpose: it keeps the sweep a no-op if the reset seam is
  // absent, so removing the fix turns the tests that assert the fix red
  // individually instead of cascading one missing export through the whole file
  // and hiding which behaviour each test is actually pinning.
  clearUnrecordedFeedStatus?.();
  try {
    await prisma.lifecycleRelease.deleteMany({ where: { product: { in: [PRODUCT, PRODUCT_OK] } } });
    await prisma.platformSetting.deleteMany({ where: { key: { in: [...FEED_SETTING_KEYS] } } });
  } catch {}
}

/** A previously recorded healthy pass: status ok, stamped PREV_AT. */
async function seedPreviousPass(): Promise<void> {
  const rows = [
    { key: KEY_UPDATED_AT, value: PREV_AT },
    { key: KEY_STATUS, value: 'ok' },
    { key: KEY_DETAIL, value: '2 added, 0 updated, 0 vendor-pinned, 0 disagreements' },
    {
      key: KEY_RUN,
      value: JSON.stringify({ runId: 'lf_previous', startedAt: PREV_AT, finishedAt: PREV_AT, status: 'ok', failed: 0, total: 1 }),
    },
    {
      key: KEY_PRODUCTS,
      value: JSON.stringify({
        [PRODUCT]: { ok: true, rows: 1, writeFailures: 0, error: null, at: PREV_AT, lastSuccessAt: PREV_AT, runId: 'lf_previous' },
      }),
    },
  ];
  for (const r of rows) {
    await prisma.platformSetting.upsert({ where: { key: r.key }, update: { value: r.value }, create: { key: r.key, value: r.value } });
  }
}

/**
 * The verdict must be DURABLE before the read-back below is allowed to claim
 * anything. This is the assertion that made the old suite flake: under
 * contention the write could silently not happen, and the read-back then read
 * an empty view and reported a logic failure. Splitting the two means a
 * transient write failure is reported as exactly what it is, and the decision
 * itself is asserted from the worker's return value with no DB read at all.
 */
function expectRecorded(res: { statusRecorded: boolean; statusError: string | null }): void {
  expect(res.statusRecorded, `the pass verdict was not recorded: ${res.statusError ?? 'unknown cause'}`).toBe(true);
}

describe('worker/lifecycle-feed', () => {
  beforeEach(async () => {
    vi.unstubAllGlobals();
    await sweep();
  });
  afterEach(async () => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    await sweep();
  });

  it('v1 feed updates eolDate without touching extendedDate/extendedKind', async () => {
    await requireDb();
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: PRODUCT, cycle: CYCLE } },
      update: {},
      create: {
        product: PRODUCT,
        cycle: CYCLE,
        eolDate: new Date('2020-01-01T00:00:00.000Z'),
        extendedDate: new Date('2030-01-01T00:00:00.000Z'),
        extendedKind: 'esm',
        estimated: false,
        source: 'endoflife.date',
      },
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30', eoasFrom: '2099-01-01', isMaintained: false }])
      )
    );
    const res = await refreshLifecycleFeed([PRODUCT]);
    expect(res.updated).toBe(1);
    expect(res.added).toBe(0);
    const row: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: PRODUCT, cycle: CYCLE } } });
    expect(new Date(row.eolDate).toISOString().slice(0, 10)).toBe('2099-06-30');
    // eoasFrom is end of ACTIVE support — must not clobber extended fields
    expect(new Date(row.extendedDate).toISOString().slice(0, 10)).toBe('2030-01-01');
    expect(row.extendedKind).toBe('esm');
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(status.status).toBe('ok');
    expect(status.updatedAt).toBeTruthy();
    expect(status.detail).toContain('1 updated');
  });

  it('total network failure keeps old rows and records status error', async () => {
    await requireDb();
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: PRODUCT, cycle: CYCLE } },
      update: {},
      create: { product: PRODUCT, cycle: CYCLE, eolDate: new Date('2020-01-01T00:00:00.000Z'), source: 'endoflife.date' },
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('socket hang up');
      })
    );
    const res = await refreshLifecycleFeed([PRODUCT]);
    expect(res.added).toBe(0);
    expect(res.updated).toBe(0);
    const row: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: PRODUCT, cycle: CYCLE } } });
    expect(new Date(row.eolDate).toISOString().slice(0, 10)).toBe('2020-01-01');
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(status.status).toBe('error');
    expect(status.updatedAt).toBeNull();
  });

  it('NODE_ENV guard lives in the cron block: refresh runs normally under test', async () => {    // Vitest runs with NODE_ENV=test — the module-level cron must skip there,
    // but refreshLifecycleFeed itself must NOT self-skip.
    expect(process.env.NODE_ENV).toBe('test');
    // Lock to FEED_PRODUCTS (lifecycle.ts OS_TOKENS minus 'unknown'); expanding
    // the feed vocabulary must update this expectation in the same commit.
    expect([...FEED_PRODUCTS]).toEqual([
      'ubuntu',
      'debian',
      'linuxmint',
      'rhel',
      'centos',
      'almalinux',
      'rocky-linux',
      'oracle-linux',
      'fedora',
      'opensuse-leap',
      'opensuse-tumbleweed',
      'sles',
      'arch',
      'alpine',
      'windows-server',
      'windows',
    ]);
    await requireDb();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: false, eolFrom: false, isMaintained: true }]))
    );
    const res = await refreshLifecycleFeed([PRODUCT]);
    // No self-skip: a still-supported cycle is created with null eolDate.
    expect(res.added).toBe(1);
    const row: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: PRODUCT, cycle: CYCLE } } });
    expect(row.eolDate).toBeNull();
  });

  // 3-date mapping: debian eolDate comes from `support` (standard end), never
  // from `eol` (LTS end) — mapping `eol` straight through once corrupted the
  // standard/extended split on every Debian row. v0 extendedSupport must land
  // in extendedDate (ELTS revisions have to arrive automatically).
  it('debian maps support->eolDate and extendedSupport->extendedDate', async () => {
    await requireDb();
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: 'debian', cycle: CYCLE } },
      update: {},
      create: { product: 'debian', cycle: CYCLE, eolDate: new Date('2020-01-01T00:00:00.000Z'), source: 'endoflife.date' },
    });
    try {
      vi.stubGlobal(
        'fetch',
        vi.fn(async () => ({ ok: true, status: 200, json: async () => [{ cycle: CYCLE, eol: '2028-06-30', support: '2026-07-11', extendedSupport: '2033-06-30' }] }) as any)
      );
      const res = await refreshLifecycleFeed(['debian']);
      expect(res.updated).toBe(1);
      const row: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: 'debian', cycle: CYCLE } } });
      expect(new Date(row.eolDate).toISOString().slice(0, 10)).toBe('2026-07-11');
      expect(new Date(row.extendedDate).toISOString().slice(0, 10)).toBe('2033-06-30');
    } finally {
      await prisma.lifecycleRelease.deleteMany({ where: { product: 'debian', cycle: CYCLE } }).catch(() => {});
    }
  });

  // Vendor-pin protection (2026-09-16 precedent: feed said ubuntu 25.04 EOL
  // 01-17, vendor announcement said 01-15 — vendor wins, disagreement audited).
  it('vendor-pinned rows are never written; disagreements are counted', async () => {
    await requireDb();
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: PRODUCT, cycle: CYCLE } },
      update: {},
      create: {
        product: PRODUCT,
        cycle: CYCLE,
        eolDate: new Date('2026-01-15T00:00:00.000Z'),
        extendedDate: new Date('2030-01-01T00:00:00.000Z'),
        extendedKind: 'legacy',
        estimated: false,
        source: 'canonical-esm',
      },
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, status: 200, json: async () => [{ cycle: CYCLE, eol: '2026-01-17', extendedSupport: '2031-01-01' }] }) as any)
    );
    const res = await refreshLifecycleFeed([PRODUCT]);
    expect(res.updated).toBe(0);
    expect(res.pinned).toBe(1);
    expect(res.disagreements.some((d: any) => d.field === 'eolDate' && d.pinned === '2026-01-15' && d.feed === '2026-01-17')).toBe(true);
    const row: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: PRODUCT, cycle: CYCLE } } });
    expect(new Date(row.eolDate).toISOString().slice(0, 10)).toBe('2026-01-15');
    expect(new Date(row.extendedDate).toISOString().slice(0, 10)).toBe('2030-01-01');
    expect(row.source).toBe('canonical-esm');
    expect(row.extendedKind).toBe('legacy');
  });

  it('v0 extendedSupport updates extendedDate on feed-owned rows', async () => {
    await requireDb();
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: PRODUCT, cycle: CYCLE } },
      update: {},
      create: {
        product: PRODUCT,
        cycle: CYCLE,
        eolDate: new Date('2026-01-01T00:00:00.000Z'),
        extendedDate: new Date('2028-01-01T00:00:00.000Z'),
        estimated: false,
        source: 'endoflife.date',
      },
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, status: 200, json: async () => [{ cycle: CYCLE, eol: '2026-01-01', extendedSupport: '2033-06-30' }] }) as any)
    );
    const res = await refreshLifecycleFeed([PRODUCT]);
    expect(res.updated).toBe(1);
    const row: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: PRODUCT, cycle: CYCLE } } });
    expect(new Date(row.extendedDate).toISOString().slice(0, 10)).toBe('2033-06-30');
  });

  // A complete pass must still be able to say `ok` — the degraded path is not
  // allowed to swallow the healthy case.
  it('a fully successful pass is ok and records no failed products', async () => {
    await requireDb();
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const res = await refreshLifecycleFeed([PRODUCT, PRODUCT_OK]);
    // Decision first, from the worker's own return value — no DB read, so this
    // half of the contract cannot be confused by a write failure.
    expect(res.aggregate).toBe('ok');
    expect(res.failed).toBe(0);
    expect(res.failedProducts).toEqual([]);
    expect(res.writeFailures).toBe(0);
    // ... then durability, which is a separate claim about a separate thing.
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(status.status).toBe('ok');
  });

  // THE finding (audit WK-020). Before: the status branch keyed only on
  // added+updated > 0, so this pass recorded `ok` and advanced the freshness
  // stamp while one of two product families was failing — the console read
  // "Lifecycle data as of today" over a half-stale catalog.
  it('a partial feed failure is degraded, not ok, and names the failed product', async () => {
    await requireDb();
    // The failing product already has a good row: it must survive untouched.
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: PRODUCT, cycle: CYCLE } },
      update: {},
      create: { product: PRODUCT, cycle: CYCLE, eolDate: new Date('2020-01-01T00:00:00.000Z'), source: 'endoflife.date' },
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: any) => {
        if (targetsProduct(url, PRODUCT)) return { ok: false, status: 503, json: null } as any;
        return v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }]);
      })
    );
    const res = await refreshLifecycleFeed([PRODUCT, PRODUCT_OK]);
    expect(res.added).toBe(1); // the healthy product did land
    expect(res.aggregate).toBe('degraded');
    expect(res.failed).toBe(1);
    expect(res.failedProducts).toEqual([PRODUCT]);
    // Detail names the failed family even before it is persisted, so the
    // operator-facing diagnosis is a property of the decision, not of the write.
    expect(res.detail).toContain('1/2 products failed');
    expect(res.detail).toContain(PRODUCT);
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(status.status).toBe('degraded');
    expect(status.detail).toContain('1/2 products failed');
    expect(status.detail).toContain(PRODUCT);
    // The failed product's old row is kept, not wiped or blanked.
    const kept: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: PRODUCT, cycle: CYCLE } } });
    expect(new Date(kept.eolDate).toISOString().slice(0, 10)).toBe('2020-01-01');
  });

  // Per-cycle write errors used to be logged and dropped, so a product whose
  // writes failed still read clean. One good cycle + one failing cycle is the
  // shape that used to report `ok`.
  it('a cycle-write failure is counted and the pass is not reported ok', async () => {
    await requireDb();
    const realUpsert = prisma.lifecycleRelease.upsert.bind(prisma.lifecycleRelease);
    let calls = 0;
    // `as any` because the real method returns a PrismaPromise and the spy
    // wrapper returns a plain Promise; only the behaviour under test matters.
    vi.spyOn(prisma.lifecycleRelease, 'upsert').mockImplementation((async (args: any) => {
      calls++;
      if (calls === 2) throw new Error('database is locked');
      return realUpsert(args);
    }) as any);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => v1Response([
        { cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' },
        { cycle: '2098', isEol: true, eolFrom: '2098-06-30' },
      ]))
    );
    const res = await refreshLifecycleFeed([PRODUCT]);
    expect(res.added).toBe(1); // one cycle did land
    expect(res.writeFailures).toBe(1);
    expect(res.aggregate).not.toBe('ok');
    expect(res.aggregate).toBe('degraded');
    expect(res.failedProducts).toEqual([PRODUCT]);
    // Diagnosis of a cycle-write failure is a property of the decision, so it
    // is asserted before any read-back can be blamed on a failed write.
    expect(res.detail).toContain('cycle writes failed');
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(status.status).toBe('degraded');
    expect(status.detail).toContain('cycle writes failed');
  });

  // Durability: which families are behind, and since when. A run's status
  // string alone cannot answer that once the feed is intermittently broken.
  it('per-product status and the run record are persisted', async () => {
    await requireDb();
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: any) => {
        if (targetsProduct(url, PRODUCT)) throw new Error('socket hang up');
        return v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }]);
      })
    );
    const res = await refreshLifecycleFeed([PRODUCT, PRODUCT_OK]);
    expect(res.aggregate).toBe('degraded');
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(Object.keys(status.products).sort()).toEqual([PRODUCT, PRODUCT_OK].sort());
    expect(status.products[PRODUCT].ok).toBe(false);
    expect(status.products[PRODUCT].error).toContain('socket hang up');
    expect(status.products[PRODUCT].lastSuccessAt).toBeNull();
    expect(status.products[PRODUCT_OK].ok).toBe(true);
    expect(status.products[PRODUCT_OK].lastSuccessAt).toBeTruthy();
    expect(status.products[PRODUCT].runId).toBe(res.runId);
    expect(status.runId).toBe(res.runId);
    // Never-synced counts as stale: it is the strongest "you have no data for
    // this family" signal the feed can give.
    expect(status.staleProducts).toContain(PRODUCT);
    expect(status.staleProducts).not.toContain(PRODUCT_OK);
  });

  // A feed that fails every week must not reset its own staleness clock.
  it('a product that starts failing keeps its last clean success time', async () => {
    await requireDb();
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const first = await refreshLifecycleFeed([PRODUCT]);
    expect(first.aggregate).toBe('ok');
    expectRecorded(first);
    const goodAt = (await getFeedStatus()).products[PRODUCT].lastSuccessAt;
    expect(goodAt).toBeTruthy();

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('socket hang up');
      })
    );
    const second = await refreshLifecycleFeed([PRODUCT]);
    expect(second.aggregate).toBe('error');
    expectRecorded(second);
    const status = await getFeedStatus();
    expect(status.products[PRODUCT].ok).toBe(false);
    // Not "just now" — the whole point of tracking it per product. It is also
    // not yet *stale*: it succeeded a moment ago, so the 14-day window has not
    // elapsed. Degraded and stale are different claims.
    expect(status.products[PRODUCT].lastSuccessAt).toBe(goodAt);
    expect(status.staleProducts).not.toContain(PRODUCT);
  });

  // Anti-false-freshness: a pass that syncs nothing must not move the stamp the
  // console's 14-day staleness warning is computed from.
  it('a failed pass does not advance the freshness stamp', async () => {
    await requireDb();
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    expectRecorded(await refreshLifecycleFeed([PRODUCT]));
    const firstStamp = (await getFeedStatus()).updatedAt;
    expect(firstStamp).toBeTruthy();

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('socket hang up');
      })
    );
    expectRecorded(await refreshLifecycleFeed([PRODUCT]));
    const after = await getFeedStatus();
    expect(after.updatedAt).toBe(firstStamp);
    expect(after.status).toBe('error');
  });

  // ---------------------------------------------------------------------------
  // The defect the old suite could not see: a status write that does not land.
  // persistFeedStatus used to catch, warn, and return — so the console went on
  // serving the PREVIOUS pass's `ok` over a feed that was not running, and a
  // console.warn is not a signal an operator sees. `updatedAt` correctly did not
  // advance, so the staleness warning only fired 14 days later.
  // ---------------------------------------------------------------------------

  it('a transient status-write failure is retried and the verdict still lands', async () => {
    await requireDb();
    // One contended write, then a clear run: the classic sqlite SQLITE_BUSY.
    // A single-shot write loses the verdict here; a bounded retry must not.
    let attempts = 0;
    const realTx = prisma.$transaction.bind(prisma);
    vi.spyOn(prisma, '$transaction').mockImplementation(((arg: any) => {
      attempts++;
      if (attempts === 1) return Promise.reject(new Error('database is locked'));
      return realTx(arg);
    }) as any);
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const res = await refreshLifecycleFeed([PRODUCT]);
    expect(res.added).toBe(1);
    expect(attempts).toBeGreaterThanOrEqual(2);
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(status.status).toBe('ok');
    expect(status.unrecordedSince).toBeNull();
  });

  // Nothing about the settings write path works: the merge read, the atomic
  // transaction, AND the single-row fail-closed fallback. This is the shape
  // that used to display a confident stale `ok` — reads keep working while
  // writes are locked, which is exactly how sqlite behaves.
  it('a status write that cannot land never leaves the console reading a previous ok', async () => {
    await requireDb();
    await seedPreviousPass();
    vi.spyOn(prisma.platformSetting, 'findUnique').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.spyOn(prisma, '$transaction').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.spyOn(prisma.platformSetting, 'upsert').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const res = await refreshLifecycleFeed([PRODUCT]);
    // The pass itself was genuinely fine — the sync landed and the verdict is
    // ok. The failure is that the verdict could not be RECORDED, and the worker
    // says so instead of hiding it behind a green aggregate.
    expect(res.added).toBe(1);
    expect(res.aggregate).toBe('ok');
    expect(res.statusRecorded).toBe(false);
    expect(res.statusError).toContain('database is locked');
    // THE assertion: the console must not read last pass's ok.
    const status = await getFeedStatus();
    expect(status.status).not.toBe('ok');
    expect(status.status).toBe('error');
    expect(status.detail).toContain('could not be recorded');
    expect(status.detail).toContain('database is locked');
    expect(status.unrecordedSince).toBeTruthy();
    // No fabricated freshness: the stamp still points at the last pass that
    // really landed, so the console's 14-day warning keeps counting from it.
    expect(status.updatedAt).toBe(PREV_AT);
  });

  // The same outage, one rung up: the multi-statement write is contended but
  // single-row writes get through. The durable evidence must then say "not
  // recordable" — and must still not advance the freshness clock.
  it('a status write that cannot land commits a fail-closed marker and no freshness', async () => {
    await requireDb();
    await seedPreviousPass();
    vi.spyOn(prisma.platformSetting, 'findUnique').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.spyOn(prisma, '$transaction').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const res = await refreshLifecycleFeed([PRODUCT]);
    expect(res.statusRecorded).toBe(false);
    // Read straight out of the DB, not off the in-process marker: the rows
    // themselves must fail closed, so a reader in another process is safe too.
    // findMany (not findUnique) because findUnique is the call under test here.
    const rows = await prisma.platformSetting.findMany({ where: { key: { in: [...FEED_SETTING_KEYS] } } });
    const byKey = new Map(rows.map((r: any) => [r.key, r.value]));
    expect(byKey.get(KEY_STATUS)).toBe('error');
    expect(byKey.get(KEY_DETAIL)).toContain('could not be recorded');
    expect(byKey.get(KEY_UPDATED_AT)).toBe(PREV_AT);
    expect((await getFeedStatus()).status).toBe('error');
  });

  // A recovered feed must heal the marker, or the console stays red forever over
  // a failure that was fixed weeks ago.
  it('a later successful pass clears the unrecorded state', async () => {
    await requireDb();
    vi.spyOn(prisma.platformSetting, 'findUnique').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.spyOn(prisma, '$transaction').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.spyOn(prisma.platformSetting, 'upsert').mockImplementation((() => Promise.reject(new Error('database is locked'))) as any);
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    await refreshLifecycleFeed([PRODUCT]);
    expect((await getFeedStatus()).unrecordedSince).toBeTruthy();

    vi.restoreAllMocks();
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const res = await refreshLifecycleFeed([PRODUCT]);
    expectRecorded(res);
    const status = await getFeedStatus();
    expect(status.status).toBe('ok');
    expect(status.unrecordedSince).toBeNull();
  });
});
