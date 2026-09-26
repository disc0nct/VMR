import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { refreshLifecycleFeed, getFeedStatus, FEED_PRODUCTS, FEED_SETTING_KEYS } from './lifecycle-feed.js';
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

function v1Response(cycles: any[]) {
  return { ok: true, status: 200, json: async () => ({ result: { releases: cycles } }) } as any;
}

function targetsProduct(url: any, product: string): boolean {
  return String(url).includes(product);
}

async function sweep() {
  if (!(await isDbAvailable())) return;
  try {
    await prisma.lifecycleRelease.deleteMany({ where: { product: { in: [PRODUCT, PRODUCT_OK] } } });
    await prisma.platformSetting.deleteMany({ where: { key: { in: [...FEED_SETTING_KEYS] } } });
  } catch {}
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
    if (!(await isDbAvailable())) return;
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
    const status = await getFeedStatus();
    expect(status.status).toBe('ok');
    expect(status.updatedAt).toBeTruthy();
    expect(status.detail).toContain('1 updated');
  });

  it('total network failure keeps old rows and records status error', async () => {
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const res = await refreshLifecycleFeed([PRODUCT, PRODUCT_OK]);
    expect(res.aggregate).toBe('ok');
    expect(res.failed).toBe(0);
    expect(res.failedProducts).toEqual([]);
    expect(res.writeFailures).toBe(0);
    const status = await getFeedStatus();
    expect(status.status).toBe('ok');
  });

  // THE finding (audit WK-020). Before: the status branch keyed only on
  // added+updated > 0, so this pass recorded `ok` and advanced the freshness
  // stamp while one of two product families was failing — the console read
  // "Lifecycle data as of today" over a half-stale catalog.
  it('a partial feed failure is degraded, not ok, and names the failed product', async () => {
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    const status = await getFeedStatus();
    expect(status.status).toBe('degraded');
    expect(status.detail).toContain('cycle writes failed');
  });

  // Durability: which families are behind, and since when. A run's status
  // string alone cannot answer that once the feed is intermittently broken.
  it('per-product status and the run record are persisted', async () => {
    if (!(await isDbAvailable())) return;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: any) => {
        if (targetsProduct(url, PRODUCT)) throw new Error('socket hang up');
        return v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }]);
      })
    );
    const res = await refreshLifecycleFeed([PRODUCT, PRODUCT_OK]);
    expect(res.aggregate).toBe('degraded');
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
    if (!(await isDbAvailable())) return;
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    const first = await refreshLifecycleFeed([PRODUCT]);
    expect(first.aggregate).toBe('ok');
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
    if (!(await isDbAvailable())) return;
    vi.stubGlobal('fetch', vi.fn(async () => v1Response([{ cycle: CYCLE, isEol: true, eolFrom: '2099-06-30' }])));
    await refreshLifecycleFeed([PRODUCT]);
    const firstStamp = (await getFeedStatus()).updatedAt;
    expect(firstStamp).toBeTruthy();

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('socket hang up');
      })
    );
    await refreshLifecycleFeed([PRODUCT]);
    const after = await getFeedStatus();
    expect(after.updatedAt).toBe(firstStamp);
    expect(after.status).toBe('error');
  });
});
