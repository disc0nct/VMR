import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { refreshLifecycleFeed, getFeedStatus, FEED_PRODUCTS, FEED_SETTING_KEYS } from './lifecycle-feed.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';

// Reserved fixtures (lifecycle house convention): product testos only, cycle
// 2099 — swept beforeEach + afterEach, never touching seeded rows.
const PRODUCT = 'testos';
const CYCLE = '2099';

function v1Response(cycles: any[]) {
  return { ok: true, status: 200, json: async () => ({ result: { releases: cycles } }) } as any;
}

async function sweep() {
  if (!(await isDbAvailable())) return;
  try {
    await prisma.lifecycleRelease.deleteMany({ where: { product: PRODUCT } });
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
});
