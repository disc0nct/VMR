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

  it('NODE_ENV guard lives in the cron block: refresh runs normally under test', async () => {
    // Vitest runs with NODE_ENV=test — the module-level cron must skip there,
    // but refreshLifecycleFeed itself must NOT self-skip.
    expect(process.env.NODE_ENV).toBe('test');
    expect([...FEED_PRODUCTS]).toEqual([
      'ubuntu',
      'debian',
      'rhel',
      'centos',
      'almalinux',
      'rocky-linux',
      'oracle-linux',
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
});
