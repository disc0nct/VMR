import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { requireDb } from './require-db.js';

// Task 3 (mTLS rollout) — CRL distribution point with stale-cache degradation.
//
// Contract under test (plan Task 3 + implementer brief):
//  - VMR_CRL_DP_URL unset -> today's behavior EXACTLY (file CRL via the
//    injected/default file check, zero egress: fetchJson never invoked).
//  - VMR_CRL_DP_URL set -> consult the DP with a local cache.
//  - DP outage -> serve STALE cache + warning audit (degrade loud, not dead).
//    Only the revocation *source* degrades; the device-identity gate one layer
//    up stays fail-closed on DB outage (unchanged, main.ts).
//  - Malformed DP responses fail safe (stale-cache-or-file-CRL, never throw).
//  - Hermetic: fetch + warning sink are injected; no real egress in tests.
//
// Isolation: pure lib functions only, no sockets. The last case uses the
// isolated test.db copy (globalSetup) to prove the default warning sink lands
// a real audit row; never dev.db.

import {
  crlDpUrl,
  isCrlDpEnabled,
  isClientCertRevokedAsync,
  refreshCrlDpCache,
  __resetCrlDpCacheForTests,
} from '../src/lib/mtls.js';

const DP_URL = 'https://crl.example.invalid/vmr-crl.json';
const SAVED_DP_URL = process.env.VMR_CRL_DP_URL;

beforeEach(() => {
  __resetCrlDpCacheForTests();
  delete process.env.VMR_CRL_DP_URL;
});

afterEach(() => {
  __resetCrlDpCacheForTests();
  if (SAVED_DP_URL === undefined) delete process.env.VMR_CRL_DP_URL;
  else process.env.VMR_CRL_DP_URL = SAVED_DP_URL;
});

function collector() {
  const warnings: Array<{ action: string; detail: Record<string, unknown> }> = [];
  return {
    warnings,
    onWarning: (e: { action: string; detail: Record<string, unknown> }) => {
      warnings.push(e);
    },
  };
}

describe('CRL-DP env gate (air-gap default)', () => {
  it('DP unset: file-CRL behavior exactly, zero egress', async () => {
    delete process.env.VMR_CRL_DP_URL;
    expect(crlDpUrl()).toBeNull();
    expect(isCrlDpEnabled()).toBe(false);
    let calls = 0;
    const fetchJson = async (): Promise<unknown> => {
      calls++;
      return ['abc123'];
    };
    const c = collector();
    expect(await isClientCertRevokedAsync('abc123', { fetchJson, onWarning: c.onWarning, fileCheck: () => true })).toBe(true);
    expect(await isClientCertRevokedAsync('abc123', { fetchJson, onWarning: c.onWarning, fileCheck: () => false })).toBe(false);
    expect(calls).toBe(0);
    expect(c.warnings).toEqual([]);
  });

  it('blank DP URL counts as unset (air-gap default)', async () => {
    process.env.VMR_CRL_DP_URL = '   ';
    expect(crlDpUrl()).toBeNull();
    expect(isCrlDpEnabled()).toBe(false);
    let calls = 0;
    const fetchJson = async (): Promise<unknown> => {
      calls++;
      return ['abc123'];
    };
    const c = collector();
    expect(await isClientCertRevokedAsync('abc123', { fetchJson, onWarning: c.onWarning, fileCheck: () => false })).toBe(false);
    expect(calls).toBe(0);
  });

  it('refresh with DP unset answers empty without fetching', async () => {
    let calls = 0;
    const fetchJson = async (): Promise<unknown> => {
      calls++;
      return ['abc123'];
    };
    expect(await refreshCrlDpCache({ fetchJson })).toEqual([]);
    expect(calls).toBe(0);
  });
});

describe('CRL-DP fetch + cache', () => {
  it('DP fetch hit: revoked serials from the DP answer revoked', async () => {
    process.env.VMR_CRL_DP_URL = DP_URL;
    expect(isCrlDpEnabled()).toBe(true);
    const seen: string[] = [];
    const fetchJson = async (url: string): Promise<unknown> => {
      seen.push(url);
      return ['abc123', '00deadBEEF'];
    };
    const c = collector();
    expect(await isClientCertRevokedAsync('abc123', { fetchJson, onWarning: c.onWarning })).toBe(true);
    // Serial normalization mirrors the file CRL (leading-zero / case blind).
    expect(await isClientCertRevokedAsync('deadbeef', { fetchJson, onWarning: c.onWarning })).toBe(true);
    expect(await isClientCertRevokedAsync('clean-serial', { fetchJson, onWarning: c.onWarning })).toBe(false);
    expect(seen).toEqual([DP_URL]);
    expect(c.warnings).toEqual([]);
  });

  it('cache hit: a primed DP list answers without a second fetch', async () => {
    process.env.VMR_CRL_DP_URL = DP_URL;
    let calls = 0;
    const fetchJson = async (): Promise<unknown> => {
      calls++;
      return ['abc123'];
    };
    const c = collector();
    expect(await isClientCertRevokedAsync('abc123', { fetchJson, onWarning: c.onWarning })).toBe(true);
    expect(calls).toBe(1);
    // Swap in a hostile fetcher: the fresh cache must shield it completely.
    const boom = async (): Promise<unknown> => {
      throw new Error('must not be called on a cache hit');
    };
    expect(await isClientCertRevokedAsync('abc123', { fetchJson: boom, onWarning: c.onWarning })).toBe(true);
    expect(await isClientCertRevokedAsync('clean-serial', { fetchJson: boom, onWarning: c.onWarning })).toBe(false);
    expect(calls).toBe(1);
    expect(c.warnings).toEqual([]);
  });
});

describe('CRL-DP outage + malformed handling (fail safe, never throw)', () => {
  it('DP outage serves stale cache + emits a warning audit event', async () => {
    process.env.VMR_CRL_DP_URL = DP_URL;
    const c = collector();
    const good = async (): Promise<unknown> => ['abc123'];
    expect(await isClientCertRevokedAsync('abc123', { fetchJson: good, onWarning: c.onWarning })).toBe(true);
    expect(c.warnings).toEqual([]);
    const outage = async (): Promise<unknown> => {
      throw new Error('dp down');
    };
    // maxAgeMs: 0 forces past the TTL so the outage path (not the
    // fresh-cache path) is exercised; retryMs: 0 forces a re-attempt below.
    expect(
      await isClientCertRevokedAsync('abc123', { fetchJson: outage, onWarning: c.onWarning, maxAgeMs: 0, retryMs: 0 }),
    ).toBe(true);
    expect(
      await isClientCertRevokedAsync('clean-serial', { fetchJson: outage, onWarning: c.onWarning, maxAgeMs: 0, retryMs: 0 }),
    ).toBe(false);
    expect(c.warnings.length).toBe(2);
    expect(c.warnings[0].action).toBe('mtls.crl_dp_stale');
  });

  it('outage backoff: repeated checks serve stale without refetch spam', async () => {
    process.env.VMR_CRL_DP_URL = DP_URL;
    const c = collector();
    const good = async (): Promise<unknown> => ['abc123'];
    expect(await isClientCertRevokedAsync('abc123', { fetchJson: good, onWarning: c.onWarning })).toBe(true);
    let attempts = 0;
    const outage = async (): Promise<unknown> => {
      attempts++;
      throw new Error('dp down');
    };
    // First check past TTL: one fetch attempt, one warning, stale served.
    expect(await isClientCertRevokedAsync('abc123', { fetchJson: outage, onWarning: c.onWarning, maxAgeMs: 0 })).toBe(true);
    // Immediate follow-ups stay inside the retry backoff: no refetch, no new warning.
    expect(await isClientCertRevokedAsync('abc123', { fetchJson: outage, onWarning: c.onWarning, maxAgeMs: 0 })).toBe(true);
    expect(await isClientCertRevokedAsync('clean-serial', { fetchJson: outage, onWarning: c.onWarning, maxAgeMs: 0 })).toBe(false);
    expect(attempts).toBe(1);
    expect(c.warnings.length).toBe(1);
    expect(c.warnings[0].action).toBe('mtls.crl_dp_stale');
  });

  it('malformed DP responses fail safe: stale served, never throws', async () => {
    process.env.VMR_CRL_DP_URL = DP_URL;
    const c = collector();
    const good = async (): Promise<unknown> => ['abc123'];
    expect(await isClientCertRevokedAsync('abc123', { fetchJson: good, onWarning: c.onWarning })).toBe(true);
    // retryMs: 0 forces every case below through the parser (no backoff shield).
    const opts = { onWarning: c.onWarning, maxAgeMs: 0, retryMs: 0 };
    for (const garbage of [{ foo: 1 }, 'not-a-list', [42, null], '', ['ok-serial', 42]]) {
      const bad = async (): Promise<unknown> => garbage;
      expect(await isClientCertRevokedAsync('abc123', { ...opts, fetchJson: bad })).toBe(true);
      expect(await isClientCertRevokedAsync('clean-serial', { ...opts, fetchJson: bad })).toBe(false);
    }
    expect(c.warnings.length).toBeGreaterThanOrEqual(5);
    expect(c.warnings[0].action).toBe('mtls.crl_dp_stale');
  });

  it('malformed DP with an empty cache falls back to the file CRL, never throws', async () => {
    process.env.VMR_CRL_DP_URL = DP_URL;
    const c = collector();
    const bad = async (): Promise<unknown> => ({ crl: 'v2-pem-blob' });
    expect(
      await isClientCertRevokedAsync('abc123', { fetchJson: bad, onWarning: c.onWarning, fileCheck: () => true, retryMs: 0 }),
    ).toBe(true);
    expect(
      await isClientCertRevokedAsync('abc123', { fetchJson: bad, onWarning: c.onWarning, fileCheck: () => false, retryMs: 0 }),
    ).toBe(false);
    // A throwing file check still fails safe-open (mirrors the sync hook),
    // because the device-identity gate fails closed one layer up.
    expect(
      await isClientCertRevokedAsync(
        'abc123',
        {
          fetchJson: bad,
          onWarning: c.onWarning,
          fileCheck: () => {
            throw new Error('crl file gone');
          },
          retryMs: 0,
        },
      ),
    ).toBe(false);
    expect(c.warnings.length).toBeGreaterThanOrEqual(3);
    expect(c.warnings[0].action).toBe('mtls.crl_dp_stale');
  });

  it('default warning sink lands a real mtls.crl_dp_stale audit event', async () => {
    const { prisma } = await import('../src/lib/prisma.js');
    // requireDb, not a `return` guard: the early return skipped the `verdict`
    // assertion AND the audit-row assertion below, so an off-DB runner reported
    // this case as a pass having proven nothing. (BE-036, this pass.)
    await requireDb('crl-dp default warning sink');
    process.env.VMR_CRL_DP_URL = DP_URL;
    const before = Date.now();
    // Default deps: injected outage fetch (no egress), real file check, real
    // default warning sink (console + audit event). Must never throw.
    const verdict = await isClientCertRevokedAsync('int-test-serial-zzz', {
      fetchJson: async (): Promise<unknown> => {
        throw new Error('simulated DP outage');
      },
      fileCheck: () => false,
      maxAgeMs: 0,
      retryMs: 0,
    });
    expect(verdict).toBe(false);
    const row: any = await prisma.auditEvent.findFirst({
      where: { action: 'mtls.crl_dp_stale' },
      orderBy: { createdAt: 'desc' },
    });
    expect(row).not.toBeNull();
    expect(new Date(row.createdAt).getTime()).toBeGreaterThanOrEqual(before - 5000);
  }, 30000);
});
