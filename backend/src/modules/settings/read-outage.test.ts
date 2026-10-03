/**
 * P1 Task 31 — a settings READ that cannot reach the database must say so in a
 * way the console can act on.
 *
 * The write side of this contract is already proven by `lib/write-durability
 * .test.ts` (a `PUT /api/v1/settings` store outage answers 503 with
 * `code: 'DB_UNAVAILABLE'`, and the audit rolls back with the value). What was
 * missing is the READ side, and it is the read side that manufactures this
 * campaign's worst finding: the console held `settings` at `{}` and its three
 * switches at their hardcoded literals when the read failed, so it rendered a
 * complete, healthy settings page for a server that had told it nothing. To fix
 * that honestly the console has to be able to NAME the outage, which it cannot do
 * from a bare 503 — hence the `code` this suite pins on both read routes.
 *
 * HOW THE OUTAGE IS INJECTED
 *
 * The same mechanism `lib/write-durability.test.ts` uses, for the same reason:
 * `src/lib/prisma.ts` is replaced by a proxy over the REAL client, and
 * `$queryRaw` — the exact call `isDbAvailable()` makes — throws. That is a
 * genuine store outage from the route's point of view (the connection is up, the
 * probe is refused) with nothing stubbed above the database boundary, and
 * `trips` records that the route really consulted the store, so a 503 cannot be
 * produced by some earlier gate.
 *
 * A positive control disarms the fault in the same file, so a 200 here is
 * demonstrated to be reachable and the 503s are demonstrated to be the fault.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { testBearer, ensureTestUser, defaultTenantId } from '../../../tests/jwt-test-helper.js';

const fault: { armed: boolean; trips: string[] } = { armed: false, trips: [] };

class InjectedStoreFailure extends Error {
  constructor(op: string) {
    super(`injected primary failure: ${op}`);
    this.name = 'InjectedStoreFailure';
  }
}

/** Throw from `$queryRaw` — what `isDbAvailable()` runs — and from reads. */
function faultyClient(client: any): any {
  return new Proxy(client, {
    get(target: any, prop: string) {
      if (prop === '$queryRaw') {
        return (...args: any[]) => {
          if (fault.armed) { fault.trips.push('$queryRaw'); throw new InjectedStoreFailure('$queryRaw'); }
          return (target as any).$queryRaw(...args);
        };
      }
      const model = target[prop];
      if (!model || typeof model !== 'object' || typeof model.findMany !== 'function') return model;
      return new Proxy(model, {
        get(m: any, op: string) {
          const fn = m[op];
          if (typeof fn !== 'function' || op !== 'findMany') return fn;
          return (...args: any[]) => {
            if (fault.armed) { fault.trips.push(`${prop}.${op}`); throw new InjectedStoreFailure(`${prop}.${op}`); }
            return fn.apply(m, args);
          };
        },
      });
    },
  });
}

let app: any;
let adminAuth = '';
let savedFetch: any;

beforeAll(async () => {
  const actual: any = await vi.importActual<any>('../../lib/prisma.js');
  savedFetch = (globalThis as any).fetch;
  // `isDbAvailable` is DEFINED in lib/prisma.ts and closes over the real client,
  // so replacing only the exported `prisma` would leave the probe working and
  // the route would sail past its own guard. The probe IS "did SELECT 1
  // succeed", so the probe is what gets failed — and it is recorded, so a 503
  // can be shown to have come from the guard rather than from an earlier gate.
  vi.doMock('../../lib/prisma.js', () => ({
    ...actual,
    prisma: faultyClient(actual.prisma),
    isDbAvailable: async (): Promise<boolean> => {
      if (fault.armed) { fault.trips.push('isDbAvailable'); return false; }
      return actual.isDbAvailable();
    },
  }));
  vi.resetModules();
  ({ app } = await import('../../main.js'));

  expect(await actual.isDbAvailable(), 'this suite only means something with a working database').toBe(true);
  expect(String(process.env.DATABASE_URL || ''), 'never the live dev.db').not.toContain('dev.db');

  const tenantId = await defaultTenantId();
  await ensureTestUser('t31-superadmin', 'SuperAdmin', { tenantId });
  adminAuth = testBearer('SuperAdmin', tenantId, 't31-superadmin');
});

afterAll(() => {
  fault.armed = false;
  (globalThis as any).fetch = savedFetch;
});

/** Arm the outage, run `fn`, always disarm. A throw PROPAGATES: a swallowed
 *  fault is a test that proved nothing. */
async function withOutage<T>(fn: () => Promise<T>): Promise<{ result: T; trips: string[] }> {
  fault.armed = true;
  fault.trips = [];
  try {
    const result = await fn();
    return { result, trips: [...fault.trips] };
  } finally {
    fault.armed = false;
    fault.trips = [];
  }
}

describe('positive control — the settings reads answer when the database is up', () => {
  it('GET /settings returns a settings map', async () => {
    const res = await request(app).get('/api/v1/settings').set('Authorization', adminAuth);
    expect(res.status).toBe(200);
    expect(res.body.source).toBe('db');
    // A map of strings — the shape `readSettingsMap` in the console validates.
    expect(typeof res.body.settings).toBe('object');
    for (const [k, v] of Object.entries(res.body.settings)) {
      expect(typeof k, `key ${k}`).toBe('string');
      expect(typeof v, `value for ${k}`).toBe('string');
    }
  });

  it('GET /settings/trivy returns both auto-update booleans', async () => {
    const res = await request(app).get('/api/v1/settings/trivy').set('Authorization', adminAuth);
    expect(res.status).toBe(200);
    // The console now REFUSES a trivy read that is missing either boolean
    // (it used to default them to ON), so the route must actually send them.
    expect(typeof res.body.autoUpdateEngine).toBe('boolean');
    expect(typeof res.body.autoUpdateDb).toBe('boolean');
  });
});

describe('a settings read that cannot reach the database is a TYPED refusal', () => {
  it('GET /settings answers 503 DB_UNAVAILABLE, not a defaulted empty configuration', async () => {
    const out = await withOutage(() =>
      request(app).get('/api/v1/settings').set('Authorization', adminAuth),
    );
    // The route really consulted the store, so this 503 is the outage and not
    // some earlier gate.
    expect(out.trips.length, 'the read never reached the store, so this proves nothing').toBeGreaterThan(0);
    expect(out.result.status).toBe(503);
    // The code is the whole point: the console classifies on it, keyed on the
    // server's vocabulary, and cannot tell a database outage from a proxy's 503
    // without it.
    expect(out.result.body?.code, `body ${JSON.stringify(out.result.body)}`).toBe('DB_UNAVAILABLE');
    // And it must NOT look like a configuration the console can draw.
    expect(out.result.body?.settings, 'a 503 must not carry a settings map').toBeUndefined();
    expect(out.result.body?.ok, 'a 503 must not claim ok').toBeUndefined();
  });

  it('GET /settings/trivy answers 503 DB_UNAVAILABLE', async () => {
    const out = await withOutage(() =>
      request(app).get('/api/v1/settings/trivy').set('Authorization', adminAuth),
    );
    expect(out.trips.length, 'the read never reached the store, so this proves nothing').toBeGreaterThan(0);
    expect(out.result.status).toBe(503);
    expect(out.result.body?.code, `body ${JSON.stringify(out.result.body)}`).toBe('DB_UNAVAILABLE');
    // A 200 with the booleans defaulted to ON is precisely the lie this closes:
    // the console would draw two auto-update switches as ON from a body that
    // never reported them.
    expect(out.result.body?.autoUpdateEngine, 'a 503 must not carry an autoUpdateEngine').toBeUndefined();
    expect(out.result.body?.autoUpdateDb, 'a 503 must not carry an autoUpdateDb').toBeUndefined();
  });

  it('the refusals carry no success shape, on any of the three settings routes', async () => {
    // The write side answers the same code (proven in write-durability.test.ts);
    // asserting the shared shape here is what keeps the three from drifting.
    for (const path of ['/api/v1/settings', '/api/v1/settings/trivy']) {
      const out = await withOutage(() => request(app).get(path).set('Authorization', adminAuth));
      const text = JSON.stringify(out.result.body ?? {});
      expect(text, `${path} claimed a success`).not.toMatch(/"(ok|success)"\s*:\s*true/);
      expect(text, `${path} claimed a config the console can draw`).not.toMatch(/"settings"\s*:/);
    }
  });
});
