// BE-062 - `withDb` is the READ boundary, and it was the write boundary's
// forbidden failover inverted onto a read.
//
// THE DEFECT, AS MEASURED. `backend/src/lib/db.ts` was
//
//     dbOk -> try fn / catch -> fallback
//
// where `dbOk` came from `isDbAvailable()` - and `isDbAvailable()`
// (`src/lib/prisma.ts:45`) answers false for BOTH "no DATABASE_URL" and
// "`SELECT 1` failed". So a total outage on a CONFIGURED deployment took the
// in-memory arm with no error, no log and no counter. BE-060 closed the STATUS
// half of the read side (a Prisma error that REACHES the funnel is 503, not
// 500); BE-061 closed six sites whose error never reached it. These 32 sites are
// the rest of the class, and they are strictly worse than the 500s: a 500 says
// something broke, whereas these answered a SUCCESS shape for a database that
// was never asked.
//
// WHY A TEST OF `withDb` ALONE IS NOT THE POINT. The unit under test here is
// the CALLER. Every route-level case below asserts the HTTP RESPONSE the route
// produced, never `toErrorBody(...)` and never a re-derivation of the
// classification the way the code classifies it.
//
// WHY NO ASSERTION HERE CAN PASS VACUOUSLY:
//  * Every "this no longer answers success" case carries a POSITIVE CONTROL IN
//    THE SAME TEST: the identical request with the injection NOT installed,
//    asserted to answer the honest shape. A 503 below a control that never
//    reached the store proves nothing.
//  * Every injection asserts the SPY FIRED (`mock.calls.length > 0`).
//  * `vi.spyOn` at the call production code actually makes (`prisma.<model>.<op>`
//    and `prisma.$queryRaw`, which is exactly what `isDbAvailable()` runs).
//    NEVER a `vi.mock` failure injection: vitest 4.1.11 reports an error thrown
//    by a `vi.mock`-module function as a TEST ERROR even when production code
//    catches it, so that tool can never prove a `catch` block works.
//  * The TRAP IN BOTH DIRECTIONS is asserted, not assumed. A tenant with
//    genuinely no releases still answers 200 with an empty array; a device that
//    genuinely does not exist still answers 404; a finding that genuinely does
//    not exist still answers 404. Only "the database could not be asked" changes
//    shape, and each of those three is pinned by a case that would fail if this
//    fix collapsed "absent" into "error".
//  * The repository is located from `import.meta.url` by the import paths
//    themselves; nothing here reads `process.cwd()`.
//
// TIME BUDGETS, DECLARED WITH THEIR MEASUREMENTS. The route cases declare 60 s
// against a measured 18-91 ms per test (`--reporter=verbose`, VMR_TEST_DB
// test-w16a.db, this box). The margin is deliberate: each case is a real
// supertest round trip through the booted app, and the n8n case performs a DNS
// resolution inside the SSRF guard before it reaches the read. A bare 5 s
// ceiling on a lane-loaded box is a flake, not a slow test, and the measurement
// above is what makes the ceiling auditable.
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { Prisma } from '@prisma/client';
import { app } from '../main.js';
import { prisma, isDbAvailable } from './prisma.js';
import { withDb, hasConfiguredDatabase } from './db.js';
import { VmrError } from './errors.js';
import { testBearer, ensureTestUser, defaultTenantId } from '../../tests/jwt-test-helper.js';

const P = Prisma as any;
const SENTINEL = 'be062-injected-db-failure';

/**
 * P2024 (pool timeout) is in BE-060's CLOSED retryable set - a retry converges -
 * so it is the honest shape for "the database could not be asked". Built as a
 * real `PrismaClientKnownRequestError`, not a plain Error, because the funnel
 * tells an outage apart from a handler bug by the Prisma error code and nothing
 * else.
 */
function outage(): any {
  return new P.PrismaClientKnownRequestError(`${SENTINEL} Timed out fetching a new connection from the connection pool.`, {
    code: 'P2024',
    clientVersion: '5.22.0',
  });
}

const ABSENT_DEVICE = 'dev_be062_never_created';
const ABSENT_FINDING = 'f_be062_never_created';

async function get(path: string, auth: string): Promise<{ status?: number; body?: any; text?: string }> {
  const res = await (request(app) as any).get(path).set('Authorization', auth).timeout({ deadline: 20000 });
  return { status: res.status, body: res.body, text: res.text };
}
async function post(path: string, auth: string, body: any): Promise<{ status?: number; body?: any; text?: string }> {
  const res = await (request(app) as any).post(path).set('Authorization', auth).send(body).timeout({ deadline: 20000 });
  return { status: res.status, body: res.body, text: res.text };
}

describe('BE-062: `withDb` - the fallback is the DEMO arm, and only the DEMO arm', () => {
  const savedUrl = process.env.DATABASE_URL;
  afterEach(() => {
    vi.restoreAllMocks();
    if (savedUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = savedUrl;
  });

  it('a CONFIGURED primary whose query throws answers 503 DB_UNAVAILABLE and the fallback is NEVER consulted', async () => {
    process.env.DATABASE_URL = 'file:./test.db';
    let fallbackRan = false;
    const err: any = await withDb(
      async () => { throw outage(); },
      async () => { fallbackRan = true; return 'memory'; },
    ).catch((e) => e);
    expect(fallbackRan, 'the memory arm ran for a database that could not be asked').toBe(false);
    expect(err?.code).toBe('DB_UNAVAILABLE');
    expect(err?.status).toBe(503);
  });

  it('the OTHER arm of the same hole: an unreachable primary (`SELECT 1` failed) also refuses', async () => {
    // `isDbAvailable()` answers false for "no DATABASE_URL" AND for "SELECT 1
    // failed". The old boundary read that single false as "demo mode", so a dead
    // node looked exactly like an air-gapped one. `prisma.$queryRaw` is the exact
    // call the probe makes, spied at the real site.
    process.env.DATABASE_URL = 'file:./test.db';
    const spy = vi.spyOn(prisma, '$queryRaw').mockRejectedValue(outage());
    let fallbackRan = false;
    const err: any = await withDb(async () => 'db', async () => { fallbackRan = true; return 'memory'; }).catch((e) => e);
    expect(spy.mock.calls.length, 'the probe was never consulted, so this proves nothing').toBeGreaterThan(0);
    expect(fallbackRan, 'an unreachable primary was answered from the memory store').toBe(false);
    expect(err?.code).toBe('DB_UNAVAILABLE');
    expect(err?.status).toBe(503);
  });

  it('DEMO MODE STILL ANSWERS: with no DATABASE_URL the fallback runs and the primary never does', async () => {
    // The demo arm is not a courtesy, it is the air-gapped demo. Proved here at
    // the boundary, and again end-to-end through a real route further down.
    delete process.env.DATABASE_URL;
    expect(hasConfiguredDatabase(), 'this is the only state that is demo mode').toBe(false);
    let primaryRan = false;
    const out = await withDb(
      async () => { primaryRan = true; return 'db'; },
      async () => 'memory',
    );
    expect(out).toBe('memory');
    expect(primaryRan).toBe(false);
  });

  it('a refusal VALUE is not an outage: an empty array and a null both pass through', async () => {
    // The trap in the OTHER direction. A catalogue that is genuinely empty must
    // still answer an empty list, and a row that is genuinely absent must still
    // answer null - or this fix has replaced one lie with another.
    process.env.DATABASE_URL = 'file:./test.db';
    let fallbackRan = false;
    const empty = await withDb(async () => [] as any[], async () => { fallbackRan = true; return ['memory']; });
    expect(empty, 'an empty catalogue must stay an empty catalogue').toEqual([]);
    const absent = await withDb(async () => null, async () => { fallbackRan = true; return 'memory'; });
    expect(absent, 'a row that is not there must stay null').toBeNull();
    expect(fallbackRan, 'a RESOLVED read must never consult the fallback').toBe(false);
  });

  it('a VmrError the arm throws DELIBERATELY keeps its own status and code', async () => {
    // A tenant guard or a conflict reading as an outage is its own lie. Measured
    // census fact: none of the 32 primary arms throws today, so this changes
    // nothing now - it is the door left open for the next one that does.
    process.env.DATABASE_URL = 'file:./test.db';
    const deliberate = new VmrError('NOT_FOUND', 'Finding not found');
    const err: any = await withDb(async () => { throw deliberate; }, async () => 'memory').catch((e) => e);
    expect(err).toBe(deliberate);
    expect(err?.code, 'a deliberate refusal was reclassified as an outage').toBe('NOT_FOUND');
    expect(err?.status).toBe(404);
  });

  it('the outage answers the repo-wide FLAT envelope, not a nested body', async () => {
    process.env.DATABASE_URL = 'file:./test.db';
    const err: any = await withDb(async () => { throw outage(); }, async () => 'memory').catch((e) => e);
    expect(Object.keys(err).includes('error')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(err, 'code')).toBe(true);
    expect(err.code).toBe('DB_UNAVAILABLE');
    // The driver's own text is carried in `details`, server-side only.
    expect(String(err.details)).toContain(SENTINEL);
  });
});

describe('BE-062 route level: the READ routes that answered a success shape for a database that was never asked', () => {
  let admin = '';
  let operator = '';

  beforeAll(async () => {
    // A hard failure when the database is absent, never a silent skip: a suite
    // that cannot run must say so rather than report green.
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    expect(String(process.env.DATABASE_URL || ''), 'never the live dev.db').not.toContain('dev.db');
    const tenantId = await defaultTenantId();
    await ensureTestUser('be062-admin', 'SuperAdmin', { tenantId });
    await ensureTestUser('be062-operator', 'Operator', { tenantId });
    admin = testBearer('SuperAdmin', tenantId, 'be062-admin');
    operator = testBearer('Operator', tenantId, 'be062-operator');
  }, 60_000);

  afterEach(() => { vi.restoreAllMocks(); });
  afterAll(async () => { vi.restoreAllMocks(); }, 30_000);

  // ── settings/routes.ts:231 - the all-zero fleet counts with NO `source` ──
  it('GET /settings/reset-preview answers 503 DB_UNAVAILABLE when the counts cannot be read', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test, no injection. `prisma.device.count()` is the
    // first of the six counts this route makes.
    const ok = await get('/api/v1/settings/reset-preview', admin);
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body)})`).toBe(200);
    expect(typeof ok.body?.devices, 'the control must be a real count, not a literal').toBe('number');

    // The defect, in one line: this route's fallback returned the LENGTHS of the
    // in-memory stores, which after a total outage are all zero, and the body
    // carried no `source` label at all - so a real fleet read as an empty one.
    const spy = vi.spyOn(prisma.device, 'count').mockRejectedValue(outage());
    const res = await get('/api/v1/settings/reset-preview', admin);
    expect(spy.mock.calls.length, 'the read never reached the store, so this proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    // And specifically NOT the old lie: a fleet summary whose counts are all zero.
    expect(res.body?.devices, 'a fabricated all-zero fleet count came back').toBeUndefined();
    expect(JSON.stringify(res.body ?? {})).not.toContain(SENTINEL);
  }, 60_000);

  // ── the PROBE arm of the same hole, at route level ────────────────────────
  it('an unreachable primary (SELECT 1 fails) answers 503 on the read routes, not the memory store', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const ok = await get('/api/v1/settings/reset-preview', admin);
    expect(ok.status, `the control request must succeed first (body ${JSON.stringify(ok.body)})`).toBe(200);

    // `$queryRaw` is the exact statement `isDbAvailable()` runs, so this is a
    // total outage seen from the route's point of view: the connection is
    // configured and the probe is refused. Before the fix this answered the
    // in-memory store's lengths.
    const spy = vi.spyOn(prisma, '$queryRaw').mockRejectedValue(outage());
    const res = await get('/api/v1/settings/reset-preview', admin);
    expect(spy.mock.calls.length, 'the probe was never consulted, so this proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    expect(res.body?.devices, 'the memory store answered a total outage').toBeUndefined();
  }, 60_000);

  // ── lifecycle/routes.ts:119 - the fabricated CLEAN EOL rollup ──────────────
  it('GET /lifecycle/summary answers 503, never a fabricated all-zero EOL rollup', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const ok = await get('/api/v1/lifecycle/summary', admin);
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body)})`).toBe(200);
    expect(typeof ok.body?.fleetPctEol, 'the control must be a computed rollup').toBe('number');
    expect(typeof ok.body?.byState, 'the control must carry the per-state breakdown').toBe('object');

    // The defect: the fallback was a LITERAL clean rollup - `fleetPctEol: 0,
    // meanDaysPastEol: 0, kevOnEol: 0` - so an unreadable lifecycle store told
    // the operator a fleet with nothing past end-of-life. That is a fabricated
    // all-clear, not a degraded reading.
    const spy = vi.spyOn(prisma.device, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/lifecycle/summary', admin);
    expect(spy.mock.calls.length, 'the lifecycle read never reached the store').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    for (const k of ['fleetPctEol', 'meanDaysPastEol', 'kevOnEol', 'byState']) {
      expect(res.body?.[k], `a fabricated ${k} came back for a store that could not be read`).toBeUndefined();
    }
  }, 60_000);

  // ── audit/routes.ts:454 - "this tenant has no history" ────────────────────
  it('GET /audit/verify answers 503, never the in-memory chain reported as the ledger', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const ok = await get('/api/v1/audit/verify', admin);
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body)})`).toBe(200);
    // `chainScope` is the discriminator this route already carries: 'db' for the
    // real ledger, 'fallback' for the in-memory chain.
    expect(ok.body?.chainScope, 'the control must be the real ledger, not the fallback arm').toBe('db');

    // The strongest false statement the platform can make about itself: an
    // unreadable audit store answered "this tenant has no history".
    const spy = vi.spyOn(prisma.auditEvent, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/audit/verify', admin);
    expect(spy.mock.calls.length, 'the ledger read never reached the store').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    expect(res.body?.chainScope, 'the in-memory chain was served as the ledger').toBeUndefined();
    expect(res.body?.chainValid, 'a verdict on a chain that was never read').toBeUndefined();
  }, 60_000);

  // ── THE TRAP, DIRECTION ONE: empty must STAY empty ───────────────────────
  it('a genuinely empty catalogue still answers 200 with an empty list - an outage is not an emptiness', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // A product with no release rows at all. `fn` RESOLVES with [], which is an
    // answer, and the boundary must hand it back untouched. A fix that turned
    // "empty" into "error" would fail here, which is the point.
    const empty = await get('/api/v1/lifecycle/releases?product=be062-no-such-product', admin);
    expect(empty.status, `an empty catalogue must not be an error (body ${JSON.stringify(empty.body)})`).toBe(200);
    expect(empty.body?.releases, 'the empty catalogue must still be an empty array').toEqual([]);

    // The same read, with the store failing, is a different question entirely.
    const spy = vi.spyOn(prisma.lifecycleRelease, 'findMany').mockRejectedValue(outage());
    const out = await get('/api/v1/lifecycle/releases?product=be062-no-such-product', admin);
    expect(spy.mock.calls.length, 'the release read never reached the store').toBeGreaterThan(0);
    expect(out.status, `body ${JSON.stringify(out.body)}`).toBe(503);
    expect(out.body?.code).toBe('DB_UNAVAILABLE');
    expect(out.body?.releases, 'an unreadable catalogue must not answer []').toBeUndefined();
  }, 60_000);

  // ── THE TRAP, DIRECTION TWO: absent must STAY 404 ────────────────────────
  it('POST /lifecycle/evaluate still answers 404 for a device that is genuinely absent', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // The distinction, asserted BEFORE the injection so that a "fix" which made
    // every unknown device a 503 would be caught here rather than read as a fix.
    const absent = await post(`/api/v1/lifecycle/evaluate/${ABSENT_DEVICE}`, operator, {});
    expect(absent.status, 'a device that genuinely does not exist is a 404').toBe(404);
    expect(String(absent.body?.error ?? '')).toContain('Device not found');

    // The defect at this site: the fallback was `() => null`, and the caller
    // turned `null` into the same 404 - so a locked database was reported as a
    // device that does not exist, a confident, cacheable answer blaming a
    // resource id instead of the store.
    const spy = vi.spyOn(prisma.device, 'findUnique').mockRejectedValue(outage());
    const res = await post(`/api/v1/lifecycle/evaluate/${ABSENT_DEVICE}`, operator, {});
    expect(spy.mock.calls.length, 'the device read never reached the store').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    expect(res.body?.code, 'an unreadable store must not be reported as a missing device').not.toBe('NOT_FOUND');
  }, 60_000);

  // ── the ONE caller whose own catch would have re-swallowed the 503 ────────
  it('POST /integrations/n8n/test answers 503 DB_UNAVAILABLE, not a 500 and not a 404', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // This handler wraps its whole body in `try { ... } catch { 500 INTERNAL }`,
    // so before the route-level fix it would have turned the boundary's 503
    // back into "the platform has a code bug" - the one answer that is always
    // wrong. `https://hook-test.example.com/...` is the allow-listed host the
    // SSRF guard lets through, so the finding read is reached.
    const url = 'https://hook-test.example.com/be062-probe';

    // POSITIVE CONTROL and the absent-must-stay-404 half in one request: a
    // finding id that is not in the table. It reaches the `withDb`, the primary
    // answers null, and the route answers 404 - so the read demonstrably ran.
    const absent = await post('/api/v1/integrations/n8n/test', operator, { url, findingId: ABSENT_FINDING });
    expect(absent.status, `a finding that genuinely does not exist is a 404 (body ${JSON.stringify(absent.body)})`).toBe(404);

    const spy = vi.spyOn(prisma.finding, 'findFirst').mockRejectedValue(outage());
    const res = await post('/api/v1/integrations/n8n/test', operator, { url, findingId: ABSENT_FINDING });
    expect(spy.mock.calls.length, 'the finding read never reached the store').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    expect(res.body?.code, "the route's own catch re-labelled the outage a code bug").not.toBe('INTERNAL');
  }, 60_000);

  // ── DEMO MODE, end to end, through a real route ───────────────────────────
  it('DEMO MODE STILL ANSWERS end to end: no DATABASE_URL, the fallback arm serves', async () => {
    const hadUrl = 'DATABASE_URL' in process.env;
    const saved = process.env.DATABASE_URL;
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      delete process.env.DATABASE_URL;
      expect(hasConfiguredDatabase(), 'this case only means something in demo mode').toBe(false);

      // `POST /devices` creates through `withDb`, so its fallback arm is the
      // demo device store. It must answer 201 with `source: 'fallback'` - the
      // air-gapped demo is a shipped mode, not an accident.
      const created = await post('/api/v1/devices', admin, {
        hostname: `be062-demo-${Date.now()}`, os: 'Linux', osVersion: '22.04',
      });
      expect(created.status, `the demo arm must still answer (body ${JSON.stringify(created.body)})`).toBe(201);
      expect(created.body?.source, 'the demo answer must be labelled as the demo arm').toBe('fallback');

      const id = created.body?.device?.id;
      // And a `withDb` READ must still serve the demo store, not refuse.
      const read = await get('/api/v1/lifecycle/releases', admin);
      expect(read.status, `a demo-mode read must still answer (body ${JSON.stringify(read.body)})`).toBe(200);
      expect(Array.isArray(read.body?.releases)).toBe(true);

      if (id) {
        const { deleteFallbackDevice } = await import('../modules/inventory/routes.js');
        await (deleteFallbackDevice as any)(id).catch(() => {});
      }
    } finally {
      if (hadUrl) process.env.DATABASE_URL = saved;
      else delete process.env.DATABASE_URL;
    }
  }, 60_000);
});