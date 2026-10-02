// BE-065 - a private `catch` inside a read that already sits BEHIND the `withDb`
// boundary defeated that boundary, and substituted an empty answer for a store
// that could not be asked.
//
// THE CLASS, AS MEASURED BY AN AST CENSUS (not grep).
// `withDb(fn, fallback)` is THE read boundary: no `DATABASE_URL` is explicit
// demo mode and the fallback IS the demo arm; a CONFIGURED primary that throws
// answers a retryable 503 `DB_UNAVAILABLE` and the fallback is NEVER consulted
// (BE-063). BE-064 closed the same hole in `lib/policy.ts`. What was left is
// every other private catch. A census of `backend/src/**` over the TypeScript
// AST (`TryStatement` -> `catchClause`, walking lexically inside the byte range
// of a `withDb(...)` first argument) found ELEVEN such catches that do not
// rethrow. Five of them substituted an EMPTY answer for a FAILED READ and are
// closed here:
//
//   1-3. `modules/posture/routes.ts` GET `/remediations`, `/findings`,
//        `/uncatalogued-top` - the TENANT PRE-FILTER
//        `prisma.device.findMany({ where: { tenantId: tid } })` was wrapped in a
//        private catch that assigned `tenantIds = []` / left
//        `scope = { deviceId: { in: [] } }`. The fleet pages then answered
//        `remediations: []`, `findings: []`, `uncatalogued: []` - which is what a
//        fleet with no outstanding posture work looks like. The device read is
//        what DECIDES which hosts the page shows, so a store that could not be
//        asked answered with a page about no hosts at all.
//   4. `modules/vuln/routes.ts` GET `/:id` - `prisma.remediationTask.findMany`
//        for a finding's linked remediation tasks was caught into
//        `linkedTasks = []`, so the finding page's remediation HISTORY rendered
//        empty - "nothing has ever been attempted on this finding" - usually for
//        the finding an operator opened because something was attempted.
//   5. `modules/intel/routes.ts` GET `/status` - the `lastImport` derivation's
//        `prisma.finding.findFirst` was caught into `lastImport = null`, so the
//        intel status page reported "no import has ever happened" for an unreadable
//        store.
//
// The remaining SIX were measured and deliberately left: four are pure-local
// hooks with no store read (`posture:626` and `vuln:404` are `JSON.parse`
// guards, `vuln:600` is `diagnoseTaskFailure`, `inventory:1020` is a `JSON.parse`
// per row), one is an additive optional section that must never break the
// payload it decorates (`posture:665`, commented as such), and one is a hint
// field on an otherwise-complete record (`inventory:2431`). Those are listed by
// file and line in the ledger row as the residual class.
//
// WHY EVERY ASSERTION HERE CANNOT PASS VACUOUSLY:
//  * Every assertion is on the HTTP RESPONSE the ROUTE produced. Nothing calls
//    `toErrorBody`, and nothing re-derives the classification the way the code
//    classifies it.
//  * Every case carries a POSITIVE CONTROL IN THE SAME TEST: the identical
//    request with the injection NOT installed, asserted to answer the honest
//    shape, and asserting the read ACTUALLY RAN (a `vi.spyOn` with no
//    `mockImplementation`, so it calls through). A 503 below a control that
//    never reached the store proves nothing.
//  * Every injection asserts the SPY FIRED. A negative claim whose injection
//    never landed is not evidence.
//  * `vi.spyOn` at the call production code actually makes (`prisma.<model>.<op>`)
//    and NEVER a `vi.mock` failure injection: vitest 4.1.11 reports an error
//    thrown by a `vi.mock`-module function as a TEST ERROR even when production
//    code catches it, so that tool can never prove a `catch` block works.
//  * EXACT status AND EXACT `code`, never `>= 500` and never `!= 200`: a missing
//    export answers 500, so a `>= 500` assertion passes with the fix absent. The
//    envelope is the repo-wide FLAT `{ error, code }`.
//  * THE TRAP IN BOTH DIRECTIONS, asserted rather than assumed. A finding that
//    genuinely does not exist still answers 404 NOT_FOUND, and a finding with
//    genuinely ZERO remediation tasks still answers 200 with `linkedTasks: []`;
//    a tenant that genuinely owns no devices still answers 200 with an empty
//    list. Only "the database could not be asked" changes shape, so a fix that
//    collapsed "absent" or "empty" into "error" would fail here.
//  * The repository is located from `import.meta.url` by the import paths
//    themselves. Nothing here reads `process.cwd()`.
//
// COST OF THE FIX, MEASURED: none. The fix DELETES five catch clauses and adds
// no statement. `withDb` already performs its `isDbAvailable()` probe on every
// call regardless, so no request gains a database round-trip; the read that
// fails is a read the request was already making.
//
// TIME BUDGETS, DECLARED WITH THEIR MEASUREMENTS. Every case declares 60 s
// against a MEASURED 8-83 ms per case (`--reporter=verbose`, VMR_TEST_DB
// test-w17b.db, this box: 83 / 32 / 37 / 26 / 19 / 8 ms). Each case is a real
// supertest round trip through the booted app; a bare 5 s ceiling on a
// lane-loaded box is a flake, not a slow test, and the measurement is what makes
// the ceiling auditable.
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { Prisma } from '@prisma/client';
import { app } from '../main.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { invalidateTenantCache } from '../lib/tenant.js';
import { testBearer, ensureTestUser, defaultTenantId } from '../../tests/jwt-test-helper.js';

const P = Prisma as any;
const SENTINEL = 'be065-injected-db-failure';

/**
 * P2024 (pool timeout) is in BE-060's closed retryable set - a retry converges -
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

const OWN_DEVICE = 'dev_be065_own';
/** A tenant that owns NO device: the honest-empty arm for the posture pages. */
const EMPTY_TENANT = 't_be065_empty';
const VULN_CVE = 'CVE-2099-06500';
/** A real finding with genuinely ZERO remediation tasks. */
const NO_TASK_FINDING = 'f_be065_notasks';
/** A finding id that is never created: the absent arm, which must stay 404. */
const ABSENT_FINDING = 'f_be065_never_created';

async function get(path: string, auth: string): Promise<{ status?: number; body?: any; text?: string }> {
  const res = await (request(app) as any).get(path).set('Authorization', auth).timeout({ deadline: 20000 });
  return { status: res.status, body: res.body, text: res.text };
}

describe('BE-065: a private catch inside a `withDb` read substituted an empty answer for a store that could not be asked', () => {
  let admin = '';
  let emptyTenantAnalyst = '';

  beforeAll(async () => {
    // A hard failure when the database is absent, never a silent skip.
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    expect(String(process.env.DATABASE_URL || ''), 'never the live dev.db').not.toContain('dev.db');

    const tenantId = await defaultTenantId();
    await ensureTestUser('be065-admin', 'SuperAdmin', { tenantId });

    // The two fixtures that make the two directions of the trap assertable:
    // a host that EXISTS (so the fleet pages have something to show) and a
    // tenant that owns NOTHING (so "genuinely empty" is a real answer, not an
    // accident of an empty database).
    try {
      await prisma.device.create({ data: { id: OWN_DEVICE, tenantId, hostname: 'be065-own', os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
    } catch (e) { console.warn('[be065] own-device fixture', String(e).slice(0, 120)); }
    try {
      await prisma.tenant.create({ data: { id: EMPTY_TENANT, name: EMPTY_TENANT } as any });
    } catch (e) { console.warn('[be065] empty-tenant fixture', String(e).slice(0, 120)); }
    await ensureTestUser('be065-empty-tenant', 'Analyst', { tenantId: EMPTY_TENANT });

    try {
      const vuln: any = await prisma.vulnerability.create({ data: { cveId: VULN_CVE, cvss: 5.0, kev: false, description: 'be065 fixture' } as any });
      await prisma.finding.create({
        data: {
          id: NO_TASK_FINDING, tenantId, deviceId: OWN_DEVICE, vulnerabilityId: vuln.id,
          status: 'open', riskScore: 40, evidenceJson: JSON.stringify({ software: { name: 'be065-pkg', version: '1.0' } }),
        } as any,
      });
    } catch (e) { console.warn('[be065] finding fixture', String(e).slice(0, 160)); }

    admin = testBearer('SuperAdmin', tenantId, 'be065-admin');
    emptyTenantAnalyst = testBearer('Analyst', EMPTY_TENANT, 'be065-empty-tenant');
    invalidateTenantCache();
  }, 120_000);

  afterEach(() => { vi.restoreAllMocks(); invalidateTenantCache(); });

  afterAll(async () => {
    try {
      await prisma.finding.deleteMany({ where: { id: { in: [NO_TASK_FINDING, ABSENT_FINDING] } } });
      await prisma.vulnerability.deleteMany({ where: { cveId: VULN_CVE } });
      await prisma.device.deleteMany({ where: { id: OWN_DEVICE } });
      // The empty tenant still OWNS a User row, so it has to go first or the
      // tenant delete trips the FK. The order matters and fails silently wrong.
      await prisma.user.deleteMany({ where: { id: 'be065-empty-tenant' } });
      await prisma.tenant.deleteMany({ where: { id: EMPTY_TENANT } });
    } catch { /* the per-run clone goes with the file */ }
    invalidateTenantCache();
  }, 60_000);

  // ── 1. modules/posture/routes.ts - GET /posture/remediations ─────────────
  it('GET /posture/remediations answers 503 DB_UNAVAILABLE, and a tenant that owns no devices still answers 200 []', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test, no injection: the spy CALLS THROUGH, so this
    // establishes that the route is wired up AND that the tenant pre-filter
    // read really reaches the store.
    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.device, 'findMany');
    const ok = await get('/api/v1/posture/remediations', admin);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the tenant pre-filter read must actually run, or the 503 below is explained by a route that never reached the store').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(Array.isArray(ok.body?.remediations), 'the control must carry the real list shape').toBe(true);

    // TRAP, DIRECTION ONE: a tenant that genuinely owns no devices is an EMPTY
    // LIST with 200, not an error. Asserted BEFORE the injection so a "fix"
    // that made every empty tenant a 503 is caught here rather than read as a
    // fix. This is the fail-closed `if (tid)` branch, and it must survive.
    invalidateTenantCache();
    const empty = await get('/api/v1/posture/remediations', emptyTenantAnalyst);
    expect(empty.status, `a tenant that genuinely owns no devices must not be an error (body ${JSON.stringify(empty.body).slice(0, 200)})`).toBe(200);
    expect(empty.body?.remediations, 'the honest empty tenant must still see an empty array').toEqual([]);

    // The defect. `prisma.device.findMany` is the statement the tenant
    // pre-filter issues; rejecting it is a database that could not be asked.
    invalidateTenantCache();
    const spy = vi.spyOn(prisma.device, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/posture/remediations', admin);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code, 'the code must be machine-readable so an operator RETRIES instead of believing the fleet is clean').toBe('DB_UNAVAILABLE');
    // And explicitly NOT the old lie: a tenant with no outstanding posture work.
    expect(res.body?.remediations, 'an unreadable store answered a clean empty posture page').toBeUndefined();
  }, 60_000);

  // ── 2. modules/posture/routes.ts - GET /posture/findings ────────────────
  it('GET /posture/findings answers 503 DB_UNAVAILABLE, never a fleet page with zero hosts', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.device, 'findMany');
    const ok = await get('/api/v1/posture/findings', admin);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the tenant pre-filter read must actually run').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(Array.isArray(ok.body?.devices), 'the control must carry the per-host feed').toBe(true);
    expect(typeof ok.body?.total, 'the control must carry the real rollup').toBe('number');

    // TRAP, DIRECTION ONE again, on the same read: a genuinely empty tenant is
    // `200` with `total: 0`, NOT an error.
    invalidateTenantCache();
    const empty = await get('/api/v1/posture/findings', emptyTenantAnalyst);
    expect(empty.status, `a tenant that genuinely owns no devices must not be an error (body ${JSON.stringify(empty.body).slice(0, 200)})`).toBe(200);
    expect(empty.body?.total, 'the honest empty tenant must still report a zero total').toBe(0);

    invalidateTenantCache();
    const spy = vi.spyOn(prisma.device, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/posture/findings', admin);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    for (const k of ['devices', 'findings', 'total']) {
      expect(res.body?.[k], `a fabricated ${k} came back for a store that could not be read`).toBeUndefined();
    }
  }, 60_000);

  // ── 3. modules/posture/routes.ts - GET /posture/uncatalogued-top ─────────
  it('GET /posture/uncatalogued-top answers 503 DB_UNAVAILABLE, not an empty ranking', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.device, 'findMany');
    const ok = await get('/api/v1/posture/uncatalogued-top', admin);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the tenant pre-filter read must actually run').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(Array.isArray(ok.body?.uncatalogued), 'the control must carry the ranking shape').toBe(true);

    // TRAP, DIRECTION ONE: a genuinely empty tenant still answers 200 [].
    invalidateTenantCache();
    const empty = await get('/api/v1/posture/uncatalogued-top', emptyTenantAnalyst);
    expect(empty.status, `a tenant that genuinely owns no devices must not be an error (body ${JSON.stringify(empty.body).slice(0, 200)})`).toBe(200);
    expect(empty.body?.uncatalogued).toEqual([]);

    invalidateTenantCache();
    const spy = vi.spyOn(prisma.device, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/posture/uncatalogued-top', admin);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    expect(res.body?.uncatalogued, 'an unreadable store answered an empty uncatalogued ranking').toBeUndefined();
  }, 60_000);

  // ── 4. modules/vuln/routes.ts - GET /findings/:id ────────────────────────
  it('GET /findings/:id answers 503 DB_UNAVAILABLE, and an absent finding still answers 404', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test: a REAL finding, answered 200, with the read
    // demonstrably reached.
    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.remediationTask, 'findMany');
    const ok = await get(`/api/v1/findings/${NO_TASK_FINDING}`, admin);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the linked-tasks read must actually run, or the 503 below is explained by a route that never got there').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(ok.body?.finding?.id, 'the control must be the real finding').toBe(NO_TASK_FINDING);

    // TRAP, DIRECTION ONE: a finding with genuinely ZERO remediation tasks is
    // `linkedTasks: []` with 200. This is the answer the fix must NOT take away
    // - and it is the SAME shape the defect produced, so without this case the
    // file could not tell the two apart.
    expect(Array.isArray(ok.body?.finding?.linkedTasks), 'a finding with no tasks must still render an empty task list').toBe(true);
    expect(ok.body?.finding?.linkedTasks).toEqual([]);

    // TRAP, DIRECTION TWO: a finding that genuinely does not exist is a 404,
    // and it must stay a 404 - a 503 here would be its own new lie.
    invalidateTenantCache();
    const absent = await get(`/api/v1/findings/${ABSENT_FINDING}`, admin);
    expect(absent.status, 'a finding that genuinely does not exist is a 404').toBe(404);
    expect(absent.body?.code).toBe('NOT_FOUND');

    // The defect. `prisma.remediationTask.findMany` is the single statement that
    // builds the finding page's remediation HISTORY.
    invalidateTenantCache();
    const spy = vi.spyOn(prisma.remediationTask, 'findMany').mockRejectedValue(outage());
    const res = await get(`/api/v1/findings/${NO_TASK_FINDING}`, admin);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    expect(res.body?.finding?.linkedTasks, 'an unreadable store rendered the remediation history as empty').toBeUndefined();
  }, 60_000);

  // ── 5. modules/intel/routes.ts - GET /intel/status ───────────────────────
  it('GET /intel/status answers 503 DB_UNAVAILABLE, not "no import has ever happened"', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.finding, 'findFirst');
    const ok = await get('/api/v1/intel/status', admin);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the last-import derivation must actually run').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    // `source: 'db'` is the discriminator this route already carries: 'db' for a
    // real store read, 'fallback' for the demo arm. The control must be the db.
    expect(ok.body?.source, 'the control must be the real store, not the demo arm').toBe('db');
    expect(typeof ok.body?.cveCount, 'the control must be a real count').toBe('number');
    expect(Object.prototype.hasOwnProperty.call(ok.body ?? {}, 'lastImport'), 'the control must carry the last-import field at all').toBe(true);

    invalidateTenantCache();
    const spy = vi.spyOn(prisma.finding, 'findFirst').mockRejectedValue(outage());
    const res = await get('/api/v1/intel/status', admin);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    // And specifically NOT the old lie.
    expect(res.body?.lastImport, 'an unreadable store reported that no intel import has ever happened').toBeUndefined();
    expect(res.body?.source, 'the demo arm answered a store that could not be read').toBeUndefined();
  }, 60_000);

  // ── THE FIX COSTS NO ROUND-TRIP: the boundary was already installed ──────
  it('no extra database round-trip: a healthy posture page issues exactly ONE tenant pre-filter read', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // The point of the fix is that five catch clauses were DELETED and nothing
    // was added. `withDb` already ran its `isDbAvailable()` probe before this
    // change, so the request's statement count is unchanged - this pins that,
    // because a fix that "asked the database whether it was configured" per
    // request would be a real regression in its own right.
    invalidateTenantCache();
    const spy = vi.spyOn(prisma.device, 'findMany');
    const ok = await get('/api/v1/posture/remediations', admin);
    const calls = spy.mock.calls.length;
    spy.mockRestore();

    expect(ok.status).toBe(200);
    expect(calls, 'the tenant pre-filter read must still happen exactly once per request').toBe(1);
  }, 60_000);
});