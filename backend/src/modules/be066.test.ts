// BE-066 - two reads that substituted a value for a store that could not be
// asked, and the ONE derivation that closes the wide one.
//
// ── SITE 1: `loadTask`, 20 call sites in modules/remediation/routes.ts ────────
//
// WHAT IT WAS:
//
//     async function loadTask(id) {
//       if (await isDbAvailable()) {
//         try { const t = await prisma.remediationTask.findUnique({ where: { id } }); if (t) return {task: serializeTask(t), where: 'db'}; }
//         catch {}
//       }
//       const mem = memoryTasks || [];
//       const t = mem.find(x => x.id === id);
//       return t ? { task: t, where: 'memory' } : null;
//     }
//
// THREE different facts collapse into one `null`:
//
//   (a) no `DATABASE_URL`            -> demo mode, the memory store IS the ledger
//   (b) a CONFIGURED primary refuses -> `isDbAvailable()` false, or the query threw
//   (c) the row genuinely does not exist -> the query RESOLVED with null
//
// (b) and (c) are different answers and both used to answer 404 "Not found"
// through the caller's own `if (!found) return res.status(404)`. That is BE-063's
// class at 20 sites: a 404 is a CONFIDENT, CACHEABLE statement that the task id
// names nothing, produced by a request that never asked the database.
//
// THE COUNT IS MEASURED, NOT ASSUMED. A TypeScript-AST census
// (`CallExpression` whose callee is `loadTask`, in `remediation/routes.ts`)
// finds TWENTY, not the twenty-two the raising lane named, and it splits them:
//
//   12 turn the `null` straight into a 404 (1256, 1617, 1732, 1985, 2054, 2121,
//      2623, 3552, 3973, 4259, 4396, 5174)
//    8 turn it into a 409 CONFLICT whose message names the status as `missing`
//      (1772, 1964, 2089, 3065, 3168, 3868, 4067, 4319)
//
// The census walked ENCLOSING TRY STATEMENTS AND THEIR `catchClause` CHILDREN
// rather than the call node's ancestors alone, because a `CatchClause` is a
// SIBLING of the try block: only site 3065 sits inside a `catch` (the
// envelope-issuance handler in `dispatchTaskCore`), and an ancestor-only walk
// would have reported zero of twenty and this lane would have "measured" that no
// caller sits in a try when one does.
//
// WHY ONE DERIVATION AND NOT TWENTY EDITS. `loadTask` now sits on `withDb`
// (lib/db.ts, BE-063), which already encodes the distinction:
//
//   - no DATABASE_URL (explicit demo mode): the fallback IS the demo arm;
//   - a configured primary that cannot be reached, or whose query throws:
//     503 DB_UNAVAILABLE, the fallback is NEVER consulted;
//   - a configured primary whose query RESOLVES with no row: that `null` is an
//     answer and the fallback is not consulted;
//   - a `VmrError` thrown DELIBERATELY keeps its own status.
//
// THE MEMORY FALLBACK IS STILL CONSULTED AFTER A RESOLVED `null`, and that is not
// sentiment: the memory store is populated ON A CONFIGURED DEPLOYMENT at
// `remediations/routes.ts:4129` (a rollback inverse whose `remediationTask.create`
// threw) and at `inventory/routes.ts:3667`. A task this process created can
// exist ONLY there, so dropping the fallback would turn a real task into a
// permanent 404 - a new defect in the other direction. The primary arm
// therefore consults the same memory store on a resolved `null`, and the
// fallback passed to `withDb` is that same store.
//
// COST, MEASURED: zero added round-trips. `loadTask` already called
// `isDbAvailable()` once per invocation; `withDb` calls it once. The case below
// pins that with an exact count on a healthy path.
//
// ── SITE 2: `auditScope`, the default-tenant lookup in modules/audit ──────────
//
// The raising lane named line 53 - `catch { return { where, tenantFiltered: true } }`
// - as "the platform CERTIFIES CHAIN CONTINUITY IT NEVER VERIFIED". **THE CODE
// DISAGREES, AND THE CODE IS THE TRUTH.** `tenantFiltered: true` is the
// CONSERVATIVE arm: `chainVerdict` (routes.ts:686) reads it as
// `{ chainValid: null, chainValidOf: 'none', chainScope: 'tenant-filtered' }`,
// i.e. NO verdict at all. `tenantFiltered: false` is the arm that lets
// `verifyChainWindow(page)` publish a `chainValid`. So the failed count refuses
// to certify, and a case pins that direction rather than "fixing" it into an
// error.
//
// THE REAL DEFECT IS FIVE LINES ABOVE IT, at line 45:
//
//     const dflt = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } }).catch(() => null);
//     const isDefault = !!dflt && String(dflt.id) === String(tenantId);
//     const scopeIds = isDefault ? [String(tenantId), 't_default'] : [String(tenantId)];
//
// A FAILED lookup answers `isDefault === false`, which NARROWS the predicate from
// `[own id, 't_default']` to `[own id]` alone. Legacy platform rows are stamped
// with the literal `'t_default'` (see the module header), so a locked tenant
// table makes the DEFAULT tenant's audit page answer 200 with a plausible,
// smaller `total` and its entire legacy history silently dropped - "this tenant
// has almost no history", which is the same statement BE-063 removed from
// `GET /audit/verify`.
//
// THIS IS ALSO THE WRITE/READ ASYMPTOMY, INVERTED. `appendAudit` is fail-closed
// by design: a configured database that cannot take the append THROWS
// `VmrError('DB_UNAVAILABLE')` and counts into `durableFailures`, which
// `GET /audit/verify` reports as `durability`. The read side of the SAME ledger
// swallowed its own failure. The write side refuses to claim completeness; the
// read side published a number.
//
// `auditScope` is called BEFORE the `withDb` in both audit routes (lines 459 and
// 699), so the boundary is already installed and never sees this read - the
// exact shape BE-065 was raised for. The fix is on the READ.
//
// `modules/report/routes.ts:1406` already wraps `auditScope` in a try that
// answers 503 `REPORT_AUDIT_SAMPLE_UNAVAILABLE`, so a throw from here is
// already a shape that consumer knows.
//
// ── WHY NO ASSERTION HERE CAN PASS VACUOUSLY ────────────────────────────────
//
//  * Every assertion is on the HTTP RESPONSE the ROUTE produced. Nothing calls
//    `toErrorBody` and nothing re-derives the classification the way the code
//    classifies it.
//  * Every injection is `vi.spyOn` at the call production code makes
//    (`prisma.remediationTask.findUnique`, `prisma.tenant.findFirst`,
//    `prisma.auditEvent.count`) and NEVER a `vi.mock` failure injection:
//    vitest 4.1.11 reports an error thrown by a `vi.mock`-module function as a
//    TEST ERROR even when production code catches it, so that tool can never
//    prove a `catch` block works.
//  * Every injection ASSERTS THE SPY FIRED.
//  * Every injection carries a POSITIVE CONTROL IN THE SAME TEST: the identical
//    request with a spy that CALLS THROUGH, asserted to answer the honest
//    shape. A 503 under a control that never reached the store proves nothing.
//  * EXACT status AND EXACT `code`, never `>= 500` and never `!= 200`: a
//    missing export answers 500, so `>= 500` passes with the fix entirely
//    absent. The envelope is the repo-wide FLAT `{ error, code }`.
//  * THE TRAP IN BOTH DIRECTIONS, asserted BEFORE any injection. A task that
//    genuinely does not exist still answers 404 NOT_FOUND; a tenant that
//    genuinely owns no legacy rows still answers 200; a failed OUT-OF-SCOPE
//    COUNT still answers `chainValid: null`. Only "the database could not be
//    asked" changes shape.
//  * The repository is located from `import.meta.url` by the import paths
//    themselves. Nothing here reads `process.cwd()`.
//
// TIME BUDGETS, DECLARED WITH THEIR MEASUREMENTS. Every case declares 60 s
// against a MEASURED 13-131 ms per case (`--reporter=verbose`, VMR_TEST_DB
// test-w18c.db, this box: 127 / 59 / 68 / 131 / 13 / 46 / 30 ms). Each case is
// a real supertest round trip through the booted app against a per-file-cloned
// SQLite database, and the default 5 s per-test budget on a lane-loaded box is a
// flake, not a slow test - which is what makes the ceiling above auditable
// rather than decorative.
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { Prisma } from '@prisma/client';
import { app } from '../main.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { invalidateTenantCache } from '../lib/tenant.js';
import { testBearer, ensureTestUser, defaultTenantId } from '../../tests/jwt-test-helper.js';

const P = Prisma as any;
const SENTINEL = 'be066-injected-db-failure';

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

const ABSENT_TASK = 't_be066_never_created';
const TASK_ACTION = 'pkg_update';
const AUDIT_MARKER_ACTION = 'be066.legacy_marker';

let tenantId = '';
let admin = '';
let deviceId = '';
let taskId = '';
let otherTenantId = '';
let otherTenantAdmin = '';
let markerEventId = '';

async function get(path: string, auth: string): Promise<{ status?: number; body?: any; text?: string }> {
  const res = await (request(app) as any).get(path).set('Authorization', auth).timeout({ deadline: 20000 });
  return { status: res.status, body: res.body, text: res.text };
}
async function post(path: string, auth: string, body: any): Promise<{ status?: number; body?: any; text?: string }> {
  const res = await (request(app) as any).post(path).set('Authorization', auth).send(body ?? {}).timeout({ deadline: 20000 });
  return { status: res.status, body: res.body, text: res.text };
}

describe('BE-066: a read that could not be performed answered a value that said it had', () => {
  beforeAll(async () => {
    // A hard failure when the database is absent, never a silent skip: a suite
    // that cannot run must say so rather than report green.
    expect(await isDbAvailable(), 'test database required - refusing vacuous green').toBe(true);
    expect(String(process.env.DATABASE_URL || ''), 'never the live dev.db').not.toContain('dev.db');

    tenantId = await defaultTenantId();
    await ensureTestUser('be066-admin', 'SuperAdmin', { tenantId });
    admin = testBearer('SuperAdmin', tenantId, 'be066-admin');

    // A SECOND tenant, for the honest "not the default tenant" arm. It is also
    // what makes the default tenant's out-of-scope count non-zero, which is the
    // state the `tenantFiltered` case needs.
    otherTenantId = 't_be066_other';
    try {
      await prisma.tenant.create({ data: { id: otherTenantId, name: otherTenantId } as any });
    } catch { console.warn('[be066] other-tenant fixture'); }
    await ensureTestUser('be066-other-admin', 'SuperAdmin', { tenantId: otherTenantId });
    otherTenantAdmin = testBearer('SuperAdmin', otherTenantId, 'be066-other-admin');

    // A real task on a real host, owned by the DEFAULT tenant. `pending_approval`
    // so the approve route's own state guard is not what answers.
    deviceId = 'dev_be066_' + Date.now().toString(36);
    taskId = 't_be066_' + Date.now().toString(36);
    try {
      await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'be066-host', os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
      await prisma.remediationTask.create({
        data: {
          id: taskId, tenantId, deviceId, action: TASK_ACTION,
          paramsJson: JSON.stringify({ pkg: 'be066-pkg', targetVersion: '2.0' }),
          payloadHash: 'be066-payload-hash',
          status: 'pending_approval', createdAt: new Date(), updatedAt: new Date(),
        } as any,
      });
    } catch (e) { console.warn('[be066] task fixture', String(e).slice(0, 160)); }

    // One audit event stamped with the LITERAL 't_default'. `appendAudit`
    // applies that stamp itself, so this needs no hand-written column, and it
    // is only reachable through auditScope's default-tenant branch.
    try {
      const { appendAudit } = await import('./audit/routes.js');
      const receipt: any = await appendAudit({ action: AUDIT_MARKER_ACTION, targetType: 'system', targetId: 'be066' });
      markerEventId = String(receipt?.id || '');
    } catch (e) { console.warn('[be066] audit marker', String(e).slice(0, 160)); }
    invalidateTenantCache();
  }, 120_000);

  afterEach(() => { vi.restoreAllMocks(); invalidateTenantCache(); });

  afterAll(async () => {
    try {
      await prisma.remediationTask.deleteMany({ where: { id: taskId } });
      await prisma.device.deleteMany({ where: { id: deviceId } });
      // The audit ledger is append-only and its guard refuses deletes; the row
      // goes with the per-file clone.
      await prisma.user.deleteMany({ where: { id: { in: ['be066-other-admin'] } } });
      await prisma.tenant.deleteMany({ where: { id: otherTenantId } });
    } catch { /* the per-run clone goes with the file */ }
    invalidateTenantCache();
  }, 60_000);

  // ── 1. GET /remediations/:id - the 404 that named a resource instead of a store ──
  it('GET /remediations/:id answers 503 DB_UNAVAILABLE, and a task that genuinely does not exist still answers 404', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test, no rejection: the spy CALLS THROUGH, so this
    // establishes that the route is wired up AND that the task read really
    // reaches the store.
    const controlSpy = vi.spyOn(prisma.remediationTask, 'findUnique');
    const ok = await get(`/api/v1/remediations/${taskId}`, admin);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the task read must actually reach the store').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(ok.body?.task?.id, 'the control must be the real task').toBe(taskId);
    expect(ok.body?.source, 'the control must be the real store, not the memory arm').toBe('db');

    // TRAP, DIRECTION TWO, asserted BEFORE the injection: a task id that is not
    // in the table is a 404, and it must stay a 404. A fix that turned every
    // unknown id into a 503 would fail HERE rather than read as a fix.
    const absent = await get(`/api/v1/remediations/${ABSENT_TASK}`, admin);
    expect(absent.status, 'a task that genuinely does not exist is a 404').toBe(404);
    expect(absent.body?.code).toBe('NOT_FOUND');

    // THE DEFECT. `prisma.remediationTask.findUnique` is the exact statement
    // `loadTask` issues; rejecting it is a database that could not be asked.
    const spy = vi.spyOn(prisma.remediationTask, 'findUnique').mockRejectedValue(outage());
    const res = await get(`/api/v1/remediations/${taskId}`, admin);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code, 'the code must be machine-readable so an operator RETRIES').toBe('DB_UNAVAILABLE');
    expect(res.body?.code, 'an unreadable store must not be reported as a missing task').not.toBe('NOT_FOUND');
    expect(res.body?.task, 'a task body was served for a store that could not be read').toBeUndefined();
  }, 60_000);

  // ── 2. POST /remediations/:id/retry - a caller that is a CORE, not a route ──
  it('POST /remediations/:id/retry answers 503 DB_UNAVAILABLE, never "no such remediation task"', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const controlSpy = vi.spyOn(prisma.remediationTask, 'findUnique');
    const ok = await post(`/api/v1/remediations/${taskId}/retry`, admin, {});
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();
    expect(controlCalls, 'POSITIVE CONTROL: the task read must actually reach the store').toBeGreaterThan(0);
    // `pending_approval` is not retryable, so the control is the honest 409 -
    // and it is a POSITIVE control in the sense that matters here: the read ran,
    // the row was found, and a DIFFERENT rule answered.
    expect(ok.status, `the control must reach the task's own state guard (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(409);
    expect(ok.body?.code).toBe('CONFLICT');

    const absent = await post(`/api/v1/remediations/${ABSENT_TASK}/retry`, admin, {});
    expect(absent.status, 'a task that genuinely does not exist is a 404').toBe(404);
    expect(absent.body?.code).toBe('NOT_FOUND');

    const spy = vi.spyOn(prisma.remediationTask, 'findUnique').mockRejectedValue(outage());
    const res = await post(`/api/v1/remediations/${taskId}/retry`, admin, {});
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
  }, 60_000);

  // ── 3. POST /remediations/:id/approve - a VmrError core behind toErrorBody ──
  it('POST /remediations/:id/approve answers 503 DB_UNAVAILABLE, not the 404 its core threw for a missing row', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const controlSpy = vi.spyOn(prisma.remediationTask, 'findUnique');
    const ok = await post(`/api/v1/remediations/${taskId}/approve`, admin, {});
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();
    expect(controlCalls, 'POSITIVE CONTROL: the task read must actually reach the store').toBeGreaterThan(0);
    expect(ok.status, `the control must succeed for a pending_approval task (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(ok.body?.task?.id).toBe(taskId);

    const absent = await post(`/api/v1/remediations/${ABSENT_TASK}/approve`, admin, {});
    expect(absent.status, 'a task that genuinely does not exist is a 404').toBe(404);
    expect(absent.body?.code).toBe('NOT_FOUND');

    const spy = vi.spyOn(prisma.remediationTask, 'findUnique').mockRejectedValue(outage());
    const res = await post(`/api/v1/remediations/${taskId}/approve`, admin, {});
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    // The route wraps its core in `catch (e) { toErrorBody(e) }`, so this also
    // pins that a deliberate refusal still keeps its OWN status - a tenant guard
    // reading as an outage is its own lie.
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    expect(res.body?.code).not.toBe('NOT_FOUND');
  }, 60_000);

  // ── 4. the CALLER THAT CONVERTED: bulk dispatch's own catch ────────────────
  it('POST /remediations/bulk dispatch reports 503 DB_UNAVAILABLE, not a 500 WORKER_CORE_THREW for a store that could not be read', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL: the SAME bulk route, same action, no injection. The
    // per-item verdict is what proves the shim reached the core at all.
    const controlSpy = vi.spyOn(prisma.remediationTask, 'findUnique');
    const ok = await post('/api/v1/remediations/bulk', admin, { action: 'dispatch', ids: [taskId] });
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();
    expect(controlCalls, 'POSITIVE CONTROL: the bulk shim must drive the real core read').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 300)})`).toBe(200);
    expect(Array.isArray(ok.body?.results), 'the control must carry the per-item verdict list').toBe(true);

    // THE DEFECT, AND IT IS A SECOND LAYER OF THE SAME ONE. `bulkDispatchOne`
    // caught EVERY throw from the core and answered
    // `{status: 500, code: 'WORKER_CORE_THREW'}` - a statement that the platform
    // has a code bug, on a condition a retry converges. It is also why this
    // case is not just a repeat of the three above: a fix to `loadTask` alone
    // would have moved this answer from `404 NOT_FOUND` to `500 WORKER_CORE_THREW`,
    // which is a different lie rather than the right one.
    const spy = vi.spyOn(prisma.remediationTask, 'findUnique').mockRejectedValue(outage());
    const res = await post('/api/v1/remediations/bulk', admin, { action: 'dispatch', ids: [taskId] });
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 300)}`).toBe(200);
    const entry: any = (res.body?.results || [])[0];
    expect(entry?.ok, 'an unreadable store must not report the dispatch as accepted').toBe(false);
    expect(entry?.code, 'a boundary refusal must keep its own code').toBe('DB_UNAVAILABLE');
    expect(entry?.status, 'the per-item status must be the retryable one').toBe(503);
  }, 60_000);

  // ── 5. THE COST, MEASURED: the derivation adds no round-trip ──────────────
  it('no extra database round-trip: a healthy task read still issues exactly ONE findUnique', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const spy = vi.spyOn(prisma.remediationTask, 'findUnique');
    const ok = await get(`/api/v1/remediations/${taskId}`, admin);
    const calls = spy.mock.calls.length;
    spy.mockRestore();

    expect(ok.status).toBe(200);
    // `loadTask` already called `isDbAvailable()` once per invocation, and
    // `withDb` calls it once: the statement count must be unchanged, or this
    // fix has bought its 503 with a database round-trip on every request.
    expect(calls, 'the task read must still happen exactly once per request').toBe(1);
  }, 60_000);

  // ── SITE 2: the default-tenant lookup behind `auditScope` ──────────────────
  it('GET /audit answers 503 DB_UNAVAILABLE when the default-tenant lookup cannot be performed', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test: a spy that CALLS THROUGH. It must reach the
    // tenant table AND the legacy marker event must be ON the page - which is
    // only reachable through the default-tenant branch, so it is a positive
    // control for the branch the defect destroys.
    //
    // `prisma.tenant.findFirst` is read TWICE on this path and only ONE of them
    // is the read under test: `resolveClaim` (lib/tenant.ts:50) resolves the
    // caller's claim, and it has its own, already-correct, fail-closed guard
    // (a throw there makes `currentTenantId` answer null and `auditScope` serve
    // nothing). The spy is shaped by the ARGUMENT so it counts and refuses only
    // the `{ where: { name: 'default' } }` lookup that `auditScope` itself
    // issues; everything else is delegated to the real store. A spy that
    // refused both would be measuring the claim lookup, which is not this row.
    const realFindFirst = prisma.tenant.findFirst.bind(prisma.tenant);
    const isDefaultLookup = (args: any) => !!args?.where && !args?.where?.OR && args?.where?.name === 'default';

    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.tenant, 'findFirst').mockImplementation(((args: any) => realFindFirst(args)) as any);
    const ok = await get('/api/v1/audit?limit=500', admin);
    const controlCalls = controlSpy.mock.calls.filter((c: any) => isDefaultLookup(c[0])).length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the default-tenant lookup must actually run').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(ok.body?.source, 'the control must be the real ledger, not the demo arm').toBe('db');
    const markerIds = (ok.body?.events || []).filter((e: any) => e?.action === AUDIT_MARKER_ACTION).map((e: any) => String(e.id));
    expect(markerIds.length, `POSITIVE CONTROL: the legacy 't_default' marker must be ON the default tenant's page (body ${JSON.stringify(ok.body).slice(0, 300)})`).toBeGreaterThan(0);

    // TRAP, DIRECTION ONE, asserted BEFORE the injection: a tenant that is NOT
    // the default still answers 200 with its own rows. The isDefault branch
    // failing must not become an error for anybody.
    invalidateTenantCache();
    const other = await get('/api/v1/audit?limit=50', otherTenantAdmin);
    expect(other.status, `a non-default tenant must still answer 200 (body ${JSON.stringify(other.body).slice(0, 200)})`).toBe(200);
    expect(Array.isArray(other.body?.events), 'a non-default tenant must still receive a list shape').toBe(true);

    // THE DEFECT. `prisma.tenant.findFirst({ where: { name: 'default' } })` is
    // the exact statement `auditScope` issues; rejecting it is a tenant table
    // that could not be asked.
    invalidateTenantCache();
    const spy = vi.spyOn(prisma.tenant, 'findFirst').mockImplementation(((args: any) => (
      isDefaultLookup(args) ? Promise.reject(outage()) : realFindFirst(args)
    )) as any);
    const res = await get('/api/v1/audit?limit=500', admin);
    expect(spy.mock.calls.filter((c: any) => isDefaultLookup(c[0])).length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    // And specifically NOT the old lie: a 200 whose `total` silently excludes
    // every legacy row.
    expect(res.body?.events, 'an unreadable tenant table answered a plausible audit page').toBeUndefined();
    expect(res.body?.total, 'a narrowed page reported a total for a store that could not be asked').toBeUndefined();
  }, 60_000);

  // ── SITE 2, THE ARM THAT WAS NAMED - and its direction, asserted ───────────
  it('a default tenant whose OUT-OF-SCOPE COUNT fails still refuses to certify: chainValid is null, never a boolean', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // `auditScope` asks two different questions of `prisma.auditEvent.count`:
    // the scope check names `where.tenantId.notIn`, and the list route's own
    // `total` names the scoped predicate. Only the FIRST is refused here, so
    // the page itself is still served from a store that answered - which is
    // exactly the state this arm describes. Anything else would be answering a
    // different question than the one being tested.
    const realCount = prisma.auditEvent.count.bind(prisma.auditEvent);
    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.auditEvent, 'count').mockImplementation(((args: any) => realCount(args)) as any);
    const ok = await get('/api/v1/audit?limit=50', admin);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the audit page must really count').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);

    invalidateTenantCache();
    const spy = vi.spyOn(prisma.auditEvent, 'count').mockImplementation(((args: any) => {
      if (args?.where?.tenantId?.notIn) return Promise.reject(outage());
      return realCount(args);
    }) as any);
    const res = await get('/api/v1/audit?limit=50', admin);
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `the page itself is still served from a store that answered (body ${JSON.stringify(res.body).slice(0, 200)})`).toBe(200);
    expect(res.body?.chainScope, 'a scope whose consecutiveness could not be checked must SAY SO').toBe('tenant-filtered');
    expect(res.body?.chainValid, 'an unverified window published a chain verdict').toBeNull();
    expect(res.body?.chainValidOf).toBe('none');
  }, 60_000);
});