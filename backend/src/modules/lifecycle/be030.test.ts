/**
 * BE-030 / BE-025 (lifecycle half): `POST /api/v1/lifecycle/msrc/refresh`.
 *
 * TWO DEFECTS, ONE ROUTE, and they are the same defect wearing different
 * clothes - a response that describes work that did not happen.
 *
 * BE-030. `refreshMsrcKbMap()` returns an all-zero stats object when
 * `isDbAvailable()` is false, and the route answered `200 { ok: true, ...stats }`
 * for every value it resolved. "I could not look at the database" was therefore
 * reported to an operator (and to whatever automation calls this endpoint) as
 * "the refresh ran and there was nothing to do". The consequence is concrete and
 * is the whole reason this row exists: the '*'-rule Windows findings that the
 * MSRC KB oracle exists to close keep being classified against STALE mappings,
 * because no CVE-to-KB row was written, and the recorded evidence says the
 * refresh succeeded. A zero-pending run against a live database is a real and
 * valid answer, so the fix cannot be "all-zero means failure" - it has to be
 * "no database means the run did not happen", which is a different fact.
 *
 * BE-025. The handler's catch answered `500 { error: e.message }` - the raw
 * exception text. For a SUG/upstream failure that text is a hostname, a port
 * and a URL; for a Prisma failure it is SQL. `toErrorBody`/`VmrError` already
 * normalize this at the global funnel, and this catch bypassed it.
 *
 * HOW THE INJECTION WORKS. `refreshMsrcKbMap` is reached through
 * `await import('../../worker/msrc-refresh.js')` INSIDE the handler, so a
 * `vi.spyOn` on the module namespace is on the exact call production code
 * makes. `vi.spyOn` (not `vi.mock`) is used deliberately: a `vi.mock` module
 * function that throws is reported as a TEST ERROR even when production code
 * catches it, so it can never prove a `catch` block works.
 *
 * `isDbAvailable` is the same story - the route imports it statically, and this
 * repository's vitest/vite transform routes a static ESM import through the
 * module namespace, which the existing `middleware/async-handler.test.ts` suite
 * already relies on. Every negative assertion here is paired with a POSITIVE
 * control in the same test that proves the same spy was reached.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

const URL_PATH = '/api/v1/lifecycle/msrc/refresh';
/** Text a failing upstream/SQL dependency would carry. The client must never see it. */
const SENTINEL = 'be030-sentinel: connect ECONNREFUSED 10.11.12.13:443 msvc.msrc.microsoft.com';

const ZERO_STATS = { checked: 0, kbRows: 0, noneRows: 0, failed: 0, pending: 0, quarantined: 0, held: 0, backedOff: 0 };

describe('BE-030 / BE-025: POST /lifecycle/msrc/refresh', () => {
  beforeAll(async () => { await requireDb('be030.test.ts'); }, 60_000);
  afterEach(() => { vi.restoreAllMocks(); });

  it('answers 503 with ok:false when the database is unavailable, and 200 ok:true the moment it is back', async () => {
    const worker: any = await import('../../worker/msrc-refresh.js');
    // The worker's real unavailable answer: every counter zero. It is stubbed
    // rather than reached, because the real one would egress to the Security
    // Update Guide, and the point of the row is the ROUTE's treatment of it.
    const workerSpy = vi.spyOn(worker, 'refreshMsrcKbMap').mockResolvedValue({ ...ZERO_STATS });
    const dbSpy = vi.spyOn(await import('../../lib/prisma.js'), 'isDbAvailable');

    // POSITIVE CONTROL FIRST: the route answers 200 ok:true when the database is
    // reachable, so the 503 below is the availability gate and not a route that
    // is simply broken or absent.
    dbSpy.mockResolvedValue(true);
    const live = await request(app).post(URL_PATH).set('Authorization', testBearer('Operator')).send({});
    expect(live.status, `healthy-database call refused: ${JSON.stringify(live.body)}`).toBe(200);
    expect(live.body).toMatchObject({ ok: true });
    expect(workerSpy, 'the positive control never reached the worker').toHaveBeenCalled();
    const callsWhenHealthy = workerSpy.mock.calls.length;

    // THE DEFECT. Database unreachable: the worker would return the all-zero
    // sentinel, and the pre-fix route rendered that as a successful refresh.
    dbSpy.mockResolvedValue(false);
    const down = await request(app).post(URL_PATH).set('Authorization', testBearer('Operator')).send({});
    expect(down.status, `an unavailable database must not answer 200: ${JSON.stringify(down.body)}`).toBe(503);
    expect(down.body).toMatchObject({ ok: false, code: 'DB_UNAVAILABLE' });
    // The refusal is observable, not silent: the operator is told the run did
    // not happen rather than being handed a zero-stat success.
    expect(String(down.body.error)).toMatch(/did not run/i);
    expect(workerSpy.mock.calls.length, 'the worker was still run against an unavailable database').toBe(callsWhenHealthy);

    // And the endpoint is not wedged: recovery restores ok:true.
    dbSpy.mockResolvedValue(true);
    const back = await request(app).post(URL_PATH).set('Authorization', testBearer('Operator')).send({});
    expect(back.status).toBe(200);
    expect(back.body).toMatchObject({ ok: true });
    expect(workerSpy.mock.calls.length).toBe(callsWhenHealthy + 1);
  }, 60_000);

  it('keeps a genuine zero-pending run a success - the gate is availability, not emptiness', async () => {
    // A live database that simply has nothing pending is a real answer about the
    // database, and reporting it as a failure would teach operators to ignore
    // this endpoint. The stub is a DATABASE-BACKED run that found nothing.
    const worker: any = await import('../../worker/msrc-refresh.js');
    const spy = vi.spyOn(worker, 'refreshMsrcKbMap').mockResolvedValue({ ...ZERO_STATS, pending: 0 });
    const dbSpy = vi.spyOn(await import('../../lib/prisma.js'), 'isDbAvailable');
    dbSpy.mockImplementation(async () => true);

    const res = await request(app).post(URL_PATH).set('Authorization', testBearer('Operator')).send({ limit: 5 });
    expect(res.status, `an empty run must still succeed: ${JSON.stringify(res.body)}`).toBe(200);
    expect(res.body).toMatchObject({ ok: true, pending: 0, checked: 0 });
    expect(spy).toHaveBeenCalled();
    // The server-side clamp the route documents is still applied.
    expect(spy.mock.calls[0][0]).toMatchObject({ limit: 5 });
  }, 60_000);

  it('never returns the dependency exception text, and still answers a classified error', async () => {
    const worker: any = await import('../../worker/msrc-refresh.js');
    // `vi.spyOn` throwing, at the call the route actually makes, lands in the
    // route's own `catch` - which is the only thing that can prove the catch
    // works. A vi.mock module function that throws would be reported as a test
    // error instead.
    const spy = vi.spyOn(worker, 'refreshMsrcKbMap').mockRejectedValue(new Error(SENTINEL));
    const dbSpy = vi.spyOn(await import('../../lib/prisma.js'), 'isDbAvailable');
    dbSpy.mockImplementation(async () => true);

    const res = await request(app).post(URL_PATH).set('Authorization', testBearer('Operator')).send({});
    expect(spy, 'the injected failure never reached the route').toHaveBeenCalled();
    expect(res.status, `a dependency failure must be a classified error: ${JSON.stringify(res.body)}`).toBe(500);
    const body = JSON.stringify(res.body ?? {});
    expect(body, 'leaked the dependency message').not.toContain('be030-sentinel');
    expect(body, 'leaked a host:port').not.toContain('10.11.12.13');
    expect(body, 'leaked the upstream host').not.toContain('msvc.msrc.microsoft.com');
    expect(res.body).toMatchObject({ error: 'The MSRC CVE-to-KB refresh failed', code: 'INTERNAL' });
  }, 60_000);

  it('still requires a write role, so the gate cannot be used as a probe', async () => {
    // A positive control on the ROUTE existing under every auth class: without
    // this, "503 when the database is down" would also be satisfied by a 401.
    const denied = await request(app).post(URL_PATH).set('Authorization', testBearer('Auditor')).send({});
    expect(denied.status).toBe(403);
    const realDb = await isDbAvailable();
    expect(typeof realDb).toBe('boolean');
  }, 60_000);
});
