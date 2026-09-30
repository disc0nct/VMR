// BE-060 — a database failure on a READ must answer the retryable 503
// DB_UNAVAILABLE, not an un-actionable 500 INTERNAL.
//
// THE DEFECT, AS MEASURED (not as reported). The wave-13 lane reported three
// report/evidence files failing `500` against `200` on
// `GET /api/v1/reports/evidence/bundle.zip` and could not reproduce it on an
// idle box. It is not reproducible there, and the reason is structural: BOTH
// database reads that route performs are INSIDE a `try/catch` in
// `lib/tenant.ts` — `resolveClaim` converts a failed `prisma.tenant.findFirst`
// into an `unresolved` scope (503 `TENANT_SCOPE_UNRESOLVED`) and
// `deviceInTenant` converts a failed `prisma.device.findUnique` into `null`
// (404 `NOT_FOUND`). No Prisma error from that route ever reaches the funnel,
// so it was never a 500 producer.
//
// UPDATED BY WAVE 15 (BE-061), and the sentence above is no longer wholly true.
// The `deviceInTenant` half now raises a retryable `DB_UNAVAILABLE` on a
// CONFIGURED primary, so the funnel IS reached and the classification branch
// below does the work. The 404 that used to be produced there was a
// success-shaped answer for a database that was never asked - worse than a 500,
// because it blames the resource instead of the store - so the case that pinned
// it now pins the fix, and asserts the GENUINE 404 (a device that is not there)
// in the same test so the two cannot be collapsed into one. The `resolveClaim`
// half is unchanged and still answers 503 `TENANT_SCOPE_UNRESOLVED` on its own
// terms, one step earlier and without the funnel.
//
// The real defect is in `toErrorBody` (`src/lib/errors.ts`), which is the ONE
// funnel every route inherits through `middleware/errorHandler.ts`. It handled
// a `VmrError`, a Zod error and a legacy `{ status, error }` object; a
// `PrismaClientKnownRequestError` is none of those, so it fell through to the
// `500 {error:'Internal error', code:'INTERNAL'}` return. The repository's own
// convention (`lib/db.ts` `withDbWrite` / `withDurableWrite`) answers a
// CONFIGURED primary that throws with 503 `DB_UNAVAILABLE`; a read that reaches
// Prisma directly had no equivalent, so a locked or busy database was
// indistinguishable from a bug in the handler.
//
// HOW THIS FILE PROVES IT, AND WHY EACH ASSERTION CANNOT PASS VACUOUSLY:
//
//  * Every assertion is on the HTTP RESPONSE the ROUTE produced. Nothing here
//    calls `toErrorBody` and re-derives the classification the way the code
//    classifies it — a guard that recomputes the value with the same faulty
//    rule verifies nothing.
//  * EVERY injection asserts two things beyond the status: that the spy was
//    actually invoked (a negative claim about a 503 passes for free if the
//    injection never fired), and that the funnel saw the EXACT error instance
//    injected, by identity, through the `console.error` the funnel emits. A
//    classification that happened to fire on a DIFFERENT error would pass a
//    status-only assertion and fail this one.
//  * The discriminator is the Prisma ERROR CODE, so every case in the code-set
//    table below is a POSITIVE CONTROL for a sibling: `P2002` (a unique
//    constraint — a data fault) and a plain `TypeError` (a handler bug) are
//    injected at the SAME call and are REQUIRED to stay 500 INTERNAL. If the
//    new branch had been written as "anything that came out of Prisma" or
//    "anything with a database-ish message", these two would answer 503 and
//    this file goes red.
//  * `vi.spyOn`, never a `vi.mock` failure injection: vitest 4.1.11 reports an
//    error thrown by a `vi.mock`-module function as a TEST ERROR even when
//    production code catches it, so that tool can never prove a `catch` works.
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { Prisma } from '@prisma/client';
import { app } from '../main.js';
import { prisma, isDbAvailable } from './prisma.js';
import { VmrError } from './errors.js';
import { invalidateTenantCache } from './tenant.js';
import { testBearer } from '../../tests/jwt-test-helper.js';

const P = Prisma as any;

/** A real Prisma connectivity error — the shape SQLite raises when locked. */
function knownError(code: string, message?: string): any {
  return new P.PrismaClientKnownRequestError(
    message ?? `Injected database failure (${code})`,
    { code, clientVersion: '5.22.0' },
  );
}

/** Send one request with a hard deadline; a hung route is a distinct failure. */
async function call(
  target: any, method: 'get' | 'post', path: string, auth: string,
): Promise<{ hung: boolean; status?: number; body?: any; text?: string; error?: string }> {
  const agent = (request(target) as any)[method](path).set('Authorization', auth);
  agent.timeout({ deadline: 8000 });
  try {
    const res = await agent;
    return { hung: false, status: res.status, body: res.body, text: res.text };
  } catch (e: any) {
    return { hung: true, error: `${e?.code || e?.name || 'Error'}: ${String(e?.message || e).slice(0, 160)}` };
  }
}

const SENTINEL = 'be060-injected-db-failure';

/**
 * Install the failure, drive the route, and assert the funnel saw THAT object.
 *
 * `errorHandler` console.errors every `>= 500` answer, so for those the error
 * the funnel classified is observable BY IDENTITY. Without that, a status-only
 * assertion would be satisfied by any 503 the app could produce for any reason.
 *
 * A `VmrError` refusal answers a SUB-500 status, so the funnel logs nothing and
 * identity-by-console.error does not exist for it. There the identity control is
 * the message: `toErrorBody` substitutes the literal `'Internal error'` for
 * anything it does not recognise, so a response that carries the refusal's own
 * text is proof the funnel received that object and not a substitute.
 */
async function driveWithFailure(
  install: () => { calls: () => number; injected: unknown },
  method: 'get' | 'post',
  path: string,
  auth: string,
  expected: { status: number; code: string; error?: string },
  where: string,
): Promise<{ calls: number; seenWasInjected: boolean }> {
  const seen: unknown[] = [];
  const errorSpy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { seen.push(a[0]); });
  const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
  const probe = install();
  let res: Awaited<ReturnType<typeof call>>;
  try {
    res = await call(app, method, path, auth);
    const calls = probe.calls();
    expect(calls, `${where}: the injection never fired (0 calls at the call the route makes), so the answer below proves nothing`).toBeGreaterThan(0);
    expect(res.hung, `${where}: the route never answered - ${res.error}`).toBe(false);
    // EXACT status AND exact code. Never `>= 500`: a missing export answers 500,
    // so a `>= 500` assertion passes with the whole fix absent.
    expect(res.status, `${where}: status was ${res.status} body ${JSON.stringify(res.body)}`).toBe(expected.status);
    expect(res.body, `${where}: body was ${JSON.stringify(res.body)}`).toMatchObject({ code: expected.code });
    if (expected.error !== undefined) expect(res.body?.error, where).toBe(expected.error);
    const seenWasInjected = seen.includes(probe.injected);
    if (expected.status >= 500) {
      expect(seenWasInjected, `${where}: the funnel did not receive the error this test injected (it saw ${seen.map((e: any) => e?.name + ':' + e?.code).join(', ') || 'nothing'})`).toBe(true);
    } else {
      // A sub-500 answer is never logged, so the refusal's own text IS the
      // identity control (asserted above); record it rather than assert nothing.
      expect(res.body?.error, `${where}: a sub-500 answer must carry the thrown message, not the funnel's 'Internal error'`).not.toBe('Internal error');
    }
    // The driver's own text must never reach the client.
    expect(JSON.stringify(res.body ?? {}), `${where}: leaked the injected driver text`).not.toContain(SENTINEL);
    return { calls, seenWasInjected };
  } finally {
    errorSpy.mockRestore();
    warnSpy.mockRestore();
  }
}

/** Spy one Prisma delegate method to reject with `err`, and report its call count. */
function failAt(delegate: any, method: string, err: unknown) {
  const spy = vi.spyOn(delegate, method).mockRejectedValue(err);
  // `restore` is exposed so a case that makes a SECOND request on the same route
  // - to assert the honest answer the fix must preserve - can take the
  // rejection away first. A delegate spy left rejecting turns the control
  // request into a second copy of the injected one, which reads as a
  // regression of the fix rather than as a broken control.
  return { calls: () => spy.mock.calls.length, injected: err, restore: () => spy.mockRestore() };
}

const RETRYABLE: Array<[string, string]> = [
  ['P1001', "Can't reach database server at 10.11.12.13:5432"],
  ['P1002', 'The database server at 10.11.12.13:5432 was reached but timed out'],
  ['P1008', 'Operations timed out after 5s'],
  ['P1011', 'Error opening a TLS connection: handshake timeout'],
  ['P1017', 'Server has closed the connection.'],
  ['P2024', 'Timed out fetching a new connection from the connection pool.'],
  ['P2028', 'Transaction API error: could not start'],
  ['P2034', 'Transaction failed due to a write conflict or a deadlock. Please retry your transaction'],
  ['P2037', 'Too many database connections opened'],
];

/** Codes that name a DATA/QUERY/SCHEMA fault. A retry converges on none of them. */
const NOT_RETRYABLE: Array<[string, string]> = [
  ['P2000', 'The provided value for the column is too long'],
  ['P2002', 'Unique constraint failed on the settings: key'],
  ['P2003', 'Foreign key constraint failed on the field: deviceId'],
  ['P2016', 'Query interpretation error'],
  ['P2025', 'An operation failed because it depends on one or more records that were required but not found'],
  ['P2021', 'The table `Finding` does not exist in the current database'],
  ['P2022', 'The column `x` does not exist in the current database'],
  ['P1000', 'Authentication failed against database server at 10.11.12.13'],
  ['P1003', 'Database vmr.db does not exist at C:/vmr/vmr.db'],
  ['P1010', 'User vmr was denied access on the database vmr'],
];

describe('BE-060: a database failure on a READ answers retryable 503 DB_UNAVAILABLE', () => {
  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
  }, 60000);
  afterEach(() => { vi.restoreAllMocks(); });
  afterAll(async () => { invalidateTenantCache(); }, 60000);

  it('GET /api/v1/settings answers 503 DB_UNAVAILABLE when platformSetting.findMany cannot reach the database', async () => {
    // The pre-fix answer, measured by injection at this exact call: 500
    // {error:'Internal error', code:'INTERNAL'}.
    const { calls, seenWasInjected } = await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', knownError('P2024', SENTINEL)),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 503, code: 'DB_UNAVAILABLE' },
      'GET /api/v1/settings with a locked/unreachable primary',
    );
    expect(calls, 'the failing call is the one the route makes').toBeGreaterThan(0);
    expect(seenWasInjected).toBe(true);
  }, 30000);

  it('GET /api/v1/settings/trivy answers the same 503 DB_UNAVAILABLE on the same failure', async () => {
    // A SECOND read, not the same assertion twice: the defect was in the funnel,
    // so a fix placed in one handler would pass the case above and fail this one.
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', knownError('P1001', SENTINEL)),
      'get', '/api/v1/settings/trivy', testBearer('Analyst'),
      { status: 503, code: 'DB_UNAVAILABLE' },
      'GET /api/v1/settings/trivy with no listener on the database',
    );
  }, 30000);

  it('GET /api/v1/users answers 503 DB_UNAVAILABLE in a DIFFERENT module', async () => {
    // `usersRouter.get('/')` is `catch (e) { next(e) }`, so the raw driver error
    // reaches the funnel untyped - the shape the defect needs.
    await driveWithFailure(
      () => failAt(prisma.user, 'findMany', knownError('P1008', SENTINEL)),
      'get', '/api/v1/users', testBearer('SuperAdmin'),
      { status: 503, code: 'DB_UNAVAILABLE' },
      'GET /api/v1/users with a busy SQLite primary',
    );
  }, 30000);

  it('classifies EVERY retryable Prisma code in the set as 503 DB_UNAVAILABLE', async () => {
    for (const [code, message] of RETRYABLE) {
      await driveWithFailure(
        () => failAt(prisma.platformSetting, 'findMany', knownError(code, `${SENTINEL} ${message}`)),
        'get', '/api/v1/settings', testBearer('Analyst'),
        { status: 503, code: 'DB_UNAVAILABLE' },
        `Prisma ${code} (${message})`,
      );
    }
  }, 60000);

  it('classifies a PrismaClientInitializationError as 503 DB_UNAVAILABLE', async () => {
    // The whole class means "the connection to the database could not be
    // created"; it carries no reliable `errorCode`, so it is classified as one.
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany',
        new P.PrismaClientInitializationError(`${SENTINEL} Cannot reach database server at 10.11.12.13:5432`, '5.22.0')),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 503, code: 'DB_UNAVAILABLE' },
      'PrismaClientInitializationError (engine could not connect)',
    );
  }, 30000);
});

describe('BE-060 positive controls: a bug in the handler is STILL 500 INTERNAL', () => {
  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
  }, 60000);
  afterEach(() => { vi.restoreAllMocks(); });

  it('a Prisma DATA fault (P2002 unique constraint) injected at the same call stays 500 INTERNAL', async () => {
    // The sibling positive control. A retry converges on nothing here - the row
    // is a duplicate - so 503 would be a lie, and 500 is the honest answer.
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', knownError('P2002', SENTINEL)),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 500, code: 'INTERNAL' },
      'Prisma P2002 (a unique-constraint violation, not an outage)',
    );
  }, 30000);

  it('a Prisma SCHEMA fault (P2021 missing table) stays 500 INTERNAL', async () => {
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', knownError('P2021', SENTINEL)),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 500, code: 'INTERNAL' },
      'Prisma P2021 (schema drift, not an outage)',
    );
  }, 30000);

  it('a plain TypeError - a bug in the handler - stays 500 INTERNAL', async () => {
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', new TypeError(`${SENTINEL} f.map is not a function`)),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 500, code: 'INTERNAL' },
      'a TypeError raised by the handler itself',
    );
  }, 30000);

  it('a PrismaClientValidationError - a malformed query, i.e. OUR bug - stays 500 INTERNAL', async () => {
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany',
        new P.PrismaClientValidationError(`${SENTINEL} Argument missing for select`, { clientVersion: '5.22.0', reason: 'missing arg' })),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 500, code: 'INTERNAL' },
      'PrismaClientValidationError (a query-construction defect)',
    );
  }, 30000);

  it('a PrismaClientRustPanicError - the engine DIED, a retry cannot converge - stays 500 INTERNAL', async () => {
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', new P.PrismaClientRustPanicError(`${SENTINEL} engine panic`, '5.22.0')),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 500, code: 'INTERNAL' },
      'PrismaClientRustPanicError (the engine process must be restarted)',
    );
  }, 30000);

  it('a PrismaClientUnknownRequestError - no code, so unclassifiable - stays 500 INTERNAL', async () => {
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', new P.PrismaClientUnknownRequestError(`${SENTINEL} unclassified`, '5.22.0')),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 500, code: 'INTERNAL' },
      'PrismaClientUnknownRequestError (a fault with no code cannot be told from a data fault)',
    );
  }, 30000);

  it('every non-retryable Prisma code in the documented catalogue stays 500 INTERNAL', async () => {
    for (const [code, message] of NOT_RETRYABLE) {
      await driveWithFailure(
        () => failAt(prisma.platformSetting, 'findMany', knownError(code, `${SENTINEL} ${message}`)),
        'get', '/api/v1/settings', testBearer('Analyst'),
        { status: 500, code: 'INTERNAL' },
        `Prisma ${code} (${message})`,
      );
    }
  }, 60000);

  it('a DELIBERATE VmrError refusal keeps its own status and code - it is not an outage', async () => {
    // THE INVARIANT. `toErrorBody` reads a VmrError FIRST, so a tenant guard or
    // a conflict thrown on purpose is never reclassified into a 503: if this
    // answered 503 DB_UNAVAILABLE, a refusal would read as an outage and an
    // operator would be told to retry a decision that will refuse again.
    // (This is a REGRESSION GUARD, not the proof of the fix: it also passed
    // before it. The proof of the fix is the 503 case above, which fails when
    // the branch is removed.)
    await driveWithFailure(
      () => failAt(prisma.platformSetting, 'findMany', new VmrError('CONFLICT', 'A conflicting write already exists', { taskId: 'x' })),
      'get', '/api/v1/settings', testBearer('Analyst'),
      { status: 409, code: 'CONFLICT', error: 'A conflicting write already exists' },
      'a deliberate VmrError(CONFLICT) raised at the same call',
    );
  }, 30000);
});

describe('BE-060: the read-side classification is OBSERVABLE, and the driver text is not', () => {
  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
  }, 60000);
  afterEach(() => { vi.restoreAllMocks(); });

  it('logs one countable [db] read answered 503 line naming the Prisma code', async () => {
    // "A refusal nobody can observe is not a safety property." Before this lane a
    // read-side outage was indistinguishable from an internal defect in the logs
    // too: the only record was the generic `console.error(err)`. The line is on a
    // distinct tag AND carries the Prisma code, so an operator can count read
    // outages separately from the write-boundary ones `withDbWrite` produces.
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const probe = failAt(prisma.platformSetting, 'findMany', knownError('P2024', SENTINEL));
    try {
      const res = await call(app, 'get', '/api/v1/settings', testBearer('Analyst'));
      expect(probe.calls()).toBeGreaterThan(0);
      expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
      const lines = warnSpy.mock.calls.map((c) => String(c[0])).filter((l) => l.startsWith('[db] read answered 503'));
      expect(lines, `no [db] read answered 503 line was emitted; saw ${JSON.stringify(warnSpy.mock.calls.map((c) => String(c[0])).slice(0, 6))}`).toHaveLength(1);
      expect(lines[0]).toContain('DB_UNAVAILABLE');
      expect(lines[0], 'the line must name the Prisma code that produced the classification').toContain('P2024');
      expect(lines[0], 'the line must name the route, or a read outage is not attributable').toContain('/api/v1/settings');
    } finally {
      warnSpy.mockRestore();
      errorSpy.mockRestore();
    }
  }, 30000);

  it('never puts the driver error text, the code, or a stack in the response body', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const probe = failAt(prisma.platformSetting, 'findMany',
      knownError('P1001', `${SENTINEL} Can't reach database server at 10.11.12.13:5432`));
    try {
      const res = await call(app, 'get', '/api/v1/settings', testBearer('Analyst'));
      expect(probe.calls()).toBeGreaterThan(0);
      expect(res.status).toBe(503);
      const serialized = JSON.stringify(res.body ?? {});
      expect(serialized).not.toContain('10.11.12.13');   // the host must stay server-side
      expect(serialized).not.toContain('P1001');         // nor the internal code
      expect(serialized).not.toContain('PrismaClient');  // nor the driver class
      expect(serialized).not.toContain(SENTINEL);
      expect(res.body, 'the answer still has to be actionable, not a generic 500').toMatchObject({
        code: 'DB_UNAVAILABLE',
        error: 'Database temporarily unavailable - retry the request',
      });
    } finally {
      warnSpy.mockRestore();
      errorSpy.mockRestore();
    }
  }, 30000);
});

describe('BE-060: the route the wave-13 report named is NOT a 500 producer (measured, not assumed)', () => {
  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
  }, 60000);
  afterEach(() => { vi.restoreAllMocks(); });
  afterAll(async () => { invalidateTenantCache(); }, 60000);

  it('bundle.zip with a failed tenant lookup answers 503 TENANT_SCOPE_UNRESOLVED, never 500', async () => {
    // `lib/tenant.ts` `resolveClaim` catches the driver error itself and returns
    // an `unresolved` scope, so the funnel never sees it. The `error` spy proves
    // the funnel was NOT reached with a driver error, and the `calls` assertion
    // proves the injection fired.
    invalidateTenantCache();
    const seen: unknown[] = [];
    const errorSpy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { seen.push(a[0]); });
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const probe = failAt(prisma.tenant, 'findFirst', knownError('P2024', SENTINEL));
    try {
      const res = await call(app, 'get', '/api/v1/reports/evidence/bundle.zip', testBearer('SuperAdmin'));
      expect(probe.calls(), 'the injection never fired').toBeGreaterThan(0);
      expect(res.hung, `the route hung: ${res.error}`).toBe(false);
      expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
      expect(res.body?.code).toBe('TENANT_SCOPE_UNRESOLVED');
      expect(seen.includes(probe.injected), 'the driver error reached the funnel, which contradicts the 503 code above').toBe(false);
    } finally {
      errorSpy.mockRestore();
      warnSpy.mockRestore();
      invalidateTenantCache();
    }
  }, 30000);

  it('bundle.zip?deviceId= with a failed device lookup answers 503 DB_UNAVAILABLE, and still 404 for a device that is absent', async () => {
    // THIS CASE CHANGED ANSWER IN WAVE 15, and the change is BE-061's, not a
    // regression in BE-060's classification. It used to read 404 `NOT_FOUND`
    // here and its own comment said so ("MEASURED, and REPORTED rather than
    // fixed ... backend/src/lib/tenant.ts:201"), because
    // `deviceInTenant` swallowed the driver error into `null` and the caller
    // turned `null` into a 404. That is a SUCCESS-shaped answer for a database
    // that was never asked, so it was the worse of the two lies: confident,
    // cacheable, and it blames the resource instead of the store. Wave 15
    // changed `deviceInTenant` to raise a retryable `DB_UNAVAILABLE` on a
    // CONFIGURED primary, which reaches this funnel and is classified by the
    // branch this row's other cases cover. The 404 is not gone - it is RESERVED
    // for a device that genuinely does not exist, asserted below in the same
    // test, because collapsing the two would be a new defect.
    invalidateTenantCache();
    // Warm the claim cache first: `deviceInTenant` calls `currentTenantId`,
    // which must NOT be the call that fails, or the assertion below would be
    // answering the 503 branch.
    const warm = await call(app, 'get', '/api/v1/reports/evidence/bundle.zip', testBearer('SuperAdmin'));
    expect(warm.status, 'the control request must be a 200 bundle, or this case proves nothing').toBe(200);
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const seen: unknown[] = [];
    const errorSpy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { seen.push(a[0]); });
    const probe = failAt(prisma.device, 'findUnique', knownError('P2024', SENTINEL));
    try {
      const res = await call(app, 'get', '/api/v1/reports/evidence/bundle.zip?deviceId=dev_be060_probe', testBearer('Operator'));
      expect(probe.calls(), 'the injection never fired').toBeGreaterThan(0);
      expect(res.hung, `the route hung: ${res.error}`).toBe(false);
      expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
      expect(res.body?.code).toBe('DB_UNAVAILABLE');
      // The 404 shape must not survive anywhere in the answer.
      expect(res.body?.code, 'a database that could not be read is not a device that does not exist').not.toBe('NOT_FOUND');
      expect(res.body?.error).not.toBe('Not found');
      // And the funnel received an error DERIVED FROM the injected one, so the
      // 503 is this branch's classification of THAT failure rather than any 503
      // the app could produce for another reason. It is not the Prisma object by
      // identity and must not be asserted as such: `deviceInTenant` re-raises a
      // `VmrError('DB_UNAVAILABLE')` (so a demo-mode read still answers null
      // rather than a wall of 503s), and the wrapper is what the funnel sees.
      // The link to the injected object is the wrapper's `details`, which
      // carries the driver's own text - and which `toErrorBody` does NOT put in
      // the body, which is why the assertion below on the body still holds.
      const derived = seen.filter((e: any) => e?.name === 'VmrError' && String(e?.details ?? '').includes(SENTINEL));
      expect(derived.length, `the funnel received no error derived from the injected one (it saw ${seen.map((e: any) => e?.name + ':' + e?.code).join(', ') || 'nothing'})`).toBeGreaterThan(0);
      expect((derived[0] as any)?.code, 'the re-raised refusal must carry the retryable code, not INTERNAL').toBe('DB_UNAVAILABLE');
    } finally {
      // The delegate spy is restored HERE and not left to `afterEach`: the
      // assertion below is a second request on the same route, and a spy still
      // rejecting `findUnique` would answer it 503 and make the genuine 404
      // look like a regression of the fix.
      probe.restore();
      errorSpy.mockRestore();
      warnSpy.mockRestore();
      invalidateTenantCache();
    }

    // THE DISTINCTION, asserted here so the fix cannot be "simplified" into
    // making every unknown device a 503: a device id that is not in the table
    // is a 404, and the database answered the question.
    const absent = await call(app, 'get', '/api/v1/reports/evidence/bundle.zip?deviceId=dev_be060_absent', testBearer('Operator'));
    expect(absent.hung, `the route hung: ${absent.error}`).toBe(false);
    expect(absent.status, `body ${JSON.stringify(absent.body)}`).toBe(404);
    expect(absent.body?.code).toBe('NOT_FOUND');
  }, 30000);
});
