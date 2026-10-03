// BE-061 — a read that COULD NOT be performed must not answer a success shape.
//
// THE DEFECT, AS MEASURED. `backend/src/lib/db.ts` is THE mutation boundary and
// its contract is exact: with no `DATABASE_URL` the memory arm runs as explicit
// demo mode; with a CONFIGURED primary that throws, it answers 503
// `DB_UNAVAILABLE` and the fallback is NEVER consulted. That exists because of
// a real incident - the old form consulted memory whenever the primary was
// unreachable, so a dropped inventory POST answered `200 accepted:true` and a
// triage answered 200 to a dismissal.
//
// BE-060 closed the STATUS half of the read side: a Prisma error that REACHES
// the funnel is now classified 503 `DB_UNAVAILABLE` instead of 500 `INTERNAL`.
//
// This file is about the reads that never let it reach the funnel, which are
// strictly worse than the 500s: a 500 at least tells the operator something
// broke, whereas these answer a SUCCESS shape for a database that was never
// asked. Five sites, all measured here by injection at the call production code
// makes:
//
//   1. `lib/tenant.ts` `deviceInTenant` - `catch { return null }`. The caller
//      turns `null` into 404, so a busy database was reported as *a device that
//      does not exist*. A lie in the opposite direction from a 500, and the
//      worse one: 404 is confident, cacheable, and sends the operator hunting
//      for a bad device id when the real problem is the store.
//   2. `modules/report/routes.ts` `computeSummaryData` - the primary read set
//      was caught, logged, and the route then answered 200 from the memory
//      stores. That is the write boundary's forbidden failover, inverted onto a
//      read: a plausible summary that was never computed from the operator's
//      data.
//   3. same function - `auditEvent.findMany` in a private `catch {}`, so the
//      response carried `auditEvents: []` and `reappeared: 0` for a store that
//      could not be read.
//   4. same function - `device.count` / `remediationTask.count` fell back to the
//      CAPPED slice length, which then made `totalCapped: false`: the response
//      asserted the loaded slice WAS the whole fleet, on a read that never ran.
//   5. `modules/report/routes.ts` `/compliance` - `complianceReport.findMany`
//      in a `catch {}` left the history empty, and the next leg SYNTHESIZED a
//      `live-` row: a tenant with twenty persisted snapshots was shown a
//      fabricated live one with nothing saying the history was unreadable.
//      (And the same `catch {}` shape on `auditEvent.findMany` in
//      `/compliance/pdf` produced a PDF whose audit table was empty.)
//
// WHY EVERY ASSERTION HERE CANNOT PASS VACUOUSLY:
//
//  * Every assertion is on the HTTP RESPONSE the ROUTE produced. Nothing here
//    calls `toErrorBody`, or re-derives the classification the way the code
//    classifies it.
//  * Every injection asserts the SPY FIRED. A negative claim about a 503 passes
//    for free if the injection never ran, and `resolveClaim` in particular
//    caches for 60 s, so a claim cache warmed by an earlier case would make the
//    whole file green for the wrong reason. The cache is invalidated around
//    every case that depends on a lookup actually reaching Prisma.
//  * EVERY case that claims "this no longer answers success" carries a POSITIVE
//    CONTROL IN THE SAME TEST: the identical request, with the injection NOT
//    installed, asserted to answer the honest shape. For the 404 site the
//    control is a REAL device answering 200, and the sibling assertion is that
//    a device that genuinely does not exist still answers 404 - because the
//    whole point is that "absent" and "could not look" must stay two different
//    answers, and a fix that collapsed them would be a new defect.
//  * `vi.spyOn` at the real call, never a `vi.mock` failure injection:
//    vitest 4.1.11 reports an error thrown by a `vi.mock`-module function as a
//    TEST ERROR even when production code catches it, so that tool can never
//    prove a `catch` block works.
//  * The PDF case discriminates on the `take` ARGUMENT (8 for the PDF's audit
//    sample, 200 for the summary's), because both reads go through the same
//    delegate method and an undiscriminated rejection would hit the summary's
//    copy first and this case would be measuring the wrong line.
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { Prisma } from '@prisma/client';
import { app } from '../main.js';
import { prisma, isDbAvailable } from './prisma.js';
import { invalidateTenantCache } from './tenant.js';
import { testBearer } from '../../tests/jwt-test-helper.js';

const P = Prisma as any;

/** A real Prisma connectivity error - the shape SQLite raises when locked. */
function knownError(code: string, message: string): any {
  return new P.PrismaClientKnownRequestError(message, { code, clientVersion: '5.22.0' });
}

const SENTINEL = 'be061-injected-db-failure';

/** P2024 (pool timeout) is in BE-060's closed retryable set: a retry converges. */
function outage(): any {
  return knownError('P2024', `${SENTINEL} Timed out fetching a new connection from the connection pool.`);
}

async function get(path: string, auth: string): Promise<{ status?: number; body?: any; text?: string }> {
  const res = await (request(app) as any).get(path).set('Authorization', auth).timeout({ deadline: 20000 });
  return { status: res.status, body: res.body, text: res.text };
}

const OWN_DEVICE = 'dev_be061_own';
const OTHER_DEVICE = 'dev_be061_foreign';
const ABSENT_DEVICE = 'dev_be061_never_existed';
const OTHER_TENANT = 't_be061_other';

describe('BE-061: a read that could not be performed answers an error, not a success shape', () => {
  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    // A device this file owns, in the DEFAULT tenant, so the bundle route's
    // ownership guard has something real to find. Per-file database isolation
    // means these rows exist only in this file's clone; the try/catch is
    // because a re-run over a NOT reprovisioned database would otherwise fail
    // on the unique id and take the whole file with it.
    const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tenantId = dflt?.id ?? (await prisma.tenant.create({ data: { id: 't_default', name: 'default' } as any })).id;
    try {
      await prisma.device.create({ data: { id: OWN_DEVICE, tenantId, hostname: 'be061-own', os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
    } catch (e) { console.warn('[be061] own-device fixture', String(e).slice(0, 120)); }
    try {
      await prisma.tenant.create({ data: { id: OTHER_TENANT, name: OTHER_TENANT } as any });
      await prisma.device.create({ data: { id: OTHER_DEVICE, tenantId: OTHER_TENANT, hostname: 'be061-foreign', os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
    } catch (e) { console.warn('[be061] foreign-device fixture', String(e).slice(0, 120)); }
  }, 120_000);

  afterEach(() => { vi.restoreAllMocks(); invalidateTenantCache(); });

  afterAll(async () => {
    try {
      await prisma.device.deleteMany({ where: { id: { in: [OWN_DEVICE, OTHER_DEVICE] } } });
      await prisma.tenant.deleteMany({ where: { id: OTHER_TENANT } });
    } catch { /* the clone goes with the file */ }
    invalidateTenantCache();
  }, 60_000);

  // ── 1. deviceInTenant: a failed device read must not answer 404 ──────────
  it('bundle.zip?deviceId= answers 503 DB_UNAVAILABLE on a failed device read, and still 404 for a device that is genuinely absent', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, in the same test. The route, the guard and the device
    // row all exist and a real request answers 200 - so a 503 below cannot be
    // explained by the route being gone, the guard never running, or the
    // evidence walk failing.
    invalidateTenantCache();
    const own = await get(`/api/v1/reports/evidence/bundle.zip?deviceId=${OWN_DEVICE}`, testBearer('Operator'));
    expect(own.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(own.body)})`).toBe(200);

    // The DISTINCTION, before the injection: a device that does not exist is a
    // 404. This is the answer the fix must NOT take away, and it is asserted
    // first so that a "fix" which made every device answer 503 would be caught
    // here rather than being read as a fix.
    const absent = await get(`/api/v1/reports/evidence/bundle.zip?deviceId=${ABSENT_DEVICE}`, testBearer('Operator'));
    expect(absent.status, 'a device that genuinely does not exist is a 404').toBe(404);
    expect(absent.body?.code).toBe('NOT_FOUND');

    // The defect. `prisma.device.findUnique` is the call `deviceInTenant`
    // makes; rejecting it is a database that could not be asked.
    invalidateTenantCache();
    const spy = vi.spyOn(prisma.device, 'findUnique').mockRejectedValue(outage());
    const res = await get(`/api/v1/reports/evidence/bundle.zip?deviceId=${OWN_DEVICE}`, testBearer('Operator'));
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    // EXACT status AND exact code. Never `>= 500` and never `!= 200`.
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('DB_UNAVAILABLE');
    // And explicitly NOT the "it is not there" shape, in the field the
    // operator reads.
    expect(res.body?.code, 'a database that could not be read must not be reported as a missing device').not.toBe('NOT_FOUND');
    expect(res.body?.error, 'a 404-shaped body is the defect this row closes').not.toBe('Not found');
    // The driver text stays server-side.
    expect(JSON.stringify(res.body ?? {})).not.toContain(SENTINEL);
  }, 60000);

  it('the same failure answers 503 on the evidence-diff route, a DIFFERENT caller of the same helper', async () => {
    // One helper, two callers: a fix placed in the bundle handler rather than
    // in `deviceInTenant` would pass the case above and fail this one.
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tenantId = dflt?.id as string;
    const vuln: any = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-06100', cvss: 5.0, kev: false, description: 'be061 fixture' } as any }).catch(() => null);
    const findingId = 'f_be061_own';
    await prisma.finding.create({ data: { id: findingId, tenantId, deviceId: OWN_DEVICE, vulnerabilityId: vuln.id, status: 'open', riskScore: 40, evidenceJson: JSON.stringify({ software: { name: 'be061-pkg', version: '1.0' } }) } as any }).catch((e) => { console.warn('[be061] finding fixture', String(e).slice(0, 120)); });

    // POSITIVE CONTROL: the finding EXISTS, so ownership is readable and the
    // diff route answers 200. `findingInTenant` is consulted before the diff.
    invalidateTenantCache();
    const ok = await get(`/api/v1/reports/evidence/${OWN_DEVICE}/${findingId}/diff`, testBearer('Operator'));
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body)})`).toBe(200);

    // The defect on this caller: the DEVICE ownership read throws, and
    // `findingInTenant` used to receive that as "not owned" -> 404.
    invalidateTenantCache();
    const spy = vi.spyOn(prisma.device, 'findUnique').mockRejectedValue(outage());
    const res = await get(`/api/v1/reports/evidence/${OWN_DEVICE}/${findingId}/diff`, testBearer('Operator'));
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code, 'an unreadable ownership store is `unavailable`, not `not-owned`').toBe('EVIDENCE_OWNERSHIP_UNAVAILABLE');
    expect(res.body?.code).not.toBe('NOT_FOUND');
  }, 60000);

  // ── 2. computeSummaryData: a failed primary read must not answer 200 ─────
  it('GET /summary answers 503 when the primary findings read fails, and never a memory-sourced 200', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL: the same route, no injection, a real summary.
    invalidateTenantCache();
    const ok = await get('/api/v1/reports/summary', testBearer('Analyst'));
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body)})`).toBe(200);
    expect(ok.body?.source, 'the control must be the real read, not a fallback').toBe('db');

    // The defect: `prisma.finding.findMany` is the first call of the primary
    // read set. Before the fix this was caught, logged, `source` stayed
    // 'empty', and the route answered 200 from `vulnMod.findings` /
    // `inventory.devices` / `memoryTasks`.
    const spy = vi.spyOn(prisma.finding, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/reports/summary', testBearer('Analyst'));
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('REPORT_COMPUTATION_UNAVAILABLE');
    // The specific shape of the old lie: a success body with `source: 'memory'`
    // and numbers that never came from this tenant's database.
    expect(res.body?.source, 'a failed primary read must not produce a sourced summary').toBeUndefined();
    expect(res.body?.findings, 'a 503 body is not a summary').toBeUndefined();
    expect(JSON.stringify(res.body ?? {})).not.toContain(SENTINEL);
  }, 60000);

  it('GET /summary answers 503 when only the AUDIT sample read fails (the private catch {})', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, and it is a pass-through count rather than a status: the
    // audit read is part of the read set but `/summary` does not put
    // `auditEvents` on the wire, so the only observable proof that this call
    // happens at all is that a spy installed on it is INVOKED by a real request.
    // Without this, the 503 below could be produced by the read never running.
    const real = prisma.auditEvent.findMany.bind(prisma.auditEvent);
    const control = vi.spyOn(prisma.auditEvent, 'findMany').mockImplementation((args: any) => (real as any)(args));
    invalidateTenantCache();
    const ok = await get('/api/v1/reports/summary', testBearer('Analyst'));
    expect(ok.status, 'the control request must succeed').toBe(200);
    expect(control.mock.calls.length, 'the control request never reached the audit read').toBeGreaterThan(0);
    control.mockRestore();

    // A DIFFERENT delegate method in the SAME read set: findings, devices and
    // tasks all succeed, so the only thing that can produce the answer below is
    // the audit read.
    const spy = vi.spyOn(prisma.auditEvent, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/reports/summary', testBearer('Analyst'));
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('REPORT_COMPUTATION_UNAVAILABLE');
    expect(res.body?.source, 'a failed audit read must not produce a sourced summary').toBeUndefined();
  }, 60000);

  it('GET /summary answers 503 when only the UNCAPPED device count fails (the totalCapped lie)', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    invalidateTenantCache();
    const ok = await get('/api/v1/reports/summary', testBearer('Analyst'));
    expect(ok.status, 'the control request must succeed').toBe(200);
    // The control proves the field is a real, populated number on a normal
    // request, so the case below is not passing because the field is always
    // absent. `/summary` puts the metrics objects at the TOP level, not under a
    // `metrics` key.
    expect(typeof ok.body?.devices?.totalUncapped, 'the control must carry a real uncapped count').toBe('number');
    expect(ok.body?.devices?.totalUncapped, 'the uncapped count must be at least the loaded slice').toBeGreaterThanOrEqual(ok.body?.devices?.total);
    // The exact old lie, stated on the control: the pair the failed count used
    // to fabricate was a capped length PLUS `totalCapped: false`, i.e. an
    // assertion that the slice is the whole fleet.
    expect(typeof ok.body?.devices?.totalCapped, 'the control must carry the completeness flag').toBe('boolean');

    const spy = vi.spyOn(prisma.device, 'count').mockRejectedValue(outage());
    const res = await get('/api/v1/reports/summary', testBearer('Analyst'));
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('REPORT_COMPUTATION_UNAVAILABLE');
    // The precise old answer: `totalCapped: false` asserted the loaded slice
    // was the whole fleet, on a count that never ran.
    expect(res.body?.devices?.totalCapped, 'a failed count must not assert the slice is complete').toBeUndefined();
    expect(res.body?.devices?.totalUncapped).toBeUndefined();
  }, 60000);

  // ── 3. /compliance: a failed history read must not fabricate a live row ──
  it('GET /compliance answers 503 when the persisted-history read fails, and the synthesized live row still appears for a tenant with no history', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, and it is load-bearing: it is what proves the
    // synthesized `live-` row is a REACHABLE, WORKING path rather than dead
    // code. If the synth never ran, the 503 below would be explained by the
    // history array being empty for an unrelated reason.
    invalidateTenantCache();
    const ok = await get('/api/v1/reports/compliance', testBearer('Analyst'));
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body)})`).toBe(200);
    expect(ok.body?.reports, 'the control must carry a reports array').toBeInstanceOf(Array);
    expect(ok.body?.reports?.[0]?.id, 'with no persisted history the synth row is what the control must show').toMatch(/^live-/);
    expect(ok.body?.reports?.[0]?.live).toBe(true);

    // The defect. `complianceReport.findMany` is the history read; failing it
    // used to leave the array empty and let the synth leg answer as if there
    // were no history at all.
    const spy = vi.spyOn(prisma.complianceReport, 'findMany').mockRejectedValue(outage());
    const res = await get('/api/v1/reports/compliance', testBearer('Analyst'));
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('REPORT_COMPUTATION_UNAVAILABLE');
    expect(res.body?.reports, 'a fabricated history row is what this defect answered with').toBeUndefined();
  }, 60000);

  // ── 4. /compliance/pdf: a failed audit sample must not print an empty table
  it('GET /compliance/pdf answers 503 when ONLY the PDF audit-sample read fails', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL: the route renders a real PDF.
    invalidateTenantCache();
    const ok = await get('/api/v1/reports/compliance/pdf', testBearer('Analyst'));
    expect(ok.status, `the control request must succeed, or the 503 below proves nothing (body ${JSON.stringify(ok.body)})`).toBe(200);
    expect(typeof ok.body?.pdf, 'the control must carry a rendered document').toBe('string');

    // DISCRIMINATED ON THE ARGUMENT, not on call order. The summary's audit
    // read (`take: 200`) runs first inside `computeSummaryData` and the PDF's
    // runs second (`take: 8`); an undiscriminated rejection would be caught by
    // the summary's copy and this case would be measuring the wrong line. The
    // real implementation is preserved for every other call, so the rest of the
    // request is genuinely computed.
    const real = prisma.auditEvent.findMany.bind(prisma.auditEvent);
    const calls: number[] = [];
    const spy = vi.spyOn(prisma.auditEvent, 'findMany').mockImplementation((args: any) => {
      calls.push(args?.take);
      if (args?.take === 8) return Promise.reject(outage());
      return (real as any)(args);
    });
    const res = await get('/api/v1/reports/compliance/pdf', testBearer('Analyst'));
    expect(calls, 'the audit read was never reached').toContain(8);
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('REPORT_AUDIT_SAMPLE_UNAVAILABLE');
    expect(res.body?.pdf, 'a document with an empty audit table is what this defect answered with').toBeUndefined();
  }, 60000);

  // ── 5. a CONFIGURED-but-unservable database is not demo mode ─────────────
  it('GET /summary answers 503 when the liveness probe itself fails, rather than reading the memory stores as a demo', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL: `isDbAvailable()` answers true against the real
    // per-run database, so a 503 below is caused by the injected probe failure
    // and not by the test environment having no database at all. This is the
    // control that distinguishes "the check fires" from "the check is always
    // true".
    const { isDbAvailable: probe } = await import('./prisma.js');
    expect(await probe(), 'the per-run database must be reachable for this case to mean anything').toBe(true);

    // The defect. `isDbAvailable()` runs `SELECT 1` through `$queryRaw`, and it
    // answers false for BOTH "no DATABASE_URL" and "the database is down" - so
    // a total outage dropped into the memory leg and answered 200 from the demo
    // arrays. `hasConfiguredDatabase()` is the discriminator.
    const spy = vi.spyOn(prisma, '$queryRaw').mockRejectedValue(outage());
    const res = await get('/api/v1/reports/summary', testBearer('Analyst'));
    expect(spy.mock.calls.length, 'the injection never fired').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
    expect(res.body?.code).toBe('REPORT_COMPUTATION_UNAVAILABLE');
    expect(res.body?.source, 'an unreachable configured database must not be reported as a demo read').toBeUndefined();
    expect(JSON.stringify(res.body ?? {})).not.toContain(SENTINEL);
  }, 60000);
});
