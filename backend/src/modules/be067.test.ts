// BE-067 — the FIVE read-silence sites waves 17 and 18 each named and
// deliberately did not take. They are the campaign's remaining named residual
// for the class, and they are five DIFFERENT defects wearing one shape.
//
// THE CLASS, restated because each site below is a different failure of it. A
// 500 says something broke. A SUBSTITUTED VALUE says something SUCCEEDED. Every
// production defect this campaign has closed is that one shape at a different
// address: `withDb` at 32 sites (BE-063), `policiesScoped` and
// `defaultTenantId` (BE-064), the enrollment-token tenant widening (BE-062,
// P0), five reads in posture/vuln/intel (BE-065), `loadTask` at 20 call sites
// and the audit chain scope (BE-066), the device gate in `main.ts`, and the
// decaying-fixture class (be-021).
//
// A BOUNDARY CAN BE CORRECT WHILE THE READ UNDERNEATH IT IS STILL SILENT.
// That is not a slogan here, and TWO of these five sites are that sentence
// literally:
//
//  * Site 4 sits INSIDE the `withDb` primary arm established two waves ago. The
//    boundary was already installed, already correct, and never saw the failure,
//    because a promise `.catch()` consumed it first. BE-065's census walked
//    `TryStatement` -> `catchClause` and a promise `.catch()` is not a try
//    statement, so the instrument was structurally blind to the shape. Re-running
//    the census widened to `CallExpression(.catch)` over production
//    `modules/**` finds exactly THREE, all in `inventory/routes.ts`; this is the
//    one whose substitute is a published answer.
//  * Site 5 needed the fix in BOTH `posture/routes.ts` AND its caller in
//    `remediation/routes.ts`, because the caller's own `catch {}` would have
//    swallowed the inner fix's honest throw and converted it straight back into
//    the same 404. Fixing only the inner site would have left the defect fully
//    standing and every assertion below would still have passed against a
//    half-fix — which is why the site-5 case drives the real HTTP route rather
//    than calling the helper.
//
// RANKED BY THE LIE EACH TELLS, and the ranking is not the order they were
// named in.
//
//   1. `inventory/routes.ts` `postureAutoAuditEnabled` — FAILS OPEN. The worst of
//      the class, because every other site fails closed or silently and this one
//      lets the action its control gates PROCEED. NOT a hint field: with the gate
//      open the route goes on to run `verifyPostureRemediations`, whose rule is
//      that a `checkId` absent from the new findings is VERIFIED. The gated
//      action is "an operator's pending posture remediation is marked REMEDIATED".
//   2. `worker/auto-dispatch.ts` `coreDispatch` — every `VmrError` collapsed
//      into the worker-FAULT class, whose ceiling FAILS the task, REOPENS the
//      finding, trips the breaker and pages an operator. A transient outage
//      became "the dispatch core has a bug", five times over.
//   3. `remediation/routes.ts` `evidence.kbCveMatch = null` — a hole published in
//      a verification evidence bundle.
//   4. `inventory/routes.ts` `.catch(() => [])` — `scannerPatchedNames: []` for a
//      store that could not be asked.
//   5. `posture/routes.ts` `return false` — MEASURED, not assumed: `false` means
//      "this id names no posture command", a statement about EXISTENCE. It is the
//      CONFIDENT answer, not the safe one. Assuming "false is the safe direction"
//      would have produced the wrong fix; so would assuming the opposite.
//
// WHY NO ASSERTION HERE CAN PASS VACUOUSLY. The discipline BE-063/065/066
// established, and each of those lessons is load-bearing below:
//  * Every assertion is on what the ROUTE or WORKER actually produced. Nothing
//    calls `toErrorBody` and nothing re-derives the classification the way the
//    code classifies it.
//  * Every injection is `vi.spyOn` at the call production code actually makes,
//    NEVER a `vi.mock`: vitest 4.1.11 reports an error thrown by a `vi.mock`
//    module function as a TEST ERROR even when production code catches it, so
//    that tool can never prove a `catch` block works.
//  * Every injection ASSERTS THE SPY FIRED. A negative claim whose injection
//    never landed is not evidence.
//  * Every case carries a POSITIVE CONTROL IN THE SAME TEST — the identical
//    operation with the injection NOT installed, asserted to reach the store and
//    answer the honest shape. A 503 under a control that never reached the store
//    proves nothing.
//  * EXACT status AND EXACT `code`, never `>= 500` and never `!= 200`: a missing
//    export answers 500, so a `>= 500` assertion passes with the fix entirely
//    absent. The envelope is the repo-wide FLAT `{ error, code }`, never nested.
//    A `VmrError` thrown DELIBERATELY keeps its own status.
//  * THE TRAP IN BOTH DIRECTIONS, asserted BEFORE any injection. A platform with
//    no `posture_auto_audit` row still accepts reports; one that set it to
//    `'false'` still answers 409 `POSTURE_DISABLED`; a device with genuinely zero
//    resolved findings still answers 200 `scannerPatchedNames: []`; a device that
//    does not exist still answers 404; a command id that genuinely names nothing
//    still answers 404. Only "the store could not be asked" changes shape, so a
//    fix that collapsed "absent"/"disabled"/"empty" into "error" fails here.
//  * SITE 2 IS THE ONE WHERE THE DIRECTION REVERSES, and BOTH arms are asserted:
//    a `VmrError` MUST keep its own status AND an ordinary `Error` MUST still
//    become `WORKER_CORE_THREW`. "Refuse everything" is the WRONG answer here,
//    and a test that checked only the first arm would have shipped it.
//  * The repository is located from `import.meta.url` by the import paths
//    themselves. Nothing in this file reads `process.cwd()`.
//
// MEASURED, NOT ASSUMED — the three instrument findings that shaped this file:
//  * `vi.spyOn` on the `intel/kb-lookup` module NAMESPACE does reach the
//    production `await import('../intel/kb-lookup.js')` (measured: spy calls = 1).
//    This is the opposite of the static-ESM case the campaign has been bitten by
//    twice, because the production call is a DYNAMIC import evaluated at call
//    time. It is why site 3 has an injectable failure at all.
//  * `lookupKbsCached` caches per CVE for 6h, and a DEGRADED answer is cached
//    like any other (measured: 2 fetches for the first call, 0 for the second).
//    So the site-3 control and its injected arm use DIFFERENT CVE ids; reusing
//    one would have let the control's cached result answer the injected arm and
//    made the whole case vacuous.
//  * A rejecting `fetch` does NOT escape `lookupKbsForCve` — it degrades to
//    `source: 'none'`, which is a real answer about an unconsulted catalogue.
//    That is why the site-3 injection targets the lookup function itself rather
//    than the network beneath it, and it is itself a finding: the catalogue
//    layer already conflates "no mapping" with "no answer".
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { Prisma } from '@prisma/client';
import { app } from '../main.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { invalidateTenantCache } from '../lib/tenant.js';
import { testBearer, ensureTestUser, defaultTenantId } from '../../tests/jwt-test-helper.js';
import { autoDispatchScheduled, __setAutoDispatchCoreForTests, WORKER_FAULT_CODE } from '../worker/auto-dispatch.js';
import * as kbLookup from './intel/kb-lookup.js';

const P = Prisma as any;
const SENTINEL = 'be067-injected-db-failure';

/**
 * P2024 (pool timeout) is in BE-060's CLOSED retryable set — a retry converges —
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

const OWN_DEVICE = 'dev_be067_own';
const CLEAN_DEVICE = 'dev_be067_clean';
const ABSENT_DEVICE = 'dev_be067_never_created';
const ABSENT_TASK = 't_be067_never_created';
/** A REAL posture command id, so the result path is genuinely reachable. */
const POSTURE_CMD = 'par_be067_cmd';
/** A REAL scheduled remediation task, so the auto-dispatch due batch is non-empty. */
const SCHEDULED_TASK = 't_be067_sched';
const SETTING_KEY = 'posture_auto_audit';
const CTL_CVE = 'CVE-2099-06711';
/** Site 3's control CVE — its finding starts OPEN, so "was it flipped?" is a real question. */
const CTL_OPEN_CVE = 'CVE-2099-06712';
/** Site 3's injected CVE — a DIFFERENT id, because the catalogue caches per CVE for 6h. */
const INJ_CVE = 'CVE-2099-06713';

let tenantId = '';
let admin = '';
const createdFindings: string[] = [];

async function call(method: 'get' | 'post', path: string, body?: any) {
  const r = await (request(app) as any)[method](path).set('Authorization', admin).send(body ?? {}).timeout({ deadline: 20000 });
  return { status: r.status, body: r.body, text: r.text };
}

/** A minimal valid Lynis report for the posture-ingest route. */
function report(score = 80) {
  return { tool: 'lynis', toolVersion: 'be067', score, passed: 1, failed: 0, warned: 0, findings: [] };
}

async function setSetting(value: string) {
  await prisma.platformSetting.upsert({ where: { key: SETTING_KEY }, update: { value }, create: { key: SETTING_KEY, value } } as any);
}
async function clearSetting() {
  await prisma.platformSetting.deleteMany({ where: { key: SETTING_KEY } });
}

/** A finding on OWN_DEVICE in the given status, carrying the given CVE id. */
async function finding(cveId: string, status: string): Promise<string> {
  const vuln: any = await prisma.vulnerability.create({ data: { cveId, cvss: 5.0, kev: false, description: `be067 ${cveId}` } as any });
  const f: any = await prisma.finding.create({
    data: {
      tenantId, deviceId: OWN_DEVICE, vulnerabilityId: vuln.id,
      status, riskScore: 40,
      evidenceJson: JSON.stringify({ software: { name: 'be067-patched-pkg', version: '2.0' } }),
    } as any,
  });
  createdFindings.push(f.id);
  return f.id;
}

describe('BE-067: five read-silence sites, each with a different lie', () => {
  beforeAll(async () => {
    // A hard failure when the database is absent, never a silent skip.
    expect(await isDbAvailable(), 'test database required - refusing vacuous green').toBe(true);
    expect(String(process.env.DATABASE_URL || ''), 'never the live dev.db').not.toContain('dev.db');

    tenantId = await defaultTenantId();
    await ensureTestUser('be067-admin', 'SuperAdmin', { tenantId });
    admin = testBearer('SuperAdmin', tenantId, 'be067-admin');

    // OWN_DEVICE carries a RESOLVED finding, so `scannerPatchedNames` has a real
    // non-empty answer and the site-4 control is not accidentally empty.
    // CLEAN_DEVICE carries none, so "genuinely empty" is a real answer rather
    // than an accident of an empty database.
    for (const id of [OWN_DEVICE, CLEAN_DEVICE]) {
      try {
        await prisma.device.create({ data: { id, tenantId, hostname: id, os: 'Linux', osVersion: '22.04', arch: 'x64' } as any });
      } catch (e) { console.warn('[be067] device fixture', String(e).slice(0, 120)); }
    }
    await finding(CTL_CVE, 'verified_fixed');   // site 4's non-empty control
    await finding(CTL_OPEN_CVE, 'open');       // site 3's control: "was it flipped?" is real
    await finding(INJ_CVE, 'open');            // site 3's injected arm, its own CVE id

    // A real posture command, or the result path is unreachable (main.ts's own
    // gate answers 404 for an id no table knows) and the site-5 case would be
    // asserting a 503 that a 404 explains.
    try {
      await prisma.postureAuditRequest.upsert({
        where: { id: POSTURE_CMD },
        update: { status: 'running' } as any,
        create: { id: POSTURE_CMD, deviceId: OWN_DEVICE, requestedBy: 'be067', status: 'running' } as any,
      });
    } catch (e) { console.warn('[be067] posture-command fixture', String(e).slice(0, 160)); }

    // A real SCHEDULED task, or the auto-dispatch due batch is empty and the
    // site-2 core is never invoked — which is what a green-but-vacuous run of
    // this file looks like from the outside.
    try {
      await prisma.remediationTask.upsert({
        where: { id: SCHEDULED_TASK },
        update: { status: 'scheduled' } as any,
        create: {
          id: SCHEDULED_TASK, tenantId, deviceId: OWN_DEVICE, action: 'pkg_update',
          paramsJson: JSON.stringify({ pkg: 'be067-sched-pkg', targetVersion: '2.0' }),
          payloadHash: 'be067-sched-hash', status: 'scheduled',
          createdAt: new Date(Date.now() - 600000), updatedAt: new Date(Date.now() - 600000),
        } as any,
      });
    } catch (e) { console.warn('[be067] scheduled-task fixture', String(e).slice(0, 160)); }
    invalidateTenantCache();
  }, 120_000);

  afterEach(() => { __setAutoDispatchCoreForTests(null); vi.restoreAllMocks(); invalidateTenantCache(); });

  afterAll(async () => {
    try {
      await prisma.remediationTask.deleteMany({ where: { id: { in: [SCHEDULED_TASK] } } });
      await prisma.postureAuditRequest.deleteMany({ where: { id: POSTURE_CMD } });
      await prisma.finding.deleteMany({ where: { id: { in: createdFindings } } });
      await prisma.vulnerability.deleteMany({ where: { cveId: { in: [CTL_CVE, CTL_OPEN_CVE, INJ_CVE] } } });
      await prisma.postureAudit.deleteMany({ where: { deviceId: { in: [OWN_DEVICE, CLEAN_DEVICE] } } });
      await prisma.device.deleteMany({ where: { id: { in: [OWN_DEVICE, CLEAN_DEVICE] } } });
      await clearSetting();
    } catch { /* the per-run clone goes with the file */ }
    invalidateTenantCache();
  }, 60_000);

  // ── SITE 1 — the control that FAILS OPEN ────────────────────────────────
  it('posture_auto_audit: a setting that cannot be read refuses the report (503), it does not admit it', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test: the setting read really runs, and an
    // explicitly DISABLED platform still answers the honest refusal. Without
    // this, the 503 below is explained by a gate that never consulted the store.
    await setSetting('false');
    const controlSpy = vi.spyOn(prisma.platformSetting, 'findUnique');
    const disabled = await call('post', `/api/v1/devices/${OWN_DEVICE}/posture`, report());
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the posture_auto_audit read must actually run').toBeGreaterThan(0);
    expect(disabled.status, `a platform that set posture_auto_audit=false must still refuse (body ${JSON.stringify(disabled.body).slice(0, 200)})`).toBe(409);
    expect(disabled.body?.code, 'the honest disabled answer is 409 POSTURE_DISABLED and must be unchanged').toBe('POSTURE_DISABLED');

    // TRAP, DIRECTION ONE: NO setting row at all is the genuinely-absent case,
    // and the documented default is ON. A fix that made "unreadable" and "unset"
    // the same answer would fail here rather than read as a fix.
    await clearSetting();
    const unset = await call('post', `/api/v1/devices/${OWN_DEVICE}/posture`, report());
    expect(unset.status, `an unset posture_auto_audit must still be accepted (body ${JSON.stringify(unset.body).slice(0, 200)})`).toBe(200);

    // TRAP, DIRECTION TWO: an explicitly ENABLED setting still accepts — the
    // same trap from the other side, in case the fix inverted the default.
    await setSetting('true');
    const enabled = await call('post', `/api/v1/devices/${OWN_DEVICE}/posture`, report());
    expect(enabled.status, `posture_auto_audit=true must still accept the report (body ${JSON.stringify(enabled.body).slice(0, 200)})`).toBe(200);
    await clearSetting();

    // THE DEFECT. The operator has DISABLED posture auditing; the store that
    // records that decision cannot be read. The old code answered `true` — the
    // gate reads as ENABLED — and the route went on to store the report and run
    // `verifyPostureRemediations`, whose rule is that a checkId absent from the
    // new findings is VERIFIED. The old answer let an operator's pending posture
    // remediation be marked REMEDIATED by a report the operator asked the
    // platform not to accept.
    const spy = vi.spyOn(prisma.platformSetting, 'findUnique').mockRejectedValue(outage());
    const res = await call('post', `/api/v1/devices/${OWN_DEVICE}/posture`, report());
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `a fail-open control admitted a report its operator had disabled (body ${JSON.stringify(res.body).slice(0, 200)})`).toBe(503);
    expect(res.body?.code, 'the code must be machine-readable so a caller RETRIES instead of believing auditing is on').toBe('DB_UNAVAILABLE');
    // And explicitly NOT the old lie, in either direction.
    expect(res.body?.ok, 'a report was admitted while the control could not be evaluated').toBeUndefined();
    expect(res.body?.auditId, 'an audit row was minted for a control that was never evaluated').toBeUndefined();
    await clearSetting();
  }, 60_000);

  // ── SITE 2 — a refusal relabelled as a worker fault (BOTH arms) ─────────
  it('coreDispatch: a VmrError keeps its own status AND an ordinary Error is still WORKER_CORE_THREW', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test: with the store healthy the real core runs and
    // the scheduled task really is dispatched. A due batch of zero would leave
    // `coreDispatch` uninvoked and every assertion below vacuous — which is
    // exactly what an earlier draft of this file did before it was measured.
    // The control CONSUMES the task (it dispatches it), so every arm below
    // re-arms it; without that, arm one ran against an empty batch and its
    // `workerFault === 0` passed for the wrong reason.
    const rearm = () => prisma.remediationTask.update({
      where: { id: SCHEDULED_TASK },
      data: { status: 'scheduled', updatedAt: new Date(Date.now() - 600000), resultJson: JSON.stringify({}) } as any,
    });
    await rearm();
    const controlSpy = vi.spyOn(prisma.remediationTask, 'findUnique');
    const control = await autoDispatchScheduled(Date.now());
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the dispatch core must really reach the store on a healthy pass').toBeGreaterThan(0);
    expect(control.scanned, 'POSITIVE CONTROL: the due batch must be non-empty, or nothing below is exercised').toBeGreaterThan(0);
    expect(control.workerFault, 'a healthy pass must not report a fault').toBe(0);

    // ARM ONE — a deliberate refusal / retryable outage keeps its own status.
    // `loadTask` sits on `withDb` (BE-066) and is `dispatchTaskCore`'s FIRST
    // statement, so a configured store that cannot be asked arrives here as
    // `VmrError('DB_UNAVAILABLE')`. `DB_UNAVAILABLE` is already in this worker's
    // own `RETRY_CODES`, which is the proof that the intended classification is a
    // retry — and the throw never reached that branch, because the catch
    // relabelled it `WORKER_CORE_THREW` first. `WORKER_CORE_THREW` is not
    // benign: after five attempts it FAILS the task, REOPENS the finding, feeds
    // the breaker and writes `needs_attention`. That is what a 30-minute outage
    // used to do to the whole due batch, on operator-visible evidence.
    await rearm();
    const spy = vi.spyOn(prisma.remediationTask, 'findUnique').mockRejectedValue(outage());
    const out = await autoDispatchScheduled(Date.now() + 120000);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(out.scanned, 'the injected pass must still have work to do, or the classification below is untested').toBeGreaterThan(0);
    expect(out.workerFault, 'a retryable database outage was classified as a deterministic bug in the dispatch core').toBe(0);
    expect(out.workerFaultExhausted, 'an outage reached the fault ceiling, which fails tasks and pages an operator').toBe(0);
    // And nothing was fabricated in the other direction either: the pass is
    // still reported, not swallowed.
    expect(typeof out.dispatched, 'the pass must still report what it dispatched').toBe('number');
    spy.mockRestore();

    // ARM TWO — the direction that REVERSES, and the reason "refuse everything" is
    // the wrong fix. An ordinary `Error` is a genuine crash: it MUST still become
    // the worker-fault class, with its marker, its backoff and its ceiling. A
    // change that routed every throw through `toErrorBody` would have turned a
    // poison task back into the invisible `blocked++` this file's own header says
    // WK-005 was written to end.
    //
    // WHAT IS MEASURED, AND IT CHANGED HOW THIS ARM IS WRITTEN. The obvious
    // injection — make a store call throw a plain `Error` — CANNOT produce an
    // ordinary throw out of `dispatchTaskCore`, and the reason is structural. An
    // AST walk of the function for `AwaitExpression`s with no enclosing
    // `TryStatement` returns sixteen, and not one of them is a bare store call:
    // every store error inside the core is either converted by `withDb` into a
    // `VmrError` (which this fix reclassifies, per arm one) or absorbed by a
    // local `try/catch`. So `coreDispatch`'s `WORKER_CORE_THREW` arm is a
    // DEFENSIVE DEFAULT today, and there is no injectable path to it through the
    // real core.
    //
    // So this arm asserts the half that IS observable and that the fix could
    // have broken: that the code the fallback emits is still the fault class, and
    // the production loop still classifies it as a fault with a durable marker —
    // driven through the worker's own seam, which is the documented way to put a
    // core RESPONSE into this loop. `realCore` is not re-implemented here; the
    // healthy sibling in arm one already proves the real core runs.
    await rearm();
    __setAutoDispatchCoreForTests(async (taskId: string) => (
      taskId === SCHEDULED_TASK
        ? { status: 500, body: { error: `${SENTINEL} dispatch core crashed`, code: WORKER_FAULT_CODE } }
        : { status: 404, body: { error: 'Not found', code: 'NOT_FOUND' } }
    ));
    const out2 = await autoDispatchScheduled(Date.now() + 300000);
    __setAutoDispatchCoreForTests(null);

    expect(out2.scanned, 'the fault arm must still have work to do').toBeGreaterThan(0);
    expect(out2.workerFault, 'the fault class is no longer produced for a crash; refusing everything is the wrong fix').toBe(1);
    expect(out2.workerFaultExhausted, 'a first fault is not an exhaustion').toBe(0);
    const row: any = await prisma.remediationTask.findUnique({ where: { id: SCHEDULED_TASK }, select: { status: true, resultJson: true } });
    const marker = typeof row?.resultJson === 'string' ? JSON.parse(row.resultJson || '{}') : (row?.resultJson || {});
    expect(row?.status, 'a faulted task must STAY scheduled — failing it is what the ceiling is for, not the first attempt').toBe('scheduled');
    expect(marker.autoDispatchFault?.code, 'the fault must carry its durable marker, or it is indistinguishable from a window wait').toBe(WORKER_FAULT_CODE);
    expect(marker.autoDispatchWait, 'a fault must not be recorded as a maintenance-window wait').toBeFalsy();
  }, 60_000);

  // ── SITE 3 — a hole published in a verification evidence bundle ──────────
  it('the KB-to-CVE coherence check omits kbCveMatch when it cannot run, and still refuses to flip the finding', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // The control and the injected arm use DIFFERENT CVE ids on purpose:
    // `lookupKbsCached` caches per CVE for 6h INCLUDING a degraded answer, so a
    // shared id would let the control's cached result answer the injected arm
    // and make the whole case vacuous. Measured, not assumed.
    const ctl = await prisma.finding.findUnique({ where: { id: createdFindings[1] }, select: { id: true } });
    const inj = await prisma.finding.findUnique({ where: { id: createdFindings[2] }, select: { id: true } });
    expect(ctl?.id, 'the control finding fixture must exist, or this case asserts nothing').toBeTruthy();
    expect(inj?.id, 'the injected finding fixture must exist').toBeTruthy();

    // POSITIVE CONTROL, same test: with the lookup healthy the evidence bundle
    // carries a REAL boolean and the finding is NOT flipped, because this KB does
    // not target the fixture CVE. `false` and "absent" are different answers and
    // the control is what tells them apart. The finding starts `open`, so
    // "was it flipped?" is a question with a real answer in both arms.
    const ok = await verifyKbFinding(ctl!.id, CTL_OPEN_CVE);
    expect(ok.status, `the control verify must succeed (body ${JSON.stringify(ok.body).slice(0, 240)})`).toBe(200);
    expect(ok.body?.verified, 'the control must actually verify the installed KB').toBe(true);
    expect(Object.prototype.hasOwnProperty.call(ok.body?.evidence ?? {}, 'kbCveMatch'),
      'the control must carry a REAL kbCveMatch boolean, or "the key is present" proves nothing below').toBe(true);
    expect(ok.body?.evidence?.kbCveMatch, 'the control must be a checked negative for this fixture CVE').toBe(false);
    const ctlAfter: any = await prisma.finding.findUnique({ where: { id: ctl!.id }, select: { status: true } });
    expect(ctlAfter?.status, 'a checked negative must not flip the finding either — this is the control for the flip gate').toBe('open');

    // THE DEFECT. The lookup throws. The old code published
    // `evidence.kbCveMatch = null` — a FIELD in a bundle whose whole purpose is
    // to be a claim about what was checked. Any consumer asking "was the
    // coherence check performed?" read yes, because the key was there.
    //
    // The instrument is `vi.spyOn` on the `intel/kb-lookup` module NAMESPACE,
    // which is measured to reach the production `await import(...)` (spy calls =
    // 1) because that import is DYNAMIC and evaluated at call time. It is NOT
    // `vi.mock`, for the reason in the header. It is NOT a rejecting `fetch`
    // either, and that is measured too: `lookupKbsForCve` catches fetch failures
    // and degrades to `source: 'none'`, so a network fault never reaches this
    // catch at all — which is itself a finding about the catalogue layer, named
    // in the row.
    const lookupSpy = vi.spyOn(kbLookup as any, 'lookupKbsCached').mockRejectedValue(new Error(`${SENTINEL} kb catalogue unavailable`));
    const res = await verifyKbFinding(inj!.id, INJ_CVE);
    expect(lookupSpy.mock.calls.length, 'the injection never reached the lookup, so the answer below proves nothing').toBeGreaterThan(0);

    // The CONTRACT, asserted rather than one particular shape: the bundle must
    // never publish a `kbCveMatch` it did not derive from a completed lookup,
    // and the finding must not be flipped.
    const ev = res.body?.evidence ?? {};
    if (Object.prototype.hasOwnProperty.call(ev, 'kbCveMatch')) {
      expect(ev.kbCveMatch, 'the bundle published a kbCveMatch that no completed lookup produced').toBe(false);
    } else {
      expect(ev.kbCveMatchUnavailable, 'the omitted key must be accompanied by an explicit marker, or the gap is invisible').toBe(true);
      expect(String(ev.note || ''), 'the marker must name the gap in prose an auditor can read').toContain('coherence check could not be performed');
    }
    const after: any = await prisma.finding.findUnique({ where: { id: inj!.id }, select: { status: true } });
    expect(after?.status, 'an unverified coherence check must never flip a finding to verified_fixed').not.toBe('verified_fixed');
    lookupSpy.mockRestore();
  }, 60_000);

  // ── SITE 4 — an empty list published for a store that could not be read ──
  it('the device page answers 503 for an unreadable resolved-findings store, and [] only when it really is empty', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test: the read really runs, and a device with a
    // REAL resolved finding gets a NON-EMPTY answer. An empty control could not
    // distinguish "the store said no" from "the store was never asked".
    invalidateTenantCache();
    const controlSpy = vi.spyOn(prisma.finding, 'findMany');
    const ok = await call('get', `/api/v1/devices/${OWN_DEVICE}`);
    const controlCalls = controlSpy.mock.calls.length;
    controlSpy.mockRestore();

    expect(controlCalls, 'POSITIVE CONTROL: the resolved-findings read must actually run').toBeGreaterThan(0);
    expect(ok.status, `the control request must succeed (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(ok.body?.scannerPatchedNames, 'the control must carry a real non-empty scannerPatchedNames').toContain('be067-patched-pkg');

    // TRAP, DIRECTION ONE: a device with genuinely ZERO resolved findings is an
    // EMPTY ARRAY with 200 — the same shape the defect produced, so without this
    // case the file could not tell the two apart.
    invalidateTenantCache();
    const empty = await call('get', `/api/v1/devices/${CLEAN_DEVICE}`);
    expect(empty.status, `a device with no resolved findings must not be an error (body ${JSON.stringify(empty.body).slice(0, 200)})`).toBe(200);
    expect(empty.body?.scannerPatchedNames, 'the honest empty device must still see an empty array').toEqual([]);

    // TRAP, DIRECTION TWO: a device that does not exist is a 404 and stays one.
    invalidateTenantCache();
    const absent = await call('get', `/api/v1/devices/${ABSENT_DEVICE}`);
    expect(absent.status, 'a device that genuinely does not exist is a 404').toBe(404);
    expect(absent.body?.code).toBe('NOT_FOUND');

    // THE DEFECT. The promise `.catch(() => [])` sat INSIDE the `withDb` primary
    // arm, so the boundary that would have answered 503 never saw the failure.
    // What the page rendered was "this host has no scanner-patched packages" —
    // the context an analyst reads BEFORE re-flagging a backported package.
    invalidateTenantCache();
    const spy = vi.spyOn(prisma.finding, 'findMany').mockRejectedValue(outage());
    const res = await call('get', `/api/v1/devices/${OWN_DEVICE}`);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code, 'the code must be machine-readable so an operator retries instead of believing there are no patches').toBe('DB_UNAVAILABLE');
    expect(res.body?.scannerPatchedNames, 'an unreadable store answered "this host has no scanner-patched packages"').toBeUndefined();
    expect(res.body?.source, 'the demo arm answered a store that could not be read').toBeUndefined();
  }, 60_000);

  // ── SITE 5 — `false` means "no such command", so it is the CONFIDENT answer ─
  it('a posture command result for an unreadable store answers 503, not 404 "Not found"', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // POSITIVE CONTROL, same test: a REAL posture command reaches the handler and
    // is answered 200. Without this the 503 below is unexplained, and without a
    // real row `main.ts`'s own gate answers 404 first — a 404 the handler never
    // sees, which is how an earlier draft of this case passed for the wrong
    // reason.
    const ok = await call('post', `/api/v1/remediations/${POSTURE_CMD}/result`, { exitCode: 1, stdout: 'ok' });
    expect(ok.status, `the control must reach the handler and answer 200 (body ${JSON.stringify(ok.body).slice(0, 200)})`).toBe(200);
    expect(ok.body?.kind, 'the control must be recorded as a posture result').toBe('posture');

    // TRAP, DIRECTION ONE: a command id that genuinely names nothing is a 404.
    // MEASURED, and it matters which layer answers it: `main.ts` resolves the id
    // against the same two tables in its own device gate and answers
    // `{ error: 'Remediation task not found' }` — a 404 with NO `code` — before
    // the route is ever reached. So the honest-absent answer here is asserted by
    // STATUS and by its exact body, and no `code` is asserted for it, because
    // inventing one would be asserting a shape the platform does not produce.
    const absent = await call('post', `/api/v1/remediations/${ABSENT_TASK}/result`, { exitCode: 0, stdout: '' });
    expect(absent.status, `a command id that genuinely names nothing is a 404 and must stay one (body ${JSON.stringify(absent.body).slice(0, 200)})`).toBe(404);
    expect(absent.text, 'the honest absent answer must not be an availability error').toContain('Remediation task not found');

    // THE DEFECT, and it needed BOTH layers. `handlePostureCommandResult`
    // answered `false` when the read threw, and the caller's own `catch {}` in
    // `modules/remediation/routes.ts` would have swallowed a re-throw anyway — so
    // fixing only the inner site would have left the identical 404 standing. A
    // boundary can be correct while the read underneath it is still silent.
    //
    // The rejection is scoped to the HANDLER's call shape (no `select`), because
    // `main.ts` issues the same statement WITH a `select` as part of the device
    // gate. Rejecting both would make the gate 503 and the case would pass
    // without ever reaching the code under test — a positive control in
    // miniature, and the reason the scoping is asserted.
    await prisma.postureAuditRequest.update({ where: { id: POSTURE_CMD }, data: { status: 'running' } as any });
    const seen: any[] = [];
    const spy: any = (vi.spyOn(prisma.postureAuditRequest, 'findUnique') as any).mockImplementation(async (args: any) => {
      seen.push(args);
      if (args && args.select) return { deviceId: OWN_DEVICE } as any; // main.ts gate
      throw outage();                                                 // the handler's read
    });
    const res = await call('post', `/api/v1/remediations/${POSTURE_CMD}/result`, { exitCode: 1, stdout: 'ok' });
    expect(seen.some((a: any) => a && !a.select), 'the handler read must actually have been reached, or the gate answered first').toBe(true);
    expect(spy.mock.calls.length, 'the injection never fired, so the answer below proves nothing').toBeGreaterThan(0);
    expect(res.status, `body ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body?.code, 'the code must be machine-readable so the device RETRIES instead of being told the command never existed').toBe('DB_UNAVAILABLE');
    expect(res.body?.error, 'a 404 was published for a store that could not be asked whether the command exists').not.toBe('Not found');
  }, 60_000);

  // ── COST OF THE FIX, MEASURED BEFORE AND AFTER ───────────────────────────
  it('the posture gate reads once, and the result path issues ONE FEWER availability probe than before', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    // Sites 1 and 4 both DELETE work rather than add it. Site 1's `withDb`
    // performs the SAME single `isDbAvailable()` probe the old guard performed
    // itself, and site 4's fix is a DELETED `.catch()` on a read that was
    // already being issued. A fix that asked the database a NEW question per
    // request would be a regression in its own right, so the count is pinned
    // rather than asserted in prose.
    //
    // The probe COUNT on the posture-ingest path is larger than one and was
    // MEASURED, not assumed (3 on this box): `deviceInTenant`, the tenant
    // pre-filter and `withDb` each probe. What is pinned here is the read this
    // fix is actually about.
    await clearSetting();
    invalidateTenantCache();
    const readSpy = vi.spyOn(prisma.platformSetting, 'findUnique');
    const gate = await call('post', `/api/v1/devices/${OWN_DEVICE}/posture`, report());
    const settingReads = readSpy.mock.calls.length;
    readSpy.mockRestore();

    expect(gate.status, 'the healthy posture ingest must still succeed').toBe(200);
    expect(settingReads, 'the posture_auto_audit read must still happen exactly once per request').toBe(1);

    // Site 5 REMOVED a round-trip rather than adding one: the old code called
    // the UNCACHED `isDbAvailable()` on every posture result, and the env check
    // that replaced it asks the database nothing.
    //
    // The count is pinned as an EXACT number rather than a bound, and the
    // before/after pair was MEASURED during the revert proof on this box rather
    // than reasoned about: 5 probes with the HEAD blob of `posture/routes.ts` in
    // place, 4 with the fix. Four of the five belong to `main.ts`'s own device
    // gate and to `loadTask`'s own `withDb`, both of which this change does not
    // touch; the one that disappeared is the one
    // `handlePostureCommandResult` used to make on its own. A bound such as
    // `<= 5` would pass with the fix entirely absent, so the exact count is used
    // and the revert proof is what makes the number mean something.
    await prisma.postureAuditRequest.update({ where: { id: POSTURE_CMD }, data: { status: 'running' } as any });
    invalidateTenantCache();
    const probe: any = vi.spyOn(prisma as any, '$queryRaw');
    const res = await call('post', `/api/v1/remediations/${POSTURE_CMD}/result`, { exitCode: 1, stdout: 'ok' });
    const probes = probe.mock.calls.length;
    probe.mockRestore();

    expect(res.status, 'the healthy posture result must still be recorded').toBe(200);
    expect(probes, 'the posture result path must issue one availability probe fewer than before the fix (measured 5 -> 4)').toBe(4);
  }, 60_000);
});

/**
 * Drive the real `POST /:id/verify` route for a `patch_install` task carrying the
 * given finding, so the handler's own gates run rather than being bypassed.
 *
 * The KB branch is only reached when the task's `resultJson` carries the agent's
 * `kbPresent=true` marker and a 0 exit code; those are the fixture inputs the
 * route's own comment names as the two-layer rule, so they are set here rather
 * than asserted about. Each call gets a FRESH task id, because the route writes
 * the task terminal and a second verify of the same row would answer 409.
 */
async function verifyKbFinding(findingId: string, cveLabel: string) {
  const taskId = `t_be067_kb_${cveLabel.replace(/[^a-z0-9]/gi, '')}`;
  await prisma.remediationTask.deleteMany({ where: { id: taskId } }).catch(() => {});
  await prisma.remediationTask.create({
    data: {
      id: taskId, tenantId, deviceId: OWN_DEVICE, findingId,
      action: 'patch_install',
      paramsJson: JSON.stringify({ kb: '4577586', pkg: 'be067-patched-pkg', targetVersion: '*' }),
      payloadHash: 'be067-kb-hash',
      status: 'success',
      resultJson: JSON.stringify({ exitCode: 0, stdout: 'wusa ok\nkbPresent=true (Get-HotFix 4577586)' }),
      createdAt: new Date(), updatedAt: new Date(),
    } as any,
  });
  try {
    return await call('post', `/api/v1/remediations/${taskId}/verify`, {});
  } finally {
    await prisma.remediationTask.deleteMany({ where: { id: taskId } }).catch(() => {});
  }
}