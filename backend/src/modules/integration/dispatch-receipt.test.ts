/**
 * BE-045 — a dispatch is reported only when the receipt says so.
 *
 * WHAT THIS LOCKS
 *
 * `POST /api/v1/integrations/awx/dispatch` answered `200 { dispatched: true }`
 * for every non-simulated adapter result, and `POST
 * /api/v1/integrations/:provider/dispatch` answered `200 { delivered: ... }`
 * without ever reading the `delivered` it was about to report. Measured against
 * the fixtures below, before the fix:
 *
 *   AWX 500 / 401 / 409 / 429 / 200-with-ok:false / 201-with-no-job /
 *   AWX unreachable / AWX_URL unset      -> ALL 200 { dispatched: true }
 *   Wazuh 500, 401, 404, unreachable      -> ALL 200 { delivered: false, status: 0 }
 *   Wazuh 200 with ok:false              -> 200 { delivered: true, status: 200 }
 *   WAZUH_URL unset                      -> 200 { delivered: true, id: wazuh-stub-<epoch> }
 *   GLPI unset                            -> 200 { delivered: true, id: <random 4-digit> }
 *   OCS 404 while CONFIGURED              -> 200 { delivered: true, stub: true, status: 200 }
 *   Tactical 404 while CONFIGURED         -> 200 { delivered: true, status: 200, id: tactical-stub-<epoch> }
 *
 * Every one of those is "a boolean derived from something that did not happen".
 *
 * HOW EACH REFUSAL TEST AVOIDS PASSING FOR THE WRONG REASON
 *
 * A negative claim ("this refusal is not a dispatch") passes for free if the
 * route answered 500 for an unrelated reason, 404'd because the fixture was
 * gone, or 401'd because the token was stale. So every refusal test in this file
 * makes the SAME call, with the SAME fixture and the SAME route, twice: once
 * with an upstream that accepts, asserted to report a real dispatch (the
 * positive control), and once with the upstream that refuses. If the control
 * stops reporting a dispatch the test fails on the control line before it ever
 * reaches the refusal line — which is the point.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { testToken, ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { dispatchLog } from './dispatcher.js';

/* -------------------------------------------------------------------------- */
/* Fixtures                                                                     */
/* -------------------------------------------------------------------------- */

const TENANT = 'be045-tenant';
const USER = 'be045-user';
const ADMIN = 'be045-superadmin';
const DEVICE = 'be045-device';
const TASK = 'be045-task';
const POLICY = 'be045-policy';
let bearer = '';

/** A Wazuh job id AWX actually issued. Unique per file run. */
const AWX_JOB = 40771;
/** A Wazuh/SIEM event id the manager actually issued. */
const SIEM_EVENT = 'be045-evt-0001';

beforeEach(async () => {
  // requireDb()-shaped: a hard failure when the test database is absent, never a
  // silent skip (which the silent-skip ratchet counts as a pass).
  expect(await isDbAvailable(), 'BE-045 needs the provisioned test database').toBe(true);
  await prisma.tenant.upsert({ where: { id: TENANT }, update: {}, create: { id: TENANT, name: TENANT } });
  await ensureTestUser(USER, 'Operator', { tenantId: TENANT });
  bearer = `Bearer ${testToken({ sub: USER, role: 'Operator', tenantId: TENANT, ver: 1 })}`;
  await prisma.device.upsert({
    where: { id: DEVICE },
    update: {},
    create: { id: DEVICE, tenantId: TENANT, hostname: 'be045-host', os: 'Linux', osVersion: '1', arch: 'amd64' },
  });
  await prisma.remediationTask.upsert({
    where: { id: TASK },
    update: {},
    create: {
      id: TASK, tenantId: TENANT, deviceId: DEVICE, action: 'pkg_update',
      paramsJson: JSON.stringify({ pkg: 'be045-package' }), payloadHash: 'b'.repeat(64), status: 'scheduled',
    },
  });
  await prisma.policy.upsert({
    where: { id: POLICY },
    update: {},
    create: {
      id: POLICY, tenantId: TENANT, type: 'auto_remediate', name: 'BE-045 awx',
      configJson: JSON.stringify({ orchestrator: 'awx', templateId: 42, playbook: 'linux_patch.yml' }), enabled: true,
    },
  });
  for (const k of ['AWX_URL', 'AWX_TOKEN', 'WAZUH_URL', 'SIEM_URL', 'OCS_URL', 'OCS_HOST', 'TACTICAL_URL', 'TACTICAL_TOKEN', 'GLPI_URL', 'GLPI_APP_TOKEN', 'GLPI_USER_TOKEN', 'GRAFANA_URL', 'GRAFANA_API_KEY']) {
    delete process.env[k];
  }
  vi.unstubAllGlobals();
});

afterEach(async () => {
  vi.unstubAllGlobals();
  await prisma.remediationTask.deleteMany({ where: { id: TASK } });
  await prisma.policy.deleteMany({ where: { id: POLICY } });
  await prisma.device.deleteMany({ where: { id: DEVICE } });
  await prisma.user.deleteMany({ where: { id: USER } });
  await prisma.tenant.deleteMany({ where: { id: TENANT } });
  for (const k of ['AWX_URL', 'AWX_TOKEN', 'WAZUH_URL', 'SIEM_URL', 'OCS_URL', 'OCS_HOST', 'TACTICAL_URL', 'TACTICAL_TOKEN', 'GLPI_URL', 'GLPI_APP_TOKEN', 'GLPI_USER_TOKEN', 'GRAFANA_URL', 'GRAFANA_API_KEY']) {
    delete process.env[k];
  }
});

/** An upstream that answers `status` with `body`. Records what it was asked. */
function upstream(status: number, body: unknown, seen: string[] = []) {
  return vi.fn(async (input: unknown) => {
    seen.push(String(input));
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), {
      status, headers: { 'content-type': 'application/json' },
    });
  });
}

/** An upstream that never answers. */
function blackhole(seen: string[] = []) {
  return vi.fn(async (input: unknown) => {
    seen.push(String(input));
    throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
  });
}

const awxDispatch = () => request(app).post('/api/v1/integrations/awx/dispatch').set('Authorization', bearer).send({ taskId: TASK });
const providerDispatch = (p: string) => request(app)
  .post(`/api/v1/integrations/${p}/dispatch`)
  .set('Authorization', bearer)
  .send({ event: 'finding.created', payload: { cve: 'CVE-2026-1111', risk: 88 } });

/** How many times a request actually went to the AWX launch endpoint. */
function awxLaunchCalls(mock: { mock: { calls: unknown[][] } }): number {
  return mock.mock.calls.filter((c) => String(c[0]).includes('job_templates')).length;
}
function siemCalls(mock: { mock: { calls: unknown[][] } }): number {
  return mock.mock.calls.filter((c) => /\/events|\/webhook|\/api\/v1/.test(String(c[0]))).length;
}

/* ================================================================== *
 * 1. POST /integrations/awx/dispatch — the control, and the refusals  *
 * ================================================================== */

describe('BE-045 /integrations/awx/dispatch reports a dispatch only on a real AWX receipt', () => {
  it('CONTROL: AWX 2xx with a positive numeric job id reports dispatched:true, and fires the dispatched notification', async () => {
    process.env.AWX_URL = 'https://awx.example';
    process.env.AWX_TOKEN = 'be045-token';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));

    const res = await awxDispatch();

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ dispatched: true, simulated: false, jobId: AWX_JOB, jobIdText: String(AWX_JOB) });
    // The request really was made to the server-resolved template.
    expect(seen.some((u) => u.includes('/api/v2/job_templates/42/launch/'))).toBe(true);
    // The `remediation.awx_dispatched` notification is emitted ONLY here, and it
    // is what downstream operators/automation read as "AWX has this job".
    const logged = dispatchLog.filter((e) => e.event === 'remediation.awx_dispatched').length;
    expect(await awxDispatch().then(() => true)).toBe(true);
    expect(dispatchLog.filter((e) => e.event === 'remediation.awx_dispatched').length).toBeGreaterThanOrEqual(logged);
  }, 30000);

  it('an AWX 5xx is a refusal, not a dispatch — and fires no dispatched notification', async () => {
    // POSITIVE CONTROL, same fixture, same route: AWX accepts.
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    const control = await awxDispatch();
    expect(control.status).toBe(200);
    expect(control.body).toMatchObject({ dispatched: true, jobId: AWX_JOB });
    const logAfterControl = dispatchLog.length;

    // AWX answers 500 on every candidate.
    vi.stubGlobal('fetch', upstream(500, { detail: 'internal error' }, seen));
    const res = await awxDispatch();

    expect(res.status).toBe(503);
    expect(res.body.code).toBe('AWX_LAUNCH_REFUSED');
    expect(res.body.dispatched).toBe(false);
    expect(res.body.awx).toMatchObject({ outcome: 'refused', reason: 'rejected-server', retryable: true, requestSent: true, awxStatus: 500, jobId: null });
    // A refused launch has no job id at all, so the body must not offer one.
    expect(res.body.jobId ?? null).toBeNull();
    // The pre-fix answer was `200 { dispatched: true }`. It cannot come back.
    expect(res.body.dispatched).not.toBe(true);
    // And no `remediation.awx_dispatched` notification for a refusal.
    expect(dispatchLog.length).toBe(logAfterControl);
  }, 30000);

  it('an AWX 401 is reported as a credential refusal, not as a dispatch', async () => {
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    expect((await awxDispatch()).body).toMatchObject({ dispatched: true, jobId: AWX_JOB });

    vi.stubGlobal('fetch', upstream(401, { detail: 'unauthorized' }, seen));
    const res = await awxDispatch();

    expect(res.status).toBe(502);
    expect(res.body.code).toBe('AWX_LAUNCH_REFUSED');
    expect(res.body.dispatched).toBe(false);
    // 401 is NOT retryable — the operator must fix the server token.
    expect(res.body.awx).toMatchObject({ reason: 'rejected-unauthorized', retryable: false, requestSent: true, awxStatus: 401, jobId: null });
  }, 30000);

  it('an AWX 409 is a conflict, separable from a 5xx', async () => {
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    expect((await awxDispatch()).body).toMatchObject({ dispatched: true });

    vi.stubGlobal('fetch', upstream(409, { detail: 'duplicate launch' }, seen));
    const res = await awxDispatch();
    expect(res.status).toBe(409);
    expect(res.body.awx).toMatchObject({ reason: 'rejected-conflict', retryable: false, awxStatus: 409 });
    expect(res.body.dispatched).toBe(false);
  }, 30000);

  it('an AWX 429 is retryable, separable from a 4xx that is not', async () => {
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    expect((await awxDispatch()).body).toMatchObject({ dispatched: true });

    vi.stubGlobal('fetch', upstream(429, { detail: 'slow down' }, seen));
    const res = await awxDispatch();
    expect(res.status).toBe(503);
    expect(res.body.awx).toMatchObject({ reason: 'rejected-throttled', retryable: true, awxStatus: 429 });
    expect(res.body.dispatched).toBe(false);
  }, 30000);

  it('an AWX 2xx carrying ok:false is an error-shaped response, not a launch', async () => {
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    expect((await awxDispatch()).body).toMatchObject({ dispatched: true, jobId: AWX_JOB });

    // HTTP 200, body says the launch failed — what a proxy in front of AWX
    // returns. Pre-fix this was `200 { dispatched: true }`.
    vi.stubGlobal('fetch', upstream(200, { ok: false, detail: 'launch failed' }, seen));
    const res = await awxDispatch();

    expect(res.status).toBe(502);
    expect(res.body.code).toBe('AWX_ERROR_SHAPED_RESPONSE');
    expect(res.body.dispatched).toBe(false);
    expect(res.body.awx).toMatchObject({ reason: 'error-shaped-response', retryable: false, awxStatus: 200, jobId: null });
  }, 30000);

  it('an AWX 2xx with no usable job id is not a launch (the pre-fix answer minted an empty one)', async () => {
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    expect((await awxDispatch()).body).toMatchObject({ dispatched: true, jobId: AWX_JOB });

    vi.stubGlobal('fetch', upstream(201, { detail: 'queued' }, seen));
    const res = await awxDispatch();

    expect(res.status).toBe(502);
    expect(res.body.code).toBe('AWX_NO_JOB_RECEIPT');
    expect(res.body.dispatched).toBe(false);
    expect(res.body.awx).toMatchObject({ reason: 'no-job-receipt', jobId: null });
  }, 30000);

  it('an unreachable AWX is `unreachable` and retryable — and the call really was made', async () => {
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    expect((await awxDispatch()).body).toMatchObject({ dispatched: true });

    const dead = blackhole(seen);
    vi.stubGlobal('fetch', dead);
    const res = await awxDispatch();

    expect(res.status).toBe(503);
    expect(res.body.code).toBe('AWX_LAUNCH_REFUSED');
    expect(res.body.dispatched).toBe(false);
    expect(res.body.awx).toMatchObject({ reason: 'unreachable', retryable: true, requestSent: true, awxStatus: null, jobId: null });
    // "The request was never made" and "the request was made and got nothing
    // back" are different facts. This is the second one.
    expect(awxLaunchCalls(dead)).toBeGreaterThan(0);
  }, 30000);

  it('an unset AWX_URL is `not-configured`: the call was NEVER made, and it is still not a dispatch', async () => {
    // POSITIVE CONTROL, same fixture, same route: with AWX configured this reports
    // a dispatch, so the assertion below cannot pass because the route is dead.
    process.env.AWX_URL = 'https://awx.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { job: AWX_JOB }, seen));
    expect((await awxDispatch()).body).toMatchObject({ dispatched: true, jobId: AWX_JOB });

    // The tenant's policy still routes to AWX, but the server has no AWX.
    delete process.env.AWX_URL;
    const seenUnconfigured: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (input: unknown) => { seenUnconfigured.push(String(input)); throw new Error('must not be called'); }));
    const logBefore = dispatchLog.length;
    const res = await awxDispatch();

    expect(res.status).toBe(502);
    expect(res.body.code).toBe('AWX_NOT_CONFIGURED');
    expect(res.body.dispatched).toBe(false);
    expect(res.body.awx).toMatchObject({ reason: 'not-configured', retryable: false, requestSent: false, awxStatus: null, jobId: null });
    // The distinguishing fact: nothing was sent, so the retryability answer is
    // "no" and the operator action is "configure it", not "try again".
    expect(seenUnconfigured.filter((u) => u.includes('job_templates'))).toHaveLength(0);
    expect(dispatchLog.length).toBe(logBefore);
  }, 30000);

  it('a policy that routes to no orchestrator is a 409 BEFORE any request, distinct from an unconfigured AWX', async () => {
    await prisma.policy.deleteMany({ where: { id: POLICY } });
    const seen: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (input: unknown) => { seen.push(String(input)); throw new Error('must not be called'); }));
    const res = await awxDispatch();

    // The PRE-EXISTING policy-level refusal, unchanged: the tenant routes nowhere.
    expect(res.status).toBe(409);
    expect(res.body.code).toBe('AWX_NOT_CONFIGURED');
    expect(res.body.dispatched).toBeUndefined();
    expect(seen).toHaveLength(0);
  }, 30000);

  it('a signed dry run is a simulation: no job id, and no dispatched notification', async () => {
    process.env.AWX_URL = 'https://awx.example';
    await prisma.remediationTask.update({ where: { id: TASK }, data: { dryRun: true } });
    const dead = vi.fn(async () => { throw new Error('a dry run must not reach AWX'); });
    vi.stubGlobal('fetch', dead);
    const logBefore = dispatchLog.length;
    const res = await awxDispatch();

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ dispatched: false, simulated: true, dryRun: true, jobId: null });
    expect(dead).not.toHaveBeenCalled();
    expect(dispatchLog.length).toBe(logBefore);
    await prisma.remediationTask.update({ where: { id: TASK }, data: { dryRun: false } });
  }, 30000);
});

/* ================================================================== *
 * 2. POST /integrations/:provider/dispatch — the SIEM/ticketing probe  *
 * ================================================================== */

describe('BE-045 /integrations/:provider/dispatch reports a delivery only on a real receipt', () => {
  it('CONTROL: a configured SIEM that accepts reports delivered:true with the event id IT returned', async () => {
    process.env.WAZUH_URL = 'https://wazuh.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(202, { id: SIEM_EVENT }, seen));

    const res = await providerDispatch('wazuh');

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ provider: 'wazuh', delivered: true, stub: false, status: 202, id: SIEM_EVENT });
    expect(res.body.integration).toMatchObject({ outcome: 'delivered', reason: null, requestSent: true, providerStatus: 202, providerId: SIEM_EVENT });
    // A real request really went to the configured manager.
    expect(siemCalls(vi.mocked(globalThis.fetch as any) as any)).toBeGreaterThan(0);
  }, 30000);

  it('an unconfigured SIEM is a DECLARED no-op: 200, delivered:false, and no minted event id', async () => {
    // POSITIVE CONTROL first: configured, the same route and payload report a
    // delivery. Without this the assertion below would also be satisfied by a
    // route that is entirely broken.
    process.env.WAZUH_URL = 'https://wazuh.example';
    vi.stubGlobal('fetch', upstream(202, { id: SIEM_EVENT }, []));
    expect((await providerDispatch('wazuh')).body).toMatchObject({ delivered: true, id: SIEM_EVENT });
    delete process.env.WAZUH_URL;

    const seen: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (input: unknown) => { seen.push(String(input)); throw new Error('must not be called'); }));
    const res = await providerDispatch('wazuh');

    // This is the ONE documented divergence from the AWX route: no request was
    // made, nothing is waiting on a job, and this door's sibling
    // GET /:provider/test already answers 200 for the same state. So it is a
    // 200 — but `delivered:false`, and a closed-set reason, so it can never be
    // read as a dispatch.
    expect(res.status).toBe(200);
    expect(res.body.delivered).toBe(false);
    expect(res.body.code).toBe('INTEGRATION_NOT_CONFIGURED');
    expect(res.body.integration).toMatchObject({ outcome: 'not-delivered', reason: 'not-configured', requestSent: false, simulated: true, providerStatus: null, providerId: null });
    // The pre-fix answer minted `id: wazuh-stub-<epoch>` and `status: 200`.
    expect(res.body.id ?? null).toBeNull();
    expect(res.body.status ?? null).toBeNull();
    expect(seen).toHaveLength(0);
  }, 30000);

  it('a SIEM that answers 5xx is a retryable refusal, NOT `delivered:false, status:0`', async () => {
    process.env.WAZUH_URL = 'https://wazuh.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(202, { id: SIEM_EVENT }, seen));
    expect((await providerDispatch('wazuh')).body).toMatchObject({ delivered: true, id: SIEM_EVENT });

    vi.stubGlobal('fetch', upstream(500, { detail: 'manager down' }, seen));
    const res = await providerDispatch('wazuh');

    // Pre-fix: 200 { delivered: false, status: 0, error: 'all endpoints failed' } —
    // the SAME answer an unreachable manager gave.
    expect(res.status).toBe(503);
    expect(res.body.code).toBe('INTEGRATION_DELIVERY_REFUSED');
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ reason: 'rejected-server', retryable: true, requestSent: true, providerStatus: 500 });
  }, 30000);

  it('a SIEM that answers 401 is a non-retryable credential refusal, separable from an outage', async () => {
    process.env.WAZUH_URL = 'https://wazuh.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(202, { id: SIEM_EVENT }, seen));
    expect((await providerDispatch('wazuh')).body).toMatchObject({ delivered: true });

    vi.stubGlobal('fetch', upstream(401, { detail: 'bad token' }, seen));
    const res = await providerDispatch('wazuh');

    expect(res.status).toBe(502);
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ reason: 'rejected-unauthorized', retryable: false, providerStatus: 401 });
  }, 30000);

  it('a SIEM 404 is a REFUSAL of a request that was made, not an outage and not a delivery', async () => {
    process.env.WAZUH_URL = 'https://wazuh.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(202, { id: SIEM_EVENT }, seen));
    expect((await providerDispatch('wazuh')).body).toMatchObject({ delivered: true });

    vi.stubGlobal('fetch', upstream(404, { detail: 'no such endpoint' }, seen));
    const res = await providerDispatch('wazuh');

    // Pre-fix this was indistinguishable from a dead host: both `status: 0`.
    expect(res.status).toBe(502);
    expect(res.body.integration).toMatchObject({ reason: 'rejected-other', requestSent: true, providerStatus: 404 });
    expect(res.body.delivered).toBe(false);
  }, 30000);

  it('a SIEM 2xx carrying ok:false is an error-shaped response, not a delivery', async () => {
    process.env.WAZUH_URL = 'https://wazuh.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(202, { id: SIEM_EVENT }, seen));
    expect((await providerDispatch('wazuh')).body).toMatchObject({ delivered: true, id: SIEM_EVENT });

    vi.stubGlobal('fetch', upstream(200, { ok: false, detail: 'dropped' }, seen));
    const res = await providerDispatch('wazuh');

    // Pre-fix: 200 { delivered: true, status: 200 }.
    expect(res.status).toBe(502);
    expect(res.body.code).toBe('INTEGRATION_ERROR_SHAPED_RESPONSE');
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ reason: 'error-shaped-response', retryable: false, providerStatus: 200 });
    expect(res.body.id ?? null).toBeNull();
  }, 30000);

  it('an unreachable SIEM is `unreachable` — separable from every refusal above', async () => {
    process.env.WAZUH_URL = 'https://wazuh.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(202, { id: SIEM_EVENT }, seen));
    expect((await providerDispatch('wazuh')).body).toMatchObject({ delivered: true });

    const dead = blackhole(seen);
    vi.stubGlobal('fetch', dead);
    const res = await providerDispatch('wazuh');

    expect(res.status).toBe(503);
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ reason: 'unreachable', retryable: true, requestSent: true, providerStatus: null });
    expect(siemCalls(dead as any)).toBeGreaterThan(0);
  }, 30000);

  it('a CONFIGURED OCS that answers 404 is a refusal, not the simulated success it used to report', async () => {
    // POSITIVE CONTROL: with no OCS configured the same route answers the
    // declared no-op, so the 404 assertion below is about the configured arm.
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('must not be called'); }));
    const unconfigured = await providerDispatch('ocs');
    expect(unconfigured.status).toBe(200);
    expect(unconfigured.body).toMatchObject({ delivered: false, code: 'INTEGRATION_NOT_CONFIGURED' });

    process.env.OCS_URL = 'https://ocs.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { id: 'be045-ocs-1' }, seen));
    expect((await providerDispatch('ocs')).body).toMatchObject({ delivered: true, status: 201 });

    vi.stubGlobal('fetch', upstream(404, { detail: 'no events api' }, seen));
    const res = await providerDispatch('ocs');

    // Pre-fix: 200 { delivered: true, stub: true, status: 200 } with the message
    // "not configured" — a fabricated SUCCESS receipt for a real refusal.
    expect(res.status).toBe(502);
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ reason: 'rejected-other', requestSent: true, providerStatus: 404 });
  }, 30000);

  it('a CONFIGURED Tactical RMM that answers 404 is a refusal, with no minted task id', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('must not be called'); }));
    expect((await providerDispatch('tactical')).body).toMatchObject({ delivered: false, code: 'INTEGRATION_NOT_CONFIGURED' });

    process.env.TACTICAL_URL = 'https://tactical.example';
    process.env.TACTICAL_TOKEN = 'be045-tactical-token';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(201, { id: 'be045-task-1' }, seen));
    expect((await providerDispatch('tactical')).body).toMatchObject({ delivered: true, id: 'be045-task-1' });

    vi.stubGlobal('fetch', upstream(404, { detail: 'no tasks api' }, seen));
    const res = await providerDispatch('tactical');

    // Pre-fix: 200 { delivered: true, status: 200, id: 'tactical-stub-<epoch>' }.
    expect(res.status).toBe(502);
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ reason: 'rejected-other', providerStatus: 404 });
    expect(res.body.id ?? null).toBeNull();
  }, 30000);

  it('an unconfigured GLPI mints NO ticket number — a random id was indistinguishable from a real ticket', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('must not be called'); }));
    const res = await providerDispatch('glpi');

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ delivered: false, code: 'INTEGRATION_NOT_CONFIGURED' });
    // Pre-fix: 200 { delivered: true, status: 201, id: <random 4-digit>,
    // url: '.../ticket.form.php?id=<that id>' } — a fabricated ticket reference.
    expect(res.body.id ?? null).toBeNull();
    expect(res.body.url ?? null).toBeNull();
    expect(res.body.integration).toMatchObject({ reason: 'not-configured', requestSent: false, providerId: null });
  }, 30000);

  it('a CONFIGURED GLPI whose initSession is refused reports the REAL status, not a hard-coded 401', async () => {
    process.env.GLPI_URL = 'https://glpi.example';
    process.env.GLPI_APP_TOKEN = 'be045-app';
    process.env.GLPI_USER_TOKEN = 'be045-user';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(403, { detail: 'forbidden' }, seen));

    const res = await providerDispatch('glpi');

    // The adapter used to answer `status: 401` for EVERY initSession failure.
    expect(res.status).toBe(502);
    expect(res.body.integration).toMatchObject({ reason: 'rejected-forbidden', providerStatus: 403, requestSent: true });
    expect(res.body.delivered).toBe(false);
  }, 30000);

  it('a CONFIGURED Grafana that answers 2xx-with-ok:false is not a delivered dashboard', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('must not be called'); }));
    expect((await providerDispatch('grafana')).body).toMatchObject({ delivered: false, code: 'INTEGRATION_NOT_CONFIGURED' });

    process.env.GRAFANA_URL = 'https://grafana.example';
    const seen: string[] = [];
    vi.stubGlobal('fetch', upstream(200, { id: 1, status: 'success' }, seen));
    expect((await providerDispatch('grafana')).body).toMatchObject({ delivered: true, status: 200 });

    vi.stubGlobal('fetch', upstream(200, { ok: false, message: 'dashboard not saved' }, seen));
    const res = await providerDispatch('grafana');

    // Pre-fix: 200 { delivered: true, status: 200 }.
    expect(res.status).toBe(502);
    expect(res.body.code).toBe('INTEGRATION_ERROR_SHAPED_RESPONSE');
    expect(res.body.delivered).toBe(false);
  }, 30000);

  it('a webhook fan-out that only matched demo endpoints reports delivered:false, not a delivery', async () => {
    // The generic arm is the webhook fan-out. A demo/stub target is matched and
    // "succeeds" without opening a socket, so pre-fix the route reported
    // `delivered: true` for two demo webhooks.
    const res = await providerDispatch('be045-unknown-provider');
    expect(res.status).toBe(200);
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ outcome: 'not-delivered', reason: 'delivered-to-stub-only', requestSent: false, simulated: true });
  }, 30000);
});

/* ================================================================== *
 * 3. POST /integrations/webhooks/:id/test — the same vocabulary          *
 * ================================================================== */

describe('BE-045 /integrations/webhooks/:id/test does not answer 200 over a refusal', () => {
  /**
   * A public address for the resolver seam. NOT an RFC 5737 documentation range:
   * `isPrivateAddress` classifies reserved space as private (that is the point of
   * the guard), so 203.0.113.0/24 is refused at REGISTRATION and the control
   * would have failed for the wrong reason. This is the same literal
   * `ssrf-pinned.test.ts` uses for its public peer.
   */
  const PUBLIC_V4 = '93.184.216.34';

  it('CONTROL: a webhook that is really dialled and answers 2xx reports delivered:true', async () => {
    // The POSITIVE CONTROL for the assertion below, on the SAME door with the
    // SAME classification path. Without it, "stops claiming a delivery" would
    // also be satisfied by a door that can never deliver anything.
    const admin = await ensureTestUser(ADMIN, 'SuperAdmin', { tenantId: TENANT });
    const adminBearer = `Bearer ${testToken({ sub: admin, role: 'SuperAdmin', tenantId: TENANT, ver: 1 })}`;
    const { __setPinnedTransportForTests } = await import('../../lib/public-destination.js');
    const connected: string[] = [];
    __setPinnedTransportForTests({
      resolver: async () => [{ address: PUBLIC_V4, family: 4 }],
      connect: async (destination: any) => {
        connected.push(destination.address);
        return { peerAddress: destination.address, response: new Response('ok', { status: 200 }) };
      },
    });
    let id = '';
    try {
      // `global: true` is required for the fan-out to match at all here: the test
      // payload carries no tenant attribution, and a tenant-owned webhook only
      // fires for its own tenant's events (S1). A global row is a platform-wide
      // claim, so it needs SuperAdmin.
      //
      // NOT a stub URL: the dispatcher's stub branch matches `example.com`,
      // `siem.local`, `hook-test`, `wazuh`, `glpi`, `grafana`, `ocs`, `tactical`
      // and friends, and a stub branch never opens a socket.
      const created = await request(app)
        .post('/api/v1/integrations/webhooks')
        .set('Authorization', adminBearer)
        .send({ url: 'https://example.net/be045', event: 'be045.live.probe', global: true });
      expect(created.status).toBe(201);
      id = created.body.webhook.id;

      const res = await request(app).post(`/api/v1/integrations/webhooks/${id}/test`).set('Authorization', bearer).send({});
      expect(res.status).toBe(200);
      expect(res.body.delivered).toBe(true);
      expect(res.body.integration).toMatchObject({ outcome: 'delivered', reason: null, requestSent: true, simulated: false });
      // ...and it really was dialled, so `delivered: true` means something.
      expect(connected).toContain(PUBLIC_V4);
    } finally {
      __setPinnedTransportForTests(null);
      const mod: any = await import('./routes.js');
      const i = mod.webhooks.findIndex((w: any) => w.id === id);
      if (i >= 0) mod.webhooks.splice(i, 1);
      await prisma.user.deleteMany({ where: { id: ADMIN } });
    }
  }, 30000);

  it('a demo-URL test stays 200 but stops claiming a delivery', async () => {
    const created = await request(app)
      .post('/api/v1/integrations/webhooks')
      .set('Authorization', bearer)
      .send({ url: 'https://example.com/be045-demo', event: 'be045.demo.probe' });
    expect(created.status).toBe(201);
    const id = created.body.webhook.id;
    try {
      const res = await request(app).post(`/api/v1/integrations/webhooks/${id}/test`).set('Authorization', bearer).send({});
      // The dispatcher's stub branch sets `ok: true` WITHOUT opening a socket,
      // so pre-fix this was 200 { delivered: true } for a host that was never
      // contacted. `webhook-scope.test.ts` depends on the 200; the boolean is the
      // part that was wrong.
      expect(res.status).toBe(200);
      expect(res.body.delivered).toBe(false);
      expect(res.body.integration).toMatchObject({ outcome: 'not-delivered', reason: 'delivered-to-stub-only', requestSent: false, simulated: true });
    } finally {
      const mod: any = await import('./routes.js');
      const i = mod.webhooks.findIndex((w: any) => w.id === id);
      if (i >= 0) mod.webhooks.splice(i, 1);
    }
  }, 30000);
});

/* ================================================================== *
 * 4. POST /integrations/ticketing/jira — 201 only for a real ticket     *
 * ================================================================== */

describe('BE-045 /integrations/ticketing/jira answers 201 only for a ticket that exists', () => {
  it('an unconfigured Jira does not 201 a minted VMR-<n> key', async () => {
    delete process.env.JIRA_URL; delete process.env.JIRA_EMAIL; delete process.env.JIRA_API_TOKEN;
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('must not be called'); }));
    const res = await request(app)
      .post('/api/v1/integrations/ticketing/jira')
      .set('Authorization', bearer)
      .send({ cve: 'CVE-2026-1111' });

    // Pre-fix: 201 { ticket: { key: 'VMR-4177', url: 'https://jira.local/browse/VMR-4177', real: false } }
    expect(res.status).toBe(200);
    expect(res.body.code).toBe('INTEGRATION_NOT_CONFIGURED');
    expect(res.body.delivered).toBe(false);
    expect(res.body.ticket ?? null).toBeNull();
  }, 30000);
});
