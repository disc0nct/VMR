import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { defaultTenantId, ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { requireDb } from "../../../tests/require-db.js";

/**
 * The shape of a REFUSAL is a contract, not a style.
 *
 * The rule every test here enforces: a body a client cannot distinguish from
 * success is a defect, and a refusal that reads as "nothing to do" is the
 * dangerous one - because the operator then believes work was skipped by
 * decision rather than by failure.
 *
 * Four things used to be indistinguishable on this route, and each has its own
 * test below:
 *
 *   1. refused BY the policy  vs  the policy store could not be evaluated
 *      (a 409 that names the policy, vs a retryable 503 - never the 404 that a
 *      store outage used to produce for a policy that exists)
 *   2. the tenant is not permitted  vs  the policy does not exist
 *      (both 404, with the SAME body: a 403 or a distinct message would
 *      disclose that the id exists in another tenant)
 *   3. the AWX call was never made  vs  it was made and refused
 *   4. AWX is down  vs  AWX refused a job
 *
 * Every test drives the real Express app against the real store. The only
 * substitution is the AWX endpoint itself, through a `fetch` stub.
 */

const ADMIN_ROLE = 'SuperAdmin';
const OPERATOR_ROLE = 'Operator';

/** The legacy `error` + stable `code` envelope the terminal funnel produces. */
function expectFlatEnvelope(res: { status: number; body: any }): void {
  expect(typeof res.body, `body for ${res.status}`).toBe('object');
  expect(typeof res.body.error, `error text for ${res.status}: ${JSON.stringify(res.body)}`).toBe('string');
  expect(res.body.error.length, 'an empty error string tells a client nothing').toBeGreaterThan(0);
  expect(typeof res.body.code, `stable code for ${res.status}: ${JSON.stringify(res.body)}`).toBe('string');
  expect(res.body.code.length).toBeGreaterThan(0);
}

const admin = () => `Bearer ${testToken({ sub: 'test-superadmin', role: ADMIN_ROLE, tenantId: 't_default', ver: 1 })}`;
const uid = () => `no-such-policy-${Math.random().toString(36).slice(2, 8)}`;

// Round-6 uniform error shape: policy errors keep the legacy `error` text and
// gain the stable `code` field used by the rest of the API.
describe('policy error shape (404 NOT_FOUND + 400 VALIDATION)', () => {
  beforeEach(async () => {
    await requireDb('policy/error-shape.test.ts');
    await ensureTestUser('test-superadmin', ADMIN_ROLE);
  });

  it('PATCH /policies/:missing -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).patch(`/api/v1/policies/${uid()}`).set('Authorization', admin()).send({ name: 'x' });
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('DELETE /policies/:missing -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).delete(`/api/v1/policies/${uid()}`).set('Authorization', admin());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('POST /policies/:missing/trigger -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app)
      .post(`/api/v1/policies/${uid()}/trigger`)
      .set('Authorization', admin())
      .send({ limit: 'user-virtualbox' });
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Policy not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('POST /policies with a validation failure -> 400 VALIDATION', async () => {
    const r = await request(app).post('/api/v1/policies').set('Authorization', admin()).send({ type: 'scan_freq' });
    expect(r.status).toBe(400);
    expect(typeof r.body.error).toBe('string');
    expect(r.body.code).toBe('VALIDATION');
  });
});

/* -------------------------------------------------------------------------- */
/* Conflation 1: refused BY the policy vs the policy store could not be read    */
/* -------------------------------------------------------------------------- */

describe('policy trigger: a store outage is not a policy that does not exist', () => {
  let tag = '';
  let tenant = '';
  let user = '';
  let policy = '';

  beforeEach(async () => {
    await requireDb('policy/error-shape.test.ts store outage');
    tag = randomUUID().replace(/-/g, '').slice(0, 12);
    tenant = `p1shape-tenant-${tag}`;
    user = `p1shape-user-${tag}`;
    policy = `p1shape-policy-${tag}`;
    await prisma.tenant.create({ data: { id: tenant, name: tenant } });
    await ensureTestUser(user, OPERATOR_ROLE, { tenantId: tenant });
    await prisma.policy.create({
      data: {
        id: policy,
        tenantId: tenant,
        type: 'auto_remediate',
        name: 'P1 Task 12 store-outage shape',
        configJson: JSON.stringify({ orchestrator: 'awx', templateId: 42, limit: 'shape-host-a', extraVars: { pkg: 'fixture-package' } }),
        enabled: true,
      } as any,
    });
    process.env.AWX_URL = 'https://awx.example';
    process.env.AWX_TOKEN = 'test-token';
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    delete process.env.AWX_URL;
    delete process.env.AWX_TOKEN;
    await prisma.policy.deleteMany({ where: { id: policy } }).catch(() => {});
    // BE-055: the audit events for this policy STAY. `policy` is a fresh random
    // id per test, so the `findMany({targetId: policy})` above already only ever
    // sees this test's own events and the delete bought nothing — while removing
    // rows from the middle of a hash chain, which is the tamper
    // `GET /audit/verify` reports. (Verified by running the file alone and
    // reading the chain: it leaves it intact either way, so this is removing a
    // latent version of the BE-055 break, not fixing an observed one.)
    await prisma.user.deleteMany({ where: { id: user } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: tenant } }).catch(() => {});
  });

  function op() {
    return `Bearer ${testToken({ sub: user, role: OPERATOR_ROLE, tenantId: tenant, ver: 1 })}`;
  }

  it('answers 503 DB_UNAVAILABLE when the policy read throws, and never the 404 of a missing policy', async () => {
    // Positive control FIRST: the same request with a healthy store does not
    // answer 503, so the 503 below is provably caused by the injected failure
    // and not by a route that is simply broken.
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ job: 88 }), { status: 201, headers: { 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    const healthy = await request(app).post(`/api/v1/policies/${policy}/trigger`).set('Authorization', op()).send({});
    expect(healthy.status).toBe(200);
    expect(healthy.body.triggered).toBe(true);
    expect(fetchMock).toHaveBeenCalled();

    // The store now fails. This is an INFRASTRUCTURE fault, and the old
    // `withDb` fallback answered `404 Policy not found` for a policy that
    // exists - an outage that read as "this policy does not apply", and
    // therefore as nothing to do.
    const spy = vi.spyOn(prisma.policy, 'findUnique').mockRejectedValueOnce(new Error('fixture: policy store unavailable'));
    const broken = await request(app).post(`/api/v1/policies/${policy}/trigger`).set('Authorization', op()).send({});
    expect(spy).toHaveBeenCalled();
    expect(broken.status).toBe(503);
    expect(broken.body.code).toBe('DB_UNAVAILABLE');
    expectFlatEnvelope(broken);
    expect(broken.body.code).not.toBe('NOT_FOUND');
    expect(broken.body.triggered).not.toBe(true);
    // No launch was attempted, so the refusal says so.
    expect(broken.body.awx).toMatchObject({ requestSent: false, jobId: null });

    // And the missing-policy 404 is still exactly what a missing policy says.
    const missing = await request(app).post(`/api/v1/policies/${uid()}/trigger`).set('Authorization', op()).send({});
    expect(missing.status).toBe(404);
    expect(missing.body.code).toBe('NOT_FOUND');
  }, 30000);

  it("records a REFUSAL in the audit trail, never a `playbook_triggered` event for a launch that failed", async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'nope' }), { status: 500, headers: { 'content-type': 'application/json' } })));
    const res = await request(app).post(`/api/v1/policies/${policy}/trigger`).set('Authorization', op()).send({});
    expect(res.status).toBe(503);

    const events: any[] = await prisma.auditEvent.findMany({ where: { targetId: policy }, orderBy: { createdAt: 'asc' } });
    const actions = events.map((e) => String(e.action));
    // A `policy.playbook_triggered` entry here is the false operational state
    // BE-020 describes: the trail would say the playbook ran.
    expect(actions).not.toContain('policy.playbook_triggered');
    expect(actions).toContain('policy.playbook_launch_refused');
    const refusal = events.find((e) => String(e.action) === 'policy.playbook_launch_refused')!;
    let after: any = null;
    try { after = typeof refusal.afterJson === 'string' ? JSON.parse(refusal.afterJson) : refusal.afterJson; } catch { after = null; }
    expect(after).toMatchObject({ reason: 'rejected-server', awxStatus: 500, retryable: true, requestSent: true });
  }, 30000);
});

/* -------------------------------------------------------------------------- */
/* Conflation 2: not permitted vs does not exist (no existence disclosure)      */
/* -------------------------------------------------------------------------- */

describe("policy trigger: another tenant's policy is indistinguishable from a missing one", () => {
  let mine = '';
  let theirs = '';
  let otherTenant = '';
  let callerTenant = '';
  let caller = '';

  beforeEach(async () => {
    await requireDb('policy/error-shape.test.ts cross-tenant');
    const tag = randomUUID().replace(/-/g, '').slice(0, 12);
    mine = `p1shape-mine-${tag}`;
    theirs = `p1shape-theirs-${tag}`;
    otherTenant = `p1shape-other-${tag}`;
    // The seeded default tenant's REAL id: 't_default' is a legacy sentinel, not
    // a row, and Policy.tenantId is a foreign key.
    callerTenant = await defaultTenantId();
    caller = `p1shape-caller-${tag}`;
    await ensureTestUser(caller, OPERATOR_ROLE, { tenantId: callerTenant });
    await prisma.tenant.create({ data: { id: otherTenant, name: otherTenant } });
    await prisma.policy.create({
      data: { id: mine, tenantId: callerTenant, type: 'auto_remediate', name: 'mine', configJson: JSON.stringify({ orchestrator: 'awx', templateId: 42, limit: 'host-x' }), enabled: true } as any,
    });
    await prisma.policy.create({
      data: { id: theirs, tenantId: otherTenant, type: 'auto_remediate', name: 'theirs', configJson: JSON.stringify({ orchestrator: 'awx', templateId: 42, limit: 'host-y' }), enabled: true } as any,
    });
    process.env.AWX_URL = 'https://awx.example';
  });

  afterEach(async () => {
    vi.unstubAllGlobals();
    delete process.env.AWX_URL;
    delete process.env.AWX_TOKEN;
    await prisma.policy.deleteMany({ where: { id: { in: [mine, theirs] } } }).catch(() => {});
    // BE-055: the audit events for these policies STAY — see the note on the
    // same delete in the other `afterEach` above. This one was missed by the
    // first pass of this fix and is caught by the guard, not by reading: it
    // refused the delete and failed the file. `mine`/`theirs` are fresh random
    // ids per test, so every assertion in this block scopes by them and the
    // delete bought nothing while removing rows from the middle of the chain.
    await prisma.user.deleteMany({ where: { id: caller } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: otherTenant } }).catch(() => {});
  });

  it('answers both with the same 404 body and makes no launch attempt for either', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ job: 5 }), { status: 201, headers: { 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    // A non-SuperAdmin caller, so the tenant guard is the thing under test.
    const bearer = `Bearer ${testToken({ sub: caller, role: OPERATOR_ROLE, tenantId: callerTenant, ver: 1 })}`;
    const missing = uid();

    const foreign = await request(app).post(`/api/v1/policies/${theirs}/trigger`).set('Authorization', bearer).send({});
    const absent = await request(app).post(`/api/v1/policies/${missing}/trigger`).set('Authorization', bearer).send({});

    // Positive control: the caller's OWN policy is launchable, so the 404s
    // above are the tenant guard and not a route that refuses everything.
    const own = await request(app).post(`/api/v1/policies/${mine}/trigger`).set('Authorization', bearer).send({});
    expect(own.status).toBe(200);
    expect(own.body.triggered).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    expect(foreign.status).toBe(404);
    expect(absent.status).toBe(404);
    // Identical bodies: a different status, a different message, or a 403 would
    // disclose that `theirs` exists in some other tenant.
    expect(foreign.body).toEqual(absent.body);
    expectFlatEnvelope(foreign);
    expect(foreign.body.code).toBe('NOT_FOUND');
    // Nothing was launched for either, so the answer carries no job and no
    // `triggered` flag a client could read as success.
    expect(foreign.body.triggered).not.toBe(true);
  }, 30000);
});
