import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { app } from '../main.js';
import { prisma, isDbAvailable } from './prisma.js';
import { ensureTestUser, testToken } from '../../tests/jwt-test-helper.js';
import { invalidateTenantCache, resolveTenantScope } from './tenant.js';
import { requireDb } from '../../tests/require-db.js';

/**
 * P1 Task 5 — tenant scope is a TYPED result, and `unresolved` is not a licence
 * to serve the platform.
 *
 * The defect this pins: `currentTenantId()` returns `string | null`, and every
 * list/aggregate boundary read it as `if (tenantId) where.tenantId = tenantId`.
 * `null` therefore silently removed the tenant predicate. `null` covers two
 * unrelated states — an authorized SuperAdmin platform view, and a claim that
 * names no tenant row (or a tenant lookup that failed) — so a request whose
 * tenant could not be identified was answered with EVERY tenant's data.
 *
 * `resolveTenantScope` makes the three answers three different types, so a
 * route can only drop its tenant predicate after destructuring a `platform`
 * scope, which only an explicit SuperAdmin decision produces.
 *
 * Fixture principals: P1 Task 3 made session resolution read the CURRENT user
 * row, so tokens are minted with `testToken` against a row `ensureTestUser`
 * created. The only thing deliberately wrong in the failing fixture is the
 * TENANT CLAIM — the user, the session version and the role are all valid, so
 * a 401 here would mean the fixture is broken rather than the scope.
 */
const uid = () => randomUUID().slice(0, 8);

let ids: {
  tenantA: string;
  tenantB: string;
  userA: string;
  userSA: string;
  deviceA: string;
  deviceB: string;
  vulnA: string;
  vulnB: string;
  findingA: string;
  findingB: string;
};

/** A claim that names no tenant, and has never named one. */
let ghostClaim: string;

const AUTH = 'Operator';

async function seed(): Promise<void> {
  ids = {
    tenantA: `t5a-${uid()}`,
    tenantB: `t5b-${uid()}`,
    userA: `t5-op-${uid()}`,
    userSA: `t5-sa-${uid()}`,
    deviceA: `dev-t5-a-${uid()}`,
    deviceB: `dev-t5-b-${uid()}`,
    vulnA: `vuln-t5-a-${uid()}`,
    vulnB: `vuln-t5-b-${uid()}`,
    findingA: `fnd-t5-a-${uid()}`,
    findingB: `fnd-t5-b-${uid()}`,
  };
  ghostClaim = `t5-ghost-${uid()}`;
  await prisma.tenant.createMany({ data: [{ id: ids.tenantA, name: ids.tenantA }, { id: ids.tenantB, name: ids.tenantB }] } as any);
  // ensureTestUser gives the principal a REAL row at the default tenant, so the
  // session check (role + enabled + sessionVersion) passes for every token below.
  await ensureTestUser(ids.userA, 'Operator');
  await ensureTestUser(ids.userSA, 'SuperAdmin');
  await prisma.device.createMany({
    data: [
      { id: ids.deviceA, tenantId: ids.tenantA, hostname: `t5-a-${uid()}`, os: 'Linux', osVersion: '2099', arch: 'x64' },
      { id: ids.deviceB, tenantId: ids.tenantB, hostname: `t5-b-${uid()}`, os: 'Linux', osVersion: '2099', arch: 'x64' },
    ] as any,
  });
  await prisma.vulnerability.createMany({
    data: [{ id: ids.vulnA, cveId: `CVE-2099-T5A${uid().toUpperCase()}` }, { id: ids.vulnB, cveId: `CVE-2099-T5B${uid().toUpperCase()}` }] as any,
  });
  await prisma.finding.createMany({
    data: [
      { id: ids.findingA, tenantId: ids.tenantA, deviceId: ids.deviceA, vulnerabilityId: ids.vulnA, status: 'open', riskScore: 91 },
      { id: ids.findingB, tenantId: ids.tenantB, deviceId: ids.deviceB, vulnerabilityId: ids.vulnB, status: 'open', riskScore: 93 },
    ] as any,
  });
  invalidateTenantCache();
}

async function sweep(): Promise<void> {
  // `requireDb`, NOT `if (!(await isDbAvailable())) return;`. Two reasons this one
  // mattered more than a plain skip.
  //
  // First, it is UNCOUNTED: the silent-skip ratchet does not walk helper bodies,
  // so this site never appeared in its census and no wave could drive it down.
  //
  // Second, and worse, a silent return from `sweep()` means the FIXTURE'S CLEANUP
  // did not happen while the tests went on to run against rows the previous run
  // left behind. A skip in a test body costs one case; a skip in the teardown
  // silently changes what every later case in the file observes. And
  // `isDbAvailable()` returns false for a mere "database is locked", so a
  // contended box quietly disabled this file's cleanup.
  await requireDb('lib/tenant-scope.test.ts: sweep()');
  try {
    await prisma.finding.deleteMany({ where: { id: { in: [ids.findingA, ids.findingB] } } });
    await prisma.vulnerability.deleteMany({ where: { id: { in: [ids.vulnA, ids.vulnB] } } });
    await prisma.device.deleteMany({ where: { id: { in: [ids.deviceA, ids.deviceB] } } });
    await prisma.tenant.deleteMany({ where: { id: { in: [ids.tenantA, ids.tenantB] } } });
    await prisma.user.deleteMany({ where: { id: { in: [ids.userA, ids.userSA] } } });
  } catch {}
  invalidateTenantCache();
}

/** Bearer for the unresolved-scope principal: valid session, unresolvable tenant. */
function unresolvedBearer(): string {
  return `Bearer ${testToken({ sub: ids.userA, role: AUTH, tenantId: ghostClaim })}`;
}
function tenantBearer(tenantId: string, role = AUTH, sub = ids.userA): string {
  return `Bearer ${testToken({ sub, role, tenantId })}`;
}

/** Every read boundary that used to read `null` as "no predicate". */
const SCOPED_READS = [
  '/api/v1/findings',
  '/api/v1/remediations',
  '/api/v1/lifecycle/summary',
  '/api/v1/reports/summary',
  '/api/v1/reports/compliance',
  '/api/v1/reports/trends',
  '/api/v1/lifecycle/horizons',
  '/api/v1/scans',
  '/api/v1/integrations/webhooks',
  '/api/v1/integrations/dispatches',
];

beforeEach(async () => {
  expect(await isDbAvailable(), 'test.db required').toBe(true);
  await seed();
});
afterEach(async () => { await sweep(); });
afterEach(() => { vi.restoreAllMocks(); });

describe('resolveTenantScope discriminates the three scope outcomes', () => {
  it('a resolvable claim is a tenant scope, a ghost claim is unresolved, and only an explicit platform decision is platform', async () => {
    const tenant = await resolveTenantScope({ user: { role: AUTH, tenantId: ids.tenantA } });
    expect(tenant.kind).toBe('tenant');
    expect(tenant.tenantId).toBe(ids.tenantA);

    // Same ghost claim, WITHOUT the platform opt-in: fail closed even for SuperAdmin.
    const unresolved = await resolveTenantScope({ user: { role: 'SuperAdmin', tenantId: ghostClaim } });
    expect(unresolved.kind).toBe('unresolved');
    expect(unresolved.tenantId).toBeNull();
    expect(unresolved.reason).toMatch(new RegExp(ghostClaim));

    // The opt-in, on a SuperAdmin, is the ONLY thing that produces `platform`.
    const platform = await resolveTenantScope({ user: { role: 'SuperAdmin', tenantId: ghostClaim } }, { allowPlatform: true });
    expect(platform.kind).toBe('platform');
    expect(platform.tenantId).toBeNull();

    // ...and the opt-in is not a licence for a non-platform role.
    const notSuper = await resolveTenantScope({ user: { role: 'Operator', tenantId: ghostClaim } }, { allowPlatform: true });
    expect(notSuper.kind).toBe('unresolved');
  }, 30000);

  it('a tenant lookup failure is unresolved, never platform', async () => {
    const spy = vi.spyOn(prisma.tenant, 'findFirst').mockRejectedValue(new Error('tenant table unreachable'));
    try {
      const scope = await resolveTenantScope({ user: { role: 'SuperAdmin', tenantId: ids.tenantA } }, { allowPlatform: true });
      expect(scope.kind).toBe('unresolved');
      expect(scope.tenantId).toBeNull();
    } finally {
      spy.mockRestore();
    }
  }, 30000);
});

describe('unresolved scope is never converted into a global read', () => {
  for (const path of SCOPED_READS) {
    it(`GET ${path} answers a controlled failure and discloses nothing`, async () => {
      const res = await request(app).get(path).set('Authorization', unresolvedBearer());
      expect([404, 503], `${path} -> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`).toContain(res.status);
      // The whole platform is not on offer: no tenant-B identity anywhere.
      const body = JSON.stringify(res.body);
      expect(body).not.toContain(ids.tenantB);
      expect(body).not.toContain(ids.deviceB);
      expect(body).not.toContain(ids.findingB);
    }, 30000);
  }

  it('write boundaries refuse before any mutation', async () => {
    for (const [path, body] of [
      ['/api/v1/findings/bulk', { ids: [ids.findingB], action: 'dismiss' }],
      ['/api/v1/remediations/bulk-create', { findingIds: [ids.findingB] }],
      ['/api/v1/integrations/webhooks', { url: 'https://example.test/hook', event: 'finding.created' }],
      ['/api/v1/lifecycle/exceptions', {
        deviceId: ids.deviceB,
        state: 'compensated',
        reason: 'isolated VLAN, replacement booked',
        owner: 'infra',
        expiresAt: new Date(Date.now() + 30 * 86400000).toISOString(),
      }],
    ] as const) {
      const res = await request(app).post(path).set('Authorization', unresolvedBearer()).send(body as any);
      expect([404, 503], `${path} -> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`).toContain(res.status);
      expect(JSON.stringify(res.body)).not.toContain(ids.findingB);
    }
    // Neither tenant-B finding moved, and no exception was filed against the
    // tenant-B host (the old `|| 't_default'` stamp let an unknown claim write
    // against a default-tenant device).
    const f = await prisma.finding.findUnique({ where: { id: ids.findingB }, select: { status: true } });
    expect(f?.status).toBe('open');
    const exc = await prisma.eolException.count({ where: { deviceId: { in: [ids.deviceA, ids.deviceB] } } });
    expect(exc).toBe(0);
  }, 30000);
});

describe('a resolvable tenant scope still serves exactly that tenant', () => {
  it('findings reads tenant A rows and hides tenant B rows', async () => {
    const res = await request(app).get('/api/v1/findings').set('Authorization', tenantBearer(ids.tenantA));
    expect(res.status).toBe(200);
    const ids_ = (res.body.findings || []).map((f: any) => f.id);
    expect(ids_).toContain(ids.findingA);
    expect(ids_).not.toContain(ids.findingB);
  }, 30000);

  it('the same principal with tenant B sees the other side and never tenant A', async () => {
    const res = await request(app).get('/api/v1/findings').set('Authorization', tenantBearer(ids.tenantB));
    expect(res.status).toBe(200);
    const rows = (res.body.findings || []).map((f: any) => f.id);
    expect(rows).toContain(ids.findingB);
    expect(rows).not.toContain(ids.findingA);
  }, 30000);

  it('an explicit SuperAdmin platform view is the deliberate, authorized widening', async () => {
    const res = await request(app).get('/api/v1/findings').set('Authorization', tenantBearer(ghostClaim, 'SuperAdmin', ids.userSA));
    expect(res.status).toBe(200);
    const rows = (res.body.findings || []).map((f: any) => f.id);
    expect(rows).toContain(ids.findingA);
    expect(rows).toContain(ids.findingB);
  }, 30000);
});

// ─── BE-007: POST /devices (and its /agents twin) ────────────────────────────
//
// The pre-fix handler hardcoded `findFirst({ name: 'default' })` and stamped
// `'t_default'` on both the database arm and the fallback object, so a tenant-B
// Operator creating a host produced a device row that was invisible to tenant B
// and visible to default-tenant operators. `resolveCreateDeviceTenant` now
// resolves the CALLER's scope first and refuses an unresolved one, and
// `write boundaries refuse before any mutation` above covers four OTHER routes —
// deleting the gate left 16/16 green, because this one was not in the table.
//
// FOUR VACUITY TRAPS, and how each is closed:
//
//   1. "No device row exists" is satisfied by a route that is simply GONE, or
//      by a 401/404 from an unrelated gate. Closed by the positive control
//      FIRST: the same principal shape, on a resolvable claim, creates a host
//      and the row is read back out of the database.
//   2. "The refusal happened BEFORE the mutation" is not the same claim as
//      "the mutation was rolled back" — a rollback still wrote the row, still
//      opened the transaction, and still consumed the identity in the audit
//      chain. So the transaction is counted: a pass-through counter on
//      `prisma.$transaction` (with the interactive client wrapped) records
//      every device/agent insert the handler ATTEMPTED. The control proves the
//      counter moves; the refusals must not move it.
//   3. The status code alone would pass on a missing export (a missing
//      `unresolvedScopeResponse` answers 500), so the FLAT `{error, code}` body
//      is asserted, not `>= 500`.
//   4. `/api/v1/agents` is a second MOUNT of the same router instance, so
//      "one mount is gated" is not evidence about the other. Both are driven.
describe('BE-007: a device create resolves the caller tenant before any mutation', () => {
  const createdDeviceIds: string[] = [];

  const hostOk = `t5-ok-${uid()}`;
  const hostGhostDevices = `t5-ghost-devices-${uid()}`;
  const hostGhostAgents = `t5-ghost-agents-${uid()}`;
  const hostCrossTenant = `t5-cross-tenant-${uid()}`;
  const hostSuperAdmin = `t5-sa-${uid()}`;

  /** Count the device/agent inserts the handler actually attempts. */
  function countCreateAttempts(trips: string[]): { restore: () => void } {
    const original = prisma.$transaction.bind(prisma);
    const COUNTED = new Set(['device', 'agent']);
    // Proxy rather than a plain assignment: the interactive-transaction client
    // is a separate, function-like proxy from `prisma`, and its model delegates
    // are NOT guaranteed to be a stable instance, so mutating `tx.device.create`
    // in place is not something this can rely on. This is the same
    // pass-through shape `write-durability.test.ts` uses, minus the fault.
    const wrap = (client: any): any =>
      new Proxy(client, {
        get(target: any, prop: string) {
          const value = target[prop];
          if (typeof prop !== 'string' || !COUNTED.has(prop) || !value || typeof value.create !== 'function') return value;
          return new Proxy(value, {
            get(m: any, op: string) {
              const fn = m[op];
              if (op !== 'create' || typeof fn !== 'function') return fn;
              return (...args: any[]) => {
                trips.push(`${prop}.create`);
                return fn.apply(m, args);
              };
            },
          });
        },
      });
    const spy = vi
      .spyOn(prisma, '$transaction')
      .mockImplementation((arg: any, opts: any) =>
        // The interactive-transaction client is a SEPARATE object from `prisma`
        // and is a function-like proxy, so the only reliable interception point
        // is to re-wrap the callback and hand Prisma a callback that wraps what
        // Prisma hands it. (Wrapping `arg` itself wraps the FUNCTION, which
        // Prisma simply calls with the real client — and the counter stays at
        // zero. That is not a hypothetical: it is what the first attempt did.)
        typeof arg === 'function'
          ? original((tx: any) => arg(wrap(tx)), opts)
          : (original(arg as any, opts) as any),
      );
    return { restore: () => spy.mockRestore() };
  }

  async function cleanup(): Promise<void> {
    if (createdDeviceIds.length) {
      // Agent cascades from Device, but delete explicitly so the sweep does not
      // depend on that remaining true.
      await prisma.agent.deleteMany({ where: { deviceId: { in: createdDeviceIds } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: createdDeviceIds } } }).catch(() => {});
      createdDeviceIds.length = 0;
    }
    invalidateTenantCache();
  }

  it('lands the host in the caller tenant when the scope resolves, and writes NOTHING when it does not', async () => {
    const trips: string[] = [];
    const counter = countCreateAttempts(trips);
    try {
      // ── POSITIVE CONTROL ────────────────────────────────────────────────────
      // A write-role Operator whose claim RESOLVES. This is the same request
      // shape, the same role, the same route and the same transaction as every
      // refusal below; the only difference is that the claim names a tenant that
      // exists. If this does not create a host, every "no row was created"
      // assertion under it is vacuous.
      const ok = await request(app)
        .post('/api/v1/devices')
        .set('Authorization', tenantBearer(ids.tenantA))
        .send({ hostname: hostOk, os: 'Linux', osVersion: '22.04', arch: 'x64', ipAddress: '10.9.9.9' });
      expect(ok.status, `control -> ${ok.status} ${JSON.stringify(ok.body).slice(0, 200)}`).toBe(201);
      const controlId = String(ok.body.device.id);
      createdDeviceIds.push(controlId);
      expect(String(ok.body.device.tenantId)).toBe(ids.tenantA);
      expect(ok.body.source).toBe('db');

      // The host really is in the database, in the CALLER's tenant, with its
      // agent row and its audit — so the row-shape assertions below are about a
      // state that demonstrably exists.
      const controlRow: any = await prisma.device.findUnique({ where: { id: controlId } });
      expect(controlRow).not.toBeNull();
      expect(String(controlRow.tenantId)).toBe(ids.tenantA);
      expect(controlRow.hostname).toBe(hostOk);
      const controlAgent: any = await prisma.agent.findUnique({ where: { deviceId: controlId } });
      expect(controlAgent).not.toBeNull();
      expect(controlAgent.ipAddress).toBe('10.9.9.9');
      const controlAudit: any = await prisma.auditEvent.findFirst({
        where: { action: 'device.created', targetId: controlId },
        orderBy: { createdAt: 'desc' },
      });
      expect(controlAudit, 'the control create must leave a device.created audit').not.toBeNull();
      expect(controlAudit.hashChain).toBeTruthy();

      // And it is visible to its own tenant and not to the other one.
      const ownList = await request(app).get('/api/v1/devices').set('Authorization', tenantBearer(ids.tenantA));
      expect(ownList.status).toBe(200);
      expect((ownList.body.devices || []).map((d: any) => d.hostname)).toContain(hostOk);
      const otherList = await request(app).get('/api/v1/devices').set('Authorization', tenantBearer(ids.tenantB));
      expect(otherList.status).toBe(200);
      expect((otherList.body.devices || []).map((d: any) => d.hostname)).not.toContain(hostOk);

      // The counter is live: the control really did attempt an insert. Without
      // this, "no insert was attempted" below would be satisfied by a counter
      // that never fires.
      expect(trips, 'the positive control must attempt a device insert').toContain('device.create');
      expect(trips).toContain('agent.create');

      // ── THE CLAIM: an unresolved scope writes nothing, on either mount ──────
      const before = trips.length;
      for (const [mount, hostname] of [
        ['/api/v1/devices', hostGhostDevices],
        // The `/api/v1/agents` compatibility mount is a SECOND `app.use` of the
        // SAME router instance. Driving only one of them would leave "the gate
        // is on the handler" and "the gate is on the mount" indistinguishable.
        ['/api/v1/agents', hostGhostAgents],
      ] as const) {
        const res = await request(app)
          .post(mount)
          .set('Authorization', unresolvedBearer())
          .send({ hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', ipAddress: '10.9.9.10' });

        // PROVEN BY THE RECORD FIRST, in EVERY tenant. A 503 with a device
        // still created is exactly the failure a status assertion hides, so the
        // row shape is asserted before the status is even looked at.
        expect(
          await prisma.device.count({ where: { hostname } }),
          `${mount} created a device row for a refused host -> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`,
        ).toBe(0);
        expect(
          await prisma.agent.count({ where: { device: { hostname } } }),
          `${mount} created an agent row for a refused host`,
        ).toBe(0);
        // …and by the CALL, before the status too: a rollback would have opened
        // the transaction and written the row before undoing it, so "the row is
        // absent" alone cannot distinguish "refused first" from "wrote, then
        // undid". The counter is live — the control above moved it.
        expect(
          trips.length,
          `${mount} attempted an insert: the guard runs AFTER the mutation, not before it`,
        ).toBe(before);
        // The audit chain, too: a `device.created` event for a host that was
        // never created is an unattributable identity in the permanent record.
        expect(
          await prisma.auditEvent.count({ where: { action: 'device.created' } }),
          'the control create must leave a device.created audit, so this count is not a permanent zero',
        ).toBeGreaterThan(0);
        const leaked: any[] = await prisma.auditEvent.findMany({
          where: { action: 'device.created' },
          orderBy: { createdAt: 'desc' },
          take: 20,
          select: { targetId: true, afterJson: true },
        });
        expect(JSON.stringify(leaked), `${mount} wrote a device.created audit for the refused host`).not.toContain(hostname);

        // AND the response is the flat, typed refusal. Not `>= 500`: a missing
        // `unresolvedScopeResponse` export answers 500 and would pass that.
        expect(res.status, `${mount} -> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
        expect(res.body.code, `${mount} body ${JSON.stringify(res.body)}`).toBe('TENANT_SCOPE_UNRESOLVED');
        expect(String(res.body.error || '')).toMatch(/tenant scope/i);
        // The refusal must not hand back an identity or a memory-sourced device.
        expect(res.body.device).toBeUndefined();
        expect(JSON.stringify(res.body)).not.toMatch(/"source"\s*:\s*"(memory|fallback)"/);
      }

      // ── A caller may not NAME another tenant ───────────────────────────────
      // A resolvable scope is not permission to place a host somewhere else:
      // naming a target tenant requires an explicit platform (SuperAdmin)
      // decision, not merely "I am not unresolved".
      const cross = await request(app)
        .post('/api/v1/devices')
        .set('Authorization', tenantBearer(ids.tenantA))
        .send({ hostname: hostCrossTenant, os: 'Linux', osVersion: '22.04', arch: 'x64', tenantId: ids.tenantB });
      expect(await prisma.device.count({ where: { hostname: hostCrossTenant } })).toBe(0);
      expect(trips.length, 'a 403 named-tenant refusal attempted an insert').toBe(before);
      expect(cross.status, `cross-tenant -> ${cross.status} ${JSON.stringify(cross.body).slice(0, 200)}`).toBe(403);
      expect(cross.body.code).toBe('FORBIDDEN');

      // ── A platform scope with no target named is refused too ───────────────
      // `allowPlatform: true` makes a SuperAdmin's unresolvable claim a
      // deliberate PLATFORM view, and the platform view has no honest default
      // tenant: "the default tenant" is not "the tenant". So it is a 400, and
      // still before any write.
      const sa = await request(app)
        .post('/api/v1/devices')
        .set('Authorization', tenantBearer(ghostClaim, 'SuperAdmin', ids.userSA))
        .send({ hostname: hostSuperAdmin, os: 'Linux', osVersion: '22.04', arch: 'x64' });
      expect(await prisma.device.count({ where: { hostname: hostSuperAdmin } })).toBe(0);
      expect(trips.length, 'a 400 platform-view refusal attempted an insert').toBe(before);
      expect(sa.status, `superadmin-no-target -> ${sa.status} ${JSON.stringify(sa.body).slice(0, 200)}`).toBe(400);
      expect(sa.body.code).toBe('VALIDATION');

      // ── The control is still intact ────────────────────────────────────────
      // A refusal must not have disturbed the identity that DID commit.
      const stillThere: any = await prisma.device.findUnique({ where: { id: controlId } });
      expect(stillThere).not.toBeNull();
      expect(String(stillThere.tenantId)).toBe(ids.tenantA);
    } finally {
      counter.restore();
      await cleanup();
    }
  }, 60000);
});
