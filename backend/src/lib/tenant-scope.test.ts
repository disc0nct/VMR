import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { app } from '../main.js';
import { prisma, isDbAvailable } from './prisma.js';
import { ensureTestUser, testToken } from '../../tests/jwt-test-helper.js';
import { invalidateTenantCache, resolveTenantScope } from './tenant.js';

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
  if (!(await isDbAvailable())) return;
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
