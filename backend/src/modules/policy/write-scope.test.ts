/**
 * P2 Task 11 / FE-017's outstanding item: "add a tenant-scope regression for
 * non-SuperAdmin deletion". Writing it is what surfaced the defect — the guard
 * was
 *
 *   if (!isSuper) { const caller = await currentTenantId(req);
 *                  if (caller && existing.tenantId && existing.tenantId !== caller) return null; }
 *
 * and the LEADING `caller &&` is a fail-OPEN. `currentTenantId` answers null for
 * a claim that names no tenant AND for a tenant lookup that threw; in exactly
 * those cases the comparison is skipped, so a write-role caller with an
 * unresolvable scope could PATCH, DELETE and launch AWX jobs from another
 * tenant's policy. An unanswered scope question was being read as "no scope
 * restriction applies".
 *
 * The claim is what produces the fail-open, so these tests use a real principal
 * whose `tenantId` names a tenant that does not exist (rather than mocking
 * anything): the JWT is signed by the app's own secret, carries a current `ver`
 * against a real User row, and the whole request goes through the real
 * `authRequired` -> `requireRole` -> route chain. A refused request must
 * therefore be a refusal the ROUTE made, not an authentication artefact.
 *
 * Positive controls run in the SAME file, before the denials: an Operator whose
 * claim DOES resolve must still patch and delete its own tenant's policy, and a
 * SuperAdmin must still reach another tenant's row. Without them a guard that
 * refused everything would pass every assertion below.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { invalidateTenantCache } from '../../lib/tenant.js';
import { testToken } from '../../../tests/jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 10);

let tenantA = '';   // the caller's own, resolvable tenant
let tenantB = '';   // somebody else's policy
let opSub = '';
const created: string[] = [];

/** A policy in `tenantId`, created directly so the test owns its lifecycle. */
async function mkPolicy(tenantId: string, name: string): Promise<any> {
  const p: any = await prisma.policy.create({
    data: { tenantId, type: 'scan_freq', name, enabled: true, configJson: JSON.stringify({ group: 'servers', cron: '0 2 * * *' }) } as any,
  });
  created.push(p.id);
  return p;
}

/** The claim names a tenant that does not exist -> `currentTenantId` answers null. */
const UNRESOLVED_TENANT = 'tenant-that-does-not-exist';

function bearerFor(sub: string, role: string, tenantId: string): string {
  return `Bearer ${testToken({ sub, role, tenantId, ver: 1 })}`;
}

const opAuth = (tenantId: string) => bearerFor(opSub, 'Operator', tenantId);

beforeAll(async () => {
  const a = await prisma.tenant.create({ data: { name: 'p2t11-a-' + uid() } as any });
  const b = await prisma.tenant.create({ data: { name: 'p2t11-b-' + uid() } as any });
  tenantA = a.id;
  tenantB = b.id;
  opSub = `p2t11-op-${uid()}`;
  await prisma.user.create({
    data: { id: opSub, email: `${opSub}@test.local`, passwordHash: 'fixture-not-a-real-hash', role: 'Operator', tenantId: tenantA, enabled: true, sessionVersion: 1 } as any,
  });
  // The cache is keyed by the claim string, and this file introduces a claim no
  // other test uses, so a stale negative from a previous file cannot make the
  // refusal below pass for the wrong reason.
  invalidateTenantCache();
});

afterAll(async () => {
  for (const id of created) await prisma.policy.delete({ where: { id } }).catch(() => {});
  if (opSub) await prisma.user.delete({ where: { id: opSub } }).catch(() => {});
  if (tenantA) await prisma.tenant.delete({ where: { id: tenantA } }).catch(() => {});
  if (tenantB) await prisma.tenant.delete({ where: { id: tenantB } }).catch(() => {});
});

/* ================================================================== *
 * POSITIVE CONTROLS — a guard that refused everything would satisfy
 * every denial below, so prove the permitted paths work first.
 * ================================================================== */

describe('positive control — the permitted policy writes still work', () => {
  it('an Operator with a RESOLVED claim patches and deletes its own tenant policy', async () => {
    const mine = await mkPolicy(tenantA, 'p2t11-own-' + uid());

    const patched = await request(app)
      .patch(`/api/v1/policies/${mine.id}`)
      .set('Authorization', opAuth(tenantA))
      .send({ name: 'p2t11-own-renamed-' + uid() });
    expect(patched.status, JSON.stringify(patched.body)).toBe(200);
    const row: any = await prisma.policy.findUnique({ where: { id: mine.id } });
    expect(row.name).toBe(patched.body.policy.name);

    const deleted = await request(app)
      .delete(`/api/v1/policies/${mine.id}`)
      .set('Authorization', opAuth(tenantA));
    expect(deleted.status).toBe(200);
    expect(await prisma.policy.findUnique({ where: { id: mine.id } })).toBeNull();
    created.splice(created.indexOf(mine.id), 1);
  }, 30000);

  it('an Operator with a RESOLVED claim cannot touch another tenant policy', async () => {
    // The narrow case: a resolvable claim, the wrong tenant. Proves the guard
    // is a real tenant comparison and not only the unresolved-scope refusal.
    const theirs = await mkPolicy(tenantB, 'p2t11-foreign-resolved-' + uid());

    const patched = await request(app)
      .patch(`/api/v1/policies/${theirs.id}`)
      .set('Authorization', opAuth(tenantA))
      .send({ name: 'p2t11-hijacked-' + uid() });
    expect(patched.status).toBe(404);

    const row: any = await prisma.policy.findUnique({ where: { id: theirs.id } });
    expect(row.name, 'another tenant\'s policy was renamed').toBe(theirs.name);

    const deleted = await request(app)
      .delete(`/api/v1/policies/${theirs.id}`)
      .set('Authorization', opAuth(tenantA));
    expect(deleted.status).toBe(404);
    expect(await prisma.policy.findUnique({ where: { id: theirs.id } }), 'another tenant\'s policy was deleted').toBeTruthy();
  }, 30000);
});

/* ================================================================== *
 * THE DEFECT: an unresolved caller scope used to be read as
 * "no restriction applies", so it granted the write.
 * ================================================================== */

describe('P2 T11 — an unresolved tenant scope refuses the policy write', () => {
  it('PATCH is refused, and the policy is untouched', async () => {
    const target = await mkPolicy(tenantB, 'p2t11-foreign-unresolved-' + uid());

    const res = await request(app)
      .patch(`/api/v1/policies/${target.id}`)
      .set('Authorization', opAuth(UNRESOLVED_TENANT))
      .send({ name: 'p2t11-hijacked-' + uid() });

    // Fail CLOSED with the platform's typed scope answer, not 404: the caller
    // is authenticated and the request is well-formed — the platform cannot
    // say WHICH tenant it is, so "Not found" would blame the policy.
    expect(res.status, JSON.stringify(res.body)).toBe(503);
    expect(res.body.code).toBe('TENANT_SCOPE_UNRESOLVED');

    const row: any = await prisma.policy.findUnique({ where: { id: target.id } });
    expect(row.name, 'an unresolved scope patched another tenant\'s policy').toBe(target.name);
  }, 30000);

  it('DELETE is refused, and the policy still exists', async () => {
    const target = await mkPolicy(tenantB, 'p2t11-foreign-unresolved-del-' + uid());

    const res = await request(app)
      .delete(`/api/v1/policies/${target.id}`)
      .set('Authorization', opAuth(UNRESOLVED_TENANT));

    expect(res.status, JSON.stringify(res.body)).toBe(503);
    expect(res.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
    expect(
      await prisma.policy.findUnique({ where: { id: target.id } }),
      'an unresolved scope deleted another tenant\'s policy',
    ).toBeTruthy();
  }, 30000);

  it('the AWX trigger is refused too, and no job was launched', async () => {
    // The trigger is a mutation of the orchestrator, so the same scope applies.
    // A policy with no configured target answers 409 BEFORE any launch, so a
    // refusal here can only come from the scope guard — which is the point.
    const target = await mkPolicy(tenantB, 'p2t11-foreign-unresolved-trigger-' + uid());

    const res = await request(app)
      .post(`/api/v1/policies/${target.id}/trigger`)
      .set('Authorization', opAuth(UNRESOLVED_TENANT))
      .send({});

    expect(res.status, JSON.stringify(res.body)).toBe(503);
    expect(res.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
    // The launch discriminator every refusal on this route carries: nothing was
    // sent anywhere, so a client cannot read this as a queued job.
    expect(res.body.awx).toBeUndefined();
  }, 30000);
});

/* ================================================================== *
 * The SuperAdmin platform exemption is RETAINED — a fail-closed guard that
 * also locked the platform operator out would be a different defect.
 * ================================================================== */

describe('the SuperAdmin platform exemption survives the fail-closed guard', () => {
  it('a SuperAdmin still reaches another tenant\'s policy', async () => {
    const target = await mkPolicy(tenantB, 'p2t11-super-cross-' + uid());
    const auth = `Bearer ${testToken({ sub: 'test-superadmin', role: 'SuperAdmin', tenantId: UNRESOLVED_TENANT, ver: 1 })}`;

    const patched = await request(app)
      .patch(`/api/v1/policies/${target.id}`)
      .set('Authorization', auth)
      .send({ name: 'p2t11-super-renamed-' + uid() });
    expect(patched.status, JSON.stringify(patched.body)).toBe(200);

    const deleted = await request(app)
      .delete(`/api/v1/policies/${target.id}`)
      .set('Authorization', auth);
    expect(deleted.status).toBe(200);
    expect(await prisma.policy.findUnique({ where: { id: target.id } })).toBeNull();
    created.splice(created.indexOf(target.id), 1);
  }, 30000);
});
