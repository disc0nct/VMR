import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { requireDb } from "../../../tests/require-db.js";
import { testJwtSecret } from "../../../tests/jwt-test-helper.js";
import { getEnrollSecret } from "../../lib/vault.js";

// Signed with the app's own secret source (vault getJwtSecret), never a
// per-file default that can disagree with the verifier on a fresh checkout.
const JWT_SECRET = testJwtSecret();
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const uid = () => Math.random().toString(36).slice(2, 8);

function policyBody() {
  return { type: 'scan_freq', name: 'rbac-' + uid(), configJson: { group: 'servers', cron: '0 2 * * *' } };
}

/** Seeded default tenant id, or a created one on a schema-only test DB. */
async function tenantId(): Promise<string> {
  const existing = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (existing) return existing.id;
  return (await prisma.tenant.create({ data: { name: 'default' } as any })).id;
}

describe("RBAC matrix: enroll-token + policy writes", () => {
  it("Viewer -> 403 on enroll-token mint", async () => {
    const r = await request(app).post("/api/v1/auth/enroll-token").set("Authorization", bearer('Viewer')).send({ tenantId: 't_default' });
    expect(r.status).toBe(403);
  });

  it("Viewer -> 403 on policy create", async () => {
    const r = await request(app).post("/api/v1/policies").set("Authorization", bearer('Viewer')).send(policyBody());
    expect(r.status).toBe(403);
  });

  it("TenantAdmin -> success on tenant writes (enroll-token 200, policy create 201 + patch 200)", async () => {
    const t = await request(app).post("/api/v1/auth/enroll-token").set("Authorization", bearer('TenantAdmin')).send({ tenantId: 't_default' });
    expect(t.status).toBe(200);
    expect(typeof t.body.enrollToken).toBe('string');

    const c = await request(app).post("/api/v1/policies").set("Authorization", bearer('TenantAdmin')).send(policyBody());
    expect(c.status).toBe(201);
    const id = c.body.policy?.id;
    expect(typeof id).toBe('string');
    try {
      const p = await request(app).patch(`/api/v1/policies/${id}`).set("Authorization", bearer('TenantAdmin')).send({ name: 'rbac-updated-' + uid() });
      expect(p.status).toBe(200);
    } finally {
      await request(app).delete(`/api/v1/policies/${id}`).set("Authorization", bearer('TenantAdmin'));
    }
  });

  it("anonymous -> 401 on enroll-token mint + policy create", async () => {
    const e = await request(app).post("/api/v1/auth/enroll-token").send({ tenantId: 't_default' });
    expect(e.status).toBe(401);
    const p = await request(app).post("/api/v1/policies").send(policyBody());
    expect(p.status).toBe(401);
  });
});

/**
 * The enroll token is a CREDENTIAL, so a tenant scope that cannot be established
 * must mint nothing.
 *
 * The route's own comment states the invariant: "only SuperAdmin may mint for an
 * arbitrary tenant - everyone else is pinned to their own tenant (a
 * TenantAdmin/Operator could otherwise enroll foreign hosts into their own scope
 * or vice versa)". The old body broke exactly that, in two places at once:
 * `tenantId = (await currentTenantId(req)) || 't_default'` widened an UNRESOLVED
 * scope to the platform default, and the surrounding `catch` did the same on a
 * THROWN lookup - which a locked database produces. Either way a non-SuperAdmin
 * received a token scoped to a tenant they do not own, reachable by causing a
 * database hiccup.
 *
 * No test covered either arm, which is why it survived: the existing TenantAdmin
 * case signs a `t_default` claim, which resolves, so the fallback was never taken.
 */
describe("enroll-token minting: an unestablished scope mints NOTHING", () => {
  const uid2 = () => Math.random().toString(36).slice(2, 8);

  function bearerForTenant(role: string, tenantId: string) {
    // The SAME `sub` the working `bearer()` above uses, and only the TENANT
    // claim varies. My first attempt randomised `sub` as well and every case came
    // back 401: the session check resolves the principal before the tenant scope
    // is ever consulted, so a subject that is not a real user fails earlier and
    // for an unrelated reason. Varying only the claim is what isolates the thing
    // under test.
    const token = jwt.sign(
      { sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId, ver: 1 },
      JWT_SECRET,
      { expiresIn: '1h' },
    );
    return `Bearer ${token}`;
  }

  function claimsOf(token: string): any {
    // THE APP'S OWN SECRET SOURCE, never a per-file default.
    //
    // This file already says that, eight lines above, about the JWT secret - and I
    // broke the rule for the second secret in the same file. I had
    // `process.env.ENROLL_TOKEN_SECRET || 'dev_only_change_me_32_chars_min'`, while
    // the route signs with `getEnrollSecret()`. Those disagree in TWO ways, both
    // silent: `getEnrollSecret()` substitutes `'dev_enroll_secret_change_me'` when
    // the variable is unset, and also when it is set but starts with `dev_` or
    // `change_me` or is under 16 chars - and in every one of those cases my default
    // was a third, different string.
    //
    // It passed in isolation and failed in the full suite, which is the signature of
    // exactly this bug: the token verifies only while nothing else has moved the
    // environment out from under it. A test whose result depends on what ran before
    // it is not testing the thing it names, and the comment at the top of this file
    // had already been written by someone who was bitten by the same thing once.
    return jwt.verify(token, getEnrollSecret(), { algorithms: ['HS256'] }) as any;
  }

  it("POSITIVE CONTROL: a claim that DOES resolve mints a token scoped to THAT tenant", async () => {
    await requireDb('auth/rbac-matrix: the enroll-token pinning control');
    // A real second tenant, so the control discriminates. With a `t_default`
    // claim the token's tenant is `t_default` either way, so a control built on
    // it would pass whether or not pinning works at all.
    const mine = await prisma.tenant.create({ data: { name: 'rbac-own-' + uid2() } as any });
    try {
      const r = await request(app)
        .post("/api/v1/auth/enroll-token")
        .set("Authorization", bearerForTenant('TenantAdmin', mine.id))
        .send({});
      expect(r.status, 'POSITIVE CONTROL: a resolvable claim must still mint, or the refusal below proves nothing').toBe(200);
      expect(typeof r.body.enrollToken, 'POSITIVE CONTROL: the control must actually receive a token').toBe('string');
      const claims = claimsOf(r.body.enrollToken);
      expect(
        String(claims.tenantId),
        'a TenantAdmin must be pinned to ITS OWN tenant, not to the platform default',
      ).toBe(String(mine.id));
    } finally {
      await prisma.tenant.delete({ where: { id: mine.id } }).catch(() => {});
    }
  });

  it("a claim that resolves to NOTHING mints no token at all - not one for the default tenant", async () => {
    await requireDb('auth/rbac-matrix: the unresolvable-claim refusal');
    const r = await request(app)
      .post("/api/v1/auth/enroll-token")
      .set("Authorization", bearerForTenant('TenantAdmin', 'no-such-tenant-' + uid2()))
      .send({});

    // The refusal, asserted by what it did NOT return. A status-only assertion
    // would pass on any error, including a 500 from an unrelated bug; the
    // assertion that matters is that no CREDENTIAL was issued. The message
    // decodes any token that did come back, so a failure names the tenant the
    // caller was actually handed rather than just "something was wrong".
    const issued = typeof r.body?.enrollToken === 'string';
    expect(
      issued ? `a TenantAdmin whose tenant claim does not resolve was handed a credential scoped to ${String(claimsOf(r.body.enrollToken).tenantId)}` : '',
      'an unestablished scope must mint nothing. The fallback it replaced minted a token for t_default, ' +
        'which is the cross-tenant enrolment this routes own comment says must be impossible.',
    ).toBe('');
    expect(r.status, 'an unestablished scope is a typed refusal, never a 200 carrying a token').not.toBe(200);
  });
});

// P1 Task 3 (BE-005): the role matrix is now decided by CURRENT user state, not
// by the token's own claims. A token whose `ver` no longer matches the user's
// sessionVersion is rejected at the session check with 401 BEFORE the RBAC
// check ever runs — so a demoted/deleted/disabled principal cannot even be
// evaluated for role. The role matrix below is unchanged: the write-role gate
// still answers 403 (not 401) for a LIVE read-only session, which is the
// distinction a client needs to tell "log in again" from "you may not write".
describe("RBAC matrix + session revocation ordering", () => {
  it("a stale session version -> 401 even for a write role, before any role check", async () => {
    await requireDb('modules/auth/rbac-matrix.test.ts');
    const tid = await tenantId();
    const email = `rbac-ver-${uid()}@test.local`;
    const user = await prisma.user.create({
      data: { email, passwordHash: "fixture", role: "Operator", tenantId: tid, sessionVersion: 4 } as any,
    });
    const body = policyBody();
    try {
      const stale = jwt.sign({ sub: user.id, email, role: "Operator", tenantId: tid, ver: 3 }, JWT_SECRET, { expiresIn: "1h" });
      const res = await request(app).post("/api/v1/policies").set("Authorization", `Bearer ${stale}`).send(body);
      expect(res.status).toBe(401);
      // Same principal, current session version: the write-role matrix applies
      // normally, so the 401 above is the session check and not the role gate.
      const live = jwt.sign({ sub: user.id, email, role: "Operator", tenantId: tid, ver: 4 }, JWT_SECRET, { expiresIn: "1h" });
      const ok = await request(app).post("/api/v1/policies").set("Authorization", `Bearer ${live}`).send(body);
      expect(ok.status).toBe(201);
    } finally {
      await prisma.policy.deleteMany({ where: { name: body.name } }).catch(() => {});
      await prisma.user.deleteMany({ where: { id: user.id } }).catch(() => {});
    }
  });

  it("a live read-only session still gets 403 (role denial), not 401 (re-login)", async () => {
    await requireDb('modules/auth/rbac-matrix.test.ts');
    const tid = await tenantId();
    const email = `rbac-live-viewer-${uid()}@test.local`;
    const user = await prisma.user.create({
      data: { email, passwordHash: "fixture", role: "Viewer", tenantId: tid, sessionVersion: 1 } as any,
    });
    const body = policyBody();
    try {
      const live = jwt.sign({ sub: user.id, email, role: "Viewer", tenantId: tid, ver: 1 }, JWT_SECRET, { expiresIn: "1h" });
      const res = await request(app).post("/api/v1/policies").set("Authorization", `Bearer ${live}`).send(body);
      expect(res.status).toBe(403);
    } finally {
      await prisma.policy.deleteMany({ where: { name: body.name } }).catch(() => {});
      await prisma.user.deleteMany({ where: { id: user.id } }).catch(() => {});
    }
  });
});
