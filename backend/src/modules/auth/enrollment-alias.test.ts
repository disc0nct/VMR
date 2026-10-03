import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../../main.js';
import { authRouter, enrollRouter, __resetEnrollLimiterForTests } from './routes.js';
import { prisma } from '../../lib/prisma.js';
import { testJwtSecret } from '../../../tests/jwt-test-helper.js';

// P1 Task 3 / BE-006: the enrollment alias must expose ENROLLMENT ONLY.
//
// Before this fix main.ts classified the whole `/api/v1/enroll/*` surface as a
// device `agentPath` (bypassing user auth) AND mounted the ENTIRE authRouter
// there, so anonymous callers reached `verify-cert` and any valid read-only
// Viewer/Auditor token could drive MFA setup/enable/disable plus `/me` — none
// of which is an enrollment route.
const secret = testJwtSecret();
function bearer(role: string) {
  const sub = `test-${role.toLowerCase()}`;
  return `Bearer ${jwt.sign({ sub, email: `${sub}@test.local`, role, tenantId: 't_default' , ver: 1 }, secret, { expiresIn: '1h' })}`;
}

/** Every method+path an Express router actually serves (route layers only). */
function routesOf(router: any): string[] {
  return (router?.stack ?? [])
    .filter((layer: any) => layer?.route)
    .flatMap((layer: any) =>
      Object.keys(layer.route.methods).map((m: string) => `${m.toUpperCase()} ${layer.route.path}`),
    )
    .sort();
}

// The ONLY routes the alias may serve. Anything else is a defect, not a
// feature request: enrollment is pre-auth by design, MFA and /me are not.
const ALIAS_CONTRACT = ['POST /', 'POST /enroll', 'POST /enroll/validate'];

beforeAll(() => {
  // The 10/5min enroll IP bucket is process-global and shared with the EST
  // route; reset it so this file's reachability probes are not order-dependent
  // against suites that burn the bucket.
  __resetEnrollLimiterForTests();
});

describe('enrollment alias is enrollment-only (routing invariant)', () => {
  it('serves exactly the enrollment contract at /api/v1/enroll', () => {
    expect(routesOf(enrollRouter)).toEqual(ALIAS_CONTRACT);
  });

  it('the alias serves enrollment and NOTHING of authRouter, whichever router is mounted', async () => {
    // WAS: two regexes over main.ts's bytes —
    //   expect(source).toMatch(/app\.use\('\/api\/v1\/enroll',\s*enrollRouter\)/)
    //   expect(source).not.toMatch(/app\.use\('\/api\/v1\/enroll',\s*authRouter\)/)
    // A spelling check on a file. It passes for a commented-out mount, for a
    // mount written with double quotes or a trailing comma, and it cannot see a
    // THIRD router mounted at the same path, which is the actual hazard: the
    // original defect was `app.use('/api/v1/enroll', authRouter)`.
    //
    // Replaced by a sweep driven off the LIVE router tables and observed over
    // HTTP. Adding a route to authRouter automatically extends the probe, so a
    // new MFA or identity endpoint cannot become alias-reachable without this
    // going red — and a mount that stops answering at all is caught by the
    // positive control rather than passing as a clean sweep.
    const aliased = new Set(routesOf(enrollRouter));
    const auth = routesOf(authRouter);
    expect(auth.length, 'authRouter serves no routes, so this sweep would prove nothing').toBeGreaterThan(0);
    expect(aliased.size, 'enrollRouter serves no routes, so this sweep would prove nothing').toBeGreaterThan(0);

    // Probed as an authenticated WRITE role on purpose. An anonymous GET is
    // answered 401 by the global gate before routing happens, which would make
    // every path look absent for the wrong reason; with a write token the
    // request passes the gate and the only thing left to observe is WHICH
    // router actually matched. A mounted-but-gated route answers 403, which is
    // also a defect here, so exactly 404 is the accepted answer.

    // POSITIVE CONTROL, in the same test as the negative sweep: the alias
    // really is mounted and really is answering. Without it, "every authRouter
    // path 404s here" is also what a route that was never mounted would produce.
    for (const route of ALIAS_CONTRACT) {
      const [method, routePath] = route.split(' ');
      const res = await (request(app) as any)[method.toLowerCase()](`/api/v1/enroll${routePath}`)
        .set('Authorization', bearer('Operator')).send({});
      expect(res.status, `POSITIVE CONTROL: ${route} is not served at the alias at all`).not.toBe(404);
    }

    for (const route of auth) {
      // The alias serves exactly ALIAS_CONTRACT; anything of authRouter's that
      // is not itself one of those three must 404 through the alias.
      if (aliased.has(route)) continue;
      const [method, routePath] = route.split(' ');
      const res = await (request(app) as any)[method.toLowerCase()](`/api/v1/enroll${routePath}`)
        .set('Authorization', bearer('Operator')).send({});
      expect(res.status, `${route} is served through /api/v1/enroll — the alias is mounting more than enrollment`).toBe(404);
    }
  });

  it('no MFA or identity route is reachable through the alias router', () => {
    const aliased = routesOf(enrollRouter);
    for (const route of routesOf(authRouter)) {
      if (route.includes('/mfa/') || / (\/me|\/login|\/logout|\/enroll-token|\/verify-cert)$/.test(route)) {
        expect(aliased, `${route} must not be alias-reachable`).not.toContain(route);
      }
    }
  });
});

describe('enrollment alias is not an authentication bypass', () => {
  it.each([
    ['post', '/api/v1/enroll/mfa/setup'],
    ['post', '/api/v1/enroll/mfa/enable'],
    ['post', '/api/v1/enroll/mfa/disable'],
    ['get', '/api/v1/enroll/me'],
    ['post', '/api/v1/enroll/verify-cert'],
    ['post', '/api/v1/enroll/enroll-token'],
    ['post', '/api/v1/enroll/login'],
    ['post', '/api/v1/enroll/logout'],
  ])('does not expose %s %s anonymously', async (method, target) => {
    const res = await (request(app) as any)[method](target).send({});
    expect(res.status).toBe(401);
  });

  it.each(['Viewer', 'Auditor'])('%s cannot drive MFA mutations through the alias', async (role) => {
    for (const target of ['/api/v1/enroll/mfa/setup', '/api/v1/enroll/mfa/enable', '/api/v1/enroll/mfa/disable']) {
      const res = await request(app).post(target).set('Authorization', bearer(role)).send({});
      expect(res.status).toBe(403);
    }
  });

  it('an authenticated write role gets 404 (not a handler) for alias-only-reachable auth routes', async () => {
    // The alias no longer SERVES these routes. Passing the global gate is not
    // the same as being routed: 404 proves no MFA handler is mounted there.
    for (const target of ['/api/v1/enroll/mfa/enable', '/api/v1/enroll/me', '/api/v1/enroll/verify-cert']) {
      const res = await request(app).post(target).set('Authorization', bearer('Operator')).send({});
      expect(res.status).toBe(404);
    }
    const me = await request(app).get('/api/v1/enroll/me').set('Authorization', bearer('Operator'));
    expect(me.status).toBe(404);
  });

  it('read-only roles keep the normal authenticated /me contract on the canonical path', async () => {
    // Control: sealing the alias must not demote legitimate read-only reads.
    for (const role of ['Viewer', 'Auditor']) {
      const res = await request(app).get('/api/v1/auth/me').set('Authorization', bearer(role));
      expect(res.status).toBe(200);
      expect(res.body.role).toBe(role);
    }
  });
});

describe('intended enrollment routes stay reachable pre-auth', () => {
  it('POST /api/v1/enroll and /api/v1/enroll/enroll reach the enrollment handler', async () => {
    for (const target of ['/api/v1/enroll', '/api/v1/enroll/enroll']) {
      const res = await request(app).post(target).send({});
      // Reached the handler (400 for the missing body fields) — not 401/404.
      expect(res.status).toBe(400);
      expect(res.body.error).toMatch(/enrollToken and csr required/);
    }
  });

  it('POST /api/v1/enroll/enroll/validate stays pre-auth (enrollment-token check)', async () => {
    // Same relative paths as the /api/v1/auth mount (the alias mounts the same
    // router), so enrollment-token validation keeps its pre-auth contract.
    const missing = await request(app).post('/api/v1/enroll/enroll/validate').send({});
    expect(missing.status).toBe(400);
    const bogus = await request(app).post('/api/v1/enroll/enroll/validate').send({ token: 'not-a-jwt' });
    expect(bogus.status).toBe(401);
    expect(bogus.body.valid).toBe(false);
  });

  it('POST /api/v1/auth/enroll and /api/v1/auth/enroll/validate are unchanged', async () => {
    const missing = await request(app).post('/api/v1/auth/enroll').send({});
    expect(missing.status).toBe(400);
    const validate = await request(app).post('/api/v1/auth/enroll/validate').send({});
    expect(validate.status).toBe(400);
  });
});

// --- Session revocation (BE-005) ------------------------------------------------
// A JWT whose `ver` claim no longer matches the user's current sessionVersion
// must stop working IMMEDIATELY, not at the 8h token expiry. Without this the
// only revocation levers were the logout blacklist and token expiry, so a
// deleted / disabled / demoted user kept full API authority for hours.
const TENANT_ID = 'tenant-session-revocation';
const USER_ID = 'session-revocation-user';
const USER_EMAIL = 'session-revocation@test.local';
const POLICY = { type: 'scan_freq', name: 'session-revocation-policy', configJson: { cron: '0 2 * * *' } };

function versionedToken(ver: number) {
  return `Bearer ${jwt.sign(
    { sub: USER_ID, email: USER_EMAIL, role: 'Operator', tenantId: TENANT_ID, ver },
    secret,
    { expiresIn: '1h' },
  )}`;
}

beforeEach(async () => {
  await prisma.tenant.upsert({ where: { id: TENANT_ID }, update: {}, create: { id: TENANT_ID, name: TENANT_ID } });
  await prisma.user.upsert({
    where: { email: USER_EMAIL },
    update: { role: 'Operator', enabled: true, sessionVersion: 1, passwordHash: 'fixture' },
    create: { id: USER_ID, email: USER_EMAIL, passwordHash: 'fixture', role: 'Operator', tenantId: TENANT_ID, enabled: true, sessionVersion: 1 },
  });
});

afterEach(async () => {
  await prisma.policy.deleteMany({ where: { name: POLICY.name } });
  await prisma.user.deleteMany({ where: { id: USER_ID } });
  await prisma.tenant.deleteMany({ where: { id: TENANT_ID } });
});

describe('stale sessions stop working immediately', () => {
  it.each([
    ['role', () => prisma.user.update({ where: { id: USER_ID }, data: { role: 'Viewer' } })],
    ['disabled', () => prisma.user.update({ where: { id: USER_ID }, data: { enabled: false } })],
    ['deleted', () => prisma.user.delete({ where: { id: USER_ID } })],
  ])('rejects an old token after a %s change', async (_change, mutate) => {
    const token = versionedToken(1);
    // Control: the freshly minted version is accepted before the change.
    expect((await request(app).get('/api/v1/auth/me').set('Authorization', token)).status).toBe(200);

    await mutate();

    const me = await request(app).get('/api/v1/auth/me').set('Authorization', token);
    expect(me.status).toBe(401);
    const write = await request(app).post('/api/v1/policies').set('Authorization', token).send(POLICY);
    expect(write.status).toBe(401);
  });

  it('rejects a token whose session version was rolled back or forged', async () => {
    const token = versionedToken(7);
    const res = await request(app).post('/api/v1/policies').set('Authorization', token).send(POLICY);
    expect(res.status).toBe(401);
  });

  it('a new login token keeps working after the version is bumped once', async () => {
    await prisma.user.update({ where: { id: USER_ID }, data: { sessionVersion: 2 } });
    expect((await request(app).get('/api/v1/auth/me').set('Authorization', versionedToken(1))).status).toBe(401);
    expect((await request(app).get('/api/v1/auth/me').set('Authorization', versionedToken(2))).status).toBe(200);
  });

  it('the MFA mutation surface applies the same current-state check', async () => {
    const token = versionedToken(1);
    await prisma.user.update({ where: { id: USER_ID }, data: { sessionVersion: 2 } });
    for (const target of ['/api/v1/auth/mfa/setup', '/api/v1/auth/mfa/enable', '/api/v1/auth/mfa/disable']) {
      const res = await request(app).post(target).set('Authorization', token).send({});
      expect(res.status, target).toBe(401);
    }
  });

  // The check must not be "enforced when a claim happens to be present": a
  // claim-less token is a validly SIGNED token whose `ver` was never set, and
  // tolerating that makes the whole control optional.
  it('a token with no ver claim is refused (the claim is not optional)', async () => {
    const unversioned = `Bearer ${jwt.sign({ sub: USER_ID, email: USER_EMAIL, role: 'Operator', tenantId: TENANT_ID }, secret, { expiresIn: '1h' })}`;
    const me = await request(app).get('/api/v1/auth/me').set('Authorization', unversioned);
    expect(me.status).toBe(401);
    expect(me.body.code).toBe('AUTH_SESSION_UNVERIFIED');
    const write = await request(app).post('/api/v1/policies').set('Authorization', unversioned).send(POLICY);
    expect(write.status).toBe(401);
  });

  it('an unknown subject is refused even with a well-formed ver claim', async () => {
    const ghost = `Bearer ${jwt.sign({ sub: 'no-such-user-' + Date.now(), email: 'ghost@test.local', role: 'SuperAdmin', tenantId: TENANT_ID, ver: 1 }, secret, { expiresIn: '1h' })}`;
    const res = await request(app).post('/api/v1/policies').set('Authorization', ghost).send({ ...POLICY, name: POLICY.name + '-ghost' });
    expect(res.status).toBe(401);
  });

  it('a token claiming a different role than the row is refused', async () => {
    const escalated = `Bearer ${jwt.sign({ sub: USER_ID, email: USER_EMAIL, role: 'SuperAdmin', tenantId: TENANT_ID, ver: 1 }, secret, { expiresIn: '1h' })}`;
    const res = await request(app).post('/api/v1/policies').set('Authorization', escalated).send(POLICY);
    expect(res.status).toBe(401);
  });
});

// The revocation state must exist in BOTH provider schemas, and both dialects
// must carry a forward-only migration for it (P0 F0 owns the PostgreSQL
// history; editing an applied migration is forbidden).
describe('session-version schema parity (both providers)', () => {
  const prismaDir = path.resolve(__dirname, '../../../prisma');

  it.each([
    ['schema.sqlite.prisma', 'sqlite'],
    ['schema.prisma', 'postgresql'],
  ])('%s declares sessionVersion + enabled with the same contract', (file) => {
    const text = fs.readFileSync(path.join(prismaDir, file), 'utf8');
    expect(text).toMatch(/sessionVersion\s+Int\s+@default\(1\)/);
    expect(text).toMatch(/enabled\s+Boolean\s+@default\(true\)/);
  });

  it.each([
    ['migrations', '20260925010000_session_version'],
    ['postgres-migrations', '20260925010000_session_version'],
  ])('%s/%s adds both columns in place, without touching prior history', (dir, migration) => {
    const sql = fs.readFileSync(path.join(prismaDir, dir, migration, 'migration.sql'), 'utf8');
    expect(sql).toContain('ALTER TABLE "User" ADD COLUMN "sessionVersion" INTEGER NOT NULL DEFAULT 1;');
    expect(sql).toContain('ALTER TABLE "User" ADD COLUMN "enabled" BOOLEAN NOT NULL DEFAULT true;');
    // Forward-only: no statement may rewrite or drop an existing column.
    expect(sql).not.toMatch(/DROP\s+(COLUMN|TABLE)|RENAME TO/i);
  });

  it('the two provider migrations declare the same statements', () => {
    const sqlite = fs.readFileSync(path.join(prismaDir, 'migrations', '20260925010000_session_version', 'migration.sql'), 'utf8');
    const pg = fs.readFileSync(path.join(prismaDir, 'postgres-migrations', '20260925010000_session_version', 'migration.sql'), 'utf8');
    const statements = (t: string) => t.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('--'));
    expect(statements(pg)).toEqual(statements(sqlite));
  });
});
