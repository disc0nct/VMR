import { describe, it, expect, afterAll, afterEach, vi } from 'vitest';
import request from 'supertest';
import bcrypt from 'bcryptjs';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

// HttpOnly session cookie (auth hardening): POST /login sets vmr_token as
// HttpOnly (+SameSite=Lax, Path=/) so XSS cannot steal it via
// document.cookie, while the JSON body keeps carrying the token for the
// Authorization-header flow. POST /logout clears the cookie.
describe('auth session cookie (HttpOnly hardening)', () => {
  const EMAIL = 'sess-cookie@test.local';
  const PASS = 'SessCookie123!';

  async function ensureUser() {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tid = tenant?.id || 't_default';
    await prisma.user.deleteMany({ where: { email: EMAIL } }).catch(() => {});
    // Operator (write role): logout is a POST write, Viewers 403 on it by design.
    await prisma.user.create({
      data: { email: EMAIL, passwordHash: bcrypt.hashSync(PASS, 10), role: 'Operator', tenantId: tid } as any,
    });
  }
  afterAll(async () => {
    try { await prisma.user.deleteMany({ where: { email: EMAIL } }); } catch {}
  });

  it('login sets an HttpOnly vmr_token cookie AND returns the JSON token', async () => {
    await requireDb('modules/auth/session-cookie.test.ts');
    await ensureUser();
    const r = await request(app).post('/api/v1/auth/login').send({ email: EMAIL, password: PASS });
    expect(r.status).toBe(200);
    expect(typeof r.body.token).toBe('string');
    const setCookie: string[] = (r.headers['set-cookie'] as unknown as string[]) || [];
    const session = setCookie.find((c) => c.startsWith('vmr_token='));
    expect(session).toBeTruthy();
    expect(session).toMatch(/httponly/i);
    // SameSite is Lax for production/HTTPS, None for localhost dev (cross-site cookie support)
    expect(session).toMatch(/samesite=(lax|none)/i);
    expect(session).toMatch(/path=\//i);
    expect(session).not.toMatch(/vmr_token=;/); // must carry a value, not an empty clear
  });

  it('logout clears the vmr_token cookie', async () => {
    await requireDb('modules/auth/session-cookie.test.ts');
    await ensureUser();
    const login = await request(app).post('/api/v1/auth/login').send({ email: EMAIL, password: PASS });
    expect(login.status).toBe(200);
    const out = await request(app).post('/api/v1/auth/logout').set('Authorization', `Bearer ${login.body.token}`);
    expect(out.status).toBe(200);
    const setCookie: string[] = (out.headers['set-cookie'] as unknown as string[]) || [];
    const cleared = setCookie.find((c) => c.startsWith('vmr_token='));
    expect(cleared).toBeTruthy();
    expect(cleared).toMatch(/expires=/i);
    // The JSON token is revoked too, so clearing the browser cookie is not the
    // only thing standing between a stolen token and 8 more hours of access.
    const replay = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${login.body.token}`);
    expect(replay.status).toBe(401);
  });

  // P1 Task 3 / BE-005: clearing the cookie is not revocation. A cookie-only
  // session (no Authorization header) used to leave its token perfectly valid
  // for the remaining 8h of token lifetime, so a stolen cookie survived logout.
  it('logout revokes the cookie-carried token, not just the browser cookie', async () => {
    await requireDb('modules/auth/session-cookie.test.ts');
    await ensureUser();
    const login = await request(app).post('/api/v1/auth/login').send({ email: EMAIL, password: PASS });
    expect(login.status).toBe(200);
    const token = login.body.token as string;

    // Pre-condition: the cookie alone authenticates.
    const before = await request(app).get('/api/v1/auth/me').set('Cookie', `vmr_token=${encodeURIComponent(token)}`);
    expect(before.status).toBe(200);

    // Cookie-only logout: no Authorization header is presented.
    const out = await request(app).post('/api/v1/auth/logout').set('Cookie', `vmr_token=${encodeURIComponent(token)}`);
    expect(out.status).toBe(200);

    // Replay: the same token over the cookie AND over a header is dead.
    const afterCookie = await request(app).get('/api/v1/auth/me').set('Cookie', `vmr_token=${encodeURIComponent(token)}`);
    expect(afterCookie.status).toBe(401);
    const afterHeader = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`);
    expect(afterHeader.status).toBe(401);
  });

  // The session cookie carries the same signed token as the Authorization
  // header, so the current-state check must apply to cookie-only callers too:
  // a role/password/enable change revokes the cookie session, not just the
  // header flow.
  it('a rotated session version invalidates a cookie-carried session', async () => {
    await requireDb('modules/auth/session-cookie.test.ts');
    await ensureUser();
    const login = await request(app).post('/api/v1/auth/login').send({ email: EMAIL, password: PASS });
    expect(login.status).toBe(200);
    const token = login.body.token as string;
    const cookie = `vmr_token=${encodeURIComponent(token)}`;
    expect((await request(app).get('/api/v1/auth/me').set('Cookie', cookie)).status).toBe(200);

    const row: any = await prisma.user.findUnique({ where: { email: EMAIL }, select: { sessionVersion: true } });
    expect(row.sessionVersion).toBe(1);
    await prisma.user.update({ where: { email: EMAIL }, data: { sessionVersion: row.sessionVersion + 1 } });

    expect((await request(app).get('/api/v1/auth/me').set('Cookie', cookie)).status).toBe(401);
    expect((await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`)).status).toBe(401);
  });
});

// P1 Task 4 / BE-007: the response must describe the PERSISTED MFA state.
//
// The old handler did `if (dbOk) await prisma.user.update(...)` and then
// answered `{ ok: true, mfaEnabled: false }` unconditionally. Two ways that
// lied: with the database unavailable nothing was written at all, and a failed
// update surfaced as a 500 with no indication that MFA was still on. Either way
// the console told the operator MFA was disabled while the row said otherwise —
// the worst possible direction for a second factor.
describe('MFA state is only reported once persisted', () => {
  const EMAIL = 'mfa-honest@test.local';
  const PASS = 'MfaHonest123!';
  const MFA_SECRET = 'JBSWY3DPEHPK3PXP';

  afterEach(() => { vi.restoreAllMocks(); });

  async function seedMfaUser() {
    await prisma.user.deleteMany({ where: { email: EMAIL } }).catch(() => {});
    // Log in FIRST: a user with MFA on cannot complete a password-only login,
    // so the token has to be minted while MFA is off and the factor switched on
    // underneath it (a session-version-neutral column, so the token stays valid).
    await prisma.user.create({
      data: {
        email: EMAIL,
        passwordHash: bcrypt.hashSync(PASS, 10),
        role: 'Operator',
        tenantId: (await prisma.tenant.findFirst({ where: { name: 'default' } }))?.id || 't_default',
      } as any,
    });
    const login = await request(app).post('/api/v1/auth/login').send({ email: EMAIL, password: PASS });
    expect(login.status).toBe(200);
    await prisma.user.update({ where: { email: EMAIL }, data: { mfaEnabled: true, mfaSecret: MFA_SECRET } });
    return login.body.token as string;
  }

  afterAll(async () => {
    try { await prisma.user.deleteMany({ where: { email: EMAIL } }); } catch {}
  });

  it('reports the stored state after the disable actually commits', async () => {
    await requireDb('modules/auth/session-cookie.test.ts');
    const token = await seedMfaUser();
    const res = await request(app).post('/api/v1/auth/mfa/disable').set('Authorization', `Bearer ${token}`).send({ password: PASS });
    expect(res.status).toBe(200);
    expect(res.body.mfaEnabled).toBe(false);
    // The response and the row must agree — that is the whole contract.
    const row: any = await prisma.user.findUnique({ where: { email: EMAIL } });
    expect(row.mfaEnabled).toBe(false);
    expect(row.mfaSecret).toBeNull();
  });

  it('never reports success when the update did not commit', async () => {
    await requireDb('modules/auth/session-cookie.test.ts');
    const token = await seedMfaUser();
    // Injected write failure: the row keeps mfaEnabled=true, so a 200 with
    // mfaEnabled:false would be a lie the operator acts on.
    const spy = vi.spyOn(prisma.user, 'update').mockRejectedValue(new Error('write failed'));
    const res = await request(app).post('/api/v1/auth/mfa/disable').set('Authorization', `Bearer ${token}`).send({ password: PASS });
    spy.mockRestore();
    expect(res.status).toBe(503);
    expect(res.body.mfaEnabled).toBeUndefined();
    const row: any = await prisma.user.findUnique({ where: { email: EMAIL } });
    expect(row.mfaEnabled).toBe(true);
    expect(row.mfaSecret).toBe(MFA_SECRET);
  });

  it('does not report success when the database cannot be reached at all', async () => {
    await requireDb('modules/auth/session-cookie.test.ts');
    const token = await seedMfaUser();
    const spy = vi.spyOn(prisma, '$queryRaw').mockRejectedValue(new Error('database is locked'));
    const res = await request(app).post('/api/v1/auth/mfa/disable').set('Authorization', `Bearer ${token}`).send({ password: PASS });
    spy.mockRestore();
    expect(res.status).toBe(503);
    expect(res.body.mfaEnabled).toBeUndefined();
    const row: any = await prisma.user.findUnique({ where: { email: EMAIL } });
    expect(row.mfaEnabled).toBe(true);
  });
});
