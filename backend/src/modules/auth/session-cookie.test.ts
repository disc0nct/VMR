import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import bcrypt from 'bcryptjs';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
    await ensureUser();
    const login = await request(app).post('/api/v1/auth/login').send({ email: EMAIL, password: PASS });
    expect(login.status).toBe(200);
    const out = await request(app).post('/api/v1/auth/logout').set('Authorization', `Bearer ${login.body.token}`);
    expect(out.status).toBe(200);
    const setCookie: string[] = (out.headers['set-cookie'] as unknown as string[]) || [];
    const cleared = setCookie.find((c) => c.startsWith('vmr_token='));
    expect(cleared).toBeTruthy();
    expect(cleared).toMatch(/expires=/i);
  });
});
