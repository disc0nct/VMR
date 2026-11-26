import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import bcrypt from 'bcryptjs';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { base32Decode, totpAt } from '../../lib/totp.js';
import { defaultTenantId, testToken } from '../../../tests/jwt-test-helper.js';

const PASSWORD = 'MfaReenroll123!';
const ACTIVE_SECRET = 'JBSWY3DPEHPK3PXP';
const MOUNT = '/api/v1/auth/mfa';

function codeFor(secret: string): string {
  return totpAt(base32Decode(secret), Math.floor(Date.now() / 1000 / 30));
}

describe('MFA reenrollment keeps the active factor until promotion', () => {
  let tenantId = '';
  let userId = '';
  let email = '';
  let token = '';
  let sequence = 0;

  beforeAll(async () => {
    tenantId = await defaultTenantId();
  }, 120000);

  beforeEach(async () => {
    sequence += 1;
    userId = `mfa-reenroll-${sequence}`;
    email = `${userId}@test.local`;
    await prisma.user.create({
      data: {
        id: userId,
        email,
        passwordHash: bcrypt.hashSync(PASSWORD, 10),
        role: 'Operator',
        tenantId,
        mfaEnabled: true,
        mfaSecret: ACTIVE_SECRET,
      },
    });
    token = testToken({ sub: userId, email, role: 'Operator', tenantId });
  }, 120000);

  afterEach(async () => {
    await prisma.user.deleteMany({ where: { id: userId } });
  }, 120000);

  function setup(body: Record<string, unknown> = {}) {
    return request(app).post(`${MOUNT}/setup`).set('Authorization', `Bearer ${token}`).send(body);
  }

  function enable(code: string) {
    return request(app).post(`${MOUNT}/enable`).set('Authorization', `Bearer ${token}`).send({ code });
  }

  function login(body: Record<string, unknown>) {
    return request(app).post('/api/v1/auth/login').send({ email, password: PASSWORD, ...body });
  }

  async function stored(): Promise<any> {
    return prisma.user.findUnique({ where: { id: userId } });
  }

  it.each([
    ['no credential', {}],
    ['invalid credentials', { password: 'wrong-password', totpCode: 'not-a-code' }],
  ])('refuses enabled-account setup with %s and leaves active MFA unchanged', async (_label, body) => {
    const res = await setup(body);

    expect(res.status).toBe(401);
    expect(res.body.code).toBe('AUTH_REQUIRED');
    const row = await stored();
    expect(row.mfaEnabled).toBe(true);
    expect(row.mfaSecret).toBe(ACTIVE_SECRET);
    expect(row.mfaPendingSecret).toBeNull();
  }, 30000);

  it('stages a pending seed after password reauthentication without disabling MFA', async () => {
    const res = await setup({ password: PASSWORD });

    expect(res.status).toBe(200);
    expect(typeof res.body.secret).toBe('string');
    expect(res.body.secret).not.toBe(ACTIVE_SECRET);
    const row = await stored();
    expect(row.mfaEnabled).toBe(true);
    expect(row.mfaSecret).toBe(ACTIVE_SECRET);
    expect(row.mfaPendingSecret).toBe(res.body.secret);
  }, 30000);

  it('stages a pending seed after current-TOTP reauthentication without disabling MFA', async () => {
    const res = await setup({ totpCode: codeFor(ACTIVE_SECRET) });

    expect(res.status).toBe(200);
    expect(typeof res.body.secret).toBe('string');
    expect(res.body.secret).not.toBe(ACTIVE_SECRET);
    const row = await stored();
    expect(row.mfaEnabled).toBe(true);
    expect(row.mfaSecret).toBe(ACTIVE_SECRET);
    expect(row.mfaPendingSecret).toBe(res.body.secret);
  }, 30000);

  it('keeps login on the active seed until the pending code is confirmed', async () => {
    const staged = await setup({ password: PASSWORD });
    expect(staged.status).toBe(200);
    const pendingSecret = staged.body.secret as string;

    const noCode = await login({});
    expect(noCode.status).toBe(401);
    expect(noCode.body).toMatchObject({ code: 'AUTH_REQUIRED', mfaRequired: true });

    const activeCode = await login({ totpCode: codeFor(ACTIVE_SECRET) });
    expect(activeCode.status).toBe(200);

    const pendingCode = await login({ totpCode: codeFor(pendingSecret) });
    expect(pendingCode.status).toBe(401);
    expect(pendingCode.body).toMatchObject({ code: 'AUTH_REQUIRED', mfaRequired: true });
  }, 30000);

  it('atomically promotes the pending seed when its code is confirmed', async () => {
    const staged = await setup({ password: PASSWORD });
    expect(staged.status).toBe(200);
    const pendingSecret = staged.body.secret as string;
    expect((await stored()).mfaSecret).toBe(ACTIVE_SECRET);
    expect((await stored()).mfaPendingSecret).toBe(pendingSecret);

    const res = await enable(codeFor(pendingSecret));

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true, mfaEnabled: true });
    const row = await stored();
    expect(row.mfaEnabled).toBe(true);
    expect(row.mfaSecret).toBe(pendingSecret);
    expect(row.mfaPendingSecret).toBeNull();

    const promotedLogin = await login({ totpCode: codeFor(pendingSecret) });
    expect(promotedLogin.status).toBe(200);
  }, 30000);

  it('refuses to promote a pending seed replaced between verification and the conditional write', async () => {
    const first = await setup({ password: PASSWORD });
    expect(first.status).toBe(200);
    const pendingA = first.body.secret as string;
    const second = await setup({ password: PASSWORD });
    expect(second.status).toBe(200);
    const pendingB = second.body.secret as string;
    await prisma.user.update({ where: { id: userId }, data: { mfaPendingSecret: pendingA } });

    const updateMany = prisma.user.updateMany.bind(prisma.user);
    const spy = vi.spyOn(prisma.user, 'updateMany') as any;
    spy.mockImplementationOnce(async (args: any) => {
      // Simulate a competing setup landing after enable verified pendingA but
      // before its conditional promotion write.
      await prisma.user.update({ where: { id: userId }, data: { mfaPendingSecret: pendingB } });
      return updateMany(args);
    });
    try {
      const res = await enable(codeFor(pendingA));
      expect(res.status).toBe(409);
      expect(res.body.code).toBe('MFA_SETUP_CHANGED');
      const row = await stored();
      expect(row.mfaSecret).toBe(ACTIVE_SECRET);
      expect(row.mfaPendingSecret).toBe(pendingB);
      expect(row.mfaEnabled).toBe(true);
    } finally {
      spy.mockRestore();
    }
  }, 30000);

  it('clears both active and pending seeds when MFA is disabled', async () => {
    const staged = await setup({ password: PASSWORD });
    expect(staged.status).toBe(200);
    expect((await stored()).mfaPendingSecret).toBe(staged.body.secret);

    const res = await request(app)
      .post(`${MOUNT}/disable`)
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });

    expect(res.status).toBe(200);
    const row = await stored();
    expect(row.mfaEnabled).toBe(false);
    expect(row.mfaSecret).toBeNull();
    expect(row.mfaPendingSecret).toBeNull();
  }, 30000);

  it('keeps disabled-account setup backward-compatible by staging in the active-seed field', async () => {
    await prisma.user.update({ where: { id: userId }, data: { mfaEnabled: false, mfaSecret: null } });

    const staged = await setup();

    expect(staged.status).toBe(200);
    const row = await stored();
    expect(row.mfaEnabled).toBe(false);
    expect(row.mfaSecret).toBe(staged.body.secret);
    expect(row.mfaPendingSecret).toBeNull();

    const enabled = await enable(codeFor(staged.body.secret as string));
    expect(enabled.status).toBe(200);
    const promoted = await stored();
    expect(promoted.mfaEnabled).toBe(true);
    expect(promoted.mfaSecret).toBe(staged.body.secret);
    expect(promoted.mfaPendingSecret).toBeNull();
  }, 30000);
});
