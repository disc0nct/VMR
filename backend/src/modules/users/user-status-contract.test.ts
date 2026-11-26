/**
 * User status must survive the round trip (LVM-036).
 *
 * The database stores `enabled`; the console and the PATCH body speak
 * `disabled`. `GET /users` selected neither, so every row rendered "Active"
 * with a "Disable" button - after a disable, the list could not show the new
 * state at all, and the operator had no way to see which accounts were locked
 * out. The list and the single-row responses now derive `disabled` from
 * `enabled` through one helper.
 *
 * The login case is the behavioural half: a disabled account's password hash
 * is prefixed, so the only way to prove the UI's "Disabled" is true is to try
 * the credential - and after re-enabling, the same password must work again.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const secret = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const ids = { tenant: 'p0-userstatus-tenant', admin: 'p0-userstatus-admin' };
const email = 'p0-userstatus-target@test.local';
const password = 'Probe123!';
let targetId = '';

function auth() {
  return `Bearer ${jwt.sign(
    { sub: ids.admin, email: 'p0-userstatus@test.local', role: 'SuperAdmin', tenantId: ids.tenant, ver: 1 },
    secret,
    { expiresIn: '1h' },
  )}`;
}

beforeEach(async () => {
  requireDb();
  targetId = '';
  await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
  await prisma.user.upsert({
    where: { id: ids.admin },
    update: { role: 'SuperAdmin', enabled: true, sessionVersion: 1 },
    create: {
      id: ids.admin,
      email: 'p0-userstatus@test.local',
      passwordHash: 'fixture',
      role: 'SuperAdmin',
      tenantId: ids.tenant,
      enabled: true,
      sessionVersion: 1,
    },
  });
  await prisma.user.deleteMany({ where: { email } });
});

afterEach(async () => {
  await prisma.user.deleteMany({ where: { email } });
  await prisma.user.deleteMany({ where: { id: ids.admin } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: ids.tenant } }).catch(() => {});
});

describe('user status round trip', () => {
  it('reports disabled=false on create and after a disable/re-enable cycle', async () => {
    const created = await request(app)
      .post('/api/v1/users')
      .set('Authorization', auth())
      .send({ email, password, role: 'Viewer' });
    expect(created.status, JSON.stringify(created.body)).toBe(201);
    expect(created.body.user).toMatchObject({ email, role: 'Viewer', disabled: false });
    expect('enabled' in created.body.user, 'the API must not expose the storage column').toBe(false);
    targetId = created.body.user.id;

    const listOne = async () => {
      const res = await request(app).get('/api/v1/users').set('Authorization', auth());
      expect(res.status).toBe(200);
      return (res.body.users as any[]).find((u) => u.id === targetId);
    };

    expect(await listOne()).toMatchObject({ disabled: false });

    const off = await request(app)
      .patch(`/api/v1/users/${targetId}`)
      .set('Authorization', auth())
      .send({ disabled: true });
    expect(off.status, JSON.stringify(off.body)).toBe(200);
    expect(off.body.user).toMatchObject({ disabled: true });
    expect(await listOne()).toMatchObject({ disabled: true });

    const denied = await request(app).post('/api/v1/auth/login').send({ email, password });
    expect(denied.status).toBe(401);

    const on = await request(app)
      .patch(`/api/v1/users/${targetId}`)
      .set('Authorization', auth())
      .send({ disabled: false });
    expect(on.status).toBe(200);
    expect(on.body.user).toMatchObject({ disabled: false });
    expect(await listOne()).toMatchObject({ disabled: false });

    const allowed = await request(app).post('/api/v1/auth/login').send({ email, password });
    expect(allowed.status, JSON.stringify(allowed.body)).toBe(200);
  });
});
