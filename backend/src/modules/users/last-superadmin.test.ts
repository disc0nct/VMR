import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const admin = () => bearer('SuperAdmin', 'test-superadmin-users');
// P1 Task 3: a token for a SPECIFIC existing user (the self-demotion case
// below). The row must exist with a matching sessionVersion, so this is only
// ever used with an id returned by ensureSuper().
const adminAs = (id: string) => `Bearer ${jwt.sign({ sub: id, email: `${id}@test.local`, role: 'SuperAdmin', tenantId: 't_default', ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

// The last-SuperAdmin guard is relative to the DB count, so the test mints its
// own canary SuperAdmin pair. The seeded admin@vmr.local (dev.db) is untouched:
// with 2+ SuperAdmins present, demoting one must be allowed (guard must not
// over-trigger) and the count never approaches zero.
const SUPER_A = 'super-a-guard-test@vmr.local';
const SUPER_B = 'super-b-guard-test@vmr.local';
const TAG = 'guard-last-super-';
const createdIds: string[] = [];

async function ensureSuper(email: string): Promise<string> {
  const existing = await prisma.user.findUnique({ where: { email } });
  if (existing) return existing.id;
  const c = await request(app).post('/api/v1/users').set('Authorization', admin())
    .send({ email, password: 'SuperGuard123!', role: 'SuperAdmin' });
  expect([200, 201]).toContain(c.status);
  return c.body.user.id;
}

afterAll(async () => {
  if (!(await isDbAvailable())) return;
  for (const id of createdIds.splice(0)) {
    try { await prisma.user.delete({ where: { id } }); } catch {}
  }
  try { await prisma.user.deleteMany({ where: { email: { startsWith: TAG } } }); } catch {}
});

describe('users PATCH — last-SuperAdmin demotion guard', () => {
  it('allows demoting a SuperAdmin while others remain (200), then restores', async () => {
    await requireDb('modules/users/last-superadmin.test.ts');
    const idA = await ensureSuper(SUPER_A);
    const idB = await ensureSuper(SUPER_B);
    createdIds.push(idA, idB);

    const demote = await request(app).patch(`/api/v1/users/${idB}`).set('Authorization', admin()).send({ role: 'Viewer' });
    expect(demote.status).toBe(200);
    expect(demote.body.user.role).toBe('Viewer');
    // restore for repeat runs
    const restore = await request(app).patch(`/api/v1/users/${idB}`).set('Authorization', admin()).send({ role: 'SuperAdmin' });
    expect(restore.status).toBe(200);
  });

  it('refuses to demote the last remaining SuperAdmin with 409', async () => {
    await requireDb('modules/users/last-superadmin.test.ts');
    // Arrange an exact-count scenario in a transaction-like sequence: temporarily
    // park every other SuperAdmin as Viewer, attempt the demotion, then restore.
    const others = await prisma.user.findMany({ where: { role: 'SuperAdmin', email: { not: SUPER_A } }, select: { id: true } });
    const idA = await ensureSuper(SUPER_A);
    createdIds.push(idA);
    try {
      for (const u of others) {
        await prisma.user.update({ where: { id: u.id }, data: { role: 'Viewer' } });
      }
      const remaining = await prisma.user.count({ where: { role: 'SuperAdmin' } });
      expect(remaining).toBe(1);
      // P1 Task 3: the caller must be SUPER_A itself. Parking every other
      // SuperAdmin leaves exactly one, and the only principal still holding the
      // SuperAdmin role is the target — so the last-admin demotion is a
      // SELF-demotion. (A second live SuperAdmin would make the count 2 and the
      // guard would correctly allow the demotion; and because authRequired now
      // revalidates the caller's CURRENT role, a parked caller's own token is
      // correctly rejected as a stale session instead of silently authorized.)
      const r = await request(app).patch(`/api/v1/users/${idA}`).set('Authorization', adminAs(idA)).send({ role: 'Viewer' });
      expect(r.status).toBe(409);
      expect(r.body.error).toBe('Cannot demote the last SuperAdmin');
      const after = await prisma.user.findUnique({ where: { id: idA } });
      expect(after?.role).toBe('SuperAdmin'); // unchanged
    } finally {
      for (const u of others) {
        try { await prisma.user.update({ where: { id: u.id }, data: { role: 'SuperAdmin' } }); } catch {}
      }
    }
  });
});
