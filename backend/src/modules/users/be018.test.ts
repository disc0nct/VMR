import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';

/**
 * BE-018 — the last-SuperAdmin invariant and the self-delete rule.
 *
 * THE DEFECT, as found in the code (not inferred from the ledger):
 *
 *  1. `PATCH /api/v1/users/:id` counted SuperAdmins with a plain
 *     `prisma.user.count(...)` OUTSIDE any transaction, then updated the row by
 *     primary key with no predicate. Two SuperAdmins demoting each other at the
 *     same moment both read 2, both passed `supers <= 1`, both wrote — and the
 *     platform was left with no privileged administrator at all.
 *  2. `DELETE /api/v1/users/:id` repeated the same count-then-write shape, AND
 *     carried the comment "prevent self-delete and deleting last SuperAdmin"
 *     while nothing in the handler ever compared the authenticated principal
 *     with `req.params.id`. That control existed only as a sentence.
 *
 * The fix decides the invariant INSIDE the write's own transaction, before AND
 * after the write, and refuses self-delete outright. The post-write read is the
 * half that closes the race: it is a fresh read in the same transaction, so a
 * concurrent demotion that committed in the meantime is visible and this
 * transaction rolls itself back.
 *
 * EVERY NEGATIVE CLAIM HERE HAS ITS POSITIVE CONTROL IN THE SAME FILE:
 *   - "self-delete is refused" is paired with "another admin's account IS
 *     deleted", so the 409 cannot be a route that is simply gone;
 *   - "a legal demotion commits" is asserted on its own, so the 409s cannot be a
 *     blanket refusal;
 *   - the race test injects the exact state a concurrent commit would produce
 *     and asserts the route ROLLED BACK — a report of "refused" over a committed
 *     demotion is the defect, not the fix.
 */

// The caller for most requests. This subject is in the standard fixture
// catalogue (tests/setup-test-identities.ts), so `authRequired` re-resolves a
// real User row for it and `req.user.id` is genuinely this identity.
const CALLER_SUB = 'test-superadmin-users';
const admin = () => testBearer('SuperAdmin', 't_default', CALLER_SUB);

const TAG = 'be018-';
const SUPER_A = `${TAG}super-a@test.local`;
const SUPER_B = `${TAG}super-b@test.local`;
const SUPER_EMAILS = [SUPER_A, SUPER_B];

const superadminCount = () => prisma.user.count({ where: { role: 'SuperAdmin' } });
const superadminIds = () =>
  prisma.user.findMany({ where: { role: 'SuperAdmin' }, select: { id: true } }).then((rows) => rows.map((r) => r.id));

/** Create a SuperAdmin through the REAL route, so the fixture is reachable. */
async function makeSuperAdmin(email: string): Promise<string> {
  // Idempotent: an earlier test in this file may already have created (and this
  // same file may already have deleted) the row, and "Email already exists"
  // would be reported as a product failure.
  const existing = await prisma.user.findUnique({ where: { email } });
  if (existing) return existing.id;
  const res = await request(app)
    .post('/api/v1/users')
    .set('Authorization', admin())
    .send({ email, password: 'Be018Fixture1!', role: 'SuperAdmin' });
  expect(res.status, `fixture ${email} must be creatable: ${JSON.stringify(res.body)}`).toBe(201);
  return String(res.body.user.id);
}

/**
 * Park every SuperAdmin except `keep` as a Viewer, and make `keep` a
 * SuperAdmin. Returns the parked ids so the caller can restore them: the
 * catalogue seeds ~20 SuperAdmins, and every "exactly N remain" arrangement in
 * this file depends on the real count, not on a fixture the guard can ignore.
 */
async function arrangeExactly(keep: string[]): Promise<string[]> {
  const parked = (await superadminIds()).filter((id) => !keep.includes(id));
  for (const id of parked) await prisma.user.update({ where: { id }, data: { role: 'Viewer' } });
  for (const id of keep) await prisma.user.update({ where: { id }, data: { role: 'SuperAdmin' } });
  return parked;
}
async function restore(parked: string[]): Promise<void> {
  for (const id of parked) await prisma.user.update({ where: { id }, data: { role: 'SuperAdmin' } }).catch(() => {});
}

beforeAll(async () => {
  // There are TWO functions called `requireDb` and they are not equivalent. The one
  // in `src/lib/prisma.ts` reads a module-level `dbAvailable` flag that
  // `isDbAvailable()` sets to false on ANY throw, including a transient
  // `database is locked`. So that version reports a CONTENDED file as a MISSING
  // database, and its message says "run docker compose up" - advice for an
  // environment problem this run does not have.
  //
  // The helper in `tests/require-db.ts` distinguishes the two: it refuses when
  // DATABASE_URL is unset, and it RETRIES a locked database three times with a
  // backoff before concluding anything. Its own header records that the
  // indistinguishable shape appeared 373 times across 127 files, and this was
  // the last file in the repository still importing the weak one.
  //
  // Observed cost of the weak import: on a loaded machine this suite failed at
  // COLLECTION time with "Database not available", while 139 other files using
  // the strong helper ran fine in the same process. It passed alone, so the
  // symptom looked like a flake in this file rather than a hazard it invited.
  await requireDb('modules/users/be018.test.ts');
  await ensureTestUser(CALLER_SUB, 'SuperAdmin');
}, 120000);

afterAll(async () => {
  if (!SUPER_EMAILS.length) return;
  await prisma.user.deleteMany({ where: { email: { in: SUPER_EMAILS } } }).catch(() => {});
}, 60000);

describe('BE-018a — self-delete is refused, and only self-delete', () => {
  it('refuses to delete the CALLER\'s own account, and leaves the row intact', async () => {
    const before = await superadminCount();
    const res = await request(app).delete(`/api/v1/users/${CALLER_SUB}`).set('Authorization', admin());

    expect(res.status, `self-delete must be refused: ${JSON.stringify(res.body)}`).toBe(409);
    expect(res.body.code).toBe('CONFLICT');
    // The row is still here: the refusal is a refusal, not a 409 printed over a
    // delete that happened anyway.
    expect(await prisma.user.findUnique({ where: { id: CALLER_SUB } }), 'the caller must survive a refused self-delete').toBeTruthy();
    expect(await superadminCount()).toBe(before);
  });

  it('POSITIVE CONTROL: deleting ANOTHER admin\'s account is still allowed', async () => {
    const victim = await makeSuperAdmin(SUPER_B);
    const auditBefore = await prisma.auditEvent.count({ where: { action: 'user.deleted' } });

    const res = await request(app).delete(`/api/v1/users/${victim}`).set('Authorization', admin());

    // Without this, the 409 above could be a route that refuses every delete and
    // the "self-delete is refused" claim would be true for the wrong reason.
    expect(res.status, `another admin's account must be deletable: ${JSON.stringify(res.body)}`).toBe(200);
    expect(res.body.ok).toBe(true);
    expect(await prisma.user.findUnique({ where: { id: victim } })).toBeNull();
    expect(await prisma.auditEvent.count({ where: { action: 'user.deleted' } })).toBe(auditBefore + 1);
  });
});

describe('BE-018b — the last SuperAdmin, decided inside the write transaction', () => {
  it('refuses the demotion, leaves the role alone, and appends no user.updated', async () => {
    // Exactly one SuperAdmin: the caller, so the demotion under test is a
    // self-demotion by the only identity that could make it.
    const parked = await arrangeExactly([CALLER_SUB]);
    try {
      expect(await superadminCount()).toBe(1);
      const auditBefore = await prisma.auditEvent.count({ where: { action: 'user.updated' } });

      const res = await request(app).patch(`/api/v1/users/${CALLER_SUB}`).set('Authorization', admin()).send({ role: 'Viewer' });

      expect(res.status, `the last SuperAdmin must not be demotable: ${JSON.stringify(res.body)}`).toBe(409);
      expect(res.body.error).toBe('Cannot demote the last SuperAdmin');
      const after = await prisma.user.findUnique({ where: { id: CALLER_SUB }, select: { role: true } });
      expect(after?.role, 'the refused demotion must not have been written').toBe('SuperAdmin');
      expect(await prisma.auditEvent.count({ where: { action: 'user.updated' } })).toBe(auditBefore);
    } finally {
      await restore(parked);
    }
  }, 60000);

  it('a concurrent delete of the last OTHER SuperAdmin cannot take the platform with it', async () => {
    // Exactly two SuperAdmins: the caller and one victim. Two deletes fire at
    // once — the caller's own account, and the victim's. Before this fix the
    // self-delete was not refused at all, so the pair of requests was free to
    // remove both remaining administrators.
    const victim = await makeSuperAdmin(SUPER_A);
    const parked = await arrangeExactly([CALLER_SUB, victim]);
    try {
      expect(await superadminCount()).toBe(2);

      const [selfRes, otherRes] = await Promise.all([
        request(app).delete(`/api/v1/users/${CALLER_SUB}`).set('Authorization', admin()),
        request(app).delete(`/api/v1/users/${victim}`).set('Authorization', admin()),
      ]);
      // eslint-disable-next-line no-console
      console.log('[be018] concurrent DELETE statuses (self, other)', selfRes.status, otherRes.status);

      // The POSITIVE CONTROL, in the same test: the legal delete really did go
      // through, so the survivor below is a survivor and not a blanket refusal.
      expect(otherRes.status, `deleting a non-last SuperAdmin must go through: ${JSON.stringify(otherRes.body)}`).toBe(200);
      expect(await prisma.user.findUnique({ where: { id: victim } })).toBeNull();

      expect(selfRes.status, 'the self-delete must still be refused under concurrency').toBe(409);
      const caller = await prisma.user.findUnique({ where: { id: CALLER_SUB }, select: { role: true } });
      expect(caller?.role, 'the last SuperAdmin must still be a SuperAdmin').toBe('SuperAdmin');
      expect(await superadminCount()).toBeGreaterThan(0);
    } finally {
      await restore(parked);
    }
  }, 60000);
});

describe('BE-018c — the lost race rolls the write back', () => {
  /**
   * Reproduce the interleaving the ledger describes, deterministically.
   *
   * `withDurableWrite` is the boundary that opens the transaction, so wrapping
   * `prisma.$transaction` injects AT THE SEAM PRODUCTION CALLS: the transaction
   * client the arm receives is the real one, and the real `tx.user.count` is
   * what answers for every model call except the one under test.
   *
   * The injection reproduces exactly one thing — the state a concurrent demotion
   * of the other administrator leaves behind when it commits: "no SuperAdmin
   * other than the target remains". Before the second (post-write) read existed,
   * the route committed a demotion it had just decided was illegal and reported
   * success. With it, the route must roll the whole transaction back.
   */
  function withConcurrentDemotionCommitted() {
    const original = (prisma as any).$transaction.bind(prisma);
    const spy = vi.spyOn(prisma as any, '$transaction').mockImplementation((fn: any, opts: any) => {
      if (typeof fn !== 'function') return original(fn, opts);
      return original(async (tx: any) => {
        const user = tx.user;
        const realCount = user.count.bind(user);
        let countCalls = 0;
        user.count = async (args: any) => {
          countCalls += 1;
          // 1st call = the pre-write decision, which must be allowed to proceed.
          // 2nd call = the post-write re-read, which sees the concurrent commit.
          if (countCalls >= 2) return 0;
          return realCount(args);
        };
        return fn(tx);
      }, opts);
    });
    return () => spy.mockRestore();
  }

  it('rolls the demotion back when the post-write read sees no other SuperAdmin', async () => {
    const victim = await makeSuperAdmin(SUPER_A);
    const parked = await arrangeExactly([CALLER_SUB, victim]);
    try {
      expect(await superadminCount()).toBe(2);

      const restoreSpy = withConcurrentDemotionCommitted();
      try {
        const res = await request(app)
          .patch(`/api/v1/users/${victim}`)
          .set('Authorization', admin())
          .send({ role: 'Viewer' });

        expect(res.status, `the lost race must be refused, not committed: ${JSON.stringify(res.body)}`).toBe(409);
        const after = await prisma.user.findUnique({ where: { id: victim }, select: { role: true } });
        expect(after?.role, 'the demotion must have been ROLLED BACK, not merely reported as refused').toBe('SuperAdmin');
      } finally {
        restoreSpy();
      }
    } finally {
      await restore(parked);
    }
  }, 60000);

  it('POSITIVE CONTROL: the identical demotion COMMITS when the invariant holds', async () => {
    // The same request with the injection OFF. Without this, the 409 above could
    // be the route refusing every demotion.
    const victim = await makeSuperAdmin(SUPER_B);
    const res = await request(app).patch(`/api/v1/users/${victim}`).set('Authorization', admin()).send({ role: 'Viewer' });
    expect(res.status, `a legal demotion must commit: ${JSON.stringify(res.body)}`).toBe(200);
    expect(res.body.user.role).toBe('Viewer');
    expect((await prisma.user.findUnique({ where: { id: victim }, select: { role: true } }))?.role).toBe('Viewer');
  }, 60000);

  it('two SuperAdmins demoting each other at once never leave zero SuperAdmins', async () => {
    // The caller is one of exactly two SuperAdmins and issues BOTH demotions:
    // its own, and the other's. Without the transactional re-read, two
    // count-then-write sequences both observe 2 and the platform ends at 0.
    const other = await makeSuperAdmin(SUPER_A);
    const parked = await arrangeExactly([CALLER_SUB, other]);
    try {
      expect(await superadminCount()).toBe(2);

      const [selfRes, otherRes] = await Promise.all([
        request(app).patch(`/api/v1/users/${CALLER_SUB}`).set('Authorization', admin()).send({ role: 'Viewer' }),
        request(app).patch(`/api/v1/users/${other}`).set('Authorization', admin()).send({ role: 'Viewer' }),
      ]);
      // eslint-disable-next-line no-console
      console.log('[be018] concurrent demotion statuses', selfRes.status, otherRes.status);

      const remaining = await superadminCount();
      // eslint-disable-next-line no-console
      console.log('[be018] SuperAdmins remaining after the race', remaining);
      expect(remaining, 'the last-SuperAdmin invariant must survive two concurrent demotions').toBeGreaterThan(0);
    } finally {
      await restore(parked);
    }
  }, 60000);
});
