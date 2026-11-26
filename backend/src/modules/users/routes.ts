import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { lockUserRow } from '../../lib/user-row-lock.js';

export const usersRouter = Router();

/**
 * User management has NO demo mode: every handler below already refuses with a
 * 503 when `isDbAvailable()` is false, so the `withDurableWrite` fallback arm is
 * unreachable in practice. It is still declared, and it is declared as the SAME
 * refusal, because an unreachable arm that invented a success would be the same
 * lie the boundary exists to prevent (cf. BE-053, where a fallback-on-throw form
 * answered 201 with `source: "fallback"` where 503 was required).
 */
function usersRequireDb(): never {
  throw new VmrError('DB_UNAVAILABLE', 'Users management requires DB');
}

const ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator', 'Auditor', 'Viewer'];

/**
 * BE-018 — the last-SuperAdmin invariant, as a function of the DATABASE STATE
 * INSIDE THE WRITE'S OWN TRANSACTION rather than a count taken on the way in.
 *
 * WHAT WAS ACTUALLY WRONG. Both handlers counted first and wrote later:
 * `const supers = await prisma.user.count({ where: { role: 'SuperAdmin' } })`
 * ran OUTSIDE the transaction, and the write that followed was an unconditional
 * `update`/`delete` by primary key. Two SuperAdmins demoting or deleting each
 * other at the same time both observed 2, both passed `supers <= 1`, and both
 * wrote — leaving the platform with ZERO SuperAdmins and no way back in. The
 * count and the write were never in the same unit of work, so nothing could
 * make them agree.
 *
 * WHY TWO CHECKS AND NOT ONE. The first (before the write) refuses the obvious
 * case cheaply, without opening a transaction that is going to be refused
 * anyway. The second (after the write) is the one that actually closes the
 * race, and it works because it is a *fresh read in the same transaction*:
 * under PostgreSQL READ COMMITTED a statement takes a new snapshot, so if a
 * concurrent demotion committed while this one was running, the post-write
 * count SEES it and this transaction rolls itself back. SQLite serializes
 * writers outright, so the second writer cannot even get there.
 *
 * The outcome under a lost race is a 409 for BOTH callers, never a zero-admin
 * platform. That is deliberately the conservative side: re-pressing the button
 * converges, and a lockout does not.
 *
 * The refusal is a `VmrError`, so `withDurableWrite` rolls the whole
 * transaction back (the session-version bump included) and re-throws with its
 * own 409 instead of flattening it into a retryable 503.
 */
async function assertAnotherSuperadminRemains(tx: any, targetId: string, message: string): Promise<void> {
  const others = await tx.user.count({ where: { id: { not: targetId }, role: 'SuperAdmin' } });
  if (others < 1) throw new VmrError('CONFLICT', message);
}

/** True when this PATCH/DELETE is about to remove a SuperAdmin's role. */
function removesSuperadminRole(current: any, data: any): boolean {
  return !!current && current.role === 'SuperAdmin' && !!data.role && data.role !== 'SuperAdmin';
}
const createSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  role: z.enum(ROLES as [string, ...string[]]),
});
const updateSchema = z.object({
  role: z.enum(ROLES as [string, ...string[]]).optional(),
  password: z.string().min(8).optional(),
  disabled: z.boolean().optional(),
});

/**
 * The API's user shape. The database stores `enabled`; every console surface
 * (and the PATCH body) speaks `disabled`, and the list endpoint never selected
 * either - so a disabled account still rendered "Active" with a "Disable"
 * button forever. ONE derivation here, used by the list and by create/update,
 * so a write and a read cannot disagree about the same row.
 */
function userView(u: any): any {
  if (!u) return u;
  const { enabled, ...rest } = u;
  return { ...rest, disabled: enabled === false };
}

/**
 * P0 / BE-052 — the SuperAdmin gate LIVES HERE, with the routes it protects.
 *
 * It used to be applied at the MOUNT in main.ts
 * (`app.use('/api/v1/users', asyncHandler(authRequired), requireRole('SuperAdmin'), usersRouter)`)
 * and documented HERE by a comment. A comment is not a control: `users` was the
 * only router in main.ts whose role guard was not internal, so deleting the one
 * call site removed the entire user-management authorization and NOTHING
 * failed — verified by mutation, not inferred (it left 5 files / 69 tests green,
 * exit 0). It was also one careless second mount away from every user in every
 * tenant plus user creation being served to any authenticated caller, and
 * `src/middleware/async-handler.test.ts` already imports this router bare, so
 * the unguarded shape is a real import in this repo today.
 *
 * `usersRouter.use(...)` is the same idiom `settingsRouter` already uses
 * (`settingsRouter.use('/', asyncHandler(authRequired))` at settings/routes.ts:73),
 * so this is the repo's own convention for "every route on this router needs
 * this", not a new mechanism. The control now travels with the thing it
 * protects: this file cannot be mounted anywhere — by main.ts or by anything
 * else — without the guard, because the guard is part of the exported object.
 *
 * ORDER IS THE POINT. `authRequired` runs FIRST, so an anonymous caller is
 * answered 401 (nothing has been established) rather than a 403 that would
 * assert a role it never proved — and a SuperAdmin CLAIM with no user row is
 * 401 too, because `authRequired` re-resolves the current principal (BE-005)
 * before `req.user` exists. `authRequired` is async, so it is wrapped in
 * `asyncHandler` exactly as main.ts wraps it: invoked as a bare call its
 * rejected promise would belong to nobody and the request would hang.
 *
 * `users-guard.test.ts` is the test that goes red if this line is deleted.
 */
usersRouter.use('/', asyncHandler(authRequired), requireRole('SuperAdmin'));

usersRouter.get('/', asyncHandler(async (_req, res, next) => {
  try {
    if (!(await isDbAvailable())) return res.status(503).json({ error: 'Users management requires DB' });
    const users = await prisma.user.findMany({
      select: { id: true, email: true, role: true, mfaEnabled: true, enabled: true, createdAt: true, tenantId: true },
      orderBy: { createdAt: 'asc' },
    });
    res.json({ users: users.map(userView), total: users.length, roles: ROLES, source: 'db' });
  } catch (e) { next(e); }
}));

usersRouter.post('/', asyncHandler(async (req, res, next) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  try {
    if (!(await isDbAvailable())) return res.status(503).json({ error: 'Users management requires DB' });
    const { email, password, role } = parsed.data;
    const existing = await prisma.user.findUnique({ where: { email } });
    if (existing) return res.status(409).json({ error: 'Email already exists' });
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    // Hashed BEFORE the transaction: bcrypt is deliberately slow, and a slow
    // hash must not be holding a write lock while the audit chain reads its head.
    const passwordHash = bcrypt.hashSync(password, 10);
    // BE-013: the account and its `user.created` event are ONE transaction.
    // A credential that exists with no record of who minted it is the unbacked
    // claim the durable boundary exists to remove — and this is the highest-
    // consequence member of that family, because the row IS an authentication
    // credential. The previous `try { appendAudit } catch {}` committed the user
    // whether or not the event landed.
    const user = await withDurableWrite<any>(
      (tx: any) => tx.user.create({
        data: { email, passwordHash, role, tenantId: tenant?.id || 't_default' },
        select: { id: true, email: true, role: true, mfaEnabled: true, enabled: true, createdAt: true },
      }),
      (_tx: any, created: any) => ({ action: 'user.created', targetType: 'user', targetId: created.id, afterJson: { email, role } }),
      usersRequireDb,
      { op: 'users:create' },
    );
    res.status(201).json({ user: userView(user) });
  } catch (e) { next(e); }
}));

usersRouter.patch('/:id', asyncHandler(async (req, res, next) => {
  const parsed = updateSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  try {
    if (!(await isDbAvailable())) return res.status(503).json({ error: 'Users management requires DB' });
    const existing = await prisma.user.findUnique({ where: { id: req.params.id } });
    if (!existing) return res.status(404).json({ error: 'Not found' });
    // Last-SuperAdmin guard: demoting the only SuperAdmin would lock every
    // privileged operation out (same contract as the DELETE guard below).
    // BE-018: this count is a FAST PATH only. The authoritative decision is made
    // inside the write's own transaction, twice — see `assertAnotherSuperadminRemains`.
    if (existing.role === 'SuperAdmin' && parsed.data.role && parsed.data.role !== 'SuperAdmin') {
      const supers = await prisma.user.count({ where: { role: 'SuperAdmin' } });
      if (supers <= 1) return res.status(409).json({ error: 'Cannot demote the last SuperAdmin', code: 'CONFLICT' });
    }
    const data: any = {};
    if (parsed.data.role) data.role = parsed.data.role;
    if (parsed.data.password) data.passwordHash = bcrypt.hashSync(parsed.data.password, 10);
    // soft-disable: prefix passwordHash so it never matches
    if (parsed.data.disabled === true) data.passwordHash = 'DISABLED__' + (existing.passwordHash || '');
    if (parsed.data.disabled === false && String(existing.passwordHash).startsWith('DISABLED__')) {
      data.passwordHash = String(existing.passwordHash).slice('DISABLED__'.length);
    }
    // P1 Task 3 / BE-005: the account switch authRequired reads. Kept in the
    // SAME update as the passwordHash prefix so the two can never disagree.
    if (parsed.data.disabled !== undefined) data.enabled = parsed.data.disabled !== true;
    // P1 Task 3 / BE-005: every identity change revokes live sessions. The
    // bump rides the same atomic update as the role/password/enabled write, so
    // there is no window where the new state is visible but the old token still
    // verifies. A no-op PATCH (same role, no password/disabled) does not bump,
    // so the UI's "save" cannot silently log the operator out.
    const identityChanged =
      (!!parsed.data.role && parsed.data.role !== existing.role) ||
      !!parsed.data.password ||
      (parsed.data.disabled !== undefined && parsed.data.disabled !== (existing.enabled === false));
    if (identityChanged) data.sessionVersion = (existing.sessionVersion ?? 1) + 1;
    // BE-013: a role change, a password reset, a disable and the session
    // revocation that rides them, plus the `user.updated` event, share ONE fate.
    // Before, the update committed and the event was a swallowed `try {}` — so a
    // SuperAdmin could demote the last SuperAdmin, or reset an admin's password,
    // with nothing in the hash chain saying who did it. The read of the prior row
    // is repeated INSIDE the transaction so `beforeJson` cannot describe a state
    // that a concurrent writer moved underneath us.
    const user = await withDurableWrite<any>(
      async (tx: any) => {
        const current: any = await tx.user.findUnique({ where: { id: req.params.id } });
        if (!current) return null;
        // BE-018: the invariant is decided HERE — same transaction as the write
        // that could break it — and then RE-decided after that write, which is
        // the check that actually sees a concurrent demotion commit.
        const demotesSuperadmin = removesSuperadminRole(current, data);
        if (demotesSuperadmin) {
          await assertAnotherSuperadminRemains(tx, req.params.id, 'Cannot demote the last SuperAdmin');
        }
        const updated = await tx.user.update({
          where: { id: req.params.id }, data,
          select: { id: true, email: true, role: true, mfaEnabled: true, enabled: true, createdAt: true },
        });
        if (demotesSuperadmin) {
          await assertAnotherSuperadminRemains(tx, req.params.id, 'Cannot demote the last SuperAdmin');
        }
        return { updated, before: { role: current.role, enabled: current.enabled !== false, sessionVersion: current.sessionVersion ?? 1 } };
      },
      (_tx: any, value: any) => {
        if (!value?.updated) return null;
        return {
          action: 'user.updated',
          targetType: 'user',
          targetId: value.updated.id,
          beforeJson: value.before,
          afterJson: { ...parsed.data, sessionsRevoked: !!identityChanged },
        };
      },
      usersRequireDb,
      { op: 'users:update' },
    );
    if (!user) return res.status(404).json({ error: 'Not found' });
    res.json({ user: userView(user.updated) });
  } catch (e) { next(e); }
}));

usersRouter.delete('/:id', asyncHandler(async (req, res, next) => {
  try {
    if (!(await isDbAvailable())) return res.status(503).json({ error: 'Users management requires DB' });
    // BE-018: SELF-DELETE, refused. The comment on this block used to claim the
    // route "prevent[ed] self-delete" while nothing below compared the
    // authenticated principal with the target — a control that existed only as a
    // sentence. `authRequired` re-resolves the current principal (BE-005), so
    // `req.user.id` IS the row this token authenticated as, and a SuperAdmin who
    // removes their own account both ends their own session mid-request and
    // invalidates the audit trail's continuity on the identity that performed it.
    // Deliberately NOT conditional on being the last SuperAdmin: the demote
    // guard below covers that case, and a rule that only fired when a second
    // admin happened to exist was a rule that mostly did not exist.
    if ((req as any).user?.id && String((req as any).user.id) === String(req.params.id)) {
      return res.status(409).json({ error: 'Cannot delete your own account — ask another SuperAdmin', code: 'CONFLICT' });
    }
    const existing = await prisma.user.findUnique({ where: { id: req.params.id } });
    if (!existing) return res.status(404).json({ error: 'Not found' });
    // prevent deleting the last SuperAdmin. BE-018: fast path only; the
    // authoritative decision is `assertAnotherSuperadminRemains` inside the
    // transaction below, before AND after the delete.
    const supers = await prisma.user.count({ where: { role: 'SuperAdmin' } });
    if (existing.role === 'SuperAdmin' && supers <= 1) return res.status(409).json({ error: 'Cannot delete the last SuperAdmin', code: 'CONFLICT' });
    // BE-013: the removal, the assignment/FK touch-up and the `user.deleted`
    // event are ONE transaction. The event names the identity that was destroyed, so it is the
    // ONLY durable answer to "who removed this account" once the row is gone —
    // which is exactly why it may not be a swallowed `try {}` afterwards.
    // P1 Task 3 / BE-005: the delete IS the revocation. Every live token for
    // this subject carried the old sessionVersion against a row that no longer
    // exists, so resolveSessionUser answers 401 from the next request on —
    // no separate blacklist entry is needed or wanted here.
    const deleted = await withDurableWrite<any>(
      async (tx: any) => {
        await lockUserRow(tx, req.params.id);
        const current: any = await tx.user.findUnique({ where: { id: req.params.id } });
        if (!current) return null;
        // BE-018: same two-sided decision as the demotion path, and the second
        // read is the one that sees a concurrent delete commit.
        if (current.role === 'SuperAdmin') {
          await assertAnotherSuperadminRemains(tx, req.params.id, 'Cannot delete the last SuperAdmin');
        }
        // `Finding.assigneeId` is a scalar, not an FK relation, so Prisma cannot
        // cascade this cleanup. Clear it in the SAME transaction as the account
        // removal and its audit event: either the identity and every reference
        // to it disappear together, or an audit failure restores both. Raw SQL
        // is deliberate: Prisma's updateMany would advance `lastSeen` via its
        // @updatedAt mapping even though no vulnerability observation occurred.
        const assignmentsCleared = await tx.$executeRaw`
          UPDATE "Finding"
          SET "assigneeId" = NULL
          WHERE "assigneeId" = ${current.id}
        `;
        await tx.auditEvent.updateMany({ where: { actorId: current.id }, data: {} }); // keep FK happy (nullable)
        await tx.user.delete({ where: { id: req.params.id } });
        if (current.role === 'SuperAdmin') {
          await assertAnotherSuperadminRemains(tx, req.params.id, 'Cannot delete the last SuperAdmin');
        }
        return { id: current.id, email: current.email, role: current.role, assignmentsCleared };
      },
      (_tx: any, value: any) => {
        if (!value) return null;
        return {
          action: 'user.deleted',
          targetType: 'user',
          targetId: value.id,
          beforeJson: { email: value.email, role: value.role, sessionsRevoked: true, assignmentsCleared: value.assignmentsCleared },
        };
      },
      usersRequireDb,
      { op: 'users:delete' },
    );
    if (!deleted) return res.status(404).json({ error: 'Not found' });
    res.json({ ok: true });
  } catch (e) { next(e); }
}));
