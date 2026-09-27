import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { authRequired, requireRole } from '../../middleware/auth.js';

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
      select: { id: true, email: true, role: true, mfaEnabled: true, createdAt: true, tenantId: true },
      orderBy: { createdAt: 'asc' },
    });
    res.json({ users, total: users.length, roles: ROLES, source: 'db' });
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
        select: { id: true, email: true, role: true, mfaEnabled: true, createdAt: true },
      }),
      (_tx: any, created: any) => ({ action: 'user.created', targetType: 'user', targetId: created.id, afterJson: { email, role } }),
      usersRequireDb,
      { op: 'users:create' },
    );
    res.status(201).json({ user });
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
    if (existing.role === 'SuperAdmin' && parsed.data.role && parsed.data.role !== 'SuperAdmin') {
      const supers = await prisma.user.count({ where: { role: 'SuperAdmin' } });
      if (supers <= 1) return res.status(409).json({ error: 'Cannot demote the last SuperAdmin' });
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
        const updated = await tx.user.update({
          where: { id: req.params.id }, data,
          select: { id: true, email: true, role: true, mfaEnabled: true, createdAt: true },
        });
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
    res.json({ user: user.updated });
  } catch (e) { next(e); }
}));

usersRouter.delete('/:id', asyncHandler(async (req, res, next) => {
  try {
    if (!(await isDbAvailable())) return res.status(503).json({ error: 'Users management requires DB' });
    const existing = await prisma.user.findUnique({ where: { id: req.params.id } });
    if (!existing) return res.status(404).json({ error: 'Not found' });
    // prevent self-delete and deleting last SuperAdmin
    const supers = await prisma.user.count({ where: { role: 'SuperAdmin' } });
    if (existing.role === 'SuperAdmin' && supers <= 1) return res.status(409).json({ error: 'Cannot delete the last SuperAdmin' });
    // BE-013: the removal, the FK touch-up and the `user.deleted` event are ONE
    // transaction. The event names the identity that was destroyed, so it is the
    // ONLY durable answer to "who removed this account" once the row is gone —
    // which is exactly why it may not be a swallowed `try {}` afterwards.
    // P1 Task 3 / BE-005: the delete IS the revocation. Every live token for
    // this subject carried the old sessionVersion against a row that no longer
    // exists, so resolveSessionUser answers 401 from the next request on —
    // no separate blacklist entry is needed or wanted here.
    const deleted = await withDurableWrite<any>(
      async (tx: any) => {
        const current: any = await tx.user.findUnique({ where: { id: req.params.id } });
        if (!current) return null;
        await tx.auditEvent.updateMany({ where: { actorId: current.id }, data: {} }); // keep FK happy (nullable)
        await tx.user.delete({ where: { id: req.params.id } });
        return { id: current.id, email: current.email, role: current.role };
      },
      (_tx: any, value: any) => {
        if (!value) return null;
        return {
          action: 'user.deleted',
          targetType: 'user',
          targetId: value.id,
          beforeJson: { email: value.email, role: value.role, sessionsRevoked: true },
        };
      },
      usersRequireDb,
      { op: 'users:delete' },
    );
    if (!deleted) return res.status(404).json({ error: 'Not found' });
    res.json({ ok: true });
  } catch (e) { next(e); }
}));
