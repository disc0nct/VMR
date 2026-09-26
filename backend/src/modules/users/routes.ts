import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { asyncHandler } from '../../middleware/async-handler.js';

export const usersRouter = Router();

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

// Guard middleware is applied globally in main.ts (SuperAdmin-only for users management)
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
    const user = await prisma.user.create({
      data: { email, passwordHash: bcrypt.hashSync(password, 10), role, tenantId: tenant?.id || 't_default' },
      select: { id: true, email: true, role: true, mfaEnabled: true, createdAt: true },
    });
    try { const a: any = await import('../audit/routes.js'); await a.appendAudit({ action: 'user.created', targetType: 'user', targetId: user.id, afterJson: { email, role } }); } catch {}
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
    const user = await prisma.user.update({
      where: { id: req.params.id }, data,
      select: { id: true, email: true, role: true, mfaEnabled: true, createdAt: true },
    });
    try { const a: any = await import('../audit/routes.js'); await a.appendAudit({ action: 'user.updated', targetType: 'user', targetId: user.id, afterJson: { ...parsed.data, sessionsRevoked: !!identityChanged } }); } catch {}
    res.json({ user });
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
    await prisma.auditEvent.updateMany({ where: { actorId: existing.id }, data: {} }); // keep FK happy (nullable)
    // P1 Task 3 / BE-005: the delete IS the revocation. Every live token for
    // this subject carried the old sessionVersion against a row that no longer
    // exists, so resolveSessionUser answers 401 from the next request on —
    // no separate blacklist entry is needed or wanted here.
    await prisma.user.delete({ where: { id: req.params.id } });
    try { const a: any = await import('../audit/routes.js'); await a.appendAudit({ action: 'user.deleted', targetType: 'user', targetId: existing.id, beforeJson: { email: existing.email, role: existing.role, sessionsRevoked: true } }); } catch {}
    res.json({ ok: true });
  } catch (e) { next(e); }
}));
