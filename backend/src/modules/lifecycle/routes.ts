import { Router } from 'express';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { prisma } from '../../lib/prisma.js';
import { withDb, parseJsonField } from '../../lib/db.js';
import { appendAudit } from '../audit/routes.js';

export const lifecycleRouter = Router();

// LifecycleRelease catalog (seeded from prisma/lifecycle-snapshot.json via
// `npm run seed:lifecycle`). Analyst+ read — Auditor/Viewer are excluded.
lifecycleRouter.get(
  '/releases',
  authRequired,
  requireRole('SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'),
  async (req, res) => {
    const product = (req.query.product as string | undefined)?.trim() || undefined;
    const releases = await withDb(
      () =>
        prisma.lifecycleRelease.findMany({
          where: product ? { product } : undefined,
          orderBy: [{ product: 'asc' }, { cycle: 'asc' }],
        }),
      () => []
    );
    res.json({ releases });
  }
);

// --- EOL exceptions (per-device, expiring, two-person quorum) ---

const EXCEPTION_STATES = ['accepted-risk', 'compensated', 'scheduled-replacement'];
const MAX_EXCEPTION_DAYS = 180;
const DAY_MS = 86400000;
const WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Operator'] as const;

// Tenant scoping mirrors sibling routes (vuln/routes.ts:83-85, remediation/routes.ts:115-117):
// resolve the request's tenant by name 'default'; no row → no filter on reads, 't_default' on writes.
async function requestTenant() {
  return withDb(() => prisma.tenant.findFirst({ where: { name: 'default' } }), () => null);
}

// Prisma unique-violation guard for the concurrent-create race (P2002).
function isUniqueViolation(e: any): boolean {
  return !!e && (e.code === 'P2002' || String(e?.message || '').includes('Unique constraint'));
}

interface ApprovalEntry {
  sub: string;
  role: string;
  at: string;
}

// Derived lifecycle view: accepted-risk activates ONLY on a second distinct-identity
// approval; compensated/scheduled-replacement activate on create. Expired rows stay
// as history (active:false) — never deleted here.
function exceptionView(row: any) {
  const approvals: ApprovalEntry[] = Array.isArray(parseJsonField(row.approvalsJson))
    ? (parseJsonField(row.approvalsJson) as ApprovalEntry[])
    : [];
  const now = Date.now();
  const expired = new Date(row.expiresAt).getTime() <= now;
  const distinctSubs = new Set(approvals.map((a) => a.sub));
  const quorumMet = row.state !== 'accepted-risk' || distinctSubs.size >= 2;
  const daysLeft = Math.max(0, Math.ceil((new Date(row.expiresAt).getTime() - now) / DAY_MS));
  return {
    ...row,
    approvalsJson: undefined,
    approvals,
    active: !expired && quorumMet,
    expired,
    daysLeft,
  };
}

lifecycleRouter.post(
  '/exceptions',
  authRequired,
  requireRole(...WRITE_ROLES),
  async (req, res) => {
    const user = (req as any).user;
    const deviceId = String(req.body?.deviceId ?? '').trim();
    const state = String(req.body?.state ?? '').trim();
    const reason = String(req.body?.reason ?? '').trim();
    const owner = String(req.body?.owner ?? '').trim();
    const expiresAt = req.body?.expiresAt ? new Date(req.body.expiresAt) : null;
    const now = Date.now();

    const errors: string[] = [];
    if (!deviceId) errors.push('deviceId is required');
    if (!EXCEPTION_STATES.includes(state)) {
      errors.push(`state must be one of: ${EXCEPTION_STATES.join(', ')}`);
    }
    if (reason.length < 20) errors.push('reason must be at least 20 characters');
    if (!owner) errors.push('owner is required');
    if (!expiresAt || Number.isNaN(expiresAt.getTime())) {
      errors.push('expiresAt must be a valid ISO date');
    } else if (expiresAt.getTime() <= now) {
      errors.push('expiresAt must be in the future');
    } else if (expiresAt.getTime() > now + MAX_EXCEPTION_DAYS * DAY_MS) {
      errors.push(`expiresAt must be at most ${MAX_EXCEPTION_DAYS} days from now`);
    }
    if (errors.length) return res.status(400).json({ error: errors.join('; ') });

    const tenant = await requestTenant();
    const tenantId = tenant?.id || 't_default'; // remediation create pattern (routes.ts:154)

    const device = await withDb(() => prisma.device.findUnique({ where: { id: deviceId } }), () => null);
    if (!device) return res.status(404).json({ error: `Device not found: ${deviceId}` });
    if ((device as any).tenantId !== tenantId) return res.status(404).json({ error: `Device not found: ${deviceId}` }); // no existence leak

    // deviceId is @unique: one exception per device. An expired row is replaced
    // (its history lives in the audit log); an unexpired one conflicts.
    const existing = await prisma.eolException.findUnique({ where: { deviceId } });
    if (existing) {
      if (new Date(existing.expiresAt).getTime() > now) {
        return res.status(409).json({ error: 'Device already has an active exception' });
      }
      await prisma.eolException.delete({ where: { id: existing.id } });
    }

    // Creator auto-recorded as the first approval (sub/role/at)
    const approvals: ApprovalEntry[] = [{ sub: user.id, role: user.role, at: new Date(now).toISOString() }];
    let created;
    try {
      created = await prisma.eolException.create({
        data: {
          tenantId,
          deviceId,
          state,
          reason,
          owner,
          expiresAt: expiresAt!,
          approvalsJson: JSON.stringify(approvals),
          createdBy: user.id,
        },
      });
    } catch (e) {
      // F2: the existing-check → delete → create sequence is not atomic; the loser
      // of a concurrent create hits the @unique violation here → 409, never 500.
      if (isUniqueViolation(e)) return res.status(409).json({ error: 'Device already has an active exception' });
      throw e;
    }
    const view = exceptionView(created);
    await appendAudit({
      action: 'lifecycle.exception_created',
      targetType: 'eol_exception',
      targetId: created.id,
      actorId: user.id,
      afterJson: { deviceId, state, owner, expiresAt: created.expiresAt, active: view.active },
    });
    // Sole-writer contract: only the ingest detector writes Device lifecycle fields.
    res.status(201).json({ exception: view });
  }
);

lifecycleRouter.post(
  '/exceptions/:id/approve',
  authRequired,
  requireRole(...WRITE_ROLES),
  async (req, res) => {
    const user = (req as any).user;
    const row = await prisma.eolException.findUnique({ where: { id: req.params.id } });
    if (!row) return res.status(404).json({ error: 'Exception not found' });
    // Tenant scoping: a foreign exception is indistinguishable from a missing one
    // (no existence leak, mirrors sibling single-item 404 behavior).
    const tenant = await requestTenant();
    const tenantId = tenant?.id || 't_default';
    if ((row as any).tenantId !== tenantId) return res.status(404).json({ error: 'Exception not found' });
    const now = Date.now();
    if (new Date(row.expiresAt).getTime() <= now) {
      return res.status(409).json({ error: 'exception_expired' });
    }
    const approvals: ApprovalEntry[] = Array.isArray(parseJsonField(row.approvalsJson))
      ? (parseJsonField(row.approvalsJson) as ApprovalEntry[])
      : [];
    // Two-person quorum: the same identity (including the auto-recorded creator)
    // can never approve twice.
    if (approvals.some((a) => a.sub === user.id)) {
      return res.status(403).json({ error: 'quorum_self_approval' });
    }
    approvals.push({ sub: user.id, role: user.role, at: new Date(now).toISOString() });
    const updated = await prisma.eolException.update({
      where: { id: row.id },
      data: { approvalsJson: JSON.stringify(approvals) },
    });
    const view = exceptionView(updated);
    await appendAudit({
      action: 'lifecycle.exception_approved',
      targetType: 'eol_exception',
      targetId: row.id,
      actorId: user.id,
      afterJson: { approvals, active: view.active },
    });
    res.json({ exception: view });
  }
);

lifecycleRouter.get(
  '/exceptions',
  authRequired,
  requireRole('SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'),
  async (req, res) => {
    const deviceId = (req.query.deviceId as string | undefined)?.trim();
    const tenant = await requestTenant();
    const where: any = {};
    if (tenant) where.tenantId = tenant.id; // vuln/routes.ts:85 pattern
    if (deviceId) where.deviceId = deviceId;
    const rows = await withDb(
      () =>
        prisma.eolException.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }],
        }),
      () => []
    );
    res.json({ exceptions: rows.map(exceptionView) });
  }
);
