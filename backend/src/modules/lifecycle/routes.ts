import { Router } from 'express';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { prisma } from '../../lib/prisma.js';
import { withDb } from '../../lib/db.js';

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
