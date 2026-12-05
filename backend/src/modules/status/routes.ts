import { createHash, timingSafeEqual } from 'node:crypto';
import { Router } from 'express';
import { asyncHandler } from '../../middleware/async-handler.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { collectStatusSnapshot, refreshOperationalMetrics } from '../../lib/status.js';
import { renderMetrics } from '../../lib/metrics.js';

export const metricsRouter = Router();
export const statusRouter = Router();

const STATUS_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator'];

function configuredMetricsToken(): string | null {
  const token = process.env.METRICS_TOKEN?.trim();
  return token || null;
}

function bearerMatches(header: string | undefined, expected: string): boolean {
  const presented = typeof header === 'string' && header.startsWith('Bearer ') ? header.slice(7) : '';
  // Fixed-length digests keep the comparison constant-time even when the
  // presented credential has a different length. Query strings are never read.
  const actualDigest = createHash('sha256').update(presented, 'utf8').digest();
  const expectedDigest = createHash('sha256').update(expected, 'utf8').digest();
  return timingSafeEqual(actualDigest, expectedDigest);
}

metricsRouter.get('/', asyncHandler(async (_req, res) => {
  const expected = configuredMetricsToken();
  if (!expected) {
    return res.status(503).json({ error: 'Metrics are disabled', code: 'METRICS_DISABLED' });
  }
  if (!bearerMatches(_req.headers.authorization, expected)) {
    return res.status(401).json({ error: 'Invalid or missing metrics token', code: 'METRICS_UNAUTHORIZED' });
  }
  await refreshOperationalMetrics();
  return res.status(200)
    .set('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
    .set('Cache-Control', 'no-store')
    .send(renderMetrics());
}));

// The gate travels with the router: a second mount cannot accidentally expose
// platform-wide worker/queue telemetry to read-only roles.
statusRouter.use('/', asyncHandler(authRequired), requireRole(...STATUS_ROLES));
statusRouter.get('/', asyncHandler(async (_req, res) => {
  res.json(await collectStatusSnapshot());
}));
