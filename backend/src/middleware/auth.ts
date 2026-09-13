import type { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { getJwtSecret } from '../lib/vault.js';

export interface AuthRequest extends Request {
  user?: { id: string; email: string; role: string; tenantId: string };
}

// Lazy secret — never capture at import time so rotation / test env changes apply.

// HS256 pin: a user-supplied JWT must never be accepted with a different alg
// (jsonwebtoken only crosses families like RS256 with a key-type mismatch, but
// pinning removes the whole class).
// Revocation inside authRequired: routes mounted with authRequired directly
// (users, policy, lifecycle, settings, mfa) previously skipped the logout
// blacklist that the main.ts global gate applied. Fail-open on cache errors —
// same policy as the main.ts gate: the JWT signature is already verified, so a
// cache outage only risks a window where a revoked token stays valid.
async function isTokenRevoked(token: string): Promise<boolean> {
  try {
    const mod: any = await import('../modules/auth/routes.js');
    return await mod.isTokenRevoked(token);
  } catch {
    return false;
  }
}

export async function authRequired(req: AuthRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return res.status(401).json({ error: 'Missing token', code: 'AUTH_REQUIRED' });
  try {
    const payload = jwt.verify(header.slice(7), getJwtSecret(), { algorithms: ['HS256'] }) as any;
    if (await isTokenRevoked(header.slice(7))) return res.status(401).json({ error: 'Token revoked (logged out)', code: 'AUTH_REQUIRED' });
    req.user = { id: payload.sub, email: payload.email, role: payload.role, tenantId: payload.tenantId };
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token', code: 'AUTH_REQUIRED' });
  }
}

export function requireRole(...roles: string[]) {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized', code: 'AUTH_REQUIRED' });
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Forbidden: ' + roles.join(',') + ' required', code: 'FORBIDDEN' });
    next();
  };
}
