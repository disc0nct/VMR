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
// blacklist that the main.ts global gate applied. Fail-CLOSED on infra errors:
// the revocation check itself erroring (cache/import outage) answers 503
// AUTH_REVOCATION_UNAVAILABLE, never a silent pass.
export class RevocationUnavailableError extends Error {
  code = 'AUTH_REVOCATION_UNAVAILABLE';
  constructor(cause?: unknown) {
    super('Token revocation check unavailable' + (cause ? ': ' + String((cause as any)?.message || cause).slice(0, 120) : ''));
    this.name = 'RevocationUnavailableError';
  }
}

export async function isTokenRevokedForGate(token: string): Promise<boolean> {
  // Test hook: forced infra-error path. NON-prod only — in production an env
  // var must never be able to 503 all authenticated traffic (env-DoS).
  if (process.env.VMR_FORCE_REVOCATION_FAIL === '1' && process.env.NODE_ENV === 'production') {
    try { console.warn('[auth] VMR_FORCE_REVOCATION_FAIL ignored in production'); } catch {}
  } else if (process.env.VMR_FORCE_REVOCATION_FAIL === '1') {
    throw new RevocationUnavailableError('forced for tests');
  }
  try {
    const mod: any = await import('../modules/auth/routes.js');
    return await mod.isTokenRevoked(token);
  } catch (e) {
    if (e instanceof RevocationUnavailableError) throw e;
    throw new RevocationUnavailableError(e);
  }
}

// Back-compat alias (fail-closed): previously fail-open `isTokenRevoked`.
async function isTokenRevoked(token: string): Promise<boolean> {
  return isTokenRevokedForGate(token);
}

function tokenFromRequest(req: AuthRequest): string | null {
  const header = req.headers.authorization;
  if (header?.startsWith('Bearer ')) return header.slice(7);
  // HttpOnly cookie fallback (login sets `vmr_token`): header takes precedence.
  const cookieHeader = (req.headers as any)?.cookie as string | undefined;
  if (typeof cookieHeader === 'string') {
    for (const part of cookieHeader.split(';')) {
      const [k, ...rest] = part.trim().split('=');
      // Malformed cookie values (bad %-escapes) must 401, never throw a 500
      // into the Express error funnel.
      if (k === 'vmr_token' && rest.join('=')) {
        try { return decodeURIComponent(rest.join('=')); } catch { return null; }
      }
    }
  }
  const cookies = (req as any).cookies as Record<string, string> | undefined;
  if (cookies && typeof cookies.vmr_token === 'string' && cookies.vmr_token) return cookies.vmr_token;
  return null;
}

export async function authRequired(req: AuthRequest, res: Response, next: NextFunction) {
  const token = tokenFromRequest(req);
  if (!token) return res.status(401).json({ error: 'Missing token', code: 'AUTH_REQUIRED' });
  let payload: any;
  try {
    payload = jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'] }) as any;
  } catch {
    return res.status(401).json({ error: 'Invalid token', code: 'AUTH_REQUIRED' });
  }
  try {
    if (await isTokenRevoked(token)) return res.status(401).json({ error: 'Token revoked (logged out)', code: 'AUTH_REQUIRED' });
  } catch (e) {
    if (e instanceof RevocationUnavailableError) {
      return res.status(503).json({ error: 'Token revocation check unavailable — retry shortly', code: 'AUTH_REVOCATION_UNAVAILABLE' });
    }
    return res.status(503).json({ error: 'Token revocation check unavailable — retry shortly', code: 'AUTH_REVOCATION_UNAVAILABLE' });
  }
  try {
    req.user = { id: payload.sub, email: payload.email, role: payload.role, tenantId: payload.tenantId };
  } catch {
    return res.status(401).json({ error: 'Invalid token', code: 'AUTH_REQUIRED' });
  }
  // Post-auth per-user bucket (100/min): the global rateLimitMiddleware runs
  // BEFORE authentication so req.user is never set there — this is the only
  // choke point where the verified sub exists. Limiter-infra errors fail open
  // (the global IP bucket already enforced); exhaustion answers 429.
  try {
    const { userLimiter } = await import('./rateLimit.js');
    await userLimiter.consume(String(req.user.id));
  } catch (rej: any) {
    if (rej && typeof (rej as any).msBeforeNext !== 'undefined') {
      const secs = Math.max(1, Math.ceil((Number((rej as any).msBeforeNext) || 60000) / 1000));
      res.set('Retry-After', String(secs));
      res.set('X-RateLimit-Limit', '100');
      res.set('X-RateLimit-Remaining', '0');
      return res.status(429).json({ error: 'Too many requests', retryAfterSeconds: secs });
    }
  }
  next();
}

export function requireRole(...roles: string[]) {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized', code: 'AUTH_REQUIRED' });
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Forbidden: ' + roles.join(',') + ' required', code: 'FORBIDDEN' });
    next();
  };
}
