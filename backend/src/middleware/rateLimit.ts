import type { Request, Response, NextFunction } from 'express';
import { RateLimiterMemory } from 'rate-limiter-flexible';
import jwt from 'jsonwebtoken';

export const userLimiter = new RateLimiterMemory({ points: 100, duration: 60, keyPrefix: 'user' });
export const ipLimiter = new RateLimiterMemory({ points: 1000, duration: 60, keyPrefix: 'ip' });
// legacy alias for compatibility
export const limiter = ipLimiter;

function getUserKey(req: Request): string | null {
  const u: any = (req as any).user;
  if (u?.id) return String(u.id);
  if (u?.sub) return String(u.sub);
  const h = req.headers.authorization;
  if (typeof h === 'string' && h.startsWith('Bearer ')) {
    try {
      const decoded: any = jwt.decode(h.slice(7));
      if (decoded?.sub) return String(decoded.sub);
      if (decoded?.id) return String(decoded.id);
    } catch {}
  }
  return null;
}

function getIpKey(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  if (Array.isArray(fwd) && fwd[0]) return String(fwd[0]).split(',')[0].trim();
  // req.ip may be undefined in tests; fallback to remoteAddress
  return (req as any).ip || (req as any).connection?.remoteAddress || 'anon';
}

export async function isRateLimited(req: Request): Promise<boolean> {
  const ipKey = getIpKey(req);
  try {
    await ipLimiter.consume(ipKey);
  } catch {
    return true;
  }
  const userKey = getUserKey(req);
  if (userKey) {
    try {
      await userLimiter.consume(userKey);
    } catch {
      return true;
    }
  }
  return false;
}

export async function rateLimitMiddleware(req: Request, res: Response, next: NextFunction) {
  if (await isRateLimited(req)) {
    return res.status(429).json({ error: 'Too many requests' });
  }
  next();
}
