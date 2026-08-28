import type { Request, Response, NextFunction } from 'express';
import { RateLimiterMemory } from 'rate-limiter-flexible';

const limiter = new RateLimiterMemory({ points: 100, duration: 60 });
export async function rateLimitMiddleware(req: Request, res: Response, next: NextFunction) {
  try {
    const key = (req.headers['x-forwarded-for'] as string) || req.ip || 'anon';
    await limiter.consume(key);
    next();
  } catch {
    res.status(429).json({ error: 'Too many requests' });
  }
}
