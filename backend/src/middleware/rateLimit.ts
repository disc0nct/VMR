import type { Request, Response, NextFunction } from 'express';
import { RateLimiterMemory, RateLimiterRedis } from 'rate-limiter-flexible';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Startup instances are in-memory (identical to single-instance behavior).
// When REDIS_URL is set AND reachable, the exports below are upgraded in place
// to Redis-backed limiters (see ensureRedisLimiters) so counters are shared
// across instances. Exported names, options and call sites never change.
/** Per-user request budget per minute. The default (100) is the production
 *  posture; the Playwright e2e job raises it explicitly
 *  (VMR_USER_RATE_LIMIT_PER_MIN, or the VMR_E2E_RATE_UNLIMITED seam below)
 *  because a browser suite legitimately makes more requests than one human
 *  operator, and a limiter shaped for humans must not make the test stack
 *  flake on a timer. Invalid or non-positive values fall back to the default. */
export const USER_RATE_LIMIT_PER_MIN = ((): number => {
  const parsed = Number.parseInt(String(process.env.VMR_USER_RATE_LIMIT_PER_MIN ?? ''), 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : 100;
})();

const USER_POINTS = e2eGeneralLimitPoints(USER_RATE_LIMIT_PER_MIN);
const IP_POINTS = e2eGeneralLimitPoints(1000);
const memoryUserLimiter = new RateLimiterMemory({ points: USER_POINTS, duration: 60, keyPrefix: 'user' });
const memoryIpLimiter = new RateLimiterMemory({ points: IP_POINTS, duration: 60, keyPrefix: 'ip' });
// The browser lane exercises several AI turns across two collected specs. It
// opts into a higher counter in non-production only; production ignores the
// flag and keeps the published limits.
export function e2eGeneralLimitPoints(points: number, env: NodeJS.ProcessEnv = process.env): number {
  return env.VMR_E2E_RATE_UNLIMITED === '1' && env.NODE_ENV !== 'production' ? Math.max(points, 1000) : points;
}
export function e2eAiLimitPoints(points: number, env: NodeJS.ProcessEnv = process.env): number {
  return env.VMR_E2E_AI_UNLIMITED === '1' && env.NODE_ENV !== 'production' ? 1000 : points;
}
const AI_CHAT_USER_POINTS = e2eAiLimitPoints(10);
const AI_CHAT_TENANT_POINTS = e2eAiLimitPoints(60);
const AI_TEST_USER_POINTS = e2eAiLimitPoints(3);
const AI_MODELS_USER_POINTS = e2eAiLimitPoints(10);
const memoryAiChatUserLimiter = new RateLimiterMemory({ points: AI_CHAT_USER_POINTS, duration: 60, keyPrefix: 'ai:chat:user' });
const memoryAiChatTenantLimiter = new RateLimiterMemory({ points: AI_CHAT_TENANT_POINTS, duration: 60, keyPrefix: 'ai:chat:tenant' });
const memoryAiTestUserLimiter = new RateLimiterMemory({ points: AI_TEST_USER_POINTS, duration: 60, keyPrefix: 'ai:test:user' });
const memoryAiModelsUserLimiter = new RateLimiterMemory({ points: AI_MODELS_USER_POINTS, duration: 60, keyPrefix: 'ai:models:user' });

export let userLimiter: RateLimiterMemory | RateLimiterRedis = memoryUserLimiter;
export let ipLimiter: RateLimiterMemory | RateLimiterRedis = memoryIpLimiter;
export let aiChatUserLimiter: RateLimiterMemory | RateLimiterRedis = memoryAiChatUserLimiter;
export let aiChatTenantLimiter: RateLimiterMemory | RateLimiterRedis = memoryAiChatTenantLimiter;
export let aiTestUserLimiter: RateLimiterMemory | RateLimiterRedis = memoryAiTestUserLimiter;
export let aiModelsUserLimiter: RateLimiterMemory | RateLimiterRedis = memoryAiModelsUserLimiter;

// Redis upgrade state. A Redis outage at runtime degrades to the memory
// insurance limiters (never 500/429-everyone); the verify loop below also
// heals the upgrade after Redis restarts.
let redisLimitersActive = false;
let activeStoreClient: any = null;
let redisWarned = false;

export async function ensureRedisLimiters(): Promise<void> {
  if (!process.env.REDIS_URL) return;
  try {
    const { getSharedRedis } = await import('../lib/redis-shared.js');
    const storeClient = await getSharedRedis();
    if (!storeClient) throw new Error('redis unavailable');
    if (redisLimitersActive && activeStoreClient === storeClient) return;
    userLimiter = new RateLimiterRedis({
      storeClient,
      points: USER_POINTS,
      duration: 60,
      keyPrefix: 'user',
      insuranceLimiter: memoryUserLimiter,
      rejectIfRedisNotReady: true, // fail fast to insurance when Redis flaps
    });
    ipLimiter = new RateLimiterRedis({
      storeClient,
      points: IP_POINTS,
      duration: 60,
      keyPrefix: 'ip',
      insuranceLimiter: memoryIpLimiter,
      rejectIfRedisNotReady: true,
    });
    aiChatUserLimiter = new RateLimiterRedis({
      storeClient,
      points: AI_CHAT_USER_POINTS,
      duration: 60,
      keyPrefix: 'ai:chat:user',
      insuranceLimiter: memoryAiChatUserLimiter,
      rejectIfRedisNotReady: true,
    });
    aiChatTenantLimiter = new RateLimiterRedis({
      storeClient,
      points: AI_CHAT_TENANT_POINTS,
      duration: 60,
      keyPrefix: 'ai:chat:tenant',
      insuranceLimiter: memoryAiChatTenantLimiter,
      rejectIfRedisNotReady: true,
    });
    aiTestUserLimiter = new RateLimiterRedis({
      storeClient,
      points: AI_TEST_USER_POINTS,
      duration: 60,
      keyPrefix: 'ai:test:user',
      insuranceLimiter: memoryAiTestUserLimiter,
      rejectIfRedisNotReady: true,
    });
    aiModelsUserLimiter = new RateLimiterRedis({
      storeClient,
      points: 10,
      duration: 60,
      keyPrefix: 'ai:models:user',
      insuranceLimiter: memoryAiModelsUserLimiter,
      rejectIfRedisNotReady: true,
    });
    redisLimitersActive = true;
    activeStoreClient = storeClient;
    logger.info('[ratelimit] Redis-backed limiters active (multi-instance mode)');
  } catch {
    if (!redisWarned) {
      redisWarned = true;
      logger.warn('[ratelimit] Redis unavailable — using in-memory limiters (single instance mode)');
    }
  }
}

void ensureRedisLimiters();
if (process.env.REDIS_URL) {
  // No-op when already on a live client; upgrades on first reachability and
  // heals after a Redis restart. Unref'd so tests/process exit are unaffected.
  const t = setInterval(() => { void ensureRedisLimiters(); }, 30000);
  (t as unknown as { unref?: () => void }).unref?.();
}

function getUserKey(req: Request): string | null {
  // Post-auth only: key by the VERIFIED sub (req.user, populated by
  // authRequired after HS256 verification). Pre-auth requests (no req.user)
  // are keyed by IP alone via the ipLimiter — decoding the unverified JWT
  // here would let an attacker mint arbitrary subs and shard the bucket.
  const u: any = (req as any).user;
  if (u?.id) return String(u.id);
  if (u?.sub) return String(u.sub);
  return null;
}

// IP key for rate limiting. By default X-Forwarded-For is NOT trusted (it is
// client-spoofable — rotating it defeats every per-IP limit). The socket peer
// address is used instead. Only set TRUST_PROXY=true when the backend actually
// sits behind a trusted reverse proxy that OVERWRITES (not appends to) XFF.
export const TRUST_PROXY = process.env.TRUST_PROXY === 'true';

export function getIpKey(req: Request): string {
  if (TRUST_PROXY) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
    if (Array.isArray(fwd) && fwd[0]) return String(fwd[0]).split(',')[0].trim();
  }
  // req.ip may be undefined in tests; fallback to remoteAddress
  return (req as any).ip || (req as any).connection?.remoteAddress || 'anon';
}

// Consume one point from both buckets; returns null when allowed, else the
// rejection details (which limiter tripped + seconds to back off). The 429
// middleware turns this into Retry-After + X-RateLimit-* headers (field-test P1).
export async function rateCheck(req: Request): Promise<{ retryAfterSeconds: number; limit: number } | null> {
  const ipKey = getIpKey(req);
  try {
    await ipLimiter.consume(ipKey);
  } catch (rej: any) {
    return { retryAfterSeconds: Math.max(1, Math.ceil((Number(rej?.msBeforeNext) || 60000) / 1000)), limit: 1000 };
  }
  const userKey = getUserKey(req);
  if (userKey) {
    try {
      await userLimiter.consume(userKey);
    } catch (rej: any) {
      return { retryAfterSeconds: Math.max(1, Math.ceil((Number(rej?.msBeforeNext) || 60000) / 1000)), limit: USER_POINTS };
    }
  }
  return null;
}

export async function isRateLimited(req: Request): Promise<boolean> {
  return (await rateCheck(req)) !== null;
}

export async function rateLimitMiddleware(req: Request, res: Response, next: NextFunction) {
  const hit = await rateCheck(req);
  if (hit) {
    res.set('Retry-After', String(hit.retryAfterSeconds));
    res.set('X-RateLimit-Limit', String(hit.limit));
    res.set('X-RateLimit-Remaining', '0');
    return res.status(429).json({ error: 'Too many requests', retryAfterSeconds: hit.retryAfterSeconds });
  }
  next();
}
