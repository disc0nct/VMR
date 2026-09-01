/**
 * Redis-optional cache layer: token blacklist + rate limiting.
 * If REDIS_URL is reachable → Redis (survives restarts, multi-instance safe).
 * Else → in-memory (single instance, dev default). Zero code changes either way.
 */
import pino from 'pino';
const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

interface CacheBackend {
  kind: 'redis' | 'memory';
  /** blacklist a token until its exp (TTL in seconds) */
  blacklistAdd(token: string, ttlSeconds: number): Promise<void>;
  blacklistHas(token: string): Promise<boolean>;
  incrWithTtl(key: string, windowSeconds: number): Promise<number>;
}

const revokedMemory = new Map<string, number>(); // token -> expMs
const rateMemory = new Map<string, { count: number; windowStart: number }>();

function memoryBackend(): CacheBackend {
  return {
    kind: 'memory',
    async blacklistAdd(token, ttlSeconds) {
      revokedMemory.set(token, Date.now() + ttlSeconds * 1000);
      // opportunistic cleanup
      if (revokedMemory.size > 10000) {
        const now = Date.now();
        for (const [t, exp] of revokedMemory) if (exp < now) revokedMemory.delete(t);
      }
    },
    async blacklistHas(token) {
      const exp = revokedMemory.get(token);
      if (!exp) return false;
      if (exp < Date.now()) { revokedMemory.delete(token); return false; }
      return true;
    },
    async incrWithTtl(key, windowSeconds) {
      const now = Date.now();
      const entry = rateMemory.get(key);
      if (!entry || now - entry.windowStart > windowSeconds * 1000) {
        rateMemory.set(key, { count: 1, windowStart: now });
        return 1;
      }
      entry.count++;
      return entry.count;
    },
  };
}

let backend: CacheBackend | null = null;
let redisClient: any = null;

export async function getCache(): Promise<CacheBackend> {
  if (backend) return backend;
  const url = process.env.REDIS_URL;
  if (url) {
    try {
      const RedisMod = await import('ioredis');
      const Redis: any = (RedisMod as any).default ?? RedisMod;
      redisClient = new Redis(url, {
        connectTimeout: 2000,
        maxRetriesPerRequest: 1,
        retryStrategy: () => null, // no endless reconnects — fail back to memory
      });
      await Promise.race([redisClient.ping(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 2000))]);
      redisClient.on('error', () => { /* logged once below */ });
      backend = {
        kind: 'redis',
        async blacklistAdd(token, ttlSeconds) { await redisClient.setex(`vmr:revoked:${token}`, ttlSeconds, '1'); },
        async blacklistHas(token) { return (await redisClient.get(`vmr:revoked:${token}`)) === '1'; },
        async incrWithTtl(key, windowSeconds) {
          const n = await redisClient.incr(`vmr:rl:${key}`);
          if (n === 1) await redisClient.expire(`vmr:rl:${key}`, windowSeconds);
          return n;
        },
      };
      logger.info('[cache] Redis backend connected');
      return backend;
    } catch (e) {
      logger.warn('[cache] REDIS_URL set but unreachable — using in-memory (single instance mode)');
      try { redisClient?.disconnect(); } catch {}
      redisClient = null;
    }
  }
  backend = memoryBackend();
  return backend;
}

export function cacheKind(): 'redis' | 'memory' | 'uninitialized' {
  return backend?.kind || 'uninitialized';
}
