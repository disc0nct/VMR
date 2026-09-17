/**
 * Redis-optional cache layer: token blacklist + rate limiting.
 * If REDIS_URL is reachable → Redis (survives restarts, multi-instance safe).
 * Else → in-memory (single instance, dev default). Zero code changes either way.
 *
 * NOTE (dual-client debt, intentional): redis-shared.ts keeps its own
 * process-wide command (+subscriber) client while this module keeps a
 * separate one. Consolidating into one pool is TOO RISKY (different
 * timeout/retry semantics, subscriber-mode constraints) — so both stay.
 * When this module sits in memory mode for a prolonged period with REDIS_URL
 * set, it warns once per outage episode (see initRedis) so operators notice
 * the degraded multi-instance behavior.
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

let backend: CacheBackend | null = null; // set only for a live Redis client
let memBackend: CacheBackend | null = null;
let backendKind: 'redis' | 'memory' | 'uninitialized' = 'uninitialized';
let redisClient: any = null;
let initPromise: Promise<CacheBackend | null> | null = null;
let negativeUntil = 0;
let warned = false;

const NEGATIVE_CACHE_MS = 30000;

export async function getCache(): Promise<CacheBackend> {
  if (backend) return backend;
  // First-use race: concurrent callers share one init so a down Redis means
  // one failed client (not one per caller) and one warning, never a burst of
  // unhandled ECONNREFUSED errors.
  if (initPromise) return (await initPromise) ?? mem();
  initPromise = initRedis().finally(() => { initPromise = null; });
  return (await initPromise) ?? mem();
}

function mem(): CacheBackend {
  if (!memBackend) memBackend = memoryBackend();
  if (backendKind === 'uninitialized') {
    backendKind = 'memory';
    (mem as any)._since = Date.now();
  }
  // Prolonged memory-mode notice (no consolidation — see module note): when
  // REDIS_URL is set but we never upgraded, nudge operators once after 5min.
  try {
    if (process.env.REDIS_URL && (mem as any)._since && Date.now() - (mem as any)._since > 5 * 60 * 1000 && !(mem as any)._warned) {
      (mem as any)._warned = true;
      console.warn('[cache] prolonged in-memory mode with REDIS_URL set — multi-instance rate-limit/blacklist not shared (pre-existing dual-client design, see module note)');
    }
  } catch {}
  return memBackend;
}

async function initRedis(): Promise<CacheBackend | null> {
  const url = process.env.REDIS_URL;
  // Negative cache: while Redis is known-down, fail straight to memory
  // (a later call past the window retries, so recovery heals by itself).
  if (!url || Date.now() < negativeUntil) return null;
  let client: any = null;
  try {
    const RedisMod = await import('ioredis');
    const Redis: any = (RedisMod as any).default ?? RedisMod;
    client = new Redis(url, {
      connectTimeout: 2000,
      maxRetriesPerRequest: 1,
      retryStrategy: () => null, // no endless reconnects — fail back to memory
    });
    // Listener BEFORE first I/O: an 'error' with no listener throws, so this
    // ordering (not after a successful ping) is what keeps ECONNREFUSED quiet.
    client.on('error', () => { /* surfaced once via the warn below */ });
    await Promise.race([client.ping(), new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 2000))]);
    redisClient = client;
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
    warned = false; // healthy again — a future outage may log once more
    backendKind = 'redis';
    // Reset the prolonged-memory notice so a LATER outage episode (after a
    // recovery) warns again instead of staying silent for the process.
    try { delete (mem as any)._warned; delete (mem as any)._since; } catch {}
    logger.info('[cache] Redis backend connected');
    return backend;
  } catch (e) {
    if (!warned) {
      warned = true;
      logger.warn('[cache] REDIS_URL set but unreachable — using in-memory (single instance mode)');
    }
    try { client?.disconnect(); } catch {}
    negativeUntil = Date.now() + NEGATIVE_CACHE_MS;
    return null;
  }
}

export function cacheKind(): 'redis' | 'memory' | 'uninitialized' {
  return backendKind;
}
