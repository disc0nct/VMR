import { randomUUID } from 'node:crypto';
import pino from 'pino';
import {
  aiChatTenantLimiter,
  aiChatUserLimiter,
  aiModelsUserLimiter,
  aiTestUserLimiter,
} from '../../middleware/rateLimit.js';
import { getSharedRedis } from '../../lib/redis-shared.js';
import { AiError } from './errors.js';

export const AI_CONCURRENCY_DEFAULT_LEASE_MS = 150_000;
export type AiRequestKind = 'chat' | 'test' | 'models';
export type AiRateLimitDecision =
  | { allowed: true; limit: number; remaining: number }
  | { allowed: false; limit: number; retryAfterSeconds: number };

function retryAfter(rejection: unknown): number {
  const ms = (rejection as { msBeforeNext?: unknown } | null)?.msBeforeNext;
  return Math.max(1, Math.ceil((typeof ms === 'number' ? ms : 60_000) / 1000));
}

async function consume(
  limiter: { consume(key: string): Promise<{ remainingPoints?: number }> },
  key: string,
  limit: number,
): Promise<AiRateLimitDecision> {
  try {
    const result = await limiter.consume(key);
    return { allowed: true, limit, remaining: result.remainingPoints ?? 0 };
  } catch (error) {
    return { allowed: false, limit, retryAfterSeconds: retryAfter(error) };
  }
}

/** User buckets are always checked first; chat also consumes the tenant-wide bucket. */
export async function consumeAiRequestLimit(
  kind: AiRequestKind,
  userId: string,
  tenantId: string,
): Promise<AiRateLimitDecision> {
  const limiter = kind === 'chat' ? aiChatUserLimiter : kind === 'models' ? aiModelsUserLimiter : aiTestUserLimiter;
  const userLimit = kind === 'chat' ? 10 : kind === 'models' ? 10 : 3;
  const user = await consume(limiter, userId, userLimit);
  if (!user.allowed || kind !== 'chat') return user;
  return consume(aiChatTenantLimiter, tenantId, 60);
}

export function aiRateLimitHeaders(decision: Extract<AiRateLimitDecision, { allowed: false }>): Record<string, string> {
  return {
    'Retry-After': String(decision.retryAfterSeconds),
    'X-RateLimit-Limit': String(decision.limit),
    'X-RateLimit-Remaining': '0',
  };
}

export interface AiConcurrencyLease {
  release(): Promise<void>;
}

export interface AiConcurrencyGate {
  acquire(userId: string, tenantId: string, leaseMs?: number): Promise<AiConcurrencyLease>;
}

interface GateOptions {
  redisProvider?: () => Promise<any | null>;
  now?: () => number;
  leaseMs?: number;
  logger?: { warn(message: string): void };
}

const ACQUIRE_SCRIPT = `
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', '(' .. now)
local active = redis.call('ZCARD', KEYS[1])
redis.call('PEXPIRE', KEYS[1], ARGV[2])
if active >= tonumber(ARGV[1]) then return 0 end
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[2]), ARGV[3])
return 1
`;
const RELEASE_SCRIPT = `
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', '(' .. now)
local removed = redis.call('ZREM', KEYS[1], ARGV[1])
if redis.call('ZCARD', KEYS[1]) == 0 then
  redis.call('DEL', KEYS[1])
else
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return removed
`;

/** A lease-backed semaphore; the Map arm is explicitly per-instance, never a pretend distributed lock. */
export function createAiConcurrencyGate(options: GateOptions = {}): AiConcurrencyGate {
  const redisProvider = options.redisProvider ?? getSharedRedis;
  const now = options.now ?? Date.now;
  const defaultLeaseMs = options.leaseMs ?? AI_CONCURRENCY_DEFAULT_LEASE_MS;
  const logger = options.logger ?? pino({ level: process.env.LOG_LEVEL || 'info' });
  const entries = new Map<string, Map<string, number>>();
  let warnedFallback = false;

  const warnFallback = (): void => {
    if (warnedFallback) return;
    warnedFallback = true;
    logger.warn('[ai] concurrency limiter degraded to per-instance mode');
  };

  const memoryAcquire = (key: string, limit: number, leaseMs: number): AiConcurrencyLease => {
    warnFallback();
    const members = entries.get(key) ?? new Map<string, number>();
    for (const [member, expiry] of members) if (expiry <= now()) members.delete(member);
    if (members.size >= limit) throw new AiError('AI_CONCURRENCY_LIMITED', 'Too many concurrent AI requests; retry shortly.');
    const token = randomUUID();
    members.set(token, now() + leaseMs);
    entries.set(key, members);
    let released = false;
    return {
      async release() {
        if (released) return;
        released = true;
        const active = entries.get(key);
        if (!active) return;
        active.delete(token);
        if (active.size === 0) entries.delete(key);
      },
    };
  };

  const acquireScope = async (
    kind: 'user' | 'tenant',
    id: string,
    limit: number,
    leaseMs: number,
  ): Promise<AiConcurrencyLease> => {
    let redis: any | null = null;
    try {
      redis = await redisProvider();
    } catch {
      warnFallback();
    }
    if (!redis) return memoryAcquire(`ai:concurrency:${kind}:${id}`, limit, leaseMs);

    const key = `ai:concurrency:${kind}:${id}`;
    const token = randomUUID();
    try {
      const admitted = Number(await redis.eval(ACQUIRE_SCRIPT, 1, key, limit, leaseMs, token, 'acquire'));
      if (admitted !== 1) throw new AiError('AI_CONCURRENCY_LIMITED', 'Too many concurrent AI requests; retry shortly.');
      let released = false;
      return {
        async release() {
          if (released) return;
          released = true;
          try {
            await redis.eval(RELEASE_SCRIPT, 1, key, token, leaseMs, 'release');
          } catch {
            // The lease expires on its own. A release failure must not replace
            // an already-streamed answer with a new error.
            warnFallback();
          }
        },
      };
    } catch (error) {
      if (error instanceof AiError) throw error;
      warnFallback();
      return memoryAcquire(key, limit, leaseMs);
    }
  };

  return {
    async acquire(userId, tenantId, leaseMs = defaultLeaseMs) {
      const effectiveLeaseMs = Number.isSafeInteger(leaseMs) && leaseMs > 0 ? leaseMs : defaultLeaseMs;
      const userLease = await acquireScope('user', userId, 2, effectiveLeaseMs);
      try {
        const tenantLease = await acquireScope('tenant', tenantId, 4, effectiveLeaseMs);
        let released = false;
        return {
          async release() {
            if (released) return;
            released = true;
            await Promise.all([userLease.release(), tenantLease.release()]);
          },
        };
      } catch (error) {
        await userLease.release();
        throw error;
      }
    },
  };
}

const defaultGate = createAiConcurrencyGate();

export function acquireAiConcurrency(userId: string, tenantId: string, leaseMs?: number): Promise<AiConcurrencyLease> {
  return defaultGate.acquire(userId, tenantId, leaseMs);
}
