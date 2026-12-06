import { randomUUID } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { ensureRedisLimiters } from '../../middleware/rateLimit.js';
import { getSharedRedis } from '../../lib/redis-shared.js';
import { AiError } from './errors.js';
import {
  aiRateLimitHeaders,
  consumeAiRequestLimit,
  createAiConcurrencyGate,
} from './rate-limit.js';

vi.mock('../../lib/redis-shared.js', () => ({ getSharedRedis: vi.fn() }));

/** Deterministic sorted-set contract double shared by independent gate instances. */
function createRedisDouble(now: () => number) {
  const sets = new Map<string, Map<string, number>>();
  const prune = (key: string): Map<string, number> => {
    const members = sets.get(key) ?? new Map<string, number>();
    for (const [token, expiry] of members) if (expiry <= now()) members.delete(token);
    sets.set(key, members);
    return members;
  };
  return {
    async eval(_script: string, _keyCount: number, ...args: unknown[]) {
      if (args.length === 5) {
        const [key, rawLimit, rawLeaseMs, token, operation] = args as [string, number, number, string, 'acquire'];
        if (operation !== 'acquire') throw new Error('unexpected sorted-set operation');
        const members = prune(key);
        if (members.size >= Number(rawLimit)) return 0;
        members.set(String(token), now() + Number(rawLeaseMs));
        return 1;
      }
      if (args.length === 4) {
        const [key, token, , operation] = args as [string, string, number, 'release'];
        if (operation !== 'release') throw new Error('unexpected release operation');
        return prune(key).delete(String(token)) ? 1 : 0;
      }
      throw new Error('unexpected eval signature');
    },
  };
}

describe('AI request limits', () => {
  it('allows ten chat requests per user per minute and rejects the eleventh with limiter headers', async () => {
    const user = `chat-user-${randomUUID()}`;
    const tenant = `chat-tenant-${randomUUID()}`;
    for (let i = 0; i < 10; i += 1) {
      await expect(consumeAiRequestLimit('chat', user, tenant)).resolves.toMatchObject({ allowed: true });
    }
    const denied = await consumeAiRequestLimit('chat', user, tenant);
    expect(denied).toMatchObject({ allowed: false, limit: 10 });
    if (denied.allowed) throw new Error('positive control failed: eleventh chat was allowed');
    expect(denied.retryAfterSeconds).toBeGreaterThanOrEqual(1);
    expect(denied.retryAfterSeconds).toBeLessThanOrEqual(60);
    expect(aiRateLimitHeaders(denied)).toMatchObject({
      'Retry-After': String(denied.retryAfterSeconds),
      'X-RateLimit-Limit': '10',
      'X-RateLimit-Remaining': '0',
    });
  });

  it('shares the sixty-per-minute chat cap across users in one tenant', async () => {
    const tenant = `tenant-cap-${randomUUID()}`;
    for (let i = 0; i < 60; i += 1) {
      const result = await consumeAiRequestLimit('chat', `tenant-user-${i}-${randomUUID()}`, tenant);
      expect(result.allowed, `request ${i + 1}`).toBe(true);
    }
    await expect(consumeAiRequestLimit('chat', `overflow-${randomUUID()}`, tenant))
      .resolves.toMatchObject({ allowed: false, limit: 60 });
  });

  it('allows ten model-discovery requests per user per minute independently from chat and test', async () => {
    const user = `models-user-${randomUUID()}`;
    const tenant = `models-tenant-${randomUUID()}`;
    for (let i = 0; i < 10; i += 1) {
      await expect(consumeAiRequestLimit('models', user, tenant)).resolves.toMatchObject({ allowed: true, limit: 10 });
    }
    await expect(consumeAiRequestLimit('models', user, tenant)).resolves.toMatchObject({ allowed: false, limit: 10 });
    expect((await consumeAiRequestLimit('chat', user, tenant)).allowed).toBe(true);
    expect((await consumeAiRequestLimit('test', user, tenant)).allowed).toBe(true);
  });

  it('keeps the three-per-minute test bucket independent from chat', async () => {
    const user = `test-user-${randomUUID()}`;
    const tenant = `test-tenant-${randomUUID()}`;
    for (let i = 0; i < 3; i += 1) {
      expect((await consumeAiRequestLimit('test', user, tenant)).allowed).toBe(true);
    }
    await expect(consumeAiRequestLimit('test', user, tenant)).resolves.toMatchObject({ allowed: false, limit: 3 });
    expect((await consumeAiRequestLimit('chat', user, tenant)).allowed).toBe(true);
  });

  it('upgrades all AI request buckets when the shared Redis client becomes ready', async () => {
    vi.stubEnv('REDIS_URL', 'redis://fixture.invalid/0');
    vi.mocked(getSharedRedis).mockResolvedValue({ fixture: true });
    await ensureRedisLimiters();
    const { aiChatUserLimiter, aiChatTenantLimiter, aiTestUserLimiter, aiModelsUserLimiter } = await import('../../middleware/rateLimit.js');
    expect(aiChatUserLimiter.constructor.name).toBe('RateLimiterRedis');
    expect(aiChatTenantLimiter.constructor.name).toBe('RateLimiterRedis');
    expect(aiTestUserLimiter.constructor.name).toBe('RateLimiterRedis');
    expect(aiModelsUserLimiter.constructor.name).toBe('RateLimiterRedis');
    vi.unstubAllEnvs();
  });
});

describe('AI concurrency semaphore', () => {
  it('allows two concurrent requests per user and releases exactly once', async () => {
    const gate = createAiConcurrencyGate({ redisProvider: async () => null, logger: { warn: vi.fn() } });
    const user = `concurrent-user-${randomUUID()}`;
    const tenant = `concurrent-tenant-${randomUUID()}`;
    const first = await gate.acquire(user, tenant);
    const second = await gate.acquire(user, tenant);
    await expect(gate.acquire(user, tenant)).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED', status: 429 });

    await first.release();
    await first.release();
    await expect(gate.acquire(user, tenant)).resolves.toBeDefined();
    await second.release();
  });

  it('allows four tenant-wide requests and releases the user slot when tenant admission fails', async () => {
    const gate = createAiConcurrencyGate({ redisProvider: async () => null, logger: { warn: vi.fn() } });
    const tenant = `concurrent-tenant-cap-${randomUUID()}`;
    const leases = [];
    for (let i = 0; i < 4; i += 1) leases.push(await gate.acquire(`tenant-user-${i}-${randomUUID()}`, tenant));
    const overflowUser = `overflow-user-${randomUUID()}`;
    await expect(gate.acquire(overflowUser, tenant)).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED' });

    await leases[0]!.release();
    // If the failed tenant acquisition leaked its user slot, this retry would fail.
    const retry = await gate.acquire(overflowUser, tenant);
    await retry.release();
    for (const lease of leases.slice(1)) await lease.release();
  });

  it('prunes a staggered expired Redis user lease before counting a newer acquisition', async () => {
    let now = 0;
    const redis = createRedisDouble(() => now);
    const options = { redisProvider: async () => redis, leaseMs: 50, logger: { warn: vi.fn() } };
    const firstGate = createAiConcurrencyGate(options);
    const secondGate = createAiConcurrencyGate(options);
    const user = `redis-staggered-user-${randomUUID()}`;
    const tenant = `redis-staggered-tenant-${randomUUID()}`;
    const first = await firstGate.acquire(user, tenant);
    now = 49;
    const second = await secondGate.acquire(user, tenant);
    now = 51;
    const third = await secondGate.acquire(user, tenant);
    await first.release();
    await expect(secondGate.acquire(user, tenant)).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED' });
    await second.release();
    await third.release();
  });

  it('derives a long-request lease from the effective timeout instead of the fixed default', async () => {
    let now = 0;
    const gate = createAiConcurrencyGate({
      redisProvider: async () => null,
      now: () => now,
      leaseMs: 150_000,
      logger: { warn: vi.fn() },
    });
    const user = `long-lease-user-${randomUUID()}`;
    const tenant = `long-lease-tenant-${randomUUID()}`;
    const acquire = gate.acquire as (userId: string, tenantId: string, leaseMs?: number) => ReturnType<typeof gate.acquire>;
    const first = await acquire(user, tenant, 600_000);
    const second = await acquire(user, tenant, 600_000);

    now = 200_000;
    await expect(acquire(user, tenant, 600_000))
      .rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED', status: 429 });

    await first.release();
    const afterRelease = await acquire(user, tenant, 600_000);

    now = 599_999;
    await expect(acquire(user, tenant, 600_000)).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED' });
    now = 600_000;
    const afterExpiry = await acquire(user, tenant, 600_000);
    await afterExpiry.release();
    await afterRelease.release();
    await second.release();
  });

  it('keeps Map fallback user limits after a stale token releases across rollover', async () => {
    let now = 0;
    const gate = createAiConcurrencyGate({ redisProvider: async () => null, now: () => now, leaseMs: 50, logger: { warn: vi.fn() } });
    const user = `map-staggered-user-${randomUUID()}`;
    const tenant = `map-staggered-tenant-${randomUUID()}`;
    const stale = await gate.acquire(user, tenant);
    now = 49;
    const second = await gate.acquire(user, tenant);
    now = 51;
    const third = await gate.acquire(user, tenant);
    await stale.release();
    await expect(gate.acquire(user, tenant)).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED' });
    await second.release();
    const fourth = await gate.acquire(user, tenant);
    await third.release();
    await fourth.release();
  });

  it('keeps Map fallback tenant limits after a stale token releases across rollover', async () => {
    let now = 0;
    const gate = createAiConcurrencyGate({ redisProvider: async () => null, now: () => now, leaseMs: 50, logger: { warn: vi.fn() } });
    const tenant = `map-staggered-tenant-cap-${randomUUID()}`;
    const stale = await gate.acquire(`map-staggered-a-${randomUUID()}`, tenant);
    now = 49;
    const second = await gate.acquire(`map-staggered-b-${randomUUID()}`, tenant);
    const third = await gate.acquire(`map-staggered-c-${randomUUID()}`, tenant);
    const fourth = await gate.acquire(`map-staggered-d-${randomUUID()}`, tenant);
    now = 51;
    const fifth = await gate.acquire(`map-staggered-e-${randomUUID()}`, tenant);
    await stale.release();
    await expect(gate.acquire(`map-staggered-overflow-${randomUUID()}`, tenant)).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED' });
    await second.release();
    const sixth = await gate.acquire(`map-staggered-overflow-${randomUUID()}`, tenant);
    await third.release();
    await fourth.release();
    await fifth.release();
    await sixth.release();
  });

  it('enforces leases across gate instances in Redis and makes release idempotent', async () => {
    let now = 1_000;
    const redis = createRedisDouble(() => now);
    const options = { redisProvider: async () => redis, now: () => now, leaseMs: 50, logger: { warn: vi.fn() } };
    const firstGate = createAiConcurrencyGate(options);
    const secondGate = createAiConcurrencyGate(options);
    const user = `redis-user-${randomUUID()}`;
    const tenant = `redis-tenant-${randomUUID()}`;
    const first = await firstGate.acquire(user, tenant);
    const second = await secondGate.acquire(user, tenant);
    await expect(secondGate.acquire(user, tenant)).rejects.toBeInstanceOf(AiError);
    await first.release();
    await first.release();
    const third = await secondGate.acquire(user, tenant);
    await third.release();
    await second.release();

    now += 51;
    // Expired leases cannot release a newer request's slot.
    const stale = await firstGate.acquire(user, tenant);
    now += 51;
    const fresh = await secondGate.acquire(user, tenant);
    const companion = await secondGate.acquire(user, tenant);
    await stale.release();
    await expect(secondGate.acquire(user, tenant)).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMITED' });
    await companion.release();
    await fresh.release();
  });

  it('falls back to the per-instance semaphore and logs the degraded mode once', async () => {
    const logger = { warn: vi.fn() };
    const gate = createAiConcurrencyGate({
      redisProvider: async () => { throw new Error('redis down'); },
      logger,
    });
    const lease = await gate.acquire(`fallback-${randomUUID()}`, `fallback-tenant-${randomUUID()}`);
    await lease.release();
    await lease.release();
    expect(logger.warn).toHaveBeenCalledTimes(1);
  });
});
