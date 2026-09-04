import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

// Hermetic: NO DB, NO server, NO live Redis. Every test runs with REDIS_URL
// unset (pure in-process fallback) except the bogus-URL construction test,
// which points at a closed port and must still construct + answer from memory.

beforeEach(() => {
  vi.resetModules();
  delete process.env.REDIS_URL;
});

afterEach(() => {
  delete process.env.REDIS_URL;
  vi.resetModules();
});

describe('realtime redis contract (fallback, no live Redis)', () => {
  it('channel naming is vmr:cmd:{deviceId}', async () => {
    const { realtimeChannel } = await import('./realtime.js');
    expect(realtimeChannel('dev_123')).toBe('vmr:cmd:dev_123');
    expect(realtimeChannel('abc')).toBe('vmr:cmd:abc');
  });

  it('message serialize/parse round-trips, rejects malformed payloads', async () => {
    const { serializeCommands, parseCommands } = await import('./realtime.js');
    const cmds = [{ id: 't1', action: 'run_scan', params: { full: true } }];
    expect(parseCommands(serializeCommands(cmds))).toEqual(cmds);
    expect(parseCommands(serializeCommands([]))).toEqual([]);
    expect(parseCommands('not-json')).toBeNull();
    expect(parseCommands('{"not":"an-array"}')).toBeNull();
    expect(parseCommands('')).toBeNull();
  });

  it('fallback-mode push+wait resolves without Redis', async () => {
    const { waitForCommands, pushCommands, hasWaiter } = await import('./realtime.js');
    const pending = waitForCommands('dev_fallback_1', 2000);
    expect(hasWaiter('dev_fallback_1')).toBe(true);
    expect(pushCommands('dev_fallback_1', [{ id: 'c1' }])).toBe(true);
    await expect(pending).resolves.toEqual([{ id: 'c1' }]);
    expect(hasWaiter('dev_fallback_1')).toBe(false);
  });

  it('wait times out with null when nothing is pushed', async () => {
    const { waitForCommands, hasWaiter } = await import('./realtime.js');
    await expect(waitForCommands('dev_nobody_here', 30)).resolves.toBeNull();
    expect(hasWaiter('dev_nobody_here')).toBe(false);
  });

  it('push with no waiter returns false and does not throw', async () => {
    const { pushCommands } = await import('./realtime.js');
    expect(pushCommands('dev_no_waiter', [{ id: 'c9' }])).toBe(false);
  });
});

describe('limiter fallback construction (no live Redis)', () => {
  it('exports memory limiters 100/user + 1000/ip with working consume', async () => {
    const mod: any = await import('../middleware/rateLimit.js');
    expect(mod.userLimiter).toBeDefined();
    expect(mod.ipLimiter).toBeDefined();
    expect(mod.userLimiter.points).toBe(100);
    expect(mod.userLimiter.duration).toBe(60);
    expect(mod.userLimiter.keyPrefix).toBe('user');
    expect(mod.ipLimiter.points).toBe(1000);
    expect(mod.ipLimiter.duration).toBe(60);
    expect(mod.ipLimiter.keyPrefix).toBe('ip');
    const key = `hermetic-${Date.now()}`;
    await mod.ipLimiter.consume(key);
    expect(typeof mod.isRateLimited).toBe('function');
    const blocked = await mod.isRateLimited({ headers: {}, ip: `10.9.9.9-${key}` } as any);
    expect(blocked).toBe(false);
  });

  it('bogus REDIS_URL still constructs and answers (memory fallback)', async () => {
    process.env.REDIS_URL = 'redis://127.0.0.1:6399';
    const mod: any = await import('../middleware/rateLimit.js');
    expect(mod.userLimiter).toBeDefined();
    expect(mod.ipLimiter).toBeDefined();
    const blocked = await mod.isRateLimited({ headers: {}, ip: `10.9.9.8-${Date.now()}` } as any);
    expect(typeof blocked).toBe('boolean');
    expect(blocked).toBe(false);
  }, 15000);
});
