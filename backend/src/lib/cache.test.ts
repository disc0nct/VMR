import { describe, it, expect, vi, beforeEach } from 'vitest';

// Fake ioredis: controllable connect outcome + construction counter, so the
// suite proves getCache() builds exactly ONE client even when several callers
// race first use against a down Redis (the production burst this guards).
vi.mock('ioredis', () => {
  class FakeRedis {
    static instances = 0;
    static mode: 'fail' | 'ok' = 'fail';
    constructor() {
      FakeRedis.instances++;
    }
    on() {}
    ping() {
      return FakeRedis.mode === 'ok'
        ? Promise.resolve('PONG')
        : new Promise((_, rej) => setImmediate(() => rej(new Error('connect ECONNREFUSED 127.0.0.1:6379'))));
    }
    disconnect() {}
    setex() { return Promise.resolve('OK'); }
    get() { return Promise.resolve(null); }
    incr() { return Promise.resolve(1); }
    expire() { return Promise.resolve(1); }
  }
  return { default: FakeRedis };
});

import { default as FakeRedis } from 'ioredis';

const savedUrl = process.env.REDIS_URL;

async function freshCache() {
  vi.resetModules();
  (FakeRedis as any).instances = 0;
  process.env.REDIS_URL = 'redis://127.0.0.1:6399';
  return import('./cache.js');
}

describe('getCache redis-down behavior', () => {
  beforeEach(() => {
    (FakeRedis as any).mode = 'fail';
  });

  it('concurrent first-use callers share one client and all fall back to memory', async () => {
    const m = await freshCache();
    const [a, b, c] = await Promise.all([m.getCache(), m.getCache(), m.getCache()]);
    expect(a.kind).toBe('memory');
    expect(b.kind).toBe('memory');
    expect(c.kind).toBe('memory');
    expect((FakeRedis as any).instances).toBe(1);
    expect(m.cacheKind()).toBe('memory');
    if (savedUrl === undefined) delete process.env.REDIS_URL;
    else process.env.REDIS_URL = savedUrl;
  });

  it('a second call after failure does not build another client (negative cache)', async () => {
    const m = await freshCache();
    await m.getCache();
    await m.getCache();
    expect((FakeRedis as any).instances).toBe(1);
    if (savedUrl === undefined) delete process.env.REDIS_URL;
    else process.env.REDIS_URL = savedUrl;
  });

  it('reachable redis upgrades to the redis backend once', async () => {
    (FakeRedis as any).mode = 'ok';
    const m = await freshCache();
    const [a, b] = await Promise.all([m.getCache(), m.getCache()]);
    expect(a.kind).toBe('redis');
    expect(b.kind).toBe('redis');
    expect((FakeRedis as any).instances).toBe(1);
    expect(m.cacheKind()).toBe('redis');
    if (savedUrl === undefined) delete process.env.REDIS_URL;
    else process.env.REDIS_URL = savedUrl;
  });
});
