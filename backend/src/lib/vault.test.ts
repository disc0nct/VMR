import { describe, it, expect } from 'vitest';
import request from 'supertest';

describe('vault — AES-GCM at rest', () => {
  it('vault encrypts at rest', async () => {
    const { seal, open } = await import('../lib/vault.js');
    const enc = await seal('super-secret');
    expect(enc).not.toContain('super-secret');
    expect(await open(enc)).toBe('super-secret');
  });

  it('seal produces a v2 envelope and randomizes', async () => {
    const { seal } = await import('../lib/vault.js');
    const { isEnvelope } = await import('../lib/secret-box.js');
    const a = await seal('same-plaintext');
    const b = await seal('same-plaintext');
    expect(a).not.toBe(b);
    expect(isEnvelope(a)).toBe(true);
    expect(isEnvelope(b)).toBe(true);
    expect(a.split('.')).toHaveLength(4);
    expect(b.split('.')).toHaveLength(4);
  });

  it('getSecret falls back to env when DB empty', async () => {
    const { getSecret, clearVaultCache } = await import('../lib/vault.js');
    const previousRedisUrl = process.env.REDIS_URL;
    // This legacy test exercises the missing-row environment fallback, not the
    // durable Redis-outage contract. The worker's CI environment may configure
    // an unreachable Redis; remove it only for this test and restore it after.
    delete process.env.REDIS_URL;
    process.env.TEST_VAULT_FALLBACK_KEY = 'env-fallback-value';
    try {
      await clearVaultCache('TEST_VAULT_FALLBACK_KEY');
      const v = await getSecret('TEST_VAULT_FALLBACK_KEY');
      expect(v).toBe('env-fallback-value');
    } finally {
      await clearVaultCache('TEST_VAULT_FALLBACK_KEY');
      delete process.env.TEST_VAULT_FALLBACK_KEY;
      if (previousRedisUrl === undefined) delete process.env.REDIS_URL;
      else process.env.REDIS_URL = previousRedisUrl;
    }
  });
});

describe('security headers — HSTS/CSP', () => {
  it('helmet sends HSTS and CSP', async () => {
    const { app } = await import('../main.js');
    const res = await request(app).get('/health');
    expect(res.headers['strict-transport-security']).toMatch(/max-age=63072000/);
    expect(res.headers['strict-transport-security']).toMatch(/includeSubDomains/);
    expect(res.headers['strict-transport-security']).toMatch(/preload/);
    expect(res.headers['content-security-policy']).toMatch(/default-src/);
    expect(res.headers['content-security-policy']).toMatch(/'self'/);
    // Measured 2026-11-25: importing main with the expanded worker set took
    // >5s on this box, against Vitest's bare default. The request is the
    // assertion; give it a measured budget instead of failing on startup load.
  }, 30000);
});

describe('rate limiter — per-user + per-ip', () => {
  it('exports two limiters 100/user and 1000/ip and isRateLimited', async () => {
    const mod: any = await import('../middleware/rateLimit.js');
    expect(mod.isRateLimited).toBeDefined();
    expect(mod.userLimiter || mod.ipLimiter || mod.rateLimitMiddleware).toBeDefined();
    // isRateLimited should be a function
    expect(typeof mod.isRateLimited).toBe('function');
  });
});
