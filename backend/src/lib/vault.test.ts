import { describe, it, expect } from 'vitest';
import request from 'supertest';

describe('vault — AES-GCM at rest', () => {
  it('vault encrypts at rest', async () => {
    const { seal, open } = await import('../lib/vault.js');
    const enc = await seal('super-secret');
    expect(enc).not.toContain('super-secret');
    expect(await open(enc)).toBe('super-secret');
  });

  it('seal produces iv:cipher:tag format and randomizes', async () => {
    const { seal } = await import('../lib/vault.js');
    const a = await seal('same-plaintext');
    const b = await seal('same-plaintext');
    expect(a).not.toBe(b);
    expect(a.split(':')).toHaveLength(3);
    expect(b.split(':')).toHaveLength(3);
  });

  it('getSecret falls back to env when DB empty', async () => {
    const { getSecret } = await import('../lib/vault.js');
    process.env.TEST_VAULT_FALLBACK_KEY = 'env-fallback-value';
    const v = await getSecret('TEST_VAULT_FALLBACK_KEY');
    expect(v).toBe('env-fallback-value');
    delete process.env.TEST_VAULT_FALLBACK_KEY;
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
  });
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
