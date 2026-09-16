import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';

// Field-test P1 (docs/field-test-*.md): 429 responses must carry Retry-After +
// X-RateLimit-* headers so clients (vmrctl, dashboards, automation) know how
// long to wait instead of blindly hammering and extending the penalty window.
describe('rate-limit 429 response headers (field-test fix)', () => {
  it('login limiter 429 carries Retry-After + X-RateLimit headers', async () => {
    const email = 'rl-headers@test.local';
    // Limiter: 5 attempts / 5 min per ip+email. Burn them with wrong-password 401s.
    for (let i = 0; i < 5; i++) {
      const r = await request(app).post('/api/v1/auth/login').send({ email, password: 'wrong' + i });
      expect([401, 429]).toContain(r.status);
    }
    const res = await request(app).post('/api/v1/auth/login').send({ email, password: 'wrong-final' });
    expect(res.status).toBe(429);
    const ra = Number(res.headers['retry-after']);
    expect(Number.isFinite(ra)).toBe(true);
    expect(ra).toBeGreaterThanOrEqual(1);
    expect(ra).toBeLessThanOrEqual(300);
    expect(res.headers['x-ratelimit-limit']).toBe('5');
    expect(res.headers['x-ratelimit-remaining']).toBe('0');
    expect(typeof res.body.retryAfterSeconds).toBe('number');
    // Original error shape preserved (never a breaking response-body change).
    expect(typeof res.body.error).toBe('string');
  }, 30000);

  it('enroll guard 429 carries Retry-After header', async () => {
    // enrollIpGuard: 10/5min per IP, pre-auth POST /api/v1/enroll (authRouter '/').
    // First 10 pass the guard and 400 on the missing token; the 11th is 429.
    for (let i = 0; i < 10; i++) {
      const r = await request(app).post('/api/v1/enroll').send({});
      expect([400, 429]).toContain(r.status);
    }
    const res = await request(app).post('/api/v1/enroll').send({});
    expect(res.status).toBe(429);
    const ra = Number(res.headers['retry-after']);
    expect(Number.isFinite(ra)).toBe(true);
    expect(ra).toBeGreaterThanOrEqual(1);
    expect(res.headers['x-ratelimit-limit']).toBe('10');
    expect(res.headers['x-ratelimit-remaining']).toBe('0');
  }, 30000);
});
