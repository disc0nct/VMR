import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../main.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign(
    { sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' ,
  ver: 1, },
    JWT_SECRET,
    { expiresIn: '1h' },
  );
  return `Bearer ${token}`;
}
const analyst = () => bearer('Analyst');
const uid = () => Math.random().toString(36).slice(2, 8);

// Uniform error shape: every API error keeps the legacy { error: string }
// field (existing clients/tests match on text) and gains a stable `code`
// from the VmrError taxonomy. Locks the three by-id 404s plus the bad-JWT
// 401 that previously returned { error } without a code.
describe('uniform error shape (404 NOT_FOUND + 401 AUTH_REQUIRED)', () => {
  it('GET /devices/:no-such-id -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).get('/api/v1/devices/no-such-device-' + uid()).set('Authorization', analyst());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Device not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('GET /findings/:no-such-id -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).get('/api/v1/findings/no-such-finding-' + uid()).set('Authorization', analyst());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('GET /scans/:no-such-id -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).get('/api/v1/scans/no-such-scan-' + uid()).set('Authorization', analyst());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('bad JWT -> 401 with code AUTH_REQUIRED, text unchanged (devices)', async () => {
    const r = await request(app).get('/api/v1/devices/dev_001').set('Authorization', 'Bearer this-is-not-a-valid-jwt');
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('Invalid token');
    expect(r.body.code).toBe('AUTH_REQUIRED');
  });

  it('bad JWT -> 401 with code AUTH_REQUIRED (findings + scans)', async () => {
    const f = await request(app).get('/api/v1/findings').set('Authorization', 'Bearer this-is-not-a-valid-jwt');
    expect(f.status).toBe(401);
    expect(f.body.error).toBe('Invalid token');
    expect(f.body.code).toBe('AUTH_REQUIRED');

    const s = await request(app).get('/api/v1/scans').set('Authorization', 'Bearer this-is-not-a-valid-jwt');
    expect(s.status).toBe(401);
    expect(s.body.error).toBe('Invalid token');
    expect(s.body.code).toBe('AUTH_REQUIRED');
  });

  it('missing token -> 401 with code AUTH_REQUIRED', async () => {
    const r = await request(app).get('/api/v1/devices/dev_001');
    expect(r.status).toBe(401);
    expect(typeof r.body.error).toBe('string');
    expect(r.body.code).toBe('AUTH_REQUIRED');
  });
});
