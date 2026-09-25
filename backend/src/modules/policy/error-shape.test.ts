import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign(
    { sub: `test-${role.toLowerCase()}`, email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' ,
  ver: 1, },
    JWT_SECRET,
    { expiresIn: '1h' },
  );
  return `Bearer ${token}`;
}
const admin = () => bearer('SuperAdmin');
const uid = () => `no-such-policy-${Math.random().toString(36).slice(2, 8)}`;

// Round-6 uniform error shape: policy errors keep the legacy `error` text and
// gain the stable `code` field used by the rest of the API.
describe('policy error shape (404 NOT_FOUND + 400 VALIDATION)', () => {
  it('PATCH /policies/:missing -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).patch(`/api/v1/policies/${uid()}`).set('Authorization', admin()).send({ name: 'x' });
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('DELETE /policies/:missing -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).delete(`/api/v1/policies/${uid()}`).set('Authorization', admin());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('POST /policies/:missing/trigger -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app)
      .post(`/api/v1/policies/${uid()}/trigger`)
      .set('Authorization', admin())
      .send({ limit: 'user-virtualbox' });
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Policy not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('POST /policies with a validation failure -> 400 VALIDATION', async () => {
    const r = await request(app).post('/api/v1/policies').set('Authorization', admin()).send({ type: 'scan_freq' });
    expect(r.status).toBe(400);
    expect(typeof r.body.error).toBe('string');
    expect(r.body.code).toBe('VALIDATION');
  });
});
