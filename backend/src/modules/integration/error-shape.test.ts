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
const uid = () => `no-such-webhook-${Math.random().toString(36).slice(2, 8)}`;

// Round-6 uniform error shape: integration errors keep the legacy `error` text
// and gain the stable `code` field used by the rest of the API.
describe('integration error shape (404 NOT_FOUND + 400 VALIDATION)', () => {
  it('POST /integrations/webhooks/:missing/test -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).post(`/api/v1/integrations/webhooks/${uid()}/test`).set('Authorization', admin()).send({});
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('POST /integrations/webhooks with missing required fields -> 400 VALIDATION', async () => {
    const r = await request(app).post('/api/v1/integrations/webhooks').set('Authorization', admin()).send({});
    expect(r.status).toBe(400);
    expect(r.body.error).toBe('url and event required');
    expect(r.body.code).toBe('VALIDATION');
  });

  it('POST /integrations/ticketing/jira with missing fields -> 400 VALIDATION', async () => {
    const r = await request(app).post('/api/v1/integrations/ticketing/jira').set('Authorization', admin()).send({});
    expect(r.status).toBe(400);
    expect(r.body.error).toBe('findingId or cve required');
    expect(r.body.code).toBe('VALIDATION');
  });

  it('GET /integrations root returns summary { providers, endpoints[] } (no 404)', async () => {
    const r = await request(app).get('/api/v1/integrations').set('Authorization', admin());
    expect(r.status).toBe(200);
    expect(Array.isArray(r.body.providers)).toBe(true);
    expect(Array.isArray(r.body.endpoints)).toBe(true);
    expect(r.body.endpoints).toContain('/webhooks');
    expect(r.body.endpoints).toContain('/providers');
  });
});
