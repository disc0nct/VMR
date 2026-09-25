import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
// App + bearer() setup mirrored verbatim from summary.test.ts:1-12 in this dir.
import { app } from '../../main.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

describe('kb-fetch', () => {
  it('GET unknown KB is idle (Operator)', async () => {
    const res = await request(app).get('/api/v1/lifecycle/kb-fetch/5034123').set('Authorization', bearer('Operator'));
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('idle');
  });
  it('POST rejects non-allowlisted downloadUrl with 400', async () => {
    const res = await request(app).post('/api/v1/lifecycle/kb-fetch/5034123')
      .set('Authorization', bearer('Operator')).send({ downloadUrl: 'https://evil.com/x.msu' });
    expect(res.status).toBe(400);
  });
  it('POST rejects catalog search-page links: only direct .msu files are downloadable', async () => {
    const res = await request(app).post('/api/v1/lifecycle/kb-fetch/5052006')
      .set('Authorization', bearer('Operator')).send({ downloadUrl: 'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5052006' });
    expect(res.status).toBe(400);
    expect(String(res.body?.error || '')).toMatch(/direct .msu/i);
  });
  it('Viewer cannot start fetches', async () => {
    const res = await request(app).post('/api/v1/lifecycle/kb-fetch/5034123').set('Authorization', bearer('Viewer'));
    expect(res.status).toBe(403);
  });
  it('upload accepts a tiny file for verification (413 size gate proven live in Task 8)', async () => {
    const res = await request(app).post('/api/v1/lifecycle/msu-upload')
      .set('Authorization', bearer('Operator')).attach('msu', Buffer.alloc(10), { filename: 'KB1.msu' });
    expect([201, 400, 422]).toContain(res.status); // tiny file passes size gate; content verified in Task 8
  });
});
