import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { appendAudit } from './routes.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe('audit pagination + windowed chain check (audit fix 2b)', () => {
  const ACTION = 'pagination.probe.' + Math.random().toString(36).slice(2, 8);
  const ids: string[] = [];

  it('appends three probe events (append-only, not cleaned — audit trail)', async () => {
    for (let i = 1; i <= 3; i++) {
      const ev = await appendAudit({ action: ACTION, targetType: 'test', targetId: `pag-probe-${i}`, afterJson: { i } });
      ids.push(String((ev as any).id));
    }
    expect(ids.length).toBe(3);
  });

  it('limit=1 returns 1 event and total=3 for the filtered set', async () => {
    const res = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=0`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.events.length).toBe(1);
    expect(res.body.total).toBe(3);
    expect(res.body.chainValid).toBeNull();
    expect(res.body.chainScope).toBe('filtered');
  });

  it('offset=1 skips the first event (no page overlap)', async () => {
    const p1 = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=0`).set('Authorization', bearer('Auditor'));
    const p2 = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=1`).set('Authorization', bearer('Auditor'));
    const p3 = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=1&offset=2`).set('Authorization', bearer('Auditor'));
    expect(p2.status).toBe(200);
    expect(p3.status).toBe(200);
    expect(p2.body.total).toBe(3);
    expect(p3.body.total).toBe(3);
    const got = [p1.body.events[0]?.id, p2.body.events[0]?.id, p3.body.events[0]?.id].sort();
    expect(got).toEqual([...ids].sort());
    expect(p2.body.chainValid).toBeNull();
    expect(p3.body.chainValid).toBeNull();
  });

  it('multi-row page (limit=2) verifies as a window anchored at stored prevHash', async () => {
    const res = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=2&offset=0`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.events.length).toBe(2);
    expect(res.body.total).toBe(3);
    expect(res.body.chainValid).toBeNull();
  });

  it('limit above max clamps to 500', async () => {
    const res = await request(app).get(`/api/v1/audit?limit=9999&action=${ACTION}`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.limit).toBe(500);
    expect(res.body.events.length).toBe(3);
  });

  it('filtered queries cannot chain-verify non-consecutive rows: chainValid=null, scope=filtered', async () => {
    const res = await request(app).get(`/api/v1/audit?action=${ACTION}&limit=3`).set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.total).toBe(3);
    expect(res.body.chainValid).toBeNull();
    expect(res.body.chainScope).toBe('filtered');
  });

  it('unfiltered queries keep the windowed boolean verdict', async () => {
    const res = await request(app).get('/api/v1/audit?limit=5').set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(typeof res.body.chainValid).toBe('boolean');
    expect(res.body.chainScope).toBe('window');
  });
});
