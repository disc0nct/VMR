import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { webhooks } from './routes.js';
import { dispatch } from './dispatcher.js';

/**
 * S1 lock: webhooks are tenant-owned. A tenant registers -> stamped with its
 * tenant; list/test/dispatches hide foreign-tenant rows; dispatch() only
 * fans a tenant's events out to that tenant's webhooks (global seeds match
 * everything, preserving demo behavior).
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
// P1 Task 3: a seeded principal PER ROLE (the session check compares the role
// claim against the current row), so the subject follows `role` rather than a
// throwaway uid that no User row backs.
const bearer = (role: string, tenantId: string) =>
  `Bearer ${jwt.sign({ sub: `test-${role.toLowerCase()}`, email: `wh@test.local`, role, tenantId, ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

const TAG = uid();
const T_A = `t_wh_a_${TAG}`;
const T_B = `t_wh_b_${TAG}`;

beforeAll(async () => {
  expect(await isDbAvailable(), 'test.db required').toBe(true);
  for (const t of [T_A, T_B]) {
    try { await prisma.tenant.create({ data: { id: t, name: t } as any }); } catch {}
  }
});

afterAll(async () => {
  try { await prisma.tenant.deleteMany({ where: { id: { in: [T_A, T_B] } } }); } catch {}
});

function removeWebhook(id: string) {
  const i = webhooks.findIndex((w: any) => w.id === id);
  if (i >= 0) webhooks.splice(i, 1);
}

describe('webhook tenant scoping (S1)', () => {
  it('registration stamps the caller tenant; foreign tenant cannot list or test it', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const created = await request(app).post('/api/v1/integrations/webhooks')
      .set('Authorization', bearer('Operator', T_A))
      .send({ url: 'https://example.com/vmr', event: 'finding.created' });
    expect(created.status).toBe(201);
    const id = created.body.webhook.id;
    try {
      // Owner sees it; foreign tenant does not.
      const listA = await request(app).get('/api/v1/integrations/webhooks').set('Authorization', bearer('Operator', T_A));
      expect((listA.body.webhooks || []).map((w: any) => w.id)).toContain(id);
      const listB = await request(app).get('/api/v1/integrations/webhooks').set('Authorization', bearer('Operator', T_B));
      expect((listB.body.webhooks || []).map((w: any) => w.id)).not.toContain(id);
      // Foreign test reads as 404; owner test runs (stub URL -> 200).
      const testB = await request(app).post(`/api/v1/integrations/webhooks/${id}/test`).set('Authorization', bearer('Operator', T_B)).send({});
      expect(testB.status).toBe(404);
      const testA = await request(app).post(`/api/v1/integrations/webhooks/${id}/test`).set('Authorization', bearer('Operator', T_A)).send({});
      expect(testA.status).toBe(200);
    } finally {
      removeWebhook(id);
    }
  }, 30000);

  it('dispatch fans tenant events only to that tenant webhooks', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    // Directly-installed owned webhooks (bypass HTTP): one per tenant.
    const wa: any = { id: `wh_${uid()}`, url: 'https://hook-test.example.com/vmr', event: 's1.probe', enabled: true };
    const wb: any = { id: `wh_${uid()}`, url: 'https://hook-test.example.com/vmr', event: 's1.probe', enabled: true };
    (wa as any).tenantId = T_A;
    (wb as any).tenantId = T_B;
    webhooks.push(wa, wb);
    try {
      const r = await dispatch('s1.probe', { tenantId: T_A, marker: 'a-only' });
      const hit = (r.results || []).map((x: any) => x.webhookId);
      expect(hit).toContain(wa.id);
      expect(hit).not.toContain(wb.id);
    } finally {
      removeWebhook(wa.id);
      removeWebhook(wb.id);
    }
  }, 30000);
});
