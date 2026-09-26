import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { webhooks } from './routes.js';
import { dispatch } from './dispatcher.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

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

/**
 * P1 Task 5 — a webhook's OWNERSHIP is a stamped decision, never an absence.
 *
 * Pre-fix, `POST /webhooks` stamped `tenantId: <resolved>` and, when the
 * caller's tenant did not resolve, simply omitted the field. The dispatcher
 * then read `!w.tenantId` as "global, matches everything", so a request whose
 * tenant could not be identified created a platform-wide matcher that received
 * every tenant's findings. Absent ownership is now invalid, not global:
 * `global: true` is an explicit, SuperAdmin-only claim.
 */
describe('unowned webhooks are refused, and absence of ownership is not global', () => {
  /** A claim that names no tenant, and has never named one. */
  const ghostClaim = `t_wh_ghost_${uid()}`;
  let op: string;
  let sa: string;

  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    op = `wh-op-${uid()}`;
    sa = `wh-sa-${uid()}`;
    await ensureTestUser(op, 'Operator');
    await ensureTestUser(sa, 'SuperAdmin');
  });

  it('registration with an unresolvable tenant is refused and creates no matcher', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const before = webhooks.length;
    const r = await request(app).post('/api/v1/integrations/webhooks')
      .set('Authorization', `Bearer ${testToken({ sub: op, role: 'Operator', tenantId: ghostClaim })}`)
      .send({ url: 'https://example.com/unowned', event: 'finding.created' });
    expect(r.status).toBe(503);
    expect(r.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
    // The whole point: no row, therefore no global matcher.
    expect(webhooks.length).toBe(before);
    expect(webhooks.some((w: any) => String(w.url || '').includes('unowned'))).toBe(false);
  }, 30000);

  it('a webhook with neither an owner nor an explicit global claim never matches', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const orphan: any = { id: `wh_orphan_${uid()}`, url: 'https://hook-test.example.com/orphan', event: 's1.orphan', enabled: true };
    const explicitGlobal: any = { id: `wh_global_${uid()}`, url: 'https://hook-test.example.com/global', event: 's1.orphan', enabled: true, global: true };
    webhooks.push(orphan, explicitGlobal);
    try {
      const r = await dispatch('s1.orphan', { tenantId: T_A, marker: 'no-owner' });
      const hit = (r.results || []).map((x: any) => x.webhookId);
      expect(hit).not.toContain(orphan.id);
      expect(hit).toContain(explicitGlobal.id);
    } finally {
      removeWebhook(orphan.id);
      removeWebhook(explicitGlobal.id);
    }
  }, 30000);

  it('an unresolvable tenant cannot list or test webhooks either', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const token = `Bearer ${testToken({ sub: op, role: 'Operator', tenantId: ghostClaim })}`;
    const list = await request(app).get('/api/v1/integrations/webhooks').set('Authorization', token);
    expect(list.status).toBe(503);
    expect(list.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
    const testCall = await request(app).post('/api/v1/integrations/webhooks/wh_001/test').set('Authorization', token).send({});
    expect(testCall.status).toBe(503);
  }, 30000);

  it('global:true requires SuperAdmin, and a resolvable tenant is always stamped', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    // A tenant Operator asking for a platform-wide matcher: refused.
    const asGlobal = await request(app).post('/api/v1/integrations/webhooks')
      .set('Authorization', `Bearer ${testToken({ sub: op, role: 'Operator', tenantId: T_A })}`)
      .send({ url: 'https://example.com/ask-global', event: 'finding.created', global: true });
    expect(asGlobal.status).toBe(403);

    // A SuperAdmin asking for one explicitly: created, and marked global.
    const saGlobal = await request(app).post('/api/v1/integrations/webhooks')
      .set('Authorization', `Bearer ${testToken({ sub: sa, role: 'SuperAdmin', tenantId: ghostClaim })}`)
      .send({ url: 'https://example.com/sa-global', event: 'finding.created', global: true });
    try {
      expect(saGlobal.status).toBe(201);
      expect(saGlobal.body.webhook.global).toBe(true);
    } finally {
      if (saGlobal.body?.webhook?.id) removeWebhook(saGlobal.body.webhook.id);
    }

    // A resolvable tenant is stamped, so the matcher is not platform-wide.
    const owned = await request(app).post('/api/v1/integrations/webhooks')
      .set('Authorization', `Bearer ${testToken({ sub: op, role: 'Operator', tenantId: T_A })}`)
      .send({ url: 'https://example.com/owned', event: 'finding.created' });
    try {
      expect(owned.status).toBe(201);
      expect(owned.body.webhook.tenantId).toBe(T_A);
      expect(owned.body.webhook.global).toBeFalsy();
    } finally {
      if (owned.body?.webhook?.id) removeWebhook(owned.body.webhook.id);
    }
  }, 30000);

  it('the n8n probe cannot export a foreign finding through an unresolvable scope', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const foreignFinding = `fnd_wh_foreign_${uid()}`;
    const vulnCve = `CVE-2099-WHF${uid().toUpperCase()}`;
    const v: any = await prisma.vulnerability.create({ data: { cveId: vulnCve } as any });
    const dev: any = await prisma.device.create({
      data: { id: `dev_wh_foreign_${uid()}`, tenantId: T_B, hostname: 'wh-foreign', os: 'Linux', osVersion: '2099', arch: 'x64' } as any,
    });
    await prisma.finding.create({ data: { id: foreignFinding, tenantId: T_B, deviceId: dev.id, vulnerabilityId: v.id, status: 'open' } as any });
    try {
      const r = await request(app).post('/api/v1/integrations/n8n/test')
        .set('Authorization', `Bearer ${testToken({ sub: op, role: 'Operator', tenantId: ghostClaim })}`)
        .send({ url: 'https://hook-test.example.com/probe', findingId: foreignFinding });
      expect(r.status).toBe(503);
      expect(r.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
      expect(JSON.stringify(r.body)).not.toContain(foreignFinding);
      expect(JSON.stringify(r.body)).not.toContain(vulnCve);
    } finally {
      await prisma.finding.deleteMany({ where: { id: foreignFinding } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: v.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 30000);
});

/**
 * BE-004 (P1 Task 2), route half: an integration operator must not be able to
 * register or probe an IPv4-mapped IPv6 target. `::ffff:169.254.169.254` IS
 * link-local metadata and `::ffff:10.0.0.1` IS RFC1918, but the pre-fix
 * classifier only knew ::1 / :: / fc00::/7 / fe80::/10, so these were accepted
 * and the later global fetch() reached them.
 */
describe('BE-004 mapped-address targets are refused at the route boundary', () => {
  const originalFetch = (globalThis as any).fetch;
  afterEach(() => {
    (globalThis as any).fetch = originalFetch;
  });

  /** Any globalThis.fetch use here is a routing defect; make it loud, not real. */
  function forbiddenFetch() {
    const spy = vi.fn(async () => {
      throw new Error('globalThis.fetch must not be used for outbound integration requests');
    });
    (globalThis as any).fetch = spy;
    return spy;
  }

  it.each([
    ['mapped cloud metadata', 'http://[::ffff:169.254.169.254]/latest/meta-data/'],
    ['mapped loopback', 'http://[::ffff:127.0.0.1]/'],
    ['mapped RFC1918', 'http://[::ffff:10.0.0.1]/'],
    ['native link-local', 'http://[fe80::1]/'],
    ['unique-local', 'http://[fd00::1]/'],
    ['plain RFC1918 literal', 'http://10.1.2.3/'],
  ])('registration refuses %s with 400 PRIVATE_TARGET', async (_label, url) => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const before = webhooks.length;
    const r = await request(app).post('/api/v1/integrations/webhooks')
      .set('Authorization', bearer('Operator', T_A))
      .send({ url, event: 'ssrf.probe' });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe('PRIVATE_TARGET');
    expect(webhooks.length).toBe(before);
  }, 30000);

  it('n8n probe refuses a mapped-metadata URL and never reaches the network', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const fetchSpy = forbiddenFetch();
    const r = await request(app).post('/api/v1/integrations/n8n/test')
      .set('Authorization', bearer('Operator', T_A))
      .send({ url: 'http://[::ffff:169.254.169.254]/latest/meta-data/' });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe('PRIVATE_TARGET');
    expect(fetchSpy).not.toHaveBeenCalled();
  }, 30000);
});
