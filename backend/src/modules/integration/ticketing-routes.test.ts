import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { __setPinnedTransportForTests } from '../../lib/public-destination.js';
import { defaultTenantId, ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

const USER = 'ticket-route-operator';
const DEVICE = 'dev-ticket-route';
const FINDING = 'find-ticket-route';
const CVE = 'CVE-2026-7777';
const SECRET = 'route-ticket-secret';
const ENV = ['JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT', 'JIRA_CLOSE_TRANSITION_ID',
  'SNOW_URL', 'SNOW_USER', 'SNOW_PASS', 'SNOW_TOKEN', 'TICKETING_WEBHOOK_SECRET'] as const;

let tenantId = '';
let bearer = '';
let findingId = '';
let calls: string[] = [];
let saved: Record<string, string | undefined> = {};

const PUBLIC_V4 = '93.184.216.34';

function transport(): void {
  __setPinnedTransportForTests({
    resolver: async () => [{ address: PUBLIC_V4, family: 4 }],
    connect: async (destination: any) => {
      const url = String(destination.url);
      calls.push(url);
      const json = (status: number, body: unknown) => new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      });
      if (url.endsWith('/rest/api/3/issue')) return { peerAddress: destination.address, response: json(201, { key: 'VMR-77', id: '10077' }) };
      if (url.includes('/comment')) return { peerAddress: destination.address, response: json(201, { id: 'c-1' }) };
      if (url.includes('/transitions')) return { peerAddress: destination.address, response: new Response(null, { status: 204 }) };
      if (url.endsWith('/api/now/table/incident')) {
        return { peerAddress: destination.address, response: json(201, { result: { number: 'INC0012345', sys_id: 'sys-1' } }) };
      }
      return { peerAddress: destination.address, response: json(404, { error: 'unexpected' }) };
    },
  });
}

function configureJira(): void {
  process.env.JIRA_URL = 'https://jira.example.net';
  process.env.JIRA_EMAIL = 'vmr@example.net';
  process.env.JIRA_API_TOKEN = 'route-token';
  process.env.JIRA_PROJECT = 'VMR';
  process.env.JIRA_CLOSE_TRANSITION_ID = '31';
}

async function signed(body: string, secret = SECRET): Promise<string> {
  return `sha256=${crypto.createHmac('sha256', secret).update(body).digest('hex')}`;
}

beforeAll(async () => {
  await requireDb('modules/integration/ticketing-routes.test.ts');
  tenantId = await defaultTenantId();
  await ensureTestUser(USER, 'Operator', { tenantId });
  bearer = `Bearer ${testToken({ sub: USER, role: 'Operator', tenantId, ver: 1 })}`;

  const vuln = await prisma.vulnerability.upsert({
    where: { cveId: CVE },
    update: {},
    create: { cveId: CVE, cvss: 8.1 },
  });
  await prisma.device.upsert({
    where: { id: DEVICE },
    update: {},
    create: { id: DEVICE, tenantId, hostname: 'ticket-host', os: 'linux', osVersion: '12', arch: 'x64' },
  });
  await prisma.finding.upsert({
    where: { id: FINDING },
    update: {},
    create: { id: FINDING, tenantId, deviceId: DEVICE, vulnerabilityId: vuln.id, riskScore: 80, status: 'open' },
  });
  findingId = FINDING;

  for (const key of ENV) saved[key] = process.env[key];
  process.env.TICKETING_WEBHOOK_SECRET = SECRET;
  transport();
});

beforeEach(async () => {
  calls = [];
  for (const key of ENV) {
    if (key === 'TICKETING_WEBHOOK_SECRET') continue;
    delete process.env[key];
  }
  await prisma.ticketLinkEvent.deleteMany({ where: { link: { tenantId } } }).catch(() => {});
  await prisma.ticketLink.deleteMany({ where: { tenantId } }).catch(() => {});
});

afterAll(async () => {
  await prisma.ticketLinkEvent.deleteMany({ where: { link: { tenantId } } }).catch(() => {});
  await prisma.ticketLink.deleteMany({ where: { tenantId } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: FINDING } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: DEVICE } }).catch(() => {});
  __setPinnedTransportForTests(null);
  for (const key of ENV) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
});

describe('F-07 ticket links and two-way sync', () => {
  it('creates one linked ticket per finding, then dedupes without calling the provider again', async () => {
    configureJira();
    const first = await request(app).post('/api/v1/integrations/ticketing/jira/tickets')
      .set('Authorization', bearer).send({ findingId });
    expect(first.status, JSON.stringify(first.body)).toBe(201);
    expect(first.body.link).toMatchObject({ externalKey: 'VMR-77', provider: 'jira', state: 'open' });

    const second = await request(app).post('/api/v1/integrations/ticketing/jira/tickets')
      .set('Authorization', bearer).send({ findingId });
    expect(second.status).toBe(200);
    expect(second.body.duplicate).toBe(true);
    expect(second.body.link.id).toBe(first.body.link.id);

    const creates = calls.filter((url) => url.endsWith('/rest/api/3/issue'));
    expect(creates.length, 'the provider was called more than once for one finding').toBe(1);
  }, 30000);

  it('comments and closes through the provider, and records each outbound action', async () => {
    configureJira();
    const created = await request(app).post('/api/v1/integrations/ticketing/jira/tickets')
      .set('Authorization', bearer).send({ findingId });
    const id = created.body.link.id;

    const comment = await request(app).post(`/api/v1/integrations/ticketing/tickets/${id}/comment`)
      .set('Authorization', bearer).send({ comment: 'VMR: first patch applied' });
    expect(comment.status, JSON.stringify(comment.body)).toBe(200);
    expect(calls.some((url) => url.includes('/comment'))).toBe(true);

    // No transition id: a close must refuse BEFORE any provider call. This is
    // the honest half of "closed": Jira has no universal close transition.
    delete process.env.JIRA_CLOSE_TRANSITION_ID;
    const refused = await request(app).post(`/api/v1/integrations/ticketing/tickets/${id}/close`)
      .set('Authorization', bearer).send({});
    expect(refused.status).toBe(409);
    expect(refused.body.code).toBe('CLOSE_TRANSITION_NOT_CONFIGURED');
    expect(calls.some((url) => url.includes('/transitions'))).toBe(false);

    process.env.JIRA_CLOSE_TRANSITION_ID = '31';
    const closed = await request(app).post(`/api/v1/integrations/ticketing/tickets/${id}/close`)
      .set('Authorization', bearer).send({ comment: 'Fixed in VMR' });
    expect(closed.status, JSON.stringify(closed.body)).toBe(200);
    expect(closed.body.link?.state, JSON.stringify(closed.body)).toBe('closed');
    expect(calls.some((url) => url.includes('/transitions'))).toBe(true);

    const events = await prisma.ticketLinkEvent.findMany({ where: { linkId: id }, orderBy: { createdAt: 'asc' } });
    expect(events.map((event) => event.kind)).toEqual(expect.arrayContaining(['comment', 'closed']));
  }, 30000);

  it('refuses an unconfigured provider without inventing a link', async () => {
    const res = await request(app).post('/api/v1/integrations/ticketing/servicenow/tickets')
      .set('Authorization', bearer).send({ findingId });
    expect(res.status).toBe(200);
    expect(res.body.code).toBe('INTEGRATION_NOT_CONFIGURED');
    expect(res.body.delivered).toBe(false);
    expect(await prisma.ticketLink.count({ where: { tenantId } })).toBe(0);
  }, 30000);

  it('accepts a signed inbound delivery, is idempotent by delivery id, and rejects a bad signature', async () => {
    configureJira();
    const created = await request(app).post('/api/v1/integrations/ticketing/jira/tickets')
      .set('Authorization', bearer).send({ findingId });
    const linkId = created.body.link.id;

    const body = JSON.stringify({
      deliveryId: 'delivery-77',
      issue: { key: 'VMR-77', id: '10077', fields: { status: { name: 'Done' } } },
    });
    const signedRes = await request(app).post('/api/v1/integrations/ticketing/webhook/jira')
      .set('Content-Type', 'application/json')
      .set('X-VMR-Signature', await signed(body))
      .send(body);
    expect(signedRes.status, JSON.stringify(signedRes.body)).toBe(200);
    expect(signedRes.body).toMatchObject({ ok: true, duplicate: false, state: 'closed' });
    expect((await prisma.ticketLink.findUnique({ where: { id: linkId } }))?.state).toBe('closed');

    const replay = await request(app).post('/api/v1/integrations/ticketing/webhook/jira')
      .set('Content-Type', 'application/json')
      .set('X-VMR-Signature', await signed(body))
      .send(body);
    expect(replay.status).toBe(200);
    expect(replay.body.duplicate).toBe(true);
    expect(await prisma.ticketLinkEvent.count({ where: { linkId, direction: 'inbound' } })).toBe(1);

    const badBody = JSON.stringify({ deliveryId: 'delivery-78', issue: { key: 'VMR-77', fields: { status: { name: 'Open' } } } });
    const bad = await request(app).post('/api/v1/integrations/ticketing/webhook/jira')
      .set('Content-Type', 'application/json')
      .set('X-VMR-Signature', await signed(badBody, 'the-wrong-secret'))
      .send(badBody);
    expect(bad.status).toBe(401);
    expect(bad.body.code).toBe('SIGNATURE_INVALID');
    // POSITIVE CONTROL: the signed request above really changed the link, so the
    // rejected one being a no-op is a claim about a working path.
    expect((await prisma.ticketLink.findUnique({ where: { id: linkId } }))?.state).toBe('closed');
    expect(await prisma.ticketLinkEvent.count({ where: { linkId, direction: 'inbound' } })).toBe(1);
  }, 30000);
});
