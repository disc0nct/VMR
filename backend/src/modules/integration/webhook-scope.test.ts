import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import request from 'supertest';
import http from 'node:http';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { webhooks } from './routes.js';
import { dispatch } from './dispatcher.js';
import { ensureTestUser, testToken, TEST_SESSION_VERSION } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * S1 lock: webhooks are tenant-owned. A tenant registers -> stamped with its
 * tenant; list/test/dispatches hide foreign-tenant rows; dispatch() only
 * fans a tenant's events out to that tenant's webhooks (global seeds match
 * everything, preserving demo behavior).
 */
const uid = () => Math.random().toString(36).slice(2, 8);
// P1 Task 3 (BE-005): a seeded principal PER ROLE, signed with the app's OWN
// secret source. This used to hand-roll `jwt.sign` against a per-file
// `process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min'` constant, which
// only ever worked by accident of the gitignored backend/.env; `testToken` is
// the helper that exists precisely so a test cannot mint a token the verifier
// rejects. The subject follows `role`, so it lands on a row the shared identity
// catalogue (tests/setup-test-identities.ts) really seeded.
const bearer = (role: string, tenantId: string) =>
  `Bearer ${testToken({ sub: `test-${role.toLowerCase()}`, role, tenantId, ver: TEST_SESSION_VERSION })}`;

const TAG = uid();
const T_A = `t_wh_a_${TAG}`;
const T_B = `t_wh_b_${TAG}`;
// The platform admin's OWN tenant. It exists to be NOT the owner of the row the
// SuperAdmin tests, so a stamp taken from the caller's scope cannot pass for a
// stamp taken from the row.
const T_SA = `t_wh_sa_${TAG}`;

beforeAll(async () => {
  expect(await isDbAvailable(), 'test.db required').toBe(true);
  for (const t of [T_A, T_B, T_SA]) {
    try { await prisma.tenant.create({ data: { id: t, name: t } as any }); } catch {}
  }
});

afterAll(async () => {
  try { await prisma.tenant.deleteMany({ where: { id: { in: [T_A, T_B, T_SA] } } }); } catch {}
});

function removeWebhook(id: string) {
  const i = webhooks.findIndex((w: any) => w.id === id);
  if (i >= 0) webhooks.splice(i, 1);
}

describe('webhook tenant scoping (S1)', () => {
  it('registration stamps the caller tenant, and a foreign tenant cannot list it', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const created = await request(app).post('/api/v1/integrations/webhooks')
      .set('Authorization', bearer('Operator', T_A))
      .send({ url: 'https://example.com/vmr', event: 'finding.created' });
    expect(created.status).toBe(201);
    const id = created.body.webhook.id;
    try {
      expect(created.body.webhook.tenantId).toBe(T_A);
      // Owner sees it; foreign tenant does not.
      const listA = await request(app).get('/api/v1/integrations/webhooks').set('Authorization', bearer('Operator', T_A));
      expect((listA.body.webhooks || []).map((w: any) => w.id)).toContain(id);
      const listB = await request(app).get('/api/v1/integrations/webhooks').set('Authorization', bearer('Operator', T_B));
      expect((listB.body.webhooks || []).map((w: any) => w.id)).not.toContain(id);
    } finally {
      removeWebhook(id);
    }
  }, 30000);
  // NOTE (BE-048): `POST /webhooks/:id/test` used to be asserted HERE, and the
  // owner's half of it was `expect(testA.status).toBe(200)` over a stub URL.
  // That assertion could not fail for the reason it read as: the endpoint built
  // a payload with NO tenant, the S1 matcher refused it, the fan-out matched
  // nothing, and `notDeliveredStatus('not-configured')` answers 200 by design
  // (provider-receipt.ts). So 200 was reported as evidence that the control
  // works, when it was the sound of the control doing nothing. It is asserted in
  // the `BE-048` describe below instead, paired against a real receiver — do not
  // re-add a bare status assertion here.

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

/**
 * BE-048 — `POST /integrations/webhooks/:id/test` was a DEAD CONTROL, and its
 * test was green for the wrong reason. Two defects, kept apart on purpose:
 *
 *   1. THE PAYLOAD CARRIED NO TENANT. The route built
 *      `{ test, finding, webhookId }` and handed it to `dispatch()`. The S1
 *      matcher reads the event's tenant out of the payload and treats its
 *      ABSENCE as "this event belongs to nobody", so a tenant-owned row refused
 *      its own test. `dispatch` then returned `{ delivered: 0, results: [] }`,
 *      and `classifyWebhookFanout([])` reports `not-configured` — a LOCAL
 *      reason, which `notDeliveredStatus` answers **200** on purpose. So an
 *      operator pressing "send a test event" on their own, correctly configured
 *      webhook was told 200 and `not-configured`, and the control could never
 *      work.
 *
 *   2. THE TEST COULD NOT SEE THAT. `webhook-scope.test.ts` asserted
 *      `expect(testA.status).toBe(200)` over an `example.com` stub URL — the
 *      status the NOTHING-MATCHED arm also returns. A status code is the one
 *      observable both "works" and "refuses everything" share.
 *
 * WHAT MAKES THE CLAIM UNFALSIFIABLE AGAIN, AND WHAT DOES NOT:
 *
 *   - A status code alone. 200 is the answer for a real delivery AND for a
 *     fan-out that matched nothing. (`BE-045` classified the STATUS, not the
 *     boolean — and the boolean was already honest — so the code could not tell
 *     them apart either.)
 *   - A stub URL. The dispatcher's stub branch sets `ok: true` with no socket
 *     and no wire, so it can never distinguish "sent" from "not sent". The URL
 *     used below avoids every substring that branch matches.
 *   - A mocked dispatcher. `vi.spyOn` does not reach the static ESM import
 *     inside `dispatcher.ts`, so the "delivery" would be a recording of a call
 *     that never produced a request.
 *
 * WHAT DOES: a REAL loopback HTTP listener, reached through the documented
 * `__setPinnedTransportForTests` transport seam, which replaces only the
 * resolver and the CONNECT step — address classification and URL parsing always
 * run, so nothing here weakens the SSRF guard. The listener records the method,
 * the path, the headers and the raw body it received, and the assertions read
 * that record. A delivery is proved by an upstream having RECEIVED something.
 *
 * Every test here pairs the positive and the negative in ONE body, because
 * neither half is evidence on its own:
 *
 *   - the caller's OWN row is exercised and the receiver proves it arrived,
 *     AND
 *   - a foreign tenant's row is refused AND the receiver proves nothing was sent,
 *     AND
 *   - a row the caller legitimately owns elsewhere is still exercised, so the
 *     refusal cannot be satisfied by a door that refuses everything.
 */
describe('BE-048 the test endpoint reaches the webhook it names', () => {
  /**
   * A public address for the resolver seam. NOT an RFC 5737 documentation range:
   * `isPrivateAddress` classifies reserved space as private (that IS the guard),
   * so 203.0.113.0/24 would be refused at REGISTRATION and the control would
   * fail for the wrong reason. Same literal `ssrf-pinned.test.ts` and
   * `dispatch-receipt.test.ts` use for their public peer.
   */
  const PUBLIC_V4 = '93.184.216.34';

  interface Received {
    method: string;
    path: string;
    headers: http.IncomingHttpHeaders;
    body: string;
  }

  let server: http.Server;
  let receiverPort = 0;
  let replyStatus = 200;
  let received: Received[] = [];
  let idA = '';
  let idB = '';
  let op = '';
  const EVENT_A = `be048.probe.a.${uid()}`;
  const EVENT_B = `be048.probe.b.${uid()}`;
  const EVENT_ORPHAN = `be048.probe.orphan.${uid()}`;

  /** The upstream's URL. A hostname no stub branch and no classifier refuses. */
  const receiverUrl = () => `http://be048-receiver.invalid:${receiverPort}/vmr`;

  /**
   * The transport seam: classify and pin for real, then perform the REAL request
   * the pin stands for. The classification is not relaxed — the hostname is
   * parsed, validated and pinned to PUBLIC_V4 above the socket, and only the
   * connect step is replaced, with a real HTTP exchange behind it. That is the
   * same shape `ssrf-pinned.test.ts` uses for its loopback fixture, and it is
   * why this suite can assert a RECEIPT without a test ever being able to make a
   * private target dialable.
   */
  async function installTransport() {
    const mod: any = await import('../../lib/public-destination.js');
    mod.__setPinnedTransportForTests({
      resolver: async () => [{ address: PUBLIC_V4, family: 4 }],
      connect: async (destination: any, init: any) => {
        const answer = await new Promise<{ status: number; body: string }>((resolve, reject) => {
          const req = http.request(
            {
              host: '127.0.0.1',
              port: destination.port,
              method: String(init?.method || 'POST'),
              path: new URL(destination.url).pathname,
              headers: { ...(init?.headers || {}), host: destination.hostHeader },
            },
            (res) => {
              let body = '';
              res.on('data', (c) => { body += c; });
              res.on('end', () => resolve({ status: res.statusCode || 0, body }));
            },
          );
          req.on('error', reject);
          if (typeof init?.body === 'string') req.write(init.body);
          req.end();
        });
        return {
          peerAddress: destination.address,
          response: new Response(answer.body, { status: answer.status }),
        };
      },
    });
  }

  beforeAll(async () => {
    await requireDb('be048-webhook-test');
    op = `wh-be048-op-${uid()}`;
    await ensureTestUser(op, 'Operator');
    server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        received.push({
          method: req.method || '',
          path: req.url || '',
          headers: req.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(replyStatus, { 'content-type': 'text/plain' });
        res.end(replyStatus >= 400 ? 'upstream refused the delivery' : 'receiver accepted');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    receiverPort = (server.address() as { port: number }).port;
    await installTransport();

    // Two tenant-owned rows, one per tenant, both pointing at the SAME receiver
    // with DIFFERENT events. That is what lets the receiver say which row it was
    // asked about, instead of merely that something arrived.
    for (const [tenant, event] of [[T_A, EVENT_A], [T_B, EVENT_B]] as const) {
      const created = await request(app).post('/api/v1/integrations/webhooks')
        .set('Authorization', bearer('Operator', tenant))
        .send({ url: receiverUrl(), event });
      expect(created.status, `register ${event}`).toBe(201);
      expect(created.body.webhook.tenantId).toBe(tenant);
      if (tenant === T_A) idA = created.body.webhook.id; else idB = created.body.webhook.id;
    }
  }, 60000);

  afterAll(async () => {
    const mod: any = await import('../../lib/public-destination.js');
    mod.__setPinnedTransportForTests(null);
    for (const id of [idA, idB]) if (id) removeWebhook(id);
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
  }, 30000);

  it('the owner\'s own webhook is exercised end to end; a foreign tenant\'s is refused before anything is sent', async () => {
    received = [];
    replyStatus = 200;

    // 1. THE POSITIVE HALF: the caller's OWN row, and the upstream RECEIVED it.
    const own = await request(app).post(`/api/v1/integrations/webhooks/${idA}/test`)
      .set('Authorization', bearer('Operator', T_A)).send({});
    expect(own.status).toBe(200);
    expect(own.body.delivered).toBe(true);
    expect(own.body.stub).toBe(false);
    expect(own.body.integration).toMatchObject({ outcome: 'delivered', reason: null, requestSent: true, simulated: false });

    // Not a status code: the receiver holds the request.
    expect(received).toHaveLength(1);
    const [hit] = received;
    expect(hit.method).toBe('POST');
    expect(hit.path).toBe('/vmr');
    expect(String(hit.headers['x-vmr-event'])).toBe(EVENT_A);
    expect(String(hit.headers['x-vmr-signature'])).toMatch(/^sha256=[0-9a-f]{64}$/);
    const wire = JSON.parse(hit.body);
    expect(wire.event).toBe(EVENT_A);
    expect(wire.data.webhookId).toBe(idA);
    expect(wire.data.test).toBe(true);
    // THE FIX. Pre-fix this key was absent, the S1 matcher read the absence as
    // "belongs to nobody", and the row refused its own test.
    expect(wire.data.tenantId).toBe(T_A);
    // The row the test is really about is the one that received it: T_B's row
    // shares this receiver and this suite, and must never appear.
    expect(received.some((r) => JSON.parse(r.body).data.webhookId === idB)).toBe(false);

    // 2. THE NEGATIVE HALF, in the same body: a foreign tenant is refused, and
    //    the receiver is the evidence that the refusal happened BEFORE delivery
    //    rather than after a silent no-op.
    received = [];
    const foreign = await request(app).post(`/api/v1/integrations/webhooks/${idA}/test`)
      .set('Authorization', bearer('Operator', T_B)).send({});
    expect(foreign.status).toBe(404);
    expect(foreign.body.code).toBe('NOT_FOUND');
    expect(received).toEqual([]);

    // 3. THE POSITIVE CONTROL for step 2: the very same door, the very same
    //    route, a row this caller legitimately owns — so a 404 in step 2 is the
    //    guard answering, not a door that refuses everything.
    const ownB = await request(app).post(`/api/v1/integrations/webhooks/${idB}/test`)
      .set('Authorization', bearer('Operator', T_B)).send({});
    expect(ownB.status).toBe(200);
    expect(ownB.body.delivered).toBe(true);
    expect(received).toHaveLength(1);
    const bWire = JSON.parse(received[0]!.body);
    expect(bWire.data.webhookId).toBe(idB);
    expect(bWire.data.tenantId).toBe(T_B);
    expect(String(received[0]!.headers['x-vmr-event'])).toBe(EVENT_B);
  }, 30000);

  it('the delivered verdict follows what the upstream ANSWERED, and a refusal is a refusal in the HTTP sense', async () => {
    // One row, one route, one request shape. ONLY the receiver's answer changes,
    // so a verdict that cannot move between these two is a constant, not a
    // judgement — which is exactly what the old `expect(status).toBe(200)` was.
    received = [];
    replyStatus = 200;
    const accepted = await request(app).post(`/api/v1/integrations/webhooks/${idA}/test`)
      .set('Authorization', bearer('Operator', T_A)).send({});
    expect(accepted.status).toBe(200);
    expect(accepted.body.delivered).toBe(true);
    expect(accepted.body.integration).toMatchObject({ outcome: 'delivered', reason: null, providerStatus: 200, simulated: false, requestSent: true });
    expect(received).toHaveLength(1);
    const acceptedData = JSON.parse(received[0]!.body).data;

    received = [];
    replyStatus = 401;
    const refused = await request(app).post(`/api/v1/integrations/webhooks/${idA}/test`)
      .set('Authorization', bearer('Operator', T_A)).send({});
    // A refusal is still a RECEIPT: prove the request left and arrived, so the
    // refusal below is the upstream's answer rather than a request never made.
    expect(received).toHaveLength(1);
    expect(received[0]!.method).toBe('POST');
    // ...and it is the same request — only the envelope timestamp moves — so the
    // verdict followed the answer, not the request.
    expect(JSON.parse(received[0]!.body).data).toEqual(acceptedData);

    expect(refused.status).toBe(502);
    expect(refused.body.code).toBe('INTEGRATION_DELIVERY_REFUSED');
    expect(refused.body.delivered).toBe(false);
    expect(refused.body.integration).toMatchObject({
      outcome: 'not-delivered',
      reason: 'rejected-unauthorized',
      retryable: false,
      requestSent: true,
      simulated: false,
      providerStatus: 401,
    });
    // Neither of the two answers a NOTHING-MATCHED fan-out produces.
    // `not-configured` is the 200 this finding was filed over;
    // `error-shaped-response` is what the un-narrowed classifier reported here,
    // because a seeded `event: '*'` demo stub is always the first result line
    // and it answers 200 — so a tenant webhook's own 401 was described to the
    // operator as "a success status carrying an error-shaped body".
    expect(refused.body.integration.reason).not.toBe('not-configured');
    expect(refused.body.integration.reason).not.toBe('error-shaped-response');
    // The FLAT envelope `middleware/errorHandler.ts` produces, never nested.
    expect(typeof refused.body.error).toBe('string');
    expect(refused.body.error).toMatch(/401/);
  }, 30000);

  it('the test event is stamped with the ROW\'s tenant, so the platform can test a tenant\'s webhook', async () => {
    // The stamp is not the caller's scope. A SuperAdmin whose own tenant is
    // T_SA presses the control on a row owned by T_A: a caller-scoped stamp
    // would emit a T_SA event, which a T_A row correctly refuses, and the
    // platform would be unable to test any tenant's endpoint.
    received = [];
    replyStatus = 200;
    const asAdmin = await request(app).post(`/api/v1/integrations/webhooks/${idA}/test`)
      .set('Authorization', bearer('SuperAdmin', T_SA)).send({});
    expect(asAdmin.status).toBe(200);
    expect(asAdmin.body.delivered).toBe(true);
    expect(received).toHaveLength(1);
    expect(JSON.parse(received[0]!.body).data.tenantId).toBe(T_A);
  }, 30000);

  it('an unresolvable tenant claim is refused and nothing leaves the host', async () => {
    // The scope must fail CLOSED (BE-046): a claim that names no tenant is not
    // "treat it as the default tenant", and it is not "skip the comparison". The
    // receiver is what proves no dispatch happened behind the 503.
    const ghost = `t_wh_be048_ghost_${uid()}`;
    const token = `Bearer ${testToken({ sub: op, role: 'Operator', tenantId: ghost, ver: TEST_SESSION_VERSION })}`;
    received = [];
    replyStatus = 200;
    const r = await request(app).post(`/api/v1/integrations/webhooks/${idA}/test`)
      .set('Authorization', token).send({});
    expect(r.status).toBe(503);
    expect(r.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
    expect(received).toEqual([]);
  }, 30000);

  it('a row with neither an owner nor an explicit global claim is not testable at all', async () => {
    // P1 Task 5 made such a row INVALID — the matcher never matches it — but the
    // control still answered 200 `not-configured` for it, which is the dead
    // control BE-048 is about wearing a different row's clothes. It is refused.
    const orphan: any = { id: `wh_be048_orphan_${uid()}`, url: receiverUrl(), event: EVENT_ORPHAN, enabled: true };
    webhooks.push(orphan);
    try {
      received = [];
      replyStatus = 200;
      const r = await request(app).post(`/api/v1/integrations/webhooks/${orphan.id}/test`)
        .set('Authorization', bearer('Operator', T_A)).send({});
      expect(r.status).toBe(404);
      expect(r.body.code).toBe('NOT_FOUND');
      expect(received).toEqual([]);
    } finally {
      removeWebhook(orphan.id);
    }
  }, 30000);
});
