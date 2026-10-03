/**
 * BE-047 — a ticket helper reports a ticket only when the ticketing system
 * issued one.
 *
 * WHAT THIS LOCKS
 *
 * `dispatcher.createJiraTicket()` and `dispatcher.createServiceNowTicket()`
 * both fabricated. Measured against the fixtures below, before the fix:
 *
 *   Jira unconfigured             -> { key: 'VMR-9491',
 *                                       url: 'https://jira.local/browse/VMR-9491' }
 *                                      AND a `ticket.created` dispatch event
 *                                      carrying that key and that URL
 *   Jira 401 / 500 / unreachable  -> the SAME minted key and the SAME event
 *   Jira 2xx with no `key`        -> a minted key, from `if (resp.ok)` alone
 *   ServiceNow unconfigured       -> { number: 'INC404182' } + the same event
 *   ServiceNow 2xx with no number -> { number: 'INC404182', real: TRUE } — the
 *                                      number was minted by `??` INSIDE the
 *                                      `res.ok` branch, so `real: true` was not
 *                                      evidence of anything
 *
 * The `ticket.created` event is why this is P1 and not P3: `dispatch()` fans it
 * out to every enabled `ticket.created` / `*` webhook, HMAC-signed. Before this
 * fix a real downstream consumer was told a ticket existed for a ticket that did
 * not. BE-045 stopped the RESPONSE presenting the minted key; the notification
 * was still going out.
 *
 * WHAT "DID ANYTHING ARRIVE" MEANS, PER PROVIDER
 *
 * A ticket exists if and only if the ticketing system itself issued its
 * identifier — a Jira `key`, a ServiceNow incident `number`. A confirmed 2xx is
 * necessary and NOT sufficient: a success status carrying no identifier is the
 * "error in a success envelope" shape this campaign has already named
 * `error-shaped-response`, and it is reported as that reason rather than as a new
 * one. There is deliberately NO `no-ticket-receipt` row, and the status/retryable
 * ladder is NOT restated here: these helpers produce a fact bag and the SHARED
 * `classifyProviderDelivery` / `notDeliveredResponse` pair judges it, the same
 * pair the integration routes and the Tactical adapter use.
 *
 * THE TRANSPORT
 *
 * `createJiraTicket`/`createServiceNowTicket` and the `ticket.created`
 * announcement both go through `lib/public-destination.requestPinnedPublicUrl`,
 * which dials with `undici` and a pinned connector — it does NOT use the global
 * `fetch`. So `vi.stubGlobal('fetch', ...)` would not reach either one, and a
 * test written that way would be asserting on a fixture it never called. The
 * sanctioned seam is used instead: `__setPinnedTransportForTests` (which throws
 * outside vitest), with a fixed public resolver and a `connect` that routes by
 * URL, so the real resolve -> pin -> dial -> peer-check path runs and the
 * ticketing side and the announcing side stay separable.
 *
 * HOW EACH REFUSAL TEST AVOIDS PASSING FOR THE WRONG REASON
 *
 * "No ticket was announced" passes for free if the helper threw, if the webhook
 * was never registered, or if the announcement never had a route out. So every
 * refusal test in this file does three things in this order, on one fixture:
 *
 *   1. POSITIVE CONTROL — the same helper, the same registered webhook, the same
 *      pinned transport, with a body that DOES carry an identifier. A real ticket
 *      is reported AND the announcement reaches the announcing endpoint. If the
 *      control stops working the test fails on the control line and the refusal
 *      lines are never reached, which is the point.
 *   2. the refusal arm, asserting a null key and a null url.
 *   3. an explicit count of the requests each side actually made, so "nothing was
 *      announced" and "nothing was attempted" cannot be confused.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { testToken, ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { __setPinnedTransportForTests } from '../../lib/public-destination.js';
import { createJiraTicket, createServiceNowTicket, dispatchLog } from './dispatcher.js';
import { webhooks } from './routes.js';
import { classifyProviderDelivery } from './provider-receipt.js';

/* -------------------------------------------------------------------------- */
/* Fixtures                                                                     */
/* -------------------------------------------------------------------------- */

const TENANT = 'be047-tenant';
const USER = 'be047-user';
const ADMIN = 'be047-admin';
/** A Jira key JIRA itself issues. */
const KEY = 'JIRA-4711';
/** A ServiceNow incident number ServiceNow itself issues. */
const INCIDENT = 'INC0047118';

/**
 * A public answer for every hostname, so the pinned dialer has something
 * routable to connect to. The connection itself is the `connect` seam below; no
 * socket is opened and no DNS is consulted.
 */
const PUBLIC_V4 = '93.184.216.34';

/**
 * NOT a stub URL. `dispatcher.dispatch()` short-circuits `example.com`,
 * `siem.local`, `hook-test`, `wazuh`, `glpi`, `grafana`, `ocs`, `tactical` and
 * friends to a branch that never opens a socket, so an announcement to one of
 * those would prove nothing about whether a socket was opened.
 */
const ANNOUNCE = 'https://be047-announce.example.net/hook';

const JIRA_ENV = ['JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT'] as const;
const SNOW_ENV = ['SNOW_URL', 'SERVICENOW_URL', 'SNOW_USER', 'SERVICENOW_USER', 'SNOW_PASS', 'SERVICENOW_PASS', 'SNOW_TOKEN', 'SERVICENOW_TOKEN'] as const;

let bearer = '';
let savedJira: Record<string, string | undefined> = {};
let savedSnow: Record<string, string | undefined> = {};

/** Bodies the announcing webhook actually received. */
let announced: any[] = [];
/** URLs the ticketing endpoint was actually asked for. */
let ticketingCalls: string[] = [];
/** The ticketing server's next answer, or an Error it throws instead. */
let ticketing: (() => Response) | null = null;

function safeJson(text: string): any {
  try { return JSON.parse(text); } catch { return text; }
}

/** What the announcing webhook received, as `key`/`number` values. */
function announcedKeys(): any[] {
  return announced.map((b) => b?.data?.key ?? b?.data?.number);
}

function installTransport(): void {
  __setPinnedTransportForTests({
    resolver: async () => [{ address: PUBLIC_V4, family: 4 }],
    connect: async (destination: any, init: any) => {
      const url = String(destination.url);
      const ok = (body: string) => new Response(body, { status: 200, headers: { 'content-type': 'application/json' } });
      if (url.startsWith(ANNOUNCE)) {
        announced.push(safeJson(String(init?.body || '')));
        return { peerAddress: destination.address, response: ok('{}') };
      }
      ticketingCalls.push(url);
      if (!ticketing) throw new Error(`no ticketing answer configured for ${url}`);
      return { peerAddress: destination.address, response: ticketing() };
    },
  });
}

function answerTicketing(status: number, body: unknown): void {
  ticketing = () => new Response(typeof body === 'string' ? body : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function jiraUpstream(status: number, body: unknown): void {
  answerTicketing(status, body);
}

function snowUpstream(status: number, body: unknown): void {
  answerTicketing(status, body);
}

/** The ticketing server never answers. */
function ticketingDead(): void {
  ticketing = () => { throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }); };
}

function configureJira(): void {
  process.env.JIRA_URL = 'https://jira.example.net';
  process.env.JIRA_EMAIL = 'vmr@jira.example.net';
  process.env.JIRA_API_TOKEN = 'be047-token';
}

function configureSnow(): void {
  process.env.SNOW_URL = 'https://snow.example.net';
  process.env.SNOW_TOKEN = 'be047-snow-token';
}

/** The announcing webhook, so "no ticket was announced" is a claim about a reachable endpoint. */
function registerAnnouncingWebhook(): void {
  webhooks.push({ id: 'be047-announce', url: ANNOUNCE, event: 'ticket.created', enabled: true, secret: 'be047-secret', global: true });
}

function ticketLogCount(): number {
  return dispatchLog.filter((e) => e.event === 'ticket.created').length;
}

function postJira(): Promise<request.Response> {
  return request(app).post('/api/v1/integrations/ticketing/jira').set('Authorization', bearer).send({ cve: 'CVE-2026-1111' });
}

beforeEach(async () => {
  // requireDb()-shaped: a hard failure when the test database is absent, never a
  // silent skip (which the silent-skip ratchet counts as a pass).
  expect(await isDbAvailable(), 'BE-047 needs the provisioned test database').toBe(true);
  await prisma.tenant.upsert({ where: { id: TENANT }, update: {}, create: { id: TENANT, name: TENANT } });
  await ensureTestUser(USER, 'Operator', { tenantId: TENANT });
  await ensureTestUser(ADMIN, 'SuperAdmin', { tenantId: TENANT });
  bearer = `Bearer ${testToken({ sub: USER, role: 'Operator', tenantId: TENANT, ver: 1 })}`;
  for (const k of JIRA_ENV) savedJira[k] = process.env[k];
  for (const k of SNOW_ENV) savedSnow[k] = process.env[k];
  for (const k of [...JIRA_ENV, ...SNOW_ENV]) delete process.env[k];
  announced = [];
  ticketingCalls = [];
  ticketing = null;
  installTransport();
});

afterEach(async () => {
  __setPinnedTransportForTests(null);
  for (const k of JIRA_ENV) {
    if (savedJira[k] === undefined) delete process.env[k];
    else process.env[k] = savedJira[k] as string;
  }
  for (const k of SNOW_ENV) {
    if (savedSnow[k] === undefined) delete process.env[k];
    else process.env[k] = savedSnow[k] as string;
  }
  const i = webhooks.findIndex((w: any) => w.id === 'be047-announce');
  if (i >= 0) webhooks.splice(i, 1);
  await prisma.user.deleteMany({ where: { id: { in: [USER, ADMIN] } } });
  await prisma.tenant.deleteMany({ where: { id: TENANT } });
});

/* ================================================================== *
 * 1. createJiraTicket                                                  *
 * ================================================================== */

describe('BE-047 createJiraTicket reports a ticket only when Jira issued one', () => {
  it('CONTROL: a Jira 201 carrying a key reports that key and announces it', async () => {
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY, id: '10001' });

    const r = await createJiraTicket({ cve: 'CVE-2026-1111', risk: 88, host: 'srv01' });

    expect(r.real).toBe(true);
    expect(r.key).toBe(KEY);
    expect(r.url).toBe(`https://jira.example.net/browse/${KEY}`);
    // The request really went to the configured server, over the pinned dialer.
    expect(ticketingCalls.some((u) => u.includes('/rest/api/3/issue'))).toBe(true);
    // And the announcement carried the key JIRA issued — never a minted one.
    expect(announced.length).toBe(1);
    expect(announcedKeys()[0]).toBe(KEY);
    expect(announced[0]?.data?.url).toBe(`https://jira.example.net/browse/${KEY}`);
    // The fact bag classifies as a delivery under the SHARED receipt.
    expect(classifyProviderDelivery(r.fact, 'jira')).toMatchObject({ outcome: 'delivered', delivered: true, providerId: KEY });
  });

  it('an unconfigured Jira makes NO request, mints no key, and announces no ticket', async () => {
    // POSITIVE CONTROL, same fixture: configured, this helper reports a ticket and
    // the announcement leaves the box, so nothing below can pass because the
    // helper is inert or the webhook was never registered.
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await createJiraTicket({ cve: 'CVE-2026-1111' })).real).toBe(true);
    expect(announced.length).toBe(1);

    // Now the air-gapped default this repo actually ships with.
    for (const k of JIRA_ENV) delete process.env[k];
    announced = [];
    ticketingCalls = [];
    ticketingDead();
    const logBefore = ticketLogCount();

    const r = await createJiraTicket({ cve: 'CVE-2026-1111', risk: 88, host: 'srv01' });

    expect(r.real).toBe(false);
    // The pre-fix answer was a RANDOM `VMR-<n>` and a `jira.local` URL. There is
    // no key and no URL now, and the TYPE is `string | null` so neither can be
    // produced by any arm.
    expect(r.key).toBeNull();
    expect(r.url).toBeNull();
    // Nothing left the box: not to Jira, and not to the announcing webhook.
    expect(ticketingCalls).toEqual([]);
    expect(announced).toEqual([]);
    expect(ticketLogCount()).toBe(logBefore);
    // And it classifies as the LOCAL reason — not an outage, not a refusal.
    expect(classifyProviderDelivery(r.fact, 'jira')).toMatchObject({
      outcome: 'not-delivered', delivered: false, reason: 'not-configured', requestSent: false, simulated: true, providerId: null,
    });
  });

  it('a Jira 401 is a CREDENTIAL refusal, and is NOT reported as `not-configured`', async () => {
    // POSITIVE CONTROL, same fixture: this Jira accepts.
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await createJiraTicket({ cve: 'CVE-2026-1111' })).real).toBe(true);
    expect(announced.length).toBe(1);

    // An operator's token expired. The old code answered with a minted key, and
    // the ROUTE collapsed that to `not-configured` — "go and configure a Jira you
    // have already configured".
    announced = [];
    ticketingCalls = [];
    jiraUpstream(401, { errorMessages: ['Unauthorized'] });

    const r = await createJiraTicket({ cve: 'CVE-2026-1111' });

    expect(r.real).toBe(false);
    expect(r.key).toBeNull();
    expect(r.url).toBeNull();
    // The distinguishing fact: a request WAS made and came back 401.
    expect(ticketingCalls.some((u) => u.includes('/rest/api/3/issue'))).toBe(true);
    expect(announced).toEqual([]);
    expect(classifyProviderDelivery(r.fact, 'jira')).toMatchObject({
      outcome: 'not-delivered', delivered: false, reason: 'rejected-unauthorized', requestSent: true, retryable: false, providerStatus: 401, providerId: null,
    });
  });

  it('a Jira 2xx carrying NO key is not a ticket, and announces nothing', async () => {
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await createJiraTicket({ cve: 'CVE-2026-1111' })).real).toBe(true);

    // What a proxy in front of Jira returns: a success status and no issue.
    announced = [];
    ticketingCalls = [];
    jiraUpstream(201, { result: 'queued' });

    const r = await createJiraTicket({ cve: 'CVE-2026-1111' });

    expect(r.real).toBe(false);
    expect(r.key).toBeNull();
    expect(r.url).toBeNull();
    expect(announced).toEqual([]);
    expect(classifyProviderDelivery(r.fact, 'jira')).toMatchObject({
      outcome: 'not-delivered', delivered: false, reason: 'error-shaped-response', requestSent: true, providerStatus: 201, providerId: null,
    });
  });

  it('a Jira 2xx carrying ok:false is not a ticket even when it also carries a key', async () => {
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await createJiraTicket({ cve: 'CVE-2026-1111' })).real).toBe(true);

    announced = [];
    ticketingCalls = [];
    jiraUpstream(200, { ok: false, key: KEY, errorMessages: ['rejected'] });

    const r = await createJiraTicket({ cve: 'CVE-2026-1111' });

    // A key IS in that body and it is still not a ticket: the body says the
    // submission failed. `if (resp.ok)` is exactly how that used to read.
    expect(r.real).toBe(false);
    expect(r.key).toBeNull();
    expect(announced).toEqual([]);
    expect(classifyProviderDelivery(r.fact, 'jira')).toMatchObject({ reason: 'error-shaped-response', delivered: false, providerId: null });
  });

  it('an unreachable Jira is `unreachable` and retryable — and the call really was made', async () => {
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await createJiraTicket({ cve: 'CVE-2026-1111' })).real).toBe(true);

    announced = [];
    ticketingCalls = [];
    ticketingDead();

    const r = await createJiraTicket({ cve: 'CVE-2026-1111' });

    expect(r.real).toBe(false);
    expect(r.key).toBeNull();
    expect(announced).toEqual([]);
    expect(ticketingCalls.length).toBeGreaterThan(0);
    expect(classifyProviderDelivery(r.fact, 'jira')).toMatchObject({
      reason: 'unreachable', delivered: false, retryable: true, requestSent: true, providerStatus: null,
    });
  });
});

/* ================================================================== *
 * 2. createServiceNowTicket                                            *
 * ================================================================== */

describe('BE-047 createServiceNowTicket reports an incident only when ServiceNow issued one', () => {
  it('CONTROL: a ServiceNow 201 carrying a number reports that number and announces it', async () => {
    configureSnow();
    registerAnnouncingWebhook();
    snowUpstream(201, { result: { number: INCIDENT, sys_id: 'abc' } });

    const r = await createServiceNowTicket({ cve: 'CVE-2026-2222', risk: 91 });

    expect(r.real).toBe(true);
    expect(r.key).toBe(INCIDENT);
    expect(r.url).toContain(`number=${INCIDENT}`);
    expect(ticketingCalls.some((u) => u.includes('/api/now/table/incident'))).toBe(true);
    expect(announced.length).toBe(1);
    expect(announcedKeys()[0]).toBe(INCIDENT);
    expect(classifyProviderDelivery(r.fact, 'servicenow')).toMatchObject({ outcome: 'delivered', delivered: true, providerId: INCIDENT });
  });

  it('a ServiceNow 2xx carrying NO number is NOT a ticket — and the pre-fix answer said real:true', async () => {
    // POSITIVE CONTROL, same fixture: this ServiceNow issues a number.
    configureSnow();
    registerAnnouncingWebhook();
    snowUpstream(201, { result: { number: INCIDENT } });
    const control = await createServiceNowTicket({ cve: 'CVE-2026-2222' });
    expect(control.real).toBe(true);
    expect(control.key).toBe(INCIDENT);
    expect(announced.length).toBe(1);

    // The arm that made `real: true` meaningless: a 2xx with nothing to point at.
    // `j?.result?.number || j?.number || 'INC<random>'` ran INSIDE `res.ok`, so
    // this used to return a minted incident number AND `real: true`.
    announced = [];
    ticketingCalls = [];
    snowUpstream(201, { result: {} });

    const r = await createServiceNowTicket({ cve: 'CVE-2026-2222' });

    expect(r.real).toBe(false);
    expect(r.key).toBeNull();
    expect(r.url).toBeNull();
    // A request WAS made — the difference from the unconfigured arm.
    expect(ticketingCalls.some((u) => u.includes('/api/now/table/incident'))).toBe(true);
    expect(announced).toEqual([]);
    expect(classifyProviderDelivery(r.fact, 'servicenow')).toMatchObject({
      outcome: 'not-delivered', delivered: false, reason: 'error-shaped-response', requestSent: true, providerStatus: 201, providerId: null,
    });
  });

  it('an unconfigured ServiceNow makes NO request and mints no incident number', async () => {
    configureSnow();
    registerAnnouncingWebhook();
    snowUpstream(201, { result: { number: INCIDENT } });
    expect((await createServiceNowTicket({ cve: 'CVE-2026-2222' })).real).toBe(true);
    expect(announced.length).toBe(1);

    for (const k of SNOW_ENV) delete process.env[k];
    announced = [];
    ticketingCalls = [];
    ticketingDead();

    const r = await createServiceNowTicket({ cve: 'CVE-2026-2222' });

    expect(r.real).toBe(false);
    expect(r.key).toBeNull();
    expect(r.url).toBeNull();
    expect(ticketingCalls).toEqual([]);
    expect(announced).toEqual([]);
    expect(classifyProviderDelivery(r.fact, 'servicenow')).toMatchObject({ reason: 'not-configured', requestSent: false, providerId: null });
  });

  it('a ServiceNow 403 is a refusal with no number, on the basic-auth credential path', async () => {
    configureSnow();
    registerAnnouncingWebhook();
    snowUpstream(201, { result: { number: INCIDENT } });
    expect((await createServiceNowTicket({ cve: 'CVE-2026-2222' })).real).toBe(true);

    // Swap the credential shape so the basic-auth branch is the one exercised.
    process.env.SNOW_URL = 'https://snow.example.net';
    delete process.env.SNOW_TOKEN;
    process.env.SNOW_USER = 'vmr';
    process.env.SNOW_PASS = 'be047-pass';
    announced = [];
    ticketingCalls = [];
    snowUpstream(403, { error: 'forbidden' });

    const r = await createServiceNowTicket({ cve: 'CVE-2026-2222' });

    expect(r.real).toBe(false);
    expect(r.key).toBeNull();
    expect(announced).toEqual([]);
    expect(classifyProviderDelivery(r.fact, 'servicenow')).toMatchObject({ reason: 'rejected-forbidden', delivered: false, providerId: null });
  });
});

/* ================================================================== *
 * 3. POST /integrations/ticketing/jira — the real caller, and the      *
 *    wrong-reason defect it used to have                               *
 * ================================================================== */

describe('BE-047 POST /integrations/ticketing/jira reports the REAL reason, not always `not-configured`', () => {
  it('CONTROL: a real ticket is a 201 carrying Jira’s own key', async () => {
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });

    const res = await postJira();

    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ delivered: true, ticket: { key: KEY, real: true } });
    expect(announcedKeys()).toEqual([KEY]);
  });

  it('an unconfigured Jira is the 200 not-configured answer, with no key anywhere on the wire', async () => {
    // POSITIVE CONTROL, same route, same body: configured, this door reports a
    // ticket and the announcement leaves. So the 200 below is the LOCAL reason
    // and not a door that has stopped working.
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await postJira()).status).toBe(201);
    expect(announced.length).toBe(1);

    for (const k of JIRA_ENV) delete process.env[k];
    announced = [];
    ticketingCalls = [];
    ticketingDead();

    const res = await postJira();

    expect(res.status).toBe(200);
    expect(res.body.code).toBe('INTEGRATION_NOT_CONFIGURED');
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({ outcome: 'not-delivered', reason: 'not-configured', requestSent: false, providerId: null });
    // No minted `VMR-<n>` and no `jira.local` URL can appear anywhere on the wire.
    expect(JSON.stringify(res.body)).not.toMatch(/VMR-\d/);
    expect(JSON.stringify(res.body)).not.toContain('jira.local');
    expect(ticketingCalls).toEqual([]);
    expect(announced).toEqual([]);
  });

  it('a Jira 500 is a 503 retryable refusal, and is NOT reported as `not-configured`', async () => {
    // POSITIVE CONTROL, same route: configured and accepting, this is a 201.
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await postJira()).status).toBe(201);

    announced = [];
    ticketingCalls = [];
    jiraUpstream(500, { errorMessages: ['boom'] });

    const res = await postJira();

    // Pre-fix this was 200 `INTEGRATION_NOT_CONFIGURED` — "set the environment
    // variables" — on a server where they are already set and Jira is answering
    // 500s. The wrong next action, with a success status attached.
    expect(res.status).toBe(503);
    expect(res.body.code).toBe('INTEGRATION_DELIVERY_REFUSED');
    expect(res.body.delivered).toBe(false);
    expect(res.body.integration).toMatchObject({
      outcome: 'not-delivered', reason: 'rejected-server', retryable: true, requestSent: true, providerStatus: 500, providerId: null,
    });
    expect(res.body.integration.reason).not.toBe('not-configured');
    expect(ticketingCalls.some((u) => u.includes('/rest/api/3/issue'))).toBe(true);
    expect(announced).toEqual([]);
  });

  it('a Jira 401 on the door is a 502 NON-retryable credential refusal', async () => {
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await postJira()).status).toBe(201);

    announced = [];
    ticketingCalls = [];
    jiraUpstream(401, { errorMessages: ['Unauthorized'] });

    const res = await postJira();

    expect(res.status).toBe(502);
    expect(res.body.integration).toMatchObject({ reason: 'rejected-unauthorized', retryable: false, requestSent: true, providerStatus: 401, providerId: null });
    expect(announced).toEqual([]);
  });

  it('a validation failure is still a 400 and never reaches a ticketing server', async () => {
    // POSITIVE CONTROL, same route: a well-formed body is a 201, so the 400 below
    // is the validation arm and not a door that refuses everything.
    configureJira();
    registerAnnouncingWebhook();
    jiraUpstream(201, { key: KEY });
    expect((await postJira()).status).toBe(201);

    announced = [];
    ticketingCalls = [];
    ticketingDead();

    const res = await request(app).post('/api/v1/integrations/ticketing/jira')
      .set('Authorization', bearer).send({ cve: '   ' });

    expect(res.status).toBe(400);
    expect(res.body.code).toBe('VALIDATION');
    expect(ticketingCalls).toEqual([]);
    expect(announced).toEqual([]);
  });
});

/* ================================================================== *
 * 4. The second AWX launch path is gone                               *
 * ================================================================== */

describe('BE-047 the integration dispatcher offers no second AWX launch path', () => {
  it('the live dispatcher surface is intact, and it contains no launch of its own', async () => {
    const mod = (await import('./dispatcher.js')) as Record<string, unknown>;
    // POSITIVE CONTROL: the module loaded and still exports what its callers use.
    // Without these, "there is no AWX export here" would be satisfied by a broken
    // import rather than by a deletion.
    expect(typeof mod.dispatch).toBe('function');
    expect(typeof mod.createJiraTicket).toBe('function');
    expect(typeof mod.createServiceNowTicket).toBe('function');
    expect(typeof mod.getDispatchLogs).toBe('function');
    expect(typeof mod.formatAsCEF).toBe('function');

    // The capability itself is not lost — it lives in the ONE classified path.
    const awx = (await import('../remediation/awx.js')) as Record<string, unknown>;
    expect(typeof awx.triggerAwxJob).toBe('function');
    const receipt = (await import('../remediation/awx-receipt.js')) as Record<string, unknown>;
    expect(typeof receipt.classifyAwxLaunch).toBe('function');

    // The claim. `dispatchToAWX` / `awxBridge` wrote a hub log row, fired
    // `remediation.awx_dispatched` and returned `awx-error-<timestamp>` for a
    // launch that never happened. No export of this module may launch to AWX.
    expect(Object.keys(mod).filter((name) => /awx/i.test(name))).toEqual([]);
  });
});
