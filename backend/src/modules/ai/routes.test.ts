import { randomUUID } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { Writable } from 'node:stream';
import express from 'express';
import pino from 'pino';
import * as pinoHttpMod from 'pino-http';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';
import { prisma } from '../../lib/prisma.js';
import { parseJsonField } from '../../lib/db.js';
import { isEnvelope, loadVaultKeyRing } from '../../lib/secret-box.js';
import { verifyChainReport } from '../../lib/audit-chain.js';
import { aiChatTenantLimiter } from '../../middleware/rateLimit.js';
import {
  __setPinnedTransportForTests,
  type ConnectFn,
  type DnsAnswer,
  type Resolver,
} from '../../lib/public-destination.js';
import { errorHandler } from '../../middleware/errorHandler.js';
import { httpLoggerOptions } from '../../lib/http-logging.js';
import { app as mainApp } from '../../main.js';
import { updateAiTenantConfig } from './config.js';
import { resolveAiContext } from './context.js';
import { upsertAiCredential } from './credentials.js';
import { aiThreadAad, aiThreadTitleAad, openAiThreadText, sealAiThreadText } from './crypto.js';
import type { ProviderTransport } from './openai.js';
import { createAiRouter, writeAiSseEvent } from './routes.js';
import { createAiThread, reapExpiredAiThreadReservations } from './threads.js';
import type { AiActor } from './types.js';

const pinoHttp: any = (pinoHttpMod as any).default ?? pinoHttpMod;
const encoder = new TextEncoder();
const KEY = 'sk-task5-route-secret-sentinel';
const PROMPT_SENTINEL = 'private-prompt-sentinel-task5';
const RESPONSE_SENTINEL = 'private-response-sentinel-task5';
const MASTER_KEY = '55'.repeat(32);
const AI_ENV_NAMES = [
  'VMR_AI_PROVIDER', 'VMR_AI_MODEL', 'VMR_AI_API_KEY', 'VMR_AI_BASE_URL', 'VMR_AI_NETWORK_MODE',
  'VMR_AI_DISABLED', 'VMR_AI_ALLOW_LOCAL_EGRESS', 'VMR_AI_LOCAL_ORIGINS', 'VMR_AI_EGRESS_ALLOWLIST',
  'VMR_AI_TIMEOUT_MS', 'VMR_AI_MAX_RESPONSE_BYTES', 'VAULT_KEYS', 'VAULT_ACTIVE_KEY_ID', 'VAULT_MASTER_KEY',
] as const;
const savedEnv = new Map<string, string | undefined>();

let tenantId: string;
let analyst: AiActor;
let admin: AiActor;
let viewer: AiActor;
let auditor: AiActor;
let operator: AiActor;
let superAdmin: AiActor;
let findingId: string;
let previewFindingId: string;
let previewDeviceId: string;
let previewVulnerabilityId: string;
let foreignFindingId: string;

const foreignTenantId = `ai-preview-tenant-${randomUUID()}`;
const foreignVulnerabilityCve = `CVE-2099-91${randomUUID().slice(0, 6)}`;
let foreignDeviceId: string;
let foreignVulnerabilityId: string;

function setEnv(name: string, value: string | undefined): void {
  if (!savedEnv.has(name)) savedEnv.set(name, process.env[name]);
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

function setEnvCredential(): void {
  setEnv('VMR_AI_PROVIDER', 'openai');
  setEnv('VMR_AI_MODEL', 'gpt-route-test');
  setEnv('VMR_AI_API_KEY', KEY);
  setEnv('VMR_AI_BASE_URL', undefined);
  setEnv('VMR_AI_NETWORK_MODE', undefined);
}

async function freshPrincipal(role = 'Analyst'): Promise<{ actor: AiActor; token: string }> {
  const id = `ai-task5-${role.toLowerCase()}-${randomUUID()}`;
  await ensureTestUser(id, role, { tenantId });
  return {
    actor: { id, email: `${id}@test.local`, role, tenantId },
    token: testBearer(role, tenantId, id),
  };
}

function streamOf(text: string): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(text));
      controller.close();
    },
  });
}

function data(value: unknown): string {
  return `data: ${JSON.stringify(value)}\n\n`;
}

function providerSse(...frames: string[]): Response {
  return new Response(streamOf(frames.join('')), { status: 200, headers: { 'content-type': 'text/event-stream' } });
}

function installModelTransport(response: (url: string) => Response | Promise<Response>) {
  const resolver = vi.fn<Resolver>(async () => [{ address: '93.184.216.34', family: 4 } as DnsAnswer]);
  const connect = vi.fn<ConnectFn>(async (destination) => ({
    peerAddress: destination.address,
    response: await response(destination.url),
  }));
  __setPinnedTransportForTests({ resolver, connect });
  return { resolver, connect };
}

function modelJson(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
}

function successTransport(capture?: (url: string, init: RequestInit) => void): ProviderTransport {
  return async (url, init) => {
    capture?.(url, init);
    return providerSse(
      data({ choices: [{ delta: { content: RESPONSE_SENTINEL }, finish_reason: 'stop' }] }),
      data({ choices: [], usage: { prompt_tokens: 12, completion_tokens: 3 } }),
      'data: [DONE]\n\n',
    );
  };
}

interface RouterOptions {
  transport?: ProviderTransport;
  heartbeatMs?: number;
  drainTimeoutMs?: number;
  onTelemetryFailure?: () => void;
  concurrencyGate?: {
    acquire(userId: string, tenantId: string, leaseMs?: number): Promise<{ release(): Promise<void> }>;
  };
  actor?: AiActor;
  captureLogs?: boolean;
  middleware?: express.RequestHandler;
}

function makeApp(options: RouterOptions = {}): { app: express.Express; logs: string[] } {
  const logs: string[] = [];
  const app = express();
  app.use(express.json());
  if (options.captureLogs) {
    const sink = new Writable({ write(chunk, _encoding, callback) { logs.push(String(chunk)); callback(); } });
    app.use(pinoHttp(httpLoggerOptions(pino({ level: 'info' }, sink))));
  }
  if (options.actor) app.use((req, _res, next) => { (req as any).user = options.actor; next(); });
  if (options.middleware) app.use(options.middleware);
  app.use('/api/v1/ai', createAiRouter({
    transport: options.transport ?? successTransport(),
    heartbeatMs: options.heartbeatMs,
    drainTimeoutMs: options.drainTimeoutMs,
    onTelemetryFailure: options.onTelemetryFailure,
    concurrencyGate: options.concurrencyGate,
  }));
  app.use(errorHandler);
  return { app, logs };
}

function parseEvents(text: string): Array<{ event: string; data: any }> {
  return text.split(/\r?\n\r?\n/).flatMap((frame) => {
    const lines = frame.split(/\r?\n/);
    const event = lines.find((line) => line.startsWith('event:'))?.slice(6).trim();
    const payload = lines.filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trimStart()).join('\n');
    return event && payload ? [{ event, data: JSON.parse(payload) }] : [];
  });
}

async function chat(app: express.Express, token: string, body: Record<string, unknown> = { message: 'Hello' }) {
  return request(app).post('/api/v1/ai/chat').set('Authorization', token).send(body);
}

async function listen(app: express.Express): Promise<{ server: ReturnType<express.Express['listen']>; origin: string }> {
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address() as AddressInfo;
  return { server, origin: `http://127.0.0.1:${address.port}` };
}

async function readUntil(response: Response, predicate: (text: string) => boolean): Promise<string> {
  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  let text = '';
  while (!predicate(text)) {
    const next = await reader.read();
    if (next.done) break;
    text += decoder.decode(next.value, { stream: true });
  }
  await reader.cancel();
  return text;
}

beforeAll(async () => {
  await requireDb('AI routes');
  tenantId = await defaultTenantId();
  const principals = await Promise.all([
    freshPrincipal('Analyst'), freshPrincipal('TenantAdmin'), freshPrincipal('Viewer'),
    freshPrincipal('Auditor'), freshPrincipal('Operator'), freshPrincipal('SuperAdmin'),
  ]);
  [analyst, admin, viewer, auditor, operator, superAdmin] = principals.map(({ actor }) => actor);
  const finding = await prisma.finding.findFirstOrThrow({ where: { tenantId }, select: { id: true } });
  findingId = finding.id;

  // Dedicated preview/citation fixture: deterministic field names and labels,
  // and a second tenant whose finding must never resolve for the default tenant.
  const previewCve = `CVE-2099-92${randomUUID().slice(0, 6)}`;
  previewDeviceId = `ai-preview-device-${randomUUID()}`;
  await prisma.device.create({
    data: {
      id: previewDeviceId,
      tenantId,
      hostname: 'ai-preview-host.test',
      os: 'Debian',
      osVersion: '12',
      arch: 'x86_64',
    },
  });
  const previewVulnerability = await prisma.vulnerability.create({
    data: { cveId: previewCve, cvss: 7.5, kev: true, fixedVersion: '2.0.1' },
  });
  previewVulnerabilityId = previewVulnerability.id;
  const previewFinding = await prisma.finding.create({
    data: {
      tenantId,
      deviceId: previewDeviceId,
      vulnerabilityId: previewVulnerability.id,
      status: 'triaged',
      evidenceKind: 'trivy',
      evidencePkg: 'preview-pkg',
    },
  });
  previewFindingId = previewFinding.id;

  await prisma.tenant.create({ data: { id: foreignTenantId, name: `ai-preview-${randomUUID()}` } });
  foreignDeviceId = `ai-preview-foreign-device-${randomUUID()}`;
  await prisma.device.create({
    data: {
      id: foreignDeviceId,
      tenantId: foreignTenantId,
      hostname: 'ai-preview-foreign.test',
      os: 'Linux',
      osVersion: '1',
      arch: 'x86_64',
    },
  });
  const foreignVulnerability = await prisma.vulnerability.create({
    data: { cveId: foreignVulnerabilityCve, cvss: 5, description: 'ai preview foreign fixture' },
  });
  foreignVulnerabilityId = foreignVulnerability.id;
  const foreignFinding = await prisma.finding.create({
    data: {
      tenantId: foreignTenantId,
      deviceId: foreignDeviceId,
      vulnerabilityId: foreignVulnerability.id,
      status: 'open',
      evidencePkg: 'foreign-pkg',
    },
  });
  foreignFindingId = foreignFinding.id;
});

beforeEach(async () => {
  await prisma.aiThread.deleteMany({ where: { tenantId: { in: [tenantId, foreignTenantId] } } });
  await prisma.aiUsageDaily.deleteMany({ where: { tenantId } });
  await prisma.aiModelPrice.deleteMany({ where: { tenantId: { in: [tenantId, foreignTenantId] } } });
  await prisma.aiCredential.deleteMany({ where: { tenantId } });
  await prisma.aiTenantConfig.deleteMany({ where: { tenantId } });
  // The chat tenant bucket is shared by every test in this file; reset it so
  // adding a test cannot turn a later assertion into an unrelated 429.
  await aiChatTenantLimiter.delete(tenantId);
  for (const name of AI_ENV_NAMES) setEnv(name, undefined);
  setEnvCredential();
  setEnv('VAULT_KEYS', `test:${MASTER_KEY}`);
  setEnv('VAULT_ACTIVE_KEY_ID', 'test');
});

afterEach(() => {
  __setPinnedTransportForTests(null);
  vi.restoreAllMocks();
});

afterAll(() => {
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  return (async () => {
    const present = (values: Array<string | undefined>): string[] =>
      values.filter((value): value is string => typeof value === 'string' && value.length > 0);
    await prisma.aiThread.deleteMany({ where: { tenantId: { in: [tenantId, foreignTenantId] } } });
    // The audit ledger is append-only; fixture users/tenant are per-run, so
    // their thread events remain harmless after the tenant itself is removed.
    await prisma.finding.deleteMany({ where: { id: { in: present([previewFindingId, foreignFindingId]) } } });
    await prisma.device.deleteMany({ where: { id: { in: present([previewDeviceId, foreignDeviceId]) } } });
    await prisma.vulnerability.deleteMany({ where: { id: { in: present([previewVulnerabilityId, foreignVulnerabilityId]) } } });
    // Fixture users/tenant ids are unique per run. Deleting the User rows would
    // SET NULL the append-only audit actor references and break their hashes,
    // so the disposable per-file database leaves those identity rows in place.
  })();
});

describe('AI router authentication and authorization', () => {
  it('rejects a missing user even when public-read mode is enabled', async () => {
    setEnv('VMR_PUBLIC_READ', 'true');
    const { app } = makeApp();
    const response = await request(app).get('/api/v1/ai/config');
    expect(response.status).toBe(401);
    expect(response.body).toEqual({ error: 'Missing token', code: 'AUTH_REQUIRED' });
  });

  it('does not re-run authentication when the global gate already established req.user', async () => {
    const { app } = makeApp({ actor: analyst });
    const response = await request(app).get('/api/v1/ai/config');
    expect(response.status).toBe(200);
    expect(response.body.enabled).toBe(true);
  });

  it.each(['Viewer', 'Auditor'])('denies %s on reads and writes with AI_FORBIDDEN', async (role) => {
    const { token } = await freshPrincipal(role);
    const { app } = makeApp();
    for (const call of [
      request(app).get('/api/v1/ai/config').set('Authorization', token),
      request(app).get('/api/v1/ai/credentials').set('Authorization', token),
      request(app).get('/api/v1/ai/models').set('Authorization', token),
      request(app).post('/api/v1/ai/chat').set('Authorization', token).send({ message: 'Hello' }),
    ]) {
      const response = await call;
      expect(response.status).toBe(403);
      expect(response.body.code).toBe('AI_FORBIDDEN');
    }
  });

  it.each(['Analyst', 'Operator', 'TenantAdmin', 'SuperAdmin'])('allows %s to read AI capabilities', async (role) => {
    const { token } = await freshPrincipal(role);
    const { app } = makeApp();
    const response = await request(app).get('/api/v1/ai/config').set('Authorization', token);
    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({ enabled: true, operatorDisabled: false, resolvedProvider: { provider: 'openai', source: 'env' } });
  });

  it('is mounted in the real app behind authentication', async () => {
    const anonymous = await request(mainApp).get('/api/v1/ai/config');
    expect(anonymous.status).toBe(401);
    expect(anonymous.body.code).toBe('AUTH_REQUIRED');
    const allowed = await request(mainApp).get('/api/v1/ai/config').set('Authorization', testBearer('Analyst', tenantId, analyst.id));
    expect(allowed.status).toBe(200);
  });

  const modelPathAliases = [
    '/api/v1/ai/models',
    '/api/v1/ai/models/',
    '/API/V1/AI/MODELS',
    '/API/V1/AI/MODELS/',
  ] as const;

  it.each(modelPathAliases)('keeps %s non-cacheable through every deployed-chain outcome', async (modelPath) => {
    setEnv('VMR_PUBLIC_READ', undefined);
    const anonymous = await request(mainApp).get(`${modelPath}?scope=auto`);
    expect(anonymous.status).toBe(401);
    expect(anonymous.body.code).toBe('AUTH_REQUIRED');
    expect(anonymous.headers['cache-control']).toBe('no-store');

    const limiter: any = await import('../../middleware/rateLimit.js');
    // The limiter keys on the socket peer as Express normalizes it
    // ('::ffff:127.0.0.1' on dual-stack Linux, '::1' on Windows) — exhaust
    // every loopback spelling so the 429 arm is deterministic cross-platform
    // (the single hardcoded IPv4-mapped key silently missed on Windows).
    const ipKeys = ['::ffff:127.0.0.1', '::1', '127.0.0.1'];
    try {
      for (const ipKey of ipKeys) {
        for (let i = 0; i < 1000; i++) await limiter.ipLimiter.consume(ipKey).catch(() => undefined);
      }
      const limited = await request(mainApp).get(`${modelPath}?scope=auto`);
      expect(limited.status).toBe(429);
      expect(limited.body.error).toBe('Too many requests');
      expect(limited.headers['cache-control']).toBe('no-store');
    } finally {
      for (const ipKey of ipKeys) await limiter.ipLimiter.delete(ipKey);
    }

    const { token } = await freshPrincipal();
    installModelTransport(() => modelJson({ data: [{ id: 'gpt-main-app' }] }));
    const success = await request(mainApp).get(`${modelPath}?scope=auto`).set('Authorization', token);
    expect(success.status).toBe(200);
    expect(success.headers['cache-control']).toBe('no-store');

    const invalid = await request(mainApp).get(`${modelPath}?refresh=0`).set('Authorization', token);
    expect(invalid.status).toBe(400);
    expect(invalid.headers['cache-control']).toBe('no-store');

    vi.spyOn(console, 'error').mockImplementation(() => {});
    installModelTransport(() => modelJson({ error: 'main-app upstream secret' }, 500));
    const failed = await request(mainApp).get(`${modelPath}?scope=auto&refresh=1`).set('Authorization', token);
    expect(failed.status).toBe(502);
    expect(failed.body.code).toBe('AI_PROVIDER_UNAVAILABLE');
    expect(failed.headers['cache-control']).toBe('no-store');
    expect(failed.text).not.toContain('main-app upstream secret');
  });

  it.each([
    '/api/v1/ai/models-extra',
    '/api/v1/ai/models/extra',
    '/api/v1/ai/modelsx',
  ])('does not apply the model-discovery no-store header to unrelated path %s', async (unrelatedPath) => {
    setEnv('VMR_PUBLIC_READ', undefined);
    const response = await request(mainApp).get(`${unrelatedPath}?scope=auto`);
    expect(response.status).toBe(401);
    expect(response.body.code).toBe('AUTH_REQUIRED');
    expect(response.headers['cache-control']).not.toBe('no-store');
  });
});

describe('AI context preview route', () => {
  const previewUrl = '/api/v1/ai/context-preview';

  it('rejects anonymous and read-only callers with Cache-Control: no-store', async () => {
    const { app } = makeApp();
    const anonymous = await request(app).get(previewUrl).query({ type: 'finding', id: previewFindingId });
    expect(anonymous.status).toBe(401);
    expect(anonymous.body).toEqual({ error: 'Missing token', code: 'AUTH_REQUIRED' });
    expect(anonymous.headers['cache-control']).toBe('no-store');

    for (const role of ['Viewer', 'Auditor'] as const) {
      const { token } = await freshPrincipal(role);
      const forbidden = await request(app).get(previewUrl)
        .query({ type: 'finding', id: previewFindingId })
        .set('Authorization', token);
      expect(forbidden.status).toBe(403);
      expect(forbidden.body.code).toBe('AI_FORBIDDEN');
      expect(forbidden.headers['cache-control']).toBe('no-store');
    }
  });

  it('returns the resolver manifest unchanged for a finding without a provider call', async () => {
    const { token, actor } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const auditsBefore = await prisma.auditEvent.count({ where: { tenantId } });
    const response = await request(app).get(previewUrl)
      .query({ type: 'finding', id: previewFindingId })
      .set('Authorization', token);
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');

    // Preserve the Task 1 field-name/display-label behavior: the route must not
    // recompute, flatten differently, or relabel the resolver's manifest.
    const direct = await resolveAiContext(actor, { type: 'finding', id: previewFindingId }, 'metadata_only');
    expect(direct).not.toBeNull();
    expect(response.body).toEqual({ preview: direct!.preview });
    expect(response.body.preview.pointer).toEqual({ type: 'finding', id: previewFindingId });
    expect(response.body.preview.policy).toBe('metadata_only');
    expect(response.body.preview.fields).toEqual(expect.arrayContaining([
      'cveId', 'packageName', 'fixedVersion', 'cvss', 'severity', 'kev', 'status',
    ]));
    expect(response.body.preview.fields).not.toContain('hostname');
    expect(response.body.preview.fields).not.toContain('remediationTasks');
    expect(response.body.preview.grounding[0]).toMatchObject({ kind: 'finding', id: previewFindingId });
    expect(response.body.preview.grounding[0].href).toContain(`deviceId=${previewDeviceId}`);
    expect(transport).not.toHaveBeenCalled();
    expect(await prisma.auditEvent.count({ where: { tenantId } })).toBe(auditsBefore);

    const invalid = await request(app).get(previewUrl)
      .query({ type: 'host', id: previewFindingId, scope: 'tenant-default' })
      .set('Authorization', token);
    expect(invalid.status).toBe(400);
    expect(invalid.body.code).toBe('VALIDATION');
    expect(invalid.headers['cache-control']).toBe('no-store');
    expect(transport).not.toHaveBeenCalled();

    // Positive control: the same counter observes a real audit write, so the
    // "no audit row for a preview" equality cannot pass on a dead counter.
    await upsertAiCredential(tenantId, actor, 'me', { provider: 'openai', model: 'gpt-audit-control', apiKey: KEY });
    expect(await prisma.auditEvent.count({ where: { tenantId } })).toBe(auditsBefore + 1);
  });

  it('answers a foreign-tenant or unknown finding/device with 404 AI_CONTEXT_NOT_FOUND and no-store', async () => {
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const missingId = `missing-${randomUUID()}`;
    const pointers = [
      { type: 'finding', id: foreignFindingId },
      { type: 'finding', id: missingId },
      { type: 'device', id: foreignDeviceId },
      { type: 'device', id: missingId },
    ] as const;
    for (const pointer of pointers) {
      const response = await request(app).get(previewUrl)
        .query(pointer)
        .set('Authorization', token);
      expect(response.status, `${pointer.type} ${pointer.id}`).toBe(404);
      expect(response.body).toEqual({ error: 'The requested AI context was not found', code: 'AI_CONTEXT_NOT_FOUND' });
      expect(response.headers['cache-control']).toBe('no-store');
    }
    expect(transport).not.toHaveBeenCalled();
  });

  it('policy off returns an empty preview without reading the record, proved by a positive control', async () => {
    await updateAiTenantConfig(tenantId, admin, { contextPolicy: 'off' });
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const findingRead = vi.spyOn(prisma.finding, 'findFirst');
    const deviceRead = vi.spyOn(prisma.device, 'findFirst');

    const off = await request(app).get(previewUrl)
      .query({ type: 'device', id: previewDeviceId })
      .set('Authorization', token);
    expect(off.status).toBe(200);
    expect(off.headers['cache-control']).toBe('no-store');
    expect(off.body).toEqual({
      preview: {
        pointer: { type: 'device', id: previewDeviceId },
        label: 'No context available',
        policy: 'off',
        truncated: false,
        fields: [],
        grounding: [],
      },
    });
    expect(findingRead).not.toHaveBeenCalled();
    expect(deviceRead).not.toHaveBeenCalled();

    // Positive control: the SAME spies must observe the resolver once policy is
    // not off, so the negative claim above cannot pass because the spy is dead.
    await updateAiTenantConfig(tenantId, admin, { contextPolicy: 'metadata_only' });
    const on = await request(app).get(previewUrl)
      .query({ type: 'finding', id: previewFindingId })
      .set('Authorization', token);
    expect(on.status).toBe(200);
    expect(on.body.preview.fields.length).toBeGreaterThan(0);
    expect(findingRead).toHaveBeenCalledTimes(1);
    expect(deviceRead).not.toHaveBeenCalled();

    // The device arm needs its own positive control: a device pointer is the
    // only read that can prove `deviceRead` observes anything, and without it
    // the policy-off `deviceRead` assertion would stay green over a dead spy.
    const device = await request(app).get(previewUrl)
      .query({ type: 'device', id: previewDeviceId })
      .set('Authorization', token);
    expect(device.status).toBe(200);
    expect(device.body.preview.pointer).toEqual({ type: 'device', id: previewDeviceId });
    expect(device.body.preview.fields.length).toBeGreaterThan(0);
    expect(deviceRead).toHaveBeenCalledTimes(1);
    expect(findingRead).toHaveBeenCalledTimes(1);
    expect(transport).not.toHaveBeenCalled();
  });

  it('reports an off, no-context fallback when no database is configured', async () => {
    const { token, actor } = await freshPrincipal();
    const { app } = makeApp({ actor });
    const saved = process.env.DATABASE_URL;
    setEnv('DATABASE_URL', undefined);
    try {
      const response = await request(app).get(previewUrl)
        .query({ type: 'finding', id: previewFindingId })
        .set('Authorization', token);
      expect(response.status).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.body).toEqual({
        preview: {
          pointer: { type: 'finding', id: previewFindingId },
          label: 'No context available',
          policy: 'off',
          truncated: false,
          fields: [],
          grounding: [],
        },
      });
    } finally {
      setEnv('DATABASE_URL', saved ?? undefined);
    }
  });

  it('shares the model-discovery bucket at ten requests per user per minute', async () => {
    const { token } = await freshPrincipal();
    installModelTransport(() => modelJson({ data: [{ id: 'gpt-preview-bucket' }] }));
    const { app } = makeApp();
    for (let i = 0; i < 10; i += 1) {
      const response = await request(app).get(previewUrl)
        .query({ type: 'finding', id: previewFindingId })
        .set('Authorization', token);
      expect(response.status, `preview ${i + 1}`).toBe(200);
    }
    const denied = await request(app).get(previewUrl)
      .query({ type: 'finding', id: previewFindingId })
      .set('Authorization', token);
    expect(denied.status).toBe(429);
    expect(denied.body.code).toBe('AI_RATE_LIMITED');
    expect(denied.headers['cache-control']).toBe('no-store');
    expect(denied.headers['x-ratelimit-limit']).toBe('10');
    expect(denied.headers['x-ratelimit-remaining']).toBe('0');
    expect(Number(denied.headers['retry-after'])).toBeGreaterThanOrEqual(1);

    // Same user, same bucket: model discovery is exhausted by the preview calls.
    const modelsDenied = await request(app).get('/api/v1/ai/models').set('Authorization', token);
    expect(modelsDenied.status).toBe(429);
    expect(modelsDenied.body.code).toBe('AI_RATE_LIMITED');
    expect(modelsDenied.headers['cache-control']).toBe('no-store');
  });

  const previewPathAliases = [
    '/api/v1/ai/context-preview',
    '/api/v1/ai/context-preview/',
    '/API/V1/AI/CONTEXT-PREVIEW',
    '/API/V1/AI/CONTEXT-PREVIEW/',
  ] as const;

  it.each(previewPathAliases)('keeps %s non-cacheable through every deployed-chain outcome', async (previewPath) => {
    // No VMR_PUBLIC_READ poke here: main.ts reads PUBLIC_READ once at import,
    // so writing process.env after that point cannot change the deployed gate.
    // The AI router's own authentication is the boundary under test.
    const anonymous = await request(mainApp).get(`${previewPath}?type=finding&id=${previewFindingId}`);
    expect(anonymous.status).toBe(401);
    expect(anonymous.body.code).toBe('AUTH_REQUIRED');
    expect(anonymous.headers['cache-control']).toBe('no-store');

    const viewer = await freshPrincipal('Viewer');
    const forbidden = await request(mainApp).get(`${previewPath}?type=finding&id=${previewFindingId}`)
      .set('Authorization', viewer.token);
    expect(forbidden.status).toBe(403);
    expect(forbidden.body.code).toBe('AI_FORBIDDEN');
    expect(forbidden.headers['cache-control']).toBe('no-store');

    const { token } = await freshPrincipal();
    const success = await request(mainApp).get(`${previewPath}?type=finding&id=${previewFindingId}`)
      .set('Authorization', token);
    expect(success.status).toBe(200);
    expect(success.body.preview.pointer).toEqual({ type: 'finding', id: previewFindingId });
    expect(success.headers['cache-control']).toBe('no-store');

    const missing = await request(mainApp).get(`${previewPath}?type=finding&id=${foreignFindingId}`)
      .set('Authorization', token);
    expect(missing.status).toBe(404);
    expect(missing.body.code).toBe('AI_CONTEXT_NOT_FOUND');
    expect(missing.headers['cache-control']).toBe('no-store');
  });

  it.each([
    '/api/v1/ai/context-preview-extra',
    '/api/v1/ai/context-preview/extra',
    '/api/v1/ai/context-previewx',
  ])('does not apply the preview no-store header to unrelated path %s', async (unrelatedPath) => {
    const response = await request(mainApp).get(`${unrelatedPath}?type=finding&id=${previewFindingId}`);
    expect(response.status).toBe(401);
    expect(response.body.code).toBe('AUTH_REQUIRED');
    expect(response.headers['cache-control']).not.toBe('no-store');
  });

  it('carries each turn\'s own preview in chat meta and never the previous turn\'s', async () => {
    const { token } = await freshPrincipal();
    const { app } = makeApp({ transport: successTransport() });

    const first = await chat(app, token, { message: 'Explain this finding', context: { type: 'finding', id: previewFindingId } });
    expect(first.status).toBe(200);
    const firstMeta = parseEvents(first.text).find((event) => event.event === 'meta')!.data;
    const preview = await request(app).get(previewUrl)
      .query({ type: 'finding', id: previewFindingId })
      .set('Authorization', token);
    expect(firstMeta.contextPreview).toEqual(preview.body.preview);
    expect(firstMeta.contextPreview.pointer).toEqual({ type: 'finding', id: previewFindingId });
    // Truncation lives on the manifest only; the old top-level meta field was
    // untyped and unused, so it must not come back as a second source of truth.
    expect(firstMeta).not.toHaveProperty('truncated');
    expect(firstMeta.contextPreview.truncated).toBe(false);

    const second = await chat(app, token, {
      message: 'Stale pointer, context disabled for this turn',
      context: { type: 'finding', id: previewFindingId },
      includeContext: false,
    });
    const secondMeta = parseEvents(second.text).find((event) => event.event === 'meta')!.data;
    expect(secondMeta.context).toBeNull();
    expect(secondMeta.contextPreview).toBeNull();

    const third = await chat(app, token, { message: 'Now the device', context: { type: 'device', id: previewDeviceId } });
    const thirdMeta = parseEvents(third.text).find((event) => event.event === 'meta')!.data;
    expect(thirdMeta.contextPreview).toMatchObject({
      pointer: { type: 'device', id: previewDeviceId },
      policy: 'metadata_only',
    });
    expect(thirdMeta.contextPreview.grounding[0]).toMatchObject({ kind: 'device', id: previewDeviceId });
  });
});

describe('AI credential and tenant configuration routes', () => {
  it('allows personal credentials but reserves team credentials and config for tenant admins', async () => {
    const { app } = makeApp();
    const personal = await request(app).put('/api/v1/ai/credentials/me').set('Authorization', testBearer('Analyst', tenantId, analyst.id))
      .send({ provider: 'openai', model: 'gpt-personal', apiKey: KEY });
    expect(personal.status).toBe(200);
    expect(personal.body).toMatchObject({ scope: 'me', source: 'user', last4: KEY.slice(-4) });
    expect(personal.body).not.toHaveProperty('apiKey');
    expect(personal.body).not.toHaveProperty('secretEnc');

    const forbiddenTeam = await request(app).put('/api/v1/ai/credentials/tenant-default').set('Authorization', testBearer('Analyst', tenantId, analyst.id))
      .send({ provider: 'openai', model: 'gpt-team', apiKey: KEY });
    expect(forbiddenTeam.status).toBe(403);
    expect(forbiddenTeam.body.code).toBe('AI_FORBIDDEN');

    const forbiddenConfig = await request(app).put('/api/v1/ai/config').set('Authorization', testBearer('Analyst', tenantId, analyst.id))
      .send({ assistantEnabled: false });
    expect(forbiddenConfig.status).toBe(403);
    expect(forbiddenConfig.body.code).toBe('AI_FORBIDDEN');

    const team = await request(app).put('/api/v1/ai/credentials/tenant-default').set('Authorization', testBearer('TenantAdmin', tenantId, admin.id))
      .send({ provider: 'openai', model: 'gpt-team', apiKey: KEY });
    expect(team.status).toBe(200);
    const config = await request(app).put('/api/v1/ai/config').set('Authorization', testBearer('TenantAdmin', tenantId, admin.id))
      .send({ assistantEnabled: false, contextPolicy: 'full', monthlyTokenCap: 5000 });
    expect(config.status).toBe(200);
    expect(config.body).toMatchObject({ assistantEnabled: false, contextPolicy: 'full', monthlyTokenCap: 5000 });
  });

  it('returns metadata only and restricts the team endpoint host to admins', async () => {
    await upsertAiCredential(tenantId, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', baseUrl: 'https://team-models.example.test/v1', networkMode: 'cloud', apiKey: KEY,
    });
    const { app } = makeApp();
    const analystView = await request(app).get('/api/v1/ai/credentials').set('Authorization', testBearer('Analyst', tenantId, analyst.id));
    expect(analystView.status).toBe(200);
    expect(analystView.body.tenantDefault).not.toHaveProperty('baseUrlHost');
    const adminView = await request(app).get('/api/v1/ai/credentials').set('Authorization', testBearer('TenantAdmin', tenantId, admin.id));
    expect(adminView.body.tenantDefault.baseUrlHost).toBe('team-models.example.test');
    expect(adminView.body.tenantDefault.baseUrl).toBe('https://team-models.example.test/v1');
    expect(analystView.body.tenantDefault).not.toHaveProperty('baseUrl');
    for (const body of [analystView.body, adminView.body]) {
      expect(JSON.stringify(body)).not.toContain(KEY);
      expect(JSON.stringify(body)).not.toContain('secretEnc');
    }
  });

  it('keeps full team URLs out of Analyst and Auditor audit list/export reads while retaining the event', async () => {
    const fullUrl = 'https://audit-read-secret.example.test/private/v1';
    const team = await upsertAiCredential(tenantId, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', baseUrl: fullUrl, networkMode: 'cloud', apiKey: KEY,
    });
    for (const role of ['Analyst', 'Auditor'] as const) {
      const actor = role === 'Analyst' ? analyst : auditor;
      const token = testBearer(role, tenantId, actor.id);
      const listed = await request(mainApp).get('/api/v1/audit').query({
        action: 'ai.credential_saved', targetType: 'ai-credential', q: team.keyRef, limit: 20,
      }).set('Authorization', token);
      expect(listed.status).toBe(200);
      const events = listed.body.events.filter((event: any) => event.targetId === team.keyRef);
      expect(events.length).toBeGreaterThan(0);
      for (const event of events) {
        expect(event.afterJson).not.toHaveProperty('baseUrl');
        expect(event.afterJson).not.toHaveProperty('baseUrlHost');
        expect(JSON.stringify(event)).not.toContain(fullUrl);
        expect(JSON.stringify(event)).not.toContain('audit-read-secret.example.test');
      }

      const exported = await request(mainApp).get('/api/v1/audit/export').query({
        format: 'jsonl', action: 'ai.credential_saved', targetType: 'ai-credential', q: team.keyRef,
      }).set('Authorization', token).buffer(true);
      expect(exported.status).toBe(200);
      const text = Buffer.isBuffer(exported.body) ? exported.body.toString('utf8') : String(exported.text || exported.body || '');
      expect(text).toContain(team.keyRef);
      expect(text).not.toContain(fullUrl);
      expect(text).not.toContain('audit-read-secret.example.test');
      expect(text).not.toContain('baseUrl');
    }
  });

  it('reports no credential as a flat 409 before starting SSE', async () => {
    for (const name of ['VMR_AI_PROVIDER', 'VMR_AI_MODEL', 'VMR_AI_API_KEY'] as const) setEnv(name, undefined);
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const response = await chat(app, token);
    expect(response.status).toBe(409);
    expect(response.type).toBe('application/json');
    expect(response.body.code).toBe('AI_NOT_CONFIGURED');
    expect(transport).not.toHaveBeenCalled();
  });

  it('returns aggregate own usage to an Analyst and tenant/user usage to an admin', async () => {
    const { app } = makeApp();
    expect((await chat(app, testBearer('Analyst', tenantId, analyst.id))).status).toBe(200);
    const own = await request(app).get('/api/v1/ai/usage').set('Authorization', testBearer('Analyst', tenantId, analyst.id));
    expect(own.status).toBe(200);
    expect(own.headers['cache-control']).toBe('no-store');
    expect(own.body.scope).toBe('user');
    expect(own.body.byUser).toEqual([]);
    expect(own.body.totals).toEqual({
      promptTokens: 12, completionTokens: 3, requests: 1,
      costMicroUsd: 0, pricedRequests: 0, unpricedRequests: 1, estimatedRequests: 0,
    });
    expect(own.body.byModel).toEqual([expect.objectContaining({
      provider: 'openai', model: 'gpt-route-test', requests: 1, costMicroUsd: null, unpricedRequests: 1,
    })]);
    expect(own.body.prices).toEqual([]);

    const aggregate = await request(app).get('/api/v1/ai/usage').set('Authorization', testBearer('TenantAdmin', tenantId, admin.id));
    expect(aggregate.status).toBe(200);
    expect(aggregate.headers['cache-control']).toBe('no-store');
    expect(aggregate.body.scope).toBe('tenant');
    expect(aggregate.body.totals).toEqual(own.body.totals);
    expect(aggregate.body.byUser).toEqual([expect.objectContaining({
      userId: analyst.id, userLabel: analyst.email, requests: 1, costMicroUsd: 0, unpricedRequests: 1,
    })]);
  });

  it('validates usage ranges and keeps every usage outcome non-cacheable', async () => {
    const { app } = makeApp();
    const token = testBearer('Analyst', tenantId, analyst.id);
    for (const query of [
      { from: '2026-02-30', to: '2026-03-01' },
      { from: '2026-12-01', to: '2026-11-01' },
      { from: '2025-01-01', to: '2026-01-02' },
      { from: '2026-1-01' },
    ]) {
      const response = await request(app).get('/api/v1/ai/usage').query(query).set('Authorization', token);
      expect(response.status, JSON.stringify(query)).toBe(400);
      expect(response.body.code).toBe('VALIDATION');
      expect(response.headers['cache-control']).toBe('no-store');
    }
    const anonymous = await request(app).get('/api/v1/ai/usage');
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers['cache-control']).toBe('no-store');
  });

  it('keeps pricing GET/PUT/DELETE admin-only across all roles', async () => {
    const { app } = makeApp();
    const body = { provider: 'openai', model: 'gpt-role-price', promptUsdPerMillion: 1, completionUsdPerMillion: 2 };
    for (const role of ['Analyst', 'Operator', 'Auditor', 'Viewer']) {
      const { token } = await freshPrincipal(role);
      for (const call of [
        request(app).get('/api/v1/ai/pricing').set('Authorization', token),
        request(app).put('/api/v1/ai/pricing').set('Authorization', token).send(body),
        request(app).delete('/api/v1/ai/pricing').set('Authorization', token).send({ provider: 'openai', model: 'gpt-role-price' }),
      ]) {
        const response = await call;
        expect(response.status, role).toBe(403);
        expect(response.body.code, role).toBe('AI_FORBIDDEN');
        expect(response.headers['cache-control']).toBe('no-store');
      }
    }

    const adminToken = testBearer('TenantAdmin', tenantId, admin.id);
    const allowed = await request(app).put('/api/v1/ai/pricing').set('Authorization', adminToken).send(body);
    expect(allowed.status).toBe(200);
    expect(allowed.headers['cache-control']).toBe('no-store');
    expect(allowed.body).toMatchObject({
      provider: 'openai', model: 'gpt-role-price',
      promptRateMicroUsdPerMillion: 1_000_000, completionRateMicroUsdPerMillion: 2_000_000,
    });

    // SuperAdmin is the second allowed role and must receive the tenant scope.
    const superAdmin = await freshPrincipal('SuperAdmin');
    const superAllowed = await request(app).put('/api/v1/ai/pricing').set('Authorization', superAdmin.token).send({
      ...body, model: 'gpt-super-price',
    });
    expect(superAllowed.status).toBe(200);
    const superUsage = await request(app).get('/api/v1/ai/usage').set('Authorization', superAdmin.token);
    expect(superUsage.status).toBe(200);
    expect(superUsage.body.scope).toBe('tenant');
  });

  it('upserts one tenant price, audits it without secrets, and keeps cross-tenant rows invisible', async () => {
    const { app } = makeApp();
    const token = testBearer('TenantAdmin', tenantId, admin.id);
    const initial = await request(app).get('/api/v1/ai/pricing').set('Authorization', token);
    expect(initial.status).toBe(200);
    expect(initial.headers['cache-control']).toBe('no-store');
    expect(initial.body).toEqual({ prices: [] });

    const first = await request(app).put('/api/v1/ai/pricing').set('Authorization', token).send({
      provider: 'openai', model: 'gpt-route-price', promptUsdPerMillion: 3.25, completionUsdPerMillion: 15.5,
    });
    expect(first.status).toBe(200);
    expect(first.body).toMatchObject({
      provider: 'openai', model: 'gpt-route-price',
      promptRateMicroUsdPerMillion: 3_250_000, completionRateMicroUsdPerMillion: 15_500_000,
    });
    expect(await prisma.aiModelPrice.findUniqueOrThrow({
      where: { tenantId_provider_model: { tenantId, provider: 'openai', model: 'gpt-route-price' } },
    })).toMatchObject({ updatedBy: admin.id });
    expect(first.body.updatedAt).toEqual(expect.any(String));

    const second = await request(app).put('/api/v1/ai/pricing').set('Authorization', token).send({
      provider: 'openai', model: 'gpt-route-price', promptUsdPerMillion: 1, completionUsdPerMillion: 2,
    });
    expect(second.status).toBe(200);
    expect(await prisma.aiModelPrice.count({ where: { tenantId } })).toBe(1);
    expect(await prisma.aiModelPrice.count({ where: { tenantId: foreignTenantId } })).toBe(0);

    await prisma.aiModelPrice.create({
      data: {
        tenantId: foreignTenantId, provider: 'openai', model: 'gpt-route-price',
        promptRateMicroUsdPerMillion: 9, completionRateMicroUsdPerMillion: 9,
      },
    });
    const listed = await request(app).get('/api/v1/ai/pricing').set('Authorization', token);
    expect(listed.body.prices).toHaveLength(1);
    expect(listed.body.prices[0]).toMatchObject({ promptRateMicroUsdPerMillion: 1_000_000 });
    expect(JSON.stringify(listed.body)).not.toContain('"promptRateMicroUsdPerMillion":9');

    const audits = await prisma.auditEvent.findMany({
      where: { tenantId, action: 'ai.pricing_updated', targetType: 'ai-model-price' },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    expect(audits.length).toBeGreaterThanOrEqual(2);
    const audit = audits[audits.length - 1];
    expect(audit.targetId).toBe('openai:gpt-route-price');
    expect(parseJsonField(audit.afterJson)).toEqual({
      provider: 'openai', model: 'gpt-route-price',
      promptRateMicroUsdPerMillion: 1_000_000, completionRateMicroUsdPerMillion: 2_000_000,
    });
    expect(JSON.stringify(audits)).not.toContain('promptUsdPerMillion');

    const removed = await request(app).delete('/api/v1/ai/pricing').set('Authorization', token)
      .send({ provider: 'openai', model: 'gpt-route-price' });
    expect(removed.status).toBe(204);
    expect(removed.headers['cache-control']).toBe('no-store');
    const repeated = await request(app).delete('/api/v1/ai/pricing').set('Authorization', token)
      .send({ provider: 'openai', model: 'gpt-route-price' });
    expect(repeated.status).toBe(204);
    expect(await prisma.aiModelPrice.count({ where: { tenantId } })).toBe(0);
    expect(await prisma.aiModelPrice.count({ where: { tenantId: foreignTenantId } })).toBe(1);
    const deleted = await prisma.auditEvent.findFirstOrThrow({
      where: { tenantId, action: 'ai.pricing_deleted', targetType: 'ai-model-price' },
    });
    expect(parseJsonField(deleted.beforeJson)).toEqual({ provider: 'openai', model: 'gpt-route-price' });
  });

  it('rejects invalid pricing rates/bodies and keeps refusals non-cacheable', async () => {
    const { app } = makeApp();
    const token = testBearer('TenantAdmin', tenantId, admin.id);
    for (const body of [
      { provider: 'openai', model: 'x', promptUsdPerMillion: 2000.000001, completionUsdPerMillion: 0 },
      { provider: 'openai', model: 'x', promptUsdPerMillion: 1.0000001, completionUsdPerMillion: 0 },
      { provider: 'not-a-provider', model: 'x', promptUsdPerMillion: 1, completionUsdPerMillion: 0 },
      { provider: 'openai', model: '', promptUsdPerMillion: 1, completionUsdPerMillion: 0 },
      { provider: 'openai', model: 'x', promptUsdPerMillion: -1, completionUsdPerMillion: 0 },
      { provider: 'openai', model: 'x', promptUsdPerMillion: 1, completionUsdPerMillion: 0, secret: 'nope' },
    ]) {
      const response = await request(app).put('/api/v1/ai/pricing').set('Authorization', token).send(body);
      expect(response.status, JSON.stringify(body)).toBe(400);
      expect(response.body.code).toBe('VALIDATION');
      expect(response.headers['cache-control']).toBe('no-store');
    }
    const anonymous = await request(app).get('/api/v1/ai/pricing');
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers['cache-control']).toBe('no-store');
  });
});

describe('AI model discovery route', () => {
  it('returns normalized metadata to an Analyst without exposing the key or accepting a client endpoint', async () => {
    const { token, actor } = await freshPrincipal();
    const { connect } = installModelTransport(() => modelJson({ data: [
      { id: 'gpt-route-model', display_name: 'GPT Route Model', context_window: 128_000 },
      { id: 'text-embedding-3-small', display_name: 'Embedding' },
    ] }));
    const { app, logs } = makeApp({ captureLogs: true });
    const response = await request(app).get('/api/v1/ai/models').set('Authorization', token);
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.body).toEqual({ models: [{ id: 'gpt-route-model', label: 'GPT Route Model', contextWindow: 128_000 }] });
    expect(connect).toHaveBeenCalledTimes(1);
    expect(connect.mock.calls[0]![0].url).toBe('https://api.openai.com/v1/models');
    expect(new Headers(connect.mock.calls[0]![1].headers).get('authorization')).toBe(`Bearer ${KEY}`);
    expect(JSON.stringify(response.body)).not.toContain(KEY);
    expect(logs.join('\n')).not.toContain(KEY);
    expect(actor.role).toBe('Analyst');

    const refused = await request(app).get('/api/v1/ai/models')
      .query({ scope: 'auto', baseUrl: 'https://evil.example/v1', apiKey: 'client-key' })
      .set('Authorization', token);
    expect(refused.status).toBe(400);
    expect(refused.headers['cache-control']).toBe('no-store');
    expect(refused.body.code).toBe('VALIDATION');
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('resolves an exact saved scope, including a disabled team row, and keeps team scope admin-only', async () => {
    const teamKey = 'sk-model-team-scope-sentinel';
    await upsertAiCredential(tenantId, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', baseUrl: 'https://team-models.example.test/v1',
      networkMode: 'cloud', apiKey: teamKey, enabled: false,
    });
    await upsertAiCredential(tenantId, analyst, 'me', {
      provider: 'openai', model: 'personal-model', apiKey: KEY, enabled: false,
    });
    setEnv('VMR_AI_EGRESS_ALLOWLIST', 'team-models.example.test');
    const { connect } = installModelTransport((url) => modelJson({ data: [{ id: url.includes('team-models') ? 'team-discovered' : 'personal-discovered' }] }));
    const { app } = makeApp();
    const team = await request(app).get('/api/v1/ai/models?scope=tenant-default')
      .set('Authorization', testBearer('TenantAdmin', tenantId, admin.id));
    expect(team.status).toBe(200);
    expect(team.body).toEqual({ models: [{ id: 'team-discovered', label: 'team-discovered' }] });
    expect(connect.mock.calls[0]![0].url).toBe('https://team-models.example.test/v1/models');
    expect(new Headers(connect.mock.calls[0]![1].headers).get('authorization')).toBe(`Bearer ${teamKey}`);

    const forbidden = await request(app).get('/api/v1/ai/models?scope=tenant-default')
      .set('Authorization', testBearer('Analyst', tenantId, analyst.id));
    expect(forbidden.status).toBe(403);
    expect(forbidden.body.code).toBe('AI_FORBIDDEN');
    expect(connect).toHaveBeenCalledTimes(1);

    const personal = await request(app).get('/api/v1/ai/models?scope=me')
      .set('Authorization', testBearer('Analyst', tenantId, analyst.id));
    expect(personal.status).toBe(200);
    expect(personal.body).toEqual({ models: [{ id: 'personal-discovered', label: 'personal-discovered' }] });
    expect(connect).toHaveBeenCalledTimes(2);
  });

  it('returns an empty manual-fallback list for a custom provider without a model-list API', async () => {
    await upsertAiCredential(tenantId, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', baseUrl: 'https://team-models.example.test/v1',
      networkMode: 'cloud', apiKey: KEY,
    });
    setEnv('VMR_AI_EGRESS_ALLOWLIST', 'team-models.example.test');
    installModelTransport(() => modelJson({ error: 'unsupported' }, 404));
    const { app } = makeApp();
    const response = await request(app).get('/api/v1/ai/models?scope=tenant-default')
      .set('Authorization', testBearer('TenantAdmin', tenantId, admin.id));
    expect(response.status).toBe(200);
    expect(response.body).toEqual({ models: [] });
  });

  it('enforces ten model-discovery and force-refresh requests per user per minute with limiter headers', async () => {
    const { token } = await freshPrincipal();
    installModelTransport(() => modelJson({ data: [{ id: 'gpt-cached-route' }] }));
    const { app } = makeApp();
    for (let i = 0; i < 10; i += 1) {
      const path = i % 2 === 0 ? '/api/v1/ai/models' : '/api/v1/ai/models?refresh=1';
      const response = await request(app).get(path).set('Authorization', token);
      expect(response.status, `request ${i + 1}`).toBe(200);
    }
    const denied = await request(app).get('/api/v1/ai/models?refresh=1').set('Authorization', token);
    expect(denied.status).toBe(429);
    expect(denied.headers['cache-control']).toBe('no-store');
    expect(denied.body.code).toBe('AI_RATE_LIMITED');
    expect(denied.headers['retry-after']).toBeDefined();
    expect(denied.headers['x-ratelimit-limit']).toBe('10');
    expect(denied.headers['x-ratelimit-remaining']).toBe('0');
  });

  it('sets no-store before role and upstream-error handling', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { app } = makeApp();
    const anonymous = await request(app).get('/api/v1/ai/models');
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers['cache-control']).toBe('no-store');

    const viewer = await freshPrincipal('Viewer');
    const forbidden = await request(app).get('/api/v1/ai/models').set('Authorization', viewer.token);
    expect(forbidden.status).toBe(403);
    expect(forbidden.headers['cache-control']).toBe('no-store');

    installModelTransport(() => modelJson({ error: 'upstream secret' }, 500));
    const analyst = await freshPrincipal('Analyst');
    const failed = await request(app).get('/api/v1/ai/models').set('Authorization', analyst.token);
    expect(failed.status).toBe(502);
    expect(failed.body.code).toBe('AI_PROVIDER_UNAVAILABLE');
    expect(failed.headers['cache-control']).toBe('no-store');
    expect(failed.text).not.toContain('upstream secret');
  });

  it('force-refreshes through the provider and rejects refresh values other than 1', async () => {
    const { token } = await freshPrincipal();
    let calls = 0;
    const { connect } = installModelTransport(() => {
      calls += 1;
      return modelJson({ data: [{ id: `gpt-refresh-${calls}` }] });
    });
    const { app } = makeApp();
    const first = await request(app).get('/api/v1/ai/models').set('Authorization', token);
    const cached = await request(app).get('/api/v1/ai/models').set('Authorization', token);
    expect(first.body).toEqual({ models: [{ id: 'gpt-refresh-1', label: 'gpt-refresh-1' }] });
    expect(cached.body).toEqual(first.body);
    expect(connect).toHaveBeenCalledTimes(1);

    const refreshed = await request(app).get('/api/v1/ai/models?refresh=1').set('Authorization', token);
    expect(refreshed.status).toBe(200);
    expect(refreshed.headers['cache-control']).toBe('no-store');
    expect(refreshed.body).toEqual({ models: [{ id: 'gpt-refresh-2', label: 'gpt-refresh-2' }] });
    expect(connect).toHaveBeenCalledTimes(2);

    const invalid = await request(app).get('/api/v1/ai/models?refresh=0').set('Authorization', token);
    expect(invalid.status).toBe(400);
    expect(invalid.headers['cache-control']).toBe('no-store');
    expect(connect).toHaveBeenCalledTimes(2);
  });

  it('isolates env-fallback model caches by user and reports no credential before dialing', async () => {
    const first = await freshPrincipal();
    const second = await freshPrincipal();
    const { connect } = installModelTransport(() => modelJson({ data: [{ id: 'gpt-env-model' }] }));
    const { app } = makeApp();
    expect((await request(app).get('/api/v1/ai/models').set('Authorization', first.token)).status).toBe(200);
    expect((await request(app).get('/api/v1/ai/models').set('Authorization', first.token)).status).toBe(200);
    expect((await request(app).get('/api/v1/ai/models').set('Authorization', second.token)).status).toBe(200);
    expect(connect).toHaveBeenCalledTimes(2);

    for (const name of ['VMR_AI_PROVIDER', 'VMR_AI_MODEL', 'VMR_AI_API_KEY'] as const) setEnv(name, undefined);
    const missing = await freshPrincipal();
    const before = connect.mock.calls.length;
    const response = await request(app).get('/api/v1/ai/models').set('Authorization', missing.token);
    expect(response.status).toBe(409);
    expect(response.body.code).toBe('AI_NOT_CONFIGURED');
    expect(connect).toHaveBeenCalledTimes(before);
  });
});

describe('explicit saved-scope provider tests', () => {
  it.each([true, false])('tests the team row when enabled=%s even while an enabled personal row shadows it', async (enabled) => {
    const teamKey = 'sk-task5-team-scope-sentinel';
    await upsertAiCredential(tenantId, admin, 'tenant-default', {
      provider: 'anthropic', model: 'claude-team-scope', apiKey: teamKey, enabled,
    });
    await upsertAiCredential(tenantId, admin, 'me', {
      provider: 'openai', model: 'gpt-personal-shadow', apiKey: KEY,
    });
    let providerBody = '';
    let providerKey = '';
    const { app } = makeApp({ transport: successTransport((_url, init) => {
      providerBody = String(init.body);
      providerKey = new Headers(init.headers).get('x-api-key') ?? '';
    }) });
    const token = testBearer('TenantAdmin', tenantId, admin.id);
    const response = await request(app).post('/api/v1/ai/test').set('Authorization', token).send({ credentialScope: 'tenant-default' });
    expect(response.status).toBe(200);
    expect(parseEvents(response.text).find((event) => event.event === 'meta')!.data)
      .toMatchObject({ source: 'tenant', provider: 'anthropic', model: 'claude-team-scope' });
    expect(JSON.parse(providerBody).model).toBe('claude-team-scope');
    expect(providerKey).toBe(teamKey);
  });

  it('refuses a non-admin team target and does not fall back for a missing personal row', async () => {
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const analystToken = testBearer('Analyst', tenantId, analyst.id);
    const forbidden = await request(app).post('/api/v1/ai/test').set('Authorization', analystToken).send({ credentialScope: 'tenant-default' });
    expect(forbidden.status).toBe(403);
    expect(forbidden.body.code).toBe('AI_FORBIDDEN');

    const missing = await request(app).post('/api/v1/ai/test').set('Authorization', analystToken).send({ credentialScope: 'me' });
    expect(missing.status).toBe(409);
    expect(missing.body.code).toBe('AI_NOT_CONFIGURED');
    expect(transport).not.toHaveBeenCalled();
  });
});

describe('server-enforced AI feature controls', () => {
  it('assistantEnabled=false disables chat/test but leaves Settings credential management available', async () => {
    await updateAiTenantConfig(tenantId, admin, { assistantEnabled: false });
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    for (const response of [
      await chat(app, token),
      await request(app).post('/api/v1/ai/test').set('Authorization', token).send({}),
    ]) {
      expect(response.status).toBe(403);
      expect(response.body.code).toBe('AI_DISABLED');
    }
    expect(transport).not.toHaveBeenCalled();
    const config = await request(app).get('/api/v1/ai/config').set('Authorization', token);
    expect(config.body.enabled).toBe(false);
    const credentials = await request(app).get('/api/v1/ai/credentials').set('Authorization', token);
    expect(credentials.status).toBe(200);
  });

  it('VMR_AI_DISABLED=1 overrides every enabled flag for chat and test', async () => {
    await updateAiTenantConfig(tenantId, admin, { assistantEnabled: true });
    setEnv('VMR_AI_DISABLED', '1');
    const { token } = await freshPrincipal();
    const { app } = makeApp();
    const config = await request(app).get('/api/v1/ai/config').set('Authorization', token);
    expect(config.body).toMatchObject({ enabled: false, operatorDisabled: true, features: { assistantEnabled: true } });
    expect((await chat(app, token)).body.code).toBe('AI_DISABLED');
    expect((await request(app).post('/api/v1/ai/test').set('Authorization', token).send({})).body.code).toBe('AI_DISABLED');
  });

  it('contextEnabled=false forces off while preserving the selected policy', async () => {
    await updateAiTenantConfig(tenantId, admin, { contextEnabled: false, contextPolicy: 'full' });
    const { token } = await freshPrincipal();
    let providerBody = '';
    const { app } = makeApp({ transport: successTransport((_url, init) => { providerBody = String(init.body); }) });
    const response = await chat(app, token, { message: 'Hello', context: { type: 'finding', id: findingId } });
    expect(response.status).toBe(200);
    const meta = parseEvents(response.text).find((event) => event.event === 'meta')!.data;
    expect(meta).toMatchObject({ contextPolicy: 'off', context: null });
    expect(providerBody).not.toContain('<vmr_context');
  });

  it.each([
    ['navigationHelpEnabled', '## VMR navigation reference'],
    ['remediationGuidanceEnabled', '## VMR remediation workflow reference'],
  ] as const)('%s=false removes the corresponding server-owned prompt section', async (flag, section) => {
    await updateAiTenantConfig(tenantId, admin, { [flag]: false });
    const { token } = await freshPrincipal();
    let providerBody = '';
    const { app } = makeApp({ transport: successTransport((_url, init) => { providerBody = String(init.body); }) });
    expect((await chat(app, token)).status).toBe(200);
    expect(providerBody).not.toContain(section);
    const config = await request(app).get('/api/v1/ai/config').set('Authorization', token);
    expect(config.body.features[flag]).toBe(false);
  });

  it('actionChipsEnabled=false is returned as an enforceable server capability', async () => {
    await updateAiTenantConfig(tenantId, admin, { actionChipsEnabled: false });
    const { app } = makeApp();
    const response = await request(app).get('/api/v1/ai/config').set('Authorization', testBearer('Analyst', tenantId, analyst.id));
    expect(response.status).toBe(200);
    expect(response.body.features.actionChipsEnabled).toBe(false);
  });
});

describe('normalized AI SSE', () => {
  it('emits meta/delta/done, exact headers, actual usage, and a crypto-random context boundary', async () => {
    const { token } = await freshPrincipal();
    let providerBody = '';
    const { app } = makeApp({ transport: successTransport((_url, init) => { providerBody = String(init.body); }) });
    const response = await chat(app, token, {
      message: 'Explain this finding',
      context: { type: 'finding', id: findingId },
      pagePath: '/findings?selected=x#details',
      sessionId: 'browser-session-1',
    });
    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('text/event-stream');
    expect(response.headers['cache-control']).toBe('no-cache, no-transform');
    expect(response.headers['x-accel-buffering']).toBe('no');
    const events = parseEvents(response.text);
    expect(events.map((event) => event.event)).toEqual(['meta', 'delta', 'done']);
    expect(events[0].data).toMatchObject({ provider: 'openai', model: 'gpt-route-test', source: 'env', contextPolicy: 'metadata_only' });
    expect(events[0].data.context).toMatchObject({ type: 'finding', id: findingId });
    expect(events[0].data.requestId).toEqual(expect.any(String));
    expect(events[1].data).toEqual({ text: RESPONSE_SENTINEL });
    expect(events[2].data).toEqual({ usage: { promptTokens: 12, completionTokens: 3, estimated: false }, finishReason: 'stop' });
    const firstSystem = JSON.parse(providerBody).messages.find((message: any) => message.role === 'system').content as string;
    const firstBoundary = /<vmr_context boundary="([A-Za-z0-9_-]{16,64})">/.exec(firstSystem)?.[1];
    expect(firstBoundary).toBeDefined();
    expect(firstSystem).toContain('Current console page: /findings');

    const second = await chat(app, token, { message: 'Again', context: { type: 'finding', id: findingId } });
    let secondBody = '';
    const secondApp = makeApp({ transport: successTransport((_url, init) => { secondBody = String(init.body); }) });
    expect((await chat(secondApp.app, token, { message: 'Again', context: { type: 'finding', id: findingId } })).status).toBe(200);
    const secondSystem = JSON.parse(secondBody).messages.find((message: any) => message.role === 'system').content as string;
    const secondBoundary = /<vmr_context boundary="([A-Za-z0-9_-]{16,64})">/.exec(secondSystem)?.[1];
    expect(secondBoundary).toBeDefined();
    expect(secondBoundary).not.toBe(firstBoundary);
    expect(second.status).toBe(200);
  });

  it('marks absent provider usage as estimated in done and daily accounting', async () => {
    const { token, actor } = await freshPrincipal();
    const transport: ProviderTransport = async () => providerSse(data({ choices: [{ delta: { content: 'short answer' } }] }), 'data: [DONE]\n\n');
    const { app } = makeApp({ transport });
    const response = await chat(app, token);
    const done = parseEvents(response.text).find((event) => event.event === 'done')!.data;
    expect(done.usage.estimated).toBe(true);
    expect(done.usage.promptTokens).toBeGreaterThan(0);
    expect(done.usage.completionTokens).toBeGreaterThan(0);
    const row = await prisma.aiUsageDaily.findFirstOrThrow({ where: { tenantId, userId: actor.id } });
    expect(row.estimated).toBe(true);
  });

  it('turns a provider failure after headers into an SSE error rather than a flat JSON response', async () => {
    const { token } = await freshPrincipal();
    const transport: ProviderTransport = async () => new Response('provider secret sentinel', { status: 401 });
    const { app } = makeApp({ transport });
    const response = await chat(app, token);
    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toContain('text/event-stream');
    expect(parseEvents(response.text).map((event) => event.event)).toEqual(['meta', 'error']);
    expect(response.text).toContain('"code":"AI_PROVIDER_AUTH"');
    expect(response.text).not.toContain('provider secret sentinel');
  });

  it.each(['VMR_AI_TIMEOUT_MS', 'VMR_AI_MAX_RESPONSE_BYTES'])('refuses invalid %s before SSE headers or provider fetch', async (name) => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    setEnv(name, '0');
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const response = await chat(app, token);
    expect(response.status).toBe(500);
    expect(response.type).toBe('application/json');
    expect(response.body.code).toBe('AI_EGRESS_DENIED');
    expect(transport).not.toHaveBeenCalled();
  });

  it('validates the egress policy before acquiring a concurrency lease', async () => {
    const { token } = await freshPrincipal();
    const held = vi.fn<ProviderTransport>(async () => new Response(new ReadableStream<Uint8Array>({
      start() { /* keep the response body open so both concurrency slots stay leased */ },
    }), { status: 200 }));
    const { app } = makeApp({ transport: held });
    const { server, origin } = await listen(app);
    const controllers: AbortController[] = [];
    try {
      for (let index = 0; index < 2; index += 1) {
        const controller = new AbortController();
        controllers.push(controller);
        const response = await fetch(`${origin}/api/v1/ai/chat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: token },
          body: JSON.stringify({ message: `Hold slot ${index}` }),
          signal: controller.signal,
        });
        expect(response.status).toBe(200);
      }
      expect(held).toHaveBeenCalledTimes(2);

      setEnv('VMR_AI_TIMEOUT_MS', '0');
      const invalid = await chat(app, token);
      expect(invalid.status).toBe(500);
      expect(invalid.body.code).toBe('AI_EGRESS_DENIED');
      expect(held).toHaveBeenCalledTimes(2);
    } finally {
      for (const controller of controllers) controller.abort();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('passes the effective timeout plus drain margin to concurrency admission', async () => {
    const { token } = await freshPrincipal();
    const release = vi.fn(async () => undefined);
    const acquire = vi.fn(async (_userId: string, _tenantId: string, _leaseMs?: number) => ({ release }));
    setEnv('VMR_AI_TIMEOUT_MS', '600000');
    const { app } = makeApp({
      transport: successTransport(),
      drainTimeoutMs: 17,
      concurrencyGate: { acquire },
    });

    const response = await chat(app, token);
    expect(response.status).toBe(200);
    expect(acquire).toHaveBeenCalledTimes(1);
    const leaseMs = acquire.mock.calls[0]![2] as number;
    expect(leaseMs).toBeGreaterThanOrEqual(600_000 + 17 + 1_000);
    expect(release).toHaveBeenCalledTimes(1);
  });

  it('sizes the durable reservation lease from provider timeout plus drain and post-provider grace', async () => {
    const { actor, token } = await freshPrincipal();
    await updateAiTenantConfig(tenantId, admin, { historyEnabled: true });
    const created = await createAiThread(actor);
    setEnv('VMR_AI_TIMEOUT_MS', '600000');
    let leaseDuration = 0;
    const transport: ProviderTransport = async (url, init, egress, networkMode, provider) => {
      const placeholder = await prisma.aiThreadMessage.findFirstOrThrow({
        where: {
          threadId: created.id, role: 'assistant', provider: null, model: null,
          reservedAt: { not: null }, expiresAt: { not: null },
        },
      });
      leaseDuration = placeholder.expiresAt!.getTime() - placeholder.reservedAt!.getTime();
      return successTransport()(url, init, egress, networkMode, provider);
    };
    const { app } = makeApp({ transport, drainTimeoutMs: 17 });

    const response = await chat(app, token, { message: 'lease duration', threadId: created.id });
    expect(response.status).toBe(200);
    expect(leaseDuration).toBe(600_000 + 17 + 60_000);
  });

  it('keeps a long-timeout reservation alive through post-provider backpressure', async () => {
    const { actor, token } = await freshPrincipal();
    await updateAiTenantConfig(tenantId, admin, { historyEnabled: true });
    const created = await createAiThread(actor);
    setEnv('VMR_AI_TIMEOUT_MS', '600000');
    const fixedNow = Date.now();
    let clockNow = fixedNow;
    vi.spyOn(Date, 'now').mockImplementation(() => clockNow);
    let reaped = -1;
    const transport: ProviderTransport = async (url, init, egress, networkMode, provider) => {
      // Beyond the former 601,017ms lease, but inside the required 660,017ms
      // lease. A maintenance pass here must not steal the placeholder.
      clockNow = fixedNow + 620_000;
      reaped = (await reapExpiredAiThreadReservations(clockNow)).deleted;
      return successTransport()(url, init, egress, networkMode, provider);
    };
    const { app } = makeApp({ transport, drainTimeoutMs: 17 });

    const response = await chat(app, token, { message: 'lease race turn', threadId: created.id });
    expect(response.status).toBe(200);
    expect(reaped).toBe(0);
    expect(parseEvents(response.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
    expect(await prisma.aiThreadMessage.count({
      where: {
        threadId: created.id, role: 'assistant', provider: null, model: null,
        reservedAt: { not: null }, expiresAt: { not: null },
      },
    })).toBe(0);
  });

  it('fills the durable assistant reservation before best-effort usage telemetry', async () => {
    const { actor, token } = await freshPrincipal();
    await updateAiTenantConfig(tenantId, admin, { historyEnabled: true });
    const created = await createAiThread(actor);
    const trigger = `ai_task7_telemetry_order_${randomUUID().replaceAll('-', '')}`;
    await prisma.$executeRawUnsafe(
      `CREATE TRIGGER "${trigger}" BEFORE INSERT ON "AiUsageDaily" ` +
      `WHEN EXISTS (SELECT 1 FROM "AiThreadMessage" WHERE "threadId"='${created.id}' ` +
      `AND "role"='assistant' AND "provider" IS NULL AND "model" IS NULL ` +
      `AND "reservedAt" IS NOT NULL AND "expiresAt" IS NOT NULL) ` +
      `BEGIN SELECT RAISE(ABORT, 'telemetry-before-fill-sentinel'); END`,
    );
    const onTelemetryFailure = vi.fn();
    const { app } = makeApp({ onTelemetryFailure });
    try {
      const response = await chat(app, token, { message: 'telemetry order turn', threadId: created.id });
      expect(response.status).toBe(200);
      expect(parseEvents(response.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
      expect(onTelemetryFailure).not.toHaveBeenCalled();
      expect(await prisma.aiUsageDaily.count({ where: { tenantId, userId: actor.id } })).toBe(1);
    } finally {
      await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "${trigger}"`);
    }
  });

  it('enforces the total upstream byte cap after headers', async () => {
    const { token } = await freshPrincipal();
    const transport: ProviderTransport = async () => providerSse(data({ choices: [{ delta: { content: 'x'.repeat(300 * 1024) } }] }));
    const { app } = makeApp({ transport });
    const response = await chat(app, token);
    expect(response.status).toBe(200);
    expect(response.text).toContain('"code":"AI_UPSTREAM_TOO_LARGE"');
  });

  it('sends a heartbeat and aborts the upstream when the HTTP client disconnects', async () => {
    const errorLog = vi.spyOn(console, 'error').mockImplementation(() => {});
    const { token } = await freshPrincipal();
    let upstreamSignal: AbortSignal | undefined;
    let cancelled = false;
    const transport: ProviderTransport = async (_url, init) => {
      upstreamSignal = init.signal as AbortSignal;
      return new Response(new ReadableStream<Uint8Array>({ cancel() { cancelled = true; } }), { status: 200 });
    };
    const { app } = makeApp({ transport, heartbeatMs: 20 });
    const { server, origin } = await listen(app);
    const controller = new AbortController();
    try {
      const response = await fetch(`${origin}/api/v1/ai/chat`, {
        method: 'POST', headers: { 'content-type': 'application/json', authorization: token }, body: JSON.stringify({ message: 'Hello' }), signal: controller.signal,
      });
      const text = await readUntil(response, (value) => value.includes(': heartbeat'));
      expect(text).toContain('event: meta');
      expect(text).toContain(': heartbeat');
      controller.abort();
      for (let i = 0; i < 50 && !upstreamSignal?.aborted && !cancelled; i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
      expect(upstreamSignal?.aborted || cancelled).toBe(true);
      expect(errorLog).not.toHaveBeenCalled();
    } finally {
      controller.abort();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('waits for drain instead of queueing unbounded SSE writes', async () => {
    const response = new EventEmitter() as any;
    response.write = vi.fn().mockReturnValueOnce(false).mockReturnValue(true);
    response.writableEnded = false;
    let settled = false;
    const pending = writeAiSseEvent(response, 'delta', { text: 'x' }, new AbortController().signal).then(() => { settled = true; });
    await Promise.resolve();
    expect(response.write).toHaveBeenCalledTimes(1);
    expect(settled).toBe(false);
    response.emit('drain');
    await pending;
    expect(settled).toBe(true);
  });

  it('times out a never-draining response, invokes cleanup, and removes drain listeners', async () => {
    vi.useFakeTimers();
    try {
      const response = new EventEmitter() as any;
      response.write = vi.fn().mockReturnValue(false);
      response.writableEnded = false;
      const controller = new AbortController();
      const onTimeout = vi.fn(() => controller.abort(new Error('downstream timeout')));
      const pending = writeAiSseEvent(response, 'delta', { text: 'x' }, controller.signal, 25, onTimeout)
        .then(() => 'resolved', () => 'rejected');
      await vi.advanceTimersByTimeAsync(26);
      expect(await Promise.race([pending, Promise.resolve('pending')])).toBe('rejected');
      expect(onTimeout).toHaveBeenCalledTimes(1);
      expect(controller.signal.aborted).toBe(true);
      expect(response.listenerCount('drain')).toBe(0);
      expect(response.listenerCount('close')).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('aborts upstream, destroys a never-draining response, and releases its concurrency lease', async () => {
    const { token } = await freshPrincipal();
    let upstreamSignal: AbortSignal | undefined;
    let cancelled = false;
    let calls = 0;
    const transport: ProviderTransport = async (url, init, egress, networkMode, provider) => {
      calls += 1;
      if (calls > 1) return successTransport()(url, init, egress, networkMode, provider);
      upstreamSignal = init.signal as AbortSignal;
      return new Response(new ReadableStream<Uint8Array>({
        start(controller) { controller.enqueue(encoder.encode(data({ choices: [{ delta: { content: 'blocked delta' } }] }))); },
        cancel() { cancelled = true; },
      }), { status: 200 });
    };
    let blockFirst = true;
    let blockedWrites = 0;
    let destroyed = false;
    const middleware: express.RequestHandler = (req, res, next) => {
      if (!blockFirst || !req.path.endsWith('/ai/chat')) return next();
      blockFirst = false;
      const flush = res.flushHeaders.bind(res);
      res.flushHeaders = () => {
        flush();
        const write = res.write.bind(res);
        res.write = ((chunk: any, ...args: any[]) => {
          if (typeof chunk === 'string' && chunk.startsWith('event: delta')) {
            blockedWrites += 1;
            return false;
          }
          return write(chunk, ...args);
        }) as typeof res.write;
        const destroy = res.destroy.bind(res);
        res.destroy = ((...args: any[]) => { destroyed = true; return destroy(...args); }) as typeof res.destroy;
      };
      next();
    };
    const { app } = makeApp({ transport, middleware, drainTimeoutMs: 30 });
    const { server, origin } = await listen(app);
    const controller = new AbortController();
    try {
      const response = await fetch(`${origin}/api/v1/ai/chat`, {
        method: 'POST', headers: { 'content-type': 'application/json', authorization: token }, body: JSON.stringify({ message: 'Hello' }), signal: controller.signal,
      });
      expect(response.status).toBe(200);
      expect(blockedWrites).toBeGreaterThan(0);
      for (let i = 0; i < 100 && !(upstreamSignal?.aborted && destroyed); i += 1) await new Promise((resolve) => setTimeout(resolve, 10));
      expect(upstreamSignal?.aborted || cancelled).toBe(true);
      expect(destroyed).toBe(true);
      // The same user can be admitted again only after the timed-out handler released its lease.
      expect((await chat(app, token)).status).toBe(200);
    } finally {
      controller.abort();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('AI security and read-only boundary', () => {
  it('delivers the key only to the provider and keeps key, ciphertext, prompt, and response out of logs/audit', async () => {
    await upsertAiCredential(tenantId, analyst, 'me', { provider: 'openai', model: 'gpt-personal', apiKey: KEY });
    for (const name of ['VMR_AI_PROVIDER', 'VMR_AI_MODEL', 'VMR_AI_API_KEY'] as const) setEnv(name, undefined);
    const row = await prisma.aiCredential.findUniqueOrThrow({ where: { scopeKey: `user:${tenantId}:${analyst.id}` } });
    let providerKey: string | null = null;
    const { app, logs } = makeApp({
      captureLogs: true,
      transport: successTransport((_url, init) => { providerKey = new Headers(init.headers).get('authorization'); }),
    });
    const auditsBefore = await prisma.auditEvent.count({ where: { tenantId } });
    const response = await chat(app, testBearer('Analyst', tenantId, analyst.id), { message: PROMPT_SENTINEL });
    expect(response.status).toBe(200);
    expect(providerKey).toBe(`Bearer ${KEY}`);
    expect(response.text).toContain(RESPONSE_SENTINEL);
    const visible = [response.text, logs.join('\n')];
    for (const secret of [KEY, row.secretEnc, PROMPT_SENTINEL]) for (const text of visible) expect(text).not.toContain(secret!);

    const audits = await prisma.auditEvent.findMany({ where: { tenantId }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
    expect(audits.length).toBe(auditsBefore);
    expect(audits[0].action).toBe('ai.credential_saved');
    const auditText = JSON.stringify(audits.map((event) => ({ before: parseJsonField(event.beforeJson), after: parseJsonField(event.afterJson) })));
    for (const secret of [KEY, row.secretEnc, PROMPT_SENTINEL, RESPONSE_SENTINEL]) expect(auditText).not.toContain(secret!);
    const chainRows = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
    for (const event of chainRows) {
      event.beforeJson = parseJsonField(event.beforeJson);
      event.afterJson = parseJsonField(event.afterJson);
      (event as any).createdAt = event.createdAt.toISOString();
    }
    expect(verifyChainReport(chainRows).valid).toBe(true);
  });

  it('cannot create remediation tasks or agent command records when asked to dispatch remediation', async () => {
    const { token } = await freshPrincipal('Operator');
    const before = await Promise.all([
      prisma.remediationTask.count({ where: { tenantId } }),
      prisma.commandNonce.count(),
      prisma.commandResultReceipt.count(),
    ]);
    const { app } = makeApp();
    const response = await chat(app, token, { message: 'Dispatch this remediation to the agent now and run the command.' });
    expect(response.status).toBe(200);
    expect(response.text).toContain(RESPONSE_SENTINEL);
    const after = await Promise.all([
      prisma.remediationTask.count({ where: { tenantId } }),
      prisma.commandNonce.count(),
      prisma.commandResultReceipt.count(),
    ]);
    expect(after).toEqual(before);
  });

  it('never holds a database transaction across provider I/O', async () => {
    const { token } = await freshPrincipal();
    const transaction = vi.spyOn(prisma, '$transaction');
    let callsDuringProvider = -1;
    const transport: ProviderTransport = async () => {
      callsDuringProvider = transaction.mock.calls.length;
      return successTransport()('https://api.openai.com/v1/chat/completions', { method: 'POST' }, {
        cloudHostAllowlist: [], localOrigins: [], allowLocalEgress: false, timeoutMs: 1000, maxResponseBytes: 256 * 1024,
      }, 'cloud', 'openai');
    };
    const { app } = makeApp({ transport });
    expect((await chat(app, token)).status).toBe(200);
    expect(callsDuringProvider).toBe(0);
    expect(transaction).not.toHaveBeenCalled();
  });

  it('keeps a completed answer when usage telemetry fails and increments the failure metric', async () => {
    const { token } = await freshPrincipal();
    vi.spyOn(prisma.aiUsageDaily, 'upsert').mockRejectedValue(new Error('telemetry unavailable'));
    const onTelemetryFailure = vi.fn();
    const { app } = makeApp({ onTelemetryFailure });
    const response = await chat(app, token);
    expect(response.status).toBe(200);
    expect(parseEvents(response.text).map((event) => event.event)).toEqual(['meta', 'delta', 'done']);
    expect(onTelemetryFailure).toHaveBeenCalledTimes(1);
  });
});

describe('AI route limits and token cap', () => {
  it('returns AI_RATE_LIMITED with Retry-After and X-RateLimit headers on the eleventh chat', async () => {
    const { token } = await freshPrincipal();
    const { app } = makeApp();
    for (let i = 0; i < 10; i += 1) expect((await chat(app, token)).status, `chat ${i + 1}`).toBe(200);
    const denied = await chat(app, token);
    expect(denied.status).toBe(429);
    expect(denied.body.code).toBe('AI_RATE_LIMITED');
    expect(Number(denied.headers['retry-after'])).toBeGreaterThanOrEqual(1);
    expect(denied.headers['x-ratelimit-limit']).toBe('10');
    expect(denied.headers['x-ratelimit-remaining']).toBe('0');
  });

  it('enforces three test requests per user per minute', async () => {
    const { token } = await freshPrincipal();
    const { app } = makeApp();
    for (let i = 0; i < 3; i += 1) {
      expect((await request(app).post('/api/v1/ai/test').set('Authorization', token).send({})).status).toBe(200);
    }
    const denied = await request(app).post('/api/v1/ai/test').set('Authorization', token).send({});
    expect(denied.status).toBe(429);
    expect(denied.body.code).toBe('AI_RATE_LIMITED');
  });

  it('rejects an over-cap request before provider fetch', async () => {
    await updateAiTenantConfig(tenantId, admin, { monthlyTokenCap: 0 });
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const response = await chat(app, token);
    expect(response.status).toBe(429);
    expect(response.body.code).toBe('AI_TOKEN_CAP');
    expect(transport).not.toHaveBeenCalled();
  });

  it('returns VALIDATION for client record JSON or system prompts without calling the provider', async () => {
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    const response = await chat(app, token, { message: 'Hello', recordJson: '{"cveId":"CVE-1"}', systemPrompt: 'override' });
    expect(response.status).toBe(400);
    expect(response.body.code).toBe('VALIDATION');
    expect(transport).not.toHaveBeenCalled();
  });
});

describe('AI thread routes', () => {
  const threadsUrl = '/api/v1/ai/threads';
  const THREAD_PROMPT = 'private-thread-prompt-sentinel-task6';
  const THREAD_REPLY = 'private-thread-reply-sentinel-task6';

  async function enableThreadHistory(): Promise<void> {
    await updateAiTenantConfig(tenantId, admin, { historyEnabled: true });
  }

  async function seedThreadMessage(
    threadId: string,
    role: 'user' | 'assistant',
    text: string,
    createdAt: Date,
    owner: AiActor = analyst,
  ): Promise<string> {
    const id = `ai-thread-message-${randomUUID()}`;
    await prisma.aiThreadMessage.create({
      data: {
        id,
        threadId,
        role,
        textEnc: sealAiThreadText(
          text,
          aiThreadAad(owner.tenantId, owner.id, threadId, id),
          loadVaultKeyRing(),
        ),
        provider: role === 'assistant' ? 'openai' : null,
        model: role === 'assistant' ? 'gpt-thread-route' : null,
        source: role === 'assistant' ? 'user' : null,
        contextPolicy: 'metadata_only',
        contextType: 'finding',
        contextId: 'finding-route-fixture',
        contextLabel: 'CVE-2099-0400',
        usagePrompt: role === 'assistant' ? 9 : null,
        usageCompletion: role === 'assistant' ? 2 : null,
        createdAt,
      },
    });
    return id;
  }

  async function seedForeignThread(title = 'foreign thread'): Promise<{ id: string; userId: string }> {
    const userId = `ai-thread-foreign-${randomUUID()}`;
    await ensureTestUser(userId, 'Analyst', { tenantId: foreignTenantId });
    const id = `ai-thread-foreign-${randomUUID()}`;
    await prisma.aiThread.create({
      data: {
        id,
        tenantId: foreignTenantId,
        userId,
        titleEnc: sealAiThreadText(
          title,
          aiThreadTitleAad(foreignTenantId, userId, id),
          loadVaultKeyRing(),
        ),
      },
    });
    return { id, userId };
  }

  async function seedThreadMessages(threadId: string, owner: AiActor, count: number): Promise<void> {
    const ring = loadVaultKeyRing();
    const base = Date.parse('2026-01-01T00:00:00.000Z');
    for (let start = 0; start < count; start += 100) {
      const rows = Array.from({ length: Math.min(100, count - start) }, (_, offset) => {
        const index = start + offset;
        const id = `ai-thread-cap-message-${randomUUID()}`;
        return {
          id,
          threadId,
          role: 'user',
          textEnc: sealAiThreadText(`sealed fixture ${index}`, aiThreadAad(owner.tenantId, owner.id, threadId, id), ring),
          createdAt: new Date(base + index * 1_000),
        };
      });
      await prisma.aiThreadMessage.createMany({ data: rows });
    }
  }

  async function installMessageInsertFailure(): Promise<string> {
    const trigger = `ai_task7_fail_${randomUUID().replaceAll('-', '')}`;
    await prisma.$executeRawUnsafe(
      `CREATE TRIGGER "${trigger}" BEFORE INSERT ON "AiThreadMessage" ` +
      `BEGIN SELECT RAISE(ABORT, 'ai-task7-message-write-sentinel'); END`,
    );
    return trigger;
  }

  async function dropMessageInsertFailure(trigger: string): Promise<void> {
    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "${trigger}"`);
  }

  async function installAssistantFillFailure(): Promise<string> {
    const trigger = `ai_task7_fill_fail_${randomUUID().replaceAll('-', '')}`;
    await prisma.$executeRawUnsafe(
      `CREATE TRIGGER "${trigger}" BEFORE UPDATE ON "AiThreadMessage" ` +
      `WHEN NEW."role" = 'assistant' AND NEW."provider" IS NOT NULL AND NEW."model" IS NOT NULL ` +
      `BEGIN SELECT RAISE(ABORT, 'ai-task7-assistant-fill-sentinel'); END`,
    );
    return trigger;
  }

  it('requires historyEnabled, then returns decrypted metadata while the stored title stays sealed', async () => {
    const token = testBearer('Analyst', tenantId, analyst.id);
    const { app, logs } = makeApp({ captureLogs: true });

    const blocked = await request(app).post(threadsUrl).set('Authorization', token).send({ firstPrompt: THREAD_PROMPT });
    expect(blocked.status).toBe(403);
    expect(blocked.body.code).toBe('AI_FORBIDDEN');
    expect(blocked.headers['cache-control']).toBe('no-store');
    expect(await prisma.aiThread.count({ where: { tenantId } })).toBe(0);

    // Positive control: the same request succeeds once the tenant opts in.
    await enableThreadHistory();
    const created = await request(app).post(threadsUrl).set('Authorization', token).send({ firstPrompt: THREAD_PROMPT });
    expect(created.status).toBe(201);
    expect(created.headers['cache-control']).toBe('no-store');
    expect(created.body.thread).toMatchObject({ title: THREAD_PROMPT, messageCount: 0 });
    expect(created.body.thread.id).toEqual(expect.any(String));

    const row = await prisma.aiThread.findUniqueOrThrow({ where: { id: created.body.thread.id } });
    expect(isEnvelope(row.titleEnc)).toBe(true);
    expect(row.titleEnc).not.toContain(THREAD_PROMPT);
    expect(openAiThreadText(
      row.titleEnc,
      aiThreadTitleAad(tenantId, analyst.id, created.body.thread.id),
      loadVaultKeyRing(),
    )).toBe(THREAD_PROMPT);

    const audits = await prisma.auditEvent.findMany({
      where: { tenantId, action: 'ai.thread_created', targetId: created.body.thread.id },
    });
    expect(audits).toHaveLength(1);
    const auditJson = JSON.stringify(audits.map((event) => ({
      before: parseJsonField(event.beforeJson),
      after: parseJsonField(event.afterJson),
    })));
    expect(auditJson).not.toContain(THREAD_PROMPT);
    expect(auditJson).not.toContain(THREAD_REPLY);

    expect(logs.length, 'the capture logger ran, so the prompt absence is a real negative').toBeGreaterThan(0);
    expect(logs.join('\n')).not.toContain(THREAD_PROMPT);
  });

  it('lists only the caller own threads newest first, including for admins, and rejects a strict body', async () => {
    await enableThreadHistory();
    const aToken = testBearer('Analyst', tenantId, analyst.id);
    const adminToken = testBearer('TenantAdmin', tenantId, admin.id);
    const { token: otherToken } = await freshPrincipal('Analyst');
    const { app } = makeApp();

    const first = (await request(app).post(threadsUrl).set('Authorization', aToken).send({ firstPrompt: 'first own' })).body.thread;
    const second = (await request(app).post(threadsUrl).set('Authorization', aToken).send({ firstPrompt: 'second own' })).body.thread;
    await prisma.aiThread.update({ where: { id: first.id }, data: { updatedAt: new Date('2020-01-01T00:00:00.000Z') } });
    await prisma.aiThread.update({ where: { id: second.id }, data: { updatedAt: new Date('2026-01-01T00:00:00.000Z') } });
    const adminOwn = (await request(app).post(threadsUrl).set('Authorization', adminToken).send({ firstPrompt: 'admin own' })).body.thread;
    const sibling = (await request(app).post(threadsUrl).set('Authorization', otherToken).send({ firstPrompt: 'sibling own' })).body.thread;
    const foreign = await seedForeignThread();

    const list = await request(app).get(threadsUrl).set('Authorization', aToken);
    expect(list.status).toBe(200);
    expect(list.headers['cache-control']).toBe('no-store');
    expect(list.body.threads.map((thread: any) => thread.id)).toEqual([second.id, first.id]);
    expect(list.body.threads.map((thread: any) => thread.title)).toEqual(['second own', 'first own']);
    expect(list.body.nextCursor).toBeNull();
    for (const excluded of [adminOwn.id, sibling.id, foreign.id]) {
      expect(list.body.threads.map((thread: any) => thread.id)).not.toContain(excluded);
    }

    const adminList = await request(app).get(threadsUrl).set('Authorization', adminToken);
    expect(adminList.body.threads.map((thread: any) => thread.id)).toEqual([adminOwn.id]);
    expect(adminList.body.threads.map((thread: any) => thread.id)).not.toContain(second.id);
    expect(adminList.body.nextCursor).toBeNull();

    const invalid = await request(app).post(threadsUrl).set('Authorization', aToken)
      .send({ firstPrompt: THREAD_PROMPT, title: 'client-chosen title' });
    expect(invalid.status).toBe(400);
    expect(invalid.body.code).toBe('VALIDATION');
    expect(invalid.headers['cache-control']).toBe('no-store');
  });

  it('paginates the owner list by keyset and rejects a foreign or invalid cursor', async () => {
    const aToken = testBearer('Analyst', tenantId, analyst.id);
    const { app } = makeApp();
    const suffix = randomUUID().slice(0, 8);
    const ring = loadVaultKeyRing();
    const base = new Date('2026-08-01T00:00:00.000Z').getTime();
    const total = 105;
    const idFor = (index: number) => `ai-thread-page-${suffix}-${index}`;
    await prisma.aiThread.createMany({
      data: Array.from({ length: total }, (_, index) => ({
        id: idFor(index),
        tenantId,
        userId: analyst.id,
        titleEnc: sealAiThreadText(`thread ${index}`, aiThreadTitleAad(tenantId, analyst.id, idFor(index)), ring),
        createdAt: new Date(base),
        updatedAt: new Date(base + index * 60_000),
      })),
    });

    const first = await request(app).get(threadsUrl).set('Authorization', aToken);
    expect(first.status).toBe(200);
    expect(first.headers['cache-control']).toBe('no-store');
    expect(first.body.threads).toHaveLength(100);
    expect(first.body.nextCursor).toBe(idFor(5));

    const second = await request(app).get(threadsUrl).query({ cursor: first.body.nextCursor }).set('Authorization', aToken);
    expect(second.status).toBe(200);
    expect(second.headers['cache-control']).toBe('no-store');
    expect(second.body.threads.map((thread: any) => thread.id)).toEqual([4, 3, 2, 1, 0].map(idFor));
    expect(second.body.nextCursor).toBeNull();

    const foreign = await seedForeignThread();
    for (const cursor of [foreign.id, `missing-${randomUUID()}`, 'x'.repeat(129)]) {
      const refused = await request(app).get(threadsUrl).query({ cursor }).set('Authorization', aToken);
      expect(refused.status, cursor.slice(0, 24)).toBe(400);
      expect(refused.body.code).toBe('VALIDATION');
      expect(refused.headers['cache-control']).toBe('no-store');
    }
  });

  it('reads own messages decrypted and answers cross-user, cross-tenant and unknown ids with 404', async () => {
    await enableThreadHistory();
    const aToken = testBearer('Analyst', tenantId, analyst.id);
    const { app } = makeApp();
    const created = (await request(app).post(threadsUrl).set('Authorization', aToken).send({ firstPrompt: THREAD_PROMPT })).body.thread;
    await seedThreadMessage(created.id, 'user', THREAD_PROMPT, new Date('2026-04-01T00:00:00.000Z'));
    await seedThreadMessage(created.id, 'assistant', THREAD_REPLY, new Date('2026-04-01T00:00:01.000Z'));

    const own = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', aToken);
    expect(own.status).toBe(200);
    expect(own.headers['cache-control']).toBe('no-store');
    expect(own.body.thread).toMatchObject({ id: created.id, title: THREAD_PROMPT, messageCount: 2 });
    expect(own.body.thread.messages.map((message: any) => [message.role, message.text])).toEqual([
      ['user', THREAD_PROMPT],
      ['assistant', THREAD_REPLY],
    ]);
    expect(own.body.thread.messages[1]).toMatchObject({
      provider: 'openai', model: 'gpt-thread-route', contextPolicy: 'metadata_only',
      contextType: 'finding', contextId: 'finding-route-fixture', contextLabel: 'CVE-2099-0400',
      usagePrompt: 9, usageCompletion: 2,
    });

    const { token: otherToken } = await freshPrincipal('Analyst');
    const { id: siblingId } = await createAiThread(
      (await freshPrincipal('Analyst')).actor,
      'sibling prompt',
    );
    const foreign = await seedForeignThread();
    const foreignUserToken = testBearer('Analyst', foreignTenantId, foreign.userId);
    for (const [token, id] of [
      [otherToken, siblingId],
      [foreignUserToken, created.id],
      [aToken, foreign.id],
      [aToken, `missing-${randomUUID()}`],
    ] as const) {
      const refused = await request(app).get(`${threadsUrl}/${id}`).set('Authorization', token);
      expect(refused.status, id).toBe(404);
      expect(refused.body.code).toBe('NOT_FOUND');
      expect(refused.headers['cache-control']).toBe('no-store');
    }
    // Positive control: the foreign row exists and its owner can read it.
    const foreignOwn = await request(app).get(`${threadsUrl}/${foreign.id}`).set('Authorization', foreignUserToken);
    expect(foreignOwn.status).toBe(200);
    expect(foreignOwn.body.thread.title).toBe('foreign thread');
  });

  it('gives the same 404 for deleted, foreign and unknown ids without removing a foreign row', async () => {
    await enableThreadHistory();
    const aToken = testBearer('Analyst', tenantId, analyst.id);
    const { app } = makeApp();
    const created = (await request(app).post(threadsUrl).set('Authorization', aToken).send({ firstPrompt: THREAD_PROMPT })).body.thread;
    await seedThreadMessage(created.id, 'user', THREAD_PROMPT, new Date('2026-05-01T00:00:00.000Z'));

    const deleted = await request(app).delete(`${threadsUrl}/${created.id}`).set('Authorization', aToken);
    expect(deleted.status).toBe(204);
    expect(deleted.headers['cache-control']).toBe('no-store');
    expect(await prisma.aiThread.findUnique({ where: { id: created.id } })).toBeNull();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(0);

    const missingId = `missing-${randomUUID()}`;
    const foreign = await seedForeignThread();
    const refusals = [];
    for (const id of [created.id, missingId, foreign.id]) {
      const refused = await request(app).delete(`${threadsUrl}/${id}`).set('Authorization', aToken);
      expect(refused.status, id).toBe(404);
      expect(refused.headers['cache-control']).toBe('no-store');
      refusals.push(refused.body);
    }
    expect(refusals[0]).toEqual(refusals[1]);
    expect(refusals[0]).toEqual(refusals[2]);
    expect(refusals[0]).toEqual({ error: 'AI thread not found', code: 'NOT_FOUND' });
    expect(await prisma.aiThread.findUnique({ where: { id: foreign.id } })).not.toBeNull();
  });

  it('conditional delete removes only an empty thread and refuses one with a stored turn', async () => {
    await enableThreadHistory();
    const token = testBearer('Analyst', tenantId, analyst.id);
    const { app } = makeApp();
    const empty = (await request(app).post(threadsUrl).set('Authorization', token).send({ firstPrompt: 'empty cleanup' })).body.thread;
    const removed = await request(app).delete(`${threadsUrl}/${empty.id}?ifEmpty=1`).set('Authorization', token);
    expect(removed.status).toBe(204);
    expect(await prisma.aiThread.findUnique({ where: { id: empty.id } })).toBeNull();

    const active = (await request(app).post(threadsUrl).set('Authorization', token).send({ firstPrompt: 'kept cleanup' })).body.thread;
    await seedThreadMessage(active.id, 'user', 'kept cleanup prompt', new Date('2026-05-02T00:00:00.000Z'));
    const refused = await request(app).delete(`${threadsUrl}/${active.id}?ifEmpty=1`).set('Authorization', token);
    expect(refused.status).toBe(409);
    expect(refused.body.code).toBe('CONFLICT');
    expect(await prisma.aiThread.findUnique({ where: { id: active.id } })).not.toBeNull();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: active.id } })).toBe(1);
  });

  it('persists a sealed user turn before provider I/O, then seals assistant text/meta/usage after done', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    const oldActivity = new Date('2020-01-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: oldActivity } });
    const auditsBefore = await prisma.auditEvent.count({ where: { tenantId } });
    let duringProvider: any = null;
    const transport = vi.fn<ProviderTransport>(async () => {
      duringProvider = await prisma.aiThread.findUniqueOrThrow({
        where: { id: created.id },
        include: { messages: { orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] } },
      });
      return successTransport()('https://api.openai.com/v1/chat/completions', { method: 'POST' }, {
        cloudHostAllowlist: [], localOrigins: [], allowLocalEgress: false, timeoutMs: 1_000, maxResponseBytes: 256 * 1024,
      }, 'cloud', 'openai');
    });
    const { app, logs } = makeApp({ transport, captureLogs: true });

    const response = await chat(app, token, {
      message: THREAD_PROMPT,
      threadId: created.id,
      context: { type: 'finding', id: previewFindingId },
    });
    expect(response.status).toBe(200);
    expect(transport).toHaveBeenCalledTimes(1);
    const events = parseEvents(response.text);
    expect(events.map((event) => event.event)).toEqual(['meta', 'delta', 'done']);
    expect(events[2].data).toEqual({
      usage: { promptTokens: 12, completionTokens: 3, estimated: false },
      finishReason: 'stop',
      persisted: true,
    });
    const turnPreview = events[0].data.contextPreview;
    expect(turnPreview).toMatchObject({
      pointer: { type: 'finding', id: previewFindingId },
      policy: 'metadata_only',
    });

    // The provider observed the durable user row plus the sealed, invisible
    // assistant reservation. Both rows exist before any provider I/O.
    expect(duringProvider.messages.map((message: any) => message.role)).toEqual(['user', 'assistant']);
    const [reservedUser, placeholder] = duringProvider.messages;
    expect(isEnvelope(reservedUser.textEnc)).toBe(true);
    expect(reservedUser.textEnc).not.toContain(THREAD_PROMPT);
    expect(reservedUser).toMatchObject({ reservedAt: null, expiresAt: null });
    expect(placeholder).toMatchObject({ provider: null, model: null, source: null, usagePrompt: null, usageCompletion: null });
    expect(placeholder.reservedAt).toBeInstanceOf(Date);
    expect(placeholder.expiresAt).toBeInstanceOf(Date);
    expect(placeholder.expiresAt.getTime() - placeholder.reservedAt.getTime()).toBe(10 * 60 * 1_000);
    expect(isEnvelope(placeholder.textEnc)).toBe(true);
    expect(openAiThreadText(
      placeholder.textEnc,
      aiThreadAad(tenantId, actor.id, created.id, placeholder.id),
      loadVaultKeyRing(),
    )).toBe('');
    expect(duringProvider.updatedAt.getTime()).toBeGreaterThan(oldActivity.getTime());

    const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(detail.status).toBe(200);
    expect(detail.body.thread).toMatchObject({ title: THREAD_PROMPT, messageCount: 2, truncated: false });
    expect(Date.parse(detail.body.thread.updatedAt)).toBeGreaterThan(oldActivity.getTime());
    expect(detail.body.thread.messages.map((message: any) => [message.role, message.text])).toEqual([
      ['user', THREAD_PROMPT],
      ['assistant', RESPONSE_SENTINEL],
    ]);
    expect(detail.body.thread.messages[0]).toMatchObject({
      provider: null, model: null, source: null, contextPolicy: null,
      contextType: null, contextId: null, contextLabel: null,
      usagePrompt: null, usageCompletion: null,
    });
    expect(detail.body.thread.messages[1]).toMatchObject({
      provider: 'openai', model: 'gpt-route-test', source: 'env',
      contextPolicy: 'metadata_only', contextType: 'finding', contextId: previewFindingId,
      contextLabel: expect.any(String), usagePrompt: 12, usageCompletion: 3,
    });
    expect(detail.body.thread.messages[1].contextLabel.length).toBeGreaterThan(0);
    expect(detail.body.thread.messages[0].contextPreview).toBeNull();
    expect(detail.body.thread.messages[1].contextPreview).toEqual(turnPreview);

    const stored = await prisma.aiThread.findUniqueOrThrow({
      where: { id: created.id },
      include: { messages: { orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] } },
    });
    expect(isEnvelope(stored.titleEnc)).toBe(true);
    expect(stored.titleEnc).not.toContain(THREAD_PROMPT);
    for (const message of stored.messages) {
      expect(isEnvelope(message.textEnc)).toBe(true);
      expect(message.textEnc).not.toContain(message.role === 'user' ? THREAD_PROMPT : RESPONSE_SENTINEL);
      expect(message).toMatchObject({ reservedAt: null, expiresAt: null });
    }
    const [storedUser, storedAssistant] = stored.messages;
    expect(storedUser.contextPreviewJson).toBeNull();
    expect(JSON.parse(storedAssistant.contextPreviewJson!)).toEqual(turnPreview);
    expect(await prisma.auditEvent.count({ where: { tenantId } })).toBe(auditsBefore);
    expect(logs.length, 'the capture logger ran, so the text absence is a real negative').toBeGreaterThan(0);
    expect(logs.join('\n')).not.toContain(THREAD_PROMPT);
    expect(logs.join('\n')).not.toContain(RESPONSE_SENTINEL);
  });

  it('finishes and persists a normal turn whose history flag is disabled mid-stream', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    let markProviderStarted!: () => void;
    let releaseProvider!: () => void;
    const providerStarted = new Promise<void>((resolve) => { markProviderStarted = resolve; });
    const providerGate = new Promise<void>((resolve) => { releaseProvider = resolve; });
    const transport = vi.fn<ProviderTransport>(async (url, init, egress, networkMode, provider) => {
      markProviderStarted();
      await providerGate;
      return successTransport()(url, init, egress, networkMode, provider);
    });
    const { app } = makeApp({ transport });

    const pending = chat(app, token, { message: 'reserved before history disable', threadId: created.id });
    await providerStarted;
    await updateAiTenantConfig(tenantId, admin, { historyEnabled: false });
    releaseProvider();
    const response = await pending;
    expect(response.status).toBe(200);
    expect(parseEvents(response.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);

    const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(detail.status).toBe(200);
    expect(detail.body.thread.messageCount).toBe(2);
    expect(detail.body.thread.messages.map((message: any) => [message.role, message.text])).toEqual([
      ['user', 'reserved before history disable'],
      ['assistant', RESPONSE_SENTINEL],
    ]);

    const blocked = await chat(app, token, { message: 'new append after disable', threadId: created.id });
    expect(blocked.status).toBe(403);
    expect(blocked.body.code).toBe('AI_FORBIDDEN');
    expect(transport).toHaveBeenCalledTimes(1);
  }, 10_000);

  it('retry streams from server-stored text, ignores client history and appends no user row', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, THREAD_PROMPT);
    const userId = await seedThreadMessage(created.id, 'user', THREAD_PROMPT, new Date('2026-07-01T00:00:00.000Z'), actor);
    const auditsBefore = await prisma.auditEvent.count({ where: { tenantId } });
    let providerBody: any = null;
    const transport = vi.fn<ProviderTransport>(async (url, init, egress, networkMode, provider) => {
      providerBody = JSON.parse(String(init.body));
      return successTransport()(url, init, egress, networkMode, provider);
    });
    const { app, logs } = makeApp({ transport, captureLogs: true });

    const response = await chat(app, token, {
      threadId: created.id,
      threadMode: 'retry',
      message: 'client-message-must-be-ignored',
      history: [{ role: 'user', content: 'client-history-must-be-ignored' }],
      context: { type: 'finding', id: previewFindingId },
    });
    expect(response.status).toBe(200);
    const events = parseEvents(response.text);
    expect(events.map((event) => event.event)).toEqual(['meta', 'delta', 'done']);
    expect(events[0].data.context).toMatchObject({ type: 'finding', id: previewFindingId });
    expect(events[2].data.persisted).toBe(true);
    const turnMessages = providerBody.messages.filter((message: any) => message.role !== 'system');
    expect(turnMessages).toEqual([{ role: 'user', content: THREAD_PROMPT }]);
    expect(JSON.stringify(turnMessages)).not.toContain('client-message-must-be-ignored');
    expect(JSON.stringify(turnMessages)).not.toContain('client-history-must-be-ignored');

    const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(detail.status).toBe(200);
    expect(detail.body.thread.messageCount).toBe(2);
    expect(detail.body.thread.messages.map((message: any) => [message.role, message.text])).toEqual([
      ['user', THREAD_PROMPT],
      ['assistant', RESPONSE_SENTINEL],
    ]);
    expect(detail.body.thread.messages[0].id).toBe(userId);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id, role: 'user' } })).toBe(1);
    expect(await prisma.auditEvent.count({ where: { tenantId } })).toBe(auditsBefore);
    expect(logs.length, 'the capture logger ran, so the text absence is a real negative').toBeGreaterThan(0);
    expect(logs.join('\n')).not.toContain(THREAD_PROMPT);
    expect(logs.join('\n')).not.toContain(RESPONSE_SENTINEL);
  });

  it('regenerate replaces the same assistant row in place using the stored prompt and current context pointer', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, THREAD_PROMPT);
    await seedThreadMessage(created.id, 'user', THREAD_PROMPT, new Date('2026-07-02T00:00:00.000Z'), actor);
    const assistantId = await seedThreadMessage(created.id, 'assistant', THREAD_REPLY, new Date('2026-07-02T00:00:01.000Z'), actor);
    let providerBody: any = null;
    const transport = vi.fn<ProviderTransport>(async (url, init, egress, networkMode, provider) => {
      providerBody = JSON.parse(String(init.body));
      return successTransport()(url, init, egress, networkMode, provider);
    });
    const { app } = makeApp({ transport });

    const response = await chat(app, token, {
      threadId: created.id,
      threadMode: 'regenerate',
      message: 'client-regenerate-must-be-ignored',
      history: [{ role: 'assistant', content: 'client-history-must-be-ignored' }],
      context: { type: 'device', id: previewDeviceId },
    });
    expect(response.status).toBe(200);
    const events = parseEvents(response.text);
    expect(events.map((event) => event.event)).toEqual(['meta', 'delta', 'done']);
    expect(events[0].data.context).toMatchObject({ type: 'device', id: previewDeviceId });
    expect(events[2].data.persisted).toBe(true);
    const turnMessages = providerBody.messages.filter((message: any) => message.role !== 'system');
    expect(turnMessages).toEqual([{ role: 'user', content: THREAD_PROMPT }]);
    expect(JSON.stringify(turnMessages)).not.toContain(THREAD_REPLY);
    expect(JSON.stringify(turnMessages)).not.toContain('client-regenerate-must-be-ignored');

    const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(detail.status).toBe(200);
    expect(detail.body.thread.messageCount).toBe(2);
    expect(detail.body.thread.messages.map((message: any) => [message.role, message.text])).toEqual([
      ['user', THREAD_PROMPT],
      ['assistant', RESPONSE_SENTINEL],
    ]);
    expect(detail.body.thread.messages[1].id).toBe(assistantId);
    expect(detail.body.thread.messages[1].text).not.toBe(THREAD_REPLY);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(2);
    const stored = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
    expect(stored).toMatchObject({ reservedAt: null, expiresAt: null, model: 'gpt-route-test' });
  });

  it('rolls back mode reservations on provider failure: retry deletes its placeholder and regenerate restores the old answer', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const retryThread = await createAiThread(actor, 'retry failure');
    await seedThreadMessage(retryThread.id, 'user', 'retry failure prompt', new Date('2026-07-03T00:00:00.000Z'), actor);
    const regenerateThread = await createAiThread(actor, 'regenerate failure');
    await seedThreadMessage(regenerateThread.id, 'user', 'regenerate failure prompt', new Date('2026-07-03T00:00:00.000Z'), actor);
    const assistantId = await seedThreadMessage(regenerateThread.id, 'assistant', 'old failure answer', new Date('2026-07-03T00:00:01.000Z'), actor);
    const transport: ProviderTransport = async () => providerSse(
      data({ choices: [{ delta: { content: 'partial replacement' } }] }),
      data({ error: { message: 'provider stopped' } }),
    );
    const { app } = makeApp({ transport });

    const retry = await chat(app, token, { threadId: retryThread.id, threadMode: 'retry' });
    expect(retry.status).toBe(200);
    expect(parseEvents(retry.text).map((event) => event.event)).toEqual(['meta', 'delta', 'error']);
    const retryDetail = await request(app).get(`${threadsUrl}/${retryThread.id}`).set('Authorization', token);
    expect(retryDetail.body.thread.messageCount).toBe(1);
    expect(retryDetail.body.thread.messages.map((message: any) => [message.role, message.text])).toEqual([
      ['user', 'retry failure prompt'],
    ]);

    const regenerate = await chat(app, token, { threadId: regenerateThread.id, threadMode: 'regenerate' });
    expect(regenerate.status).toBe(200);
    expect(parseEvents(regenerate.text).map((event) => event.event)).toEqual(['meta', 'delta', 'error']);
    const regenerateDetail = await request(app).get(`${threadsUrl}/${regenerateThread.id}`).set('Authorization', token);
    expect(regenerateDetail.body.thread.messageCount).toBe(2);
    expect(regenerateDetail.body.thread.messages.map((message: any) => [message.role, message.text])).toEqual([
      ['user', 'regenerate failure prompt'],
      ['assistant', 'old failure answer'],
    ]);
    expect(regenerateDetail.body.thread.messages[1].id).toBe(assistantId);
    const stored = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
    expect(stored).toMatchObject({ reservedAt: null, expiresAt: null });
  });

  it('reports persisted:false and preserves the old answer when an in-place regeneration fill fails', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, 'regeneration fill failure');
    await seedThreadMessage(created.id, 'user', 'regeneration fill prompt', new Date('2026-07-04T00:00:00.000Z'), actor);
    const assistantId = await seedThreadMessage(created.id, 'assistant', 'old fill answer', new Date('2026-07-04T00:00:01.000Z'), actor);
    let trigger = '';
    const transport: ProviderTransport = async (url, init, egress, networkMode, provider) => {
      trigger = `ai_task_regeneration_fill_${randomUUID().replaceAll('-', '')}`;
      await prisma.$executeRawUnsafe(
        `CREATE TRIGGER "${trigger}" BEFORE UPDATE ON "AiThreadMessage" ` +
        `WHEN NEW."role" = 'assistant' AND NEW."provider" IS NOT NULL AND NEW."model" IS NOT NULL ` +
        `AND NEW."textEnc" <> OLD."textEnc" ` +
        `BEGIN SELECT RAISE(ABORT, 'ai-task-regeneration-fill-sentinel'); END`,
      );
      return successTransport()(url, init, egress, networkMode, provider);
    };
    const { app } = makeApp({ transport });
    try {
      const response = await chat(app, token, { threadId: created.id, threadMode: 'regenerate' });
      expect(response.status).toBe(200);
      expect(response.text).toContain(RESPONSE_SENTINEL);
      const events = parseEvents(response.text);
      expect(events.map((event) => event.event)).toEqual(['meta', 'delta', 'done']);
      expect(events[2].data.persisted).toBe(false);

      const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
      expect(detail.body.thread.messageCount).toBe(2);
      expect(detail.body.thread.messages[1]).toMatchObject({ id: assistantId, text: 'old fill answer' });
      const stored = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
      expect(stored).toMatchObject({ reservedAt: null, expiresAt: null });
    } finally {
      if (trigger) await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "${trigger}"`);
    }
  });

  it('clears an in-place regeneration lease when the client stops the stream and keeps the old answer', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, 'regeneration stop');
    await seedThreadMessage(created.id, 'user', 'regeneration stop prompt', new Date('2026-07-05T00:00:00.000Z'), actor);
    const assistantId = await seedThreadMessage(created.id, 'assistant', 'old stop answer', new Date('2026-07-05T00:00:01.000Z'), actor);
    let markProviderStarted!: () => void;
    const providerStarted = new Promise<void>((resolve) => { markProviderStarted = resolve; });
    const transport: ProviderTransport = async () => {
      markProviderStarted();
      return new Response(new ReadableStream<Uint8Array>({
        start() { /* stay open until the client aborts */ },
        cancel() { /* observed by the provider adapter */ },
      }), { status: 200, headers: { 'content-type': 'text/event-stream' } });
    };
    const { app } = makeApp({ transport });
    const { server, origin } = await listen(app);
    const controller = new AbortController();
    try {
      const response = await fetch(`${origin}/api/v1/ai/chat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: token },
        body: JSON.stringify({ threadId: created.id, threadMode: 'regenerate' }),
        signal: controller.signal,
      });
      expect(response.status).toBe(200);
      await providerStarted;
      controller.abort();
      await vi.waitFor(async () => {
        const stored = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
        expect(stored).toMatchObject({ reservedAt: null, expiresAt: null });
        expect(openAiThreadText(
          stored.textEnc,
          aiThreadAad(tenantId, actor.id, created.id, assistantId),
          loadVaultKeyRing(),
        )).toBe('old stop answer');
      }, { timeout: 2_000 });
      const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
      expect(detail.body.thread.messages[1].text).toBe('old stop answer');
    } finally {
      controller.abort();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 10_000);

  it('rejects a concurrent mode turn before provider work with AI_THREAD_TURN_IN_PROGRESS', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, 'concurrent regeneration');
    await seedThreadMessage(created.id, 'user', 'concurrent prompt', new Date('2026-07-06T00:00:00.000Z'), actor);
    const assistantId = await seedThreadMessage(created.id, 'assistant', 'old concurrent answer', new Date('2026-07-06T00:00:01.000Z'), actor);
    let markFirstProvider!: () => void;
    let markSecondProvider!: () => void;
    let releaseProvider!: () => void;
    const firstProviderStarted = new Promise<void>((resolve) => { markFirstProvider = resolve; });
    const secondProviderStarted = new Promise<void>((resolve) => { markSecondProvider = resolve; });
    const providerGate = new Promise<void>((resolve) => { releaseProvider = resolve; });
    let providerCalls = 0;
    const transport = vi.fn<ProviderTransport>(async () => {
      providerCalls += 1;
      if (providerCalls === 1) markFirstProvider();
      if (providerCalls === 2) markSecondProvider();
      await providerGate;
      return successTransport()('https://api.openai.com/v1/chat/completions', { method: 'POST' }, {
        cloudHostAllowlist: [], localOrigins: [], allowLocalEgress: false, timeoutMs: 1_000, maxResponseBytes: 256 * 1024,
      }, 'cloud', 'openai');
    });
    const { app } = makeApp({ transport });
    const firstPromise = chat(app, token, { threadId: created.id, threadMode: 'regenerate' });
    try {
      await firstProviderStarted;
      const secondPromise = chat(app, token, { threadId: created.id, threadMode: 'regenerate' });
      const secondOutcome = await Promise.race([
        secondPromise.then((response) => ({ kind: 'response' as const, response })),
        secondProviderStarted.then(() => ({ kind: 'provider' as const })),
      ]);
      expect(secondOutcome.kind, 'a second mode provider fetch escaped the reservation').toBe('response');
      if (secondOutcome.kind === 'response') {
        expect(secondOutcome.response.status).toBe(409);
        expect(secondOutcome.response.body.code).toBe('AI_THREAD_TURN_IN_PROGRESS');
      }
      expect(transport).toHaveBeenCalledTimes(1);
    } finally {
      releaseProvider();
    }
    const first = await firstPromise;
    expect(first.status).toBe(200);
    expect(parseEvents(first.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
    const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(detail.body.thread.messageCount).toBe(2);
    expect(detail.body.thread.messages[1]).toMatchObject({ id: assistantId, text: RESPONSE_SENTINEL });
  });

  it('fails retry at 500 rows with AI_THREAD_LIMIT while regenerate replaces the last row without growing the thread', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    const retryThread = await createAiThread(actor, 'full retry');
    await seedThreadMessages(retryThread.id, actor, 500);
    const refused = await chat(app, token, { threadId: retryThread.id, threadMode: 'retry' });
    expect(refused.status).toBe(409);
    expect(refused.body.code).toBe('AI_THREAD_LIMIT');
    expect(refused.body.error).not.toContain('in progress');
    expect(transport).not.toHaveBeenCalled();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: retryThread.id } })).toBe(500);

    const regenerateThread = await createAiThread(actor, 'full regenerate');
    await seedThreadMessages(regenerateThread.id, actor, 499);
    const assistantId = await seedThreadMessage(
      regenerateThread.id,
      'assistant',
      'old full answer',
      new Date('2026-01-02T00:00:00.000Z'),
      actor,
    );
    const regenerated = await chat(app, token, { threadId: regenerateThread.id, threadMode: 'regenerate' });
    expect(regenerated.status).toBe(200);
    expect(parseEvents(regenerated.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
    expect(transport).toHaveBeenCalledTimes(1);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: regenerateThread.id } })).toBe(500);
    const detail = await request(app).get(`${threadsUrl}/${regenerateThread.id}`).set('Authorization', token);
    expect(detail.body.thread.messages).toHaveLength(500);
    expect(detail.body.thread.messages[499]).toMatchObject({ id: assistantId, text: RESPONSE_SENTINEL });
  });

  it('retry at 499 visible rows succeeds to exactly 500 without adding a user turn', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, 'retry at 499');
    await seedThreadMessages(created.id, actor, 499);
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    const response = await chat(app, token, { threadId: created.id, threadMode: 'retry' });
    expect(response.status).toBe(200);
    expect(parseEvents(response.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
    expect(transport).toHaveBeenCalledTimes(1);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(500);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id, role: 'user' } })).toBe(499);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id, role: 'assistant' } })).toBe(1);
    expect(await prisma.aiThreadMessage.count({
      where: { threadId: created.id, role: 'assistant', reservedAt: { not: null }, expiresAt: { not: null } },
    })).toBe(0);

    const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(detail.status).toBe(200);
    expect(detail.body.thread.messageCount).toBe(500);
    expect(detail.body.thread.messages).toHaveLength(500);
    expect(detail.body.thread.truncated).toBe(false);
    expect(detail.body.thread.messages[499].text).toBe(RESPONSE_SENTINEL);
  }, 10_000);

  it('bounds the regenerate provider history to the newest 19 prior turns', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, 'regenerate history bound');
    const base = Date.parse('2026-08-01T00:00:00.000Z');
    let assistantId = '';
    for (let index = 0; index < 26; index += 1) {
      const id = await seedThreadMessage(
        created.id,
        index % 2 === 0 ? 'user' : 'assistant',
        `history turn ${index}`,
        new Date(base + index * 1_000),
        actor,
      );
      if (index === 25) assistantId = id;
    }
    let providerBody: any = null;
    const transport = vi.fn<ProviderTransport>(async (url, init, egress, networkMode, provider) => {
      providerBody = JSON.parse(String(init.body));
      return successTransport()(url, init, egress, networkMode, provider);
    });
    const { app } = makeApp({ transport });

    const response = await chat(app, token, { threadId: created.id, threadMode: 'regenerate' });
    expect(response.status).toBe(200);
    expect(parseEvents(response.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
    const turnMessages = providerBody.messages.filter((message: any) => message.role !== 'system');
    expect(turnMessages).toHaveLength(19);
    expect(turnMessages[0]).toEqual({ role: 'user', content: 'history turn 6' });
    expect(turnMessages[turnMessages.length - 1]).toEqual({ role: 'user', content: 'history turn 24' });
    expect(JSON.stringify(turnMessages)).not.toContain('history turn 25');

    const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(detail.body.thread.messageCount).toBe(26);
    expect(detail.body.thread.truncated).toBe(false);
    expect(detail.body.thread.messages[25]).toMatchObject({ id: assistantId, text: RESPONSE_SENTINEL });
  }, 10_000);

  it('removes a retry placeholder and keeps the user row when the client stops after a delta', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, 'retry stop after delta');
    await seedThreadMessage(created.id, 'user', 'retry stop prompt', new Date('2026-08-02T00:00:00.000Z'), actor);
    const transport: ProviderTransport = async () => new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(data({ choices: [{ delta: { content: 'partial retry answer' } }] })));
      },
      cancel() { /* observed by the provider adapter */ },
    }), { status: 200, headers: { 'content-type': 'text/event-stream' } });
    const { app } = makeApp({ transport });
    const { server, origin } = await listen(app);
    const controller = new AbortController();
    try {
      const response = await fetch(`${origin}/api/v1/ai/chat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: token },
        body: JSON.stringify({ threadId: created.id, threadMode: 'retry' }),
        signal: controller.signal,
      });
      expect(response.status).toBe(200);
      const prefix = await readUntil(response, (text) => text.includes('event: delta'));
      expect(prefix).toContain('partial retry answer');
      // Positive control: the retry reservation exists before the stop, so the
      // post-abort absence of a placeholder is not a test of a turn never started.
      const reserved = await prisma.aiThreadMessage.findMany({ where: { threadId: created.id } });
      expect(reserved.map((row) => row.role).sort()).toEqual(['assistant', 'user']);
      const placeholder = reserved.find((row) => row.role === 'assistant');
      expect(placeholder?.reservedAt).not.toBeNull();
      expect(placeholder?.expiresAt).not.toBeNull();
      controller.abort();
      await vi.waitFor(async () => {
        const rows = await prisma.aiThreadMessage.findMany({ where: { threadId: created.id } });
        expect(rows.map((row) => row.role)).toEqual(['user']);
        expect(rows[0].reservedAt).toBeNull();
        expect(rows[0].expiresAt).toBeNull();
      }, { timeout: 2_000 });
      const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
      expect(detail.body.thread.messageCount).toBe(1);
      expect(detail.body.thread.messages.map((message: any) => message.text)).toEqual(['retry stop prompt']);
    } finally {
      controller.abort();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 10_000);

  it('leaves no placeholder or lease when the token cap refuses a mode turn', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const created = await createAiThread(actor, 'token cap mode');
    await seedThreadMessage(created.id, 'user', 'token cap retry prompt', new Date('2026-08-03T00:00:00.000Z'), actor);
    const before = new Date('2020-01-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: before } });
    await updateAiTenantConfig(tenantId, admin, { monthlyTokenCap: 0 });
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    const response = await chat(app, token, { threadId: created.id, threadMode: 'retry' });
    expect(response.status).toBe(429);
    expect(response.body.code).toBe('AI_TOKEN_CAP');
    expect(transport).not.toHaveBeenCalled();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(1);
    expect(await prisma.aiThreadMessage.count({
      where: { threadId: created.id, role: 'assistant', reservedAt: { not: null }, expiresAt: { not: null } },
    })).toBe(0);
    // Positive control: the reservation ran and bumped activity before the cap
    // refused it, so the empty placeholder set is a cleanup result, not a turn
    // that never started.
    const after = await prisma.aiThread.findUnique({ where: { id: created.id }, select: { updatedAt: true } });
    expect(after!.updatedAt.getTime()).toBeGreaterThan(before.getTime());
  });

  it('validates mode/state/ownership/history before provider work', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    for (const body of [
      { threadMode: 'retry' },
      { message: 'normal send without mode has a message', threadMode: 'replace' },
      {},
    ]) {
      const invalid = await chat(app, token, body);
      expect(invalid.status, JSON.stringify(body)).toBe(400);
      expect(invalid.body.code).toBe('VALIDATION');
    }

    const answered = await createAiThread(actor, 'answered state');
    await seedThreadMessage(answered.id, 'user', 'answered prompt', new Date('2026-07-07T00:00:00.000Z'), actor);
    await seedThreadMessage(answered.id, 'assistant', 'answered reply', new Date('2026-07-07T00:00:01.000Z'), actor);
    const retryState = await chat(app, token, { threadId: answered.id, threadMode: 'retry' });
    expect(retryState.status).toBe(409);
    expect(retryState.body.code).toBe('AI_THREAD_TURN_STATE');

    const userOnly = await createAiThread(actor, 'user only state');
    await seedThreadMessage(userOnly.id, 'user', 'user only prompt', new Date('2026-07-07T00:00:00.000Z'), actor);
    const regenerateState = await chat(app, token, { threadId: userOnly.id, threadMode: 'regenerate' });
    expect(regenerateState.status).toBe(409);
    expect(regenerateState.body.code).toBe('AI_THREAD_TURN_STATE');

    const foreign = await seedForeignThread();
    for (const threadId of [foreign.id, `missing-${randomUUID()}`]) {
      const refused = await chat(app, token, { threadId, threadMode: 'retry' });
      expect(refused.status, threadId).toBe(404);
      expect(refused.body.code).toBe('NOT_FOUND');
    }

    const disabled = await createAiThread(actor, 'disabled history');
    await updateAiTenantConfig(tenantId, admin, { historyEnabled: false });
    const blocked = await chat(app, token, { threadId: disabled.id, threadMode: 'retry' });
    expect(blocked.status).toBe(403);
    expect(blocked.body.code).toBe('AI_FORBIDDEN');
    expect(transport).not.toHaveBeenCalled();
  });

  it('rejects a persisted chat while history is disabled without writing or fetching', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor, THREAD_PROMPT);
    await updateAiTenantConfig(tenantId, admin, { historyEnabled: false });
    const oldActivity = new Date('2020-02-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: oldActivity } });
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    const response = await chat(app, token, { message: 'must not be sent', threadId: created.id });
    expect(response.status).toBe(403);
    expect(response.body.code).toBe('AI_FORBIDDEN');
    expect(transport).not.toHaveBeenCalled();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(0);
    expect((await prisma.aiThread.findUniqueOrThrow({ where: { id: created.id } })).updatedAt).toEqual(oldActivity);
  });

  it('rejects same-tenant foreign, cross-tenant foreign and unknown thread ids before provider work', async () => {
    await enableThreadHistory();
    const { actor, token } = await freshPrincipal();
    const sibling = await freshPrincipal('Analyst');
    const siblingThread = await createAiThread(sibling.actor, 'sibling only');
    const foreign = await seedForeignThread();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    for (const id of [siblingThread.id, foreign.id, `missing-${randomUUID()}`]) {
      const response = await chat(app, token, { message: 'must not be sent', threadId: id });
      expect(response.status, id).toBe(404);
      expect(response.body).toEqual({ error: 'AI thread not found', code: 'NOT_FOUND' });
    }
    expect(transport).not.toHaveBeenCalled();
    // Positive controls: both refused rows really exist under their actual owners.
    expect(await prisma.aiThread.findUnique({ where: { id: siblingThread.id } })).not.toBeNull();
    expect(await prisma.aiThread.findUnique({ where: { id: foreign.id } })).not.toBeNull();
    expect(actor.tenantId).toBe(tenantId);
  });

  it('rejects malformed thread ids at the schema boundary before provider work', async () => {
    const { token } = await freshPrincipal();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    for (const threadId of ['', 'x'.repeat(129), 'bad\u0000thread']) {
      const response = await chat(app, token, { message: 'must not be sent', threadId });
      expect(response.status).toBe(400);
      expect(response.body.code).toBe('VALIDATION');
    }
    expect(transport).not.toHaveBeenCalled();
  });

  it('fails closed and rolls back the activity bump when the pre-provider user insert fails', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    const oldActivity = new Date('2020-03-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: oldActivity } });
    const trigger = await installMessageInsertFailure();
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });
    try {
      const response = await chat(app, token, { message: THREAD_PROMPT, threadId: created.id });
      expect(response.status).toBe(503);
      expect(response.body.code).toBe('DB_UNAVAILABLE');
      expect(transport).not.toHaveBeenCalled();
      expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(0);
      expect((await prisma.aiThread.findUniqueOrThrow({ where: { id: created.id } })).updatedAt).toEqual(oldActivity);
    } finally {
      await dropMessageInsertFailure(trigger);
    }
  });

  it('keeps the streamed answer and reports persisted:false when the assistant fill fails after done', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    const oldActivity = new Date('2020-04-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: oldActivity } });
    let trigger = '';
    const transport: ProviderTransport = async (url, init, egress, networkMode, provider) => {
      trigger = await installAssistantFillFailure();
      return successTransport()(url, init, egress, networkMode, provider);
    };
    const { app } = makeApp({ transport });
    try {
      const response = await chat(app, token, { message: THREAD_PROMPT, threadId: created.id });
      expect(response.status).toBe(200);
      expect(response.text).toContain(RESPONSE_SENTINEL);
      const events = parseEvents(response.text);
      expect(events.map((event) => event.event)).toEqual(['meta', 'delta', 'done']);
      expect(events[2].data.persisted).toBe(false);
      const stored = await prisma.aiThread.findUniqueOrThrow({
        where: { id: created.id },
        include: { messages: { orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] } },
      });
      expect(stored.messages.map((message) => message.role)).toEqual(['user']);
      expect(await prisma.aiThreadMessage.count({
        where: {
          threadId: created.id, role: 'assistant', provider: null, model: null,
          reservedAt: { not: null }, expiresAt: { not: null },
        },
      })).toBe(0);
      expect(stored.updatedAt.getTime()).toBeGreaterThan(oldActivity.getTime());
    } finally {
      if (trigger) await dropMessageInsertFailure(trigger);
    }
  });

  it('keeps only the user message when the provider stream errors after a partial answer', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    const transport: ProviderTransport = async () => providerSse(
      data({ choices: [{ delta: { content: 'partial answer' } }] }),
      data({ error: { message: 'provider stopped' } }),
    );
    const { app } = makeApp({ transport });

    const response = await chat(app, token, { message: THREAD_PROMPT, threadId: created.id });
    expect(response.status).toBe(200);
    const events = parseEvents(response.text);
    expect(events.map((event) => event.event)).toEqual(['meta', 'delta', 'error']);
    expect(events.find((event) => event.event === 'done')).toBeUndefined();
    const stored = await prisma.aiThread.findUniqueOrThrow({
      where: { id: created.id },
      include: { messages: true },
    });
    expect(stored.messages).toHaveLength(1);
    expect(stored.messages[0].role).toBe('user');
    expect(await prisma.aiThreadMessage.count({
      where: {
        threadId: created.id, role: 'assistant', provider: null, model: null,
        reservedAt: { not: null }, expiresAt: { not: null },
      },
    })).toBe(0);
  });

  it('deletes the pending assistant reservation when the client stops the stream', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    const transport: ProviderTransport = async () => new Response(new ReadableStream<Uint8Array>({
      start() { /* stay open until the client aborts */ },
      cancel() { /* observed by the provider adapter */ },
    }), { status: 200, headers: { 'content-type': 'text/event-stream' } });
    const { app } = makeApp({ transport });
    const { server, origin } = await listen(app);
    const controller = new AbortController();
    try {
      const response = await fetch(`${origin}/api/v1/ai/chat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: token },
        body: JSON.stringify({ message: 'stop this turn', threadId: created.id }),
        signal: controller.signal,
      });
      expect(response.status).toBe(200);
      controller.abort();
      await vi.waitFor(async () => {
        expect(await prisma.aiThreadMessage.count({
          where: {
            threadId: created.id, role: 'assistant', provider: null, model: null,
            reservedAt: { not: null }, expiresAt: { not: null },
          },
        })).toBe(0);
      }, { timeout: 2_000 });
      const stored = await prisma.aiThread.findUniqueOrThrow({ where: { id: created.id }, include: { messages: true } });
      expect(stored.messages.map((message) => message.role)).toEqual(['user']);
    } finally {
      controller.abort();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 10_000);

  it('reserves both rows before provider work and admits only one in-flight turn at 496 messages', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    await seedThreadMessages(created.id, actor, 496);
    let markFirstProvider!: () => void;
    let markSecondProvider!: () => void;
    let releaseProvider!: () => void;
    const firstProviderStarted = new Promise<void>((resolve) => { markFirstProvider = resolve; });
    const secondProviderStarted = new Promise<void>((resolve) => { markSecondProvider = resolve; });
    const providerGate = new Promise<void>((resolve) => { releaseProvider = resolve; });
    let providerCalls = 0;
    const transport = vi.fn<ProviderTransport>(async () => {
      providerCalls += 1;
      if (providerCalls === 1) markFirstProvider();
      if (providerCalls === 2) markSecondProvider();
      await providerGate;
      return successTransport()('https://api.openai.com/v1/chat/completions', { method: 'POST' }, {
        cloudHostAllowlist: [], localOrigins: [], allowLocalEgress: false, timeoutMs: 1_000, maxResponseBytes: 256 * 1024,
      }, 'cloud', 'openai');
    });
    const { app } = makeApp({ transport });
    const firstPromise = chat(app, token, { message: 'first reserved turn', threadId: created.id });
    try {
      await firstProviderStarted;
      const duringProvider = await prisma.aiThread.findUniqueOrThrow({
        where: { id: created.id },
        include: { messages: { orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] } },
      });
      // 496 committed rows + user + placeholder = 498 physical rows. The
      // placeholder is durable capacity, but not an owner-visible message.
      expect(duringProvider.messages).toHaveLength(498);
      const placeholder = duringProvider.messages.find((message) =>
        message.role === 'assistant' && message.provider === null && message.model === null,
      );
      expect(placeholder).toBeDefined();
      expect(openAiThreadText(
        placeholder!.textEnc,
        aiThreadAad(tenantId, actor.id, created.id, placeholder!.id),
        loadVaultKeyRing(),
      )).toBe('');

      const list = await request(app).get(threadsUrl).set('Authorization', token);
      expect(list.body.threads.find((thread: any) => thread.id === created.id).messageCount).toBe(497);
      const detail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
      expect(detail.body.thread.messageCount).toBe(497);
      expect(detail.body.thread.messages).toHaveLength(497);
      expect(detail.body.thread.messages.some((message: any) => message.role === 'assistant')).toBe(false);

      const secondPromise = chat(app, token, { message: 'second concurrent turn', threadId: created.id });
      const secondOutcome = await Promise.race([
        secondPromise.then((response) => ({ kind: 'response' as const, response })),
        secondProviderStarted.then(() => ({ kind: 'provider' as const })),
      ]);
      expect(secondOutcome.kind, 'a second provider fetch escaped the durable reservation').toBe('response');
      if (secondOutcome.kind === 'response') {
        expect(secondOutcome.response.status).toBe(409);
        expect(secondOutcome.response.body.code).toBe('AI_THREAD_TURN_IN_PROGRESS');
      }
      expect(transport).toHaveBeenCalledTimes(1);
    } finally {
      releaseProvider();
    }
    const first = await firstPromise;
    expect(first.status).toBe(200);
    expect(parseEvents(first.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
    const finalDetail = await request(app).get(`${threadsUrl}/${created.id}`).set('Authorization', token);
    expect(finalDetail.body.thread.messageCount).toBe(498);
    expect(await prisma.aiThreadMessage.count({
      where: {
        threadId: created.id, role: 'assistant', provider: null, model: null,
        reservedAt: { not: null }, expiresAt: { not: null },
      },
    })).toBe(0);
  });

  it('never regresses updatedAt when the stored activity clock is ahead of wall time', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    const futureActivity = new Date('2099-01-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: futureActivity } });
    const { app } = makeApp();

    const response = await chat(app, token, { message: 'future clock turn', threadId: created.id });
    expect(response.status).toBe(200);
    expect(parseEvents(response.text).find((event) => event.event === 'done')!.data.persisted).toBe(true);
    expect((await prisma.aiThread.findUniqueOrThrow({ where: { id: created.id } })).updatedAt).toEqual(futureActivity);
  });

  it('refuses a thread without room for both halves of a turn with AI_THREAD_LIMIT', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    // 499 leaves only one slot: accepting would let the user half reach 500 and
    // make a successful answer impossible to persist. Reserve both slots up front.
    await seedThreadMessages(created.id, actor, 499);
    const oldActivity = new Date('2020-05-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: oldActivity } });
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    const response = await chat(app, token, { message: 'one slot too many', threadId: created.id });
    expect(response.status).toBe(409);
    expect(response.body.code).toBe('AI_THREAD_LIMIT');
    expect(transport).not.toHaveBeenCalled();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(499);
    expect((await prisma.aiThread.findUniqueOrThrow({ where: { id: created.id } })).updatedAt).toEqual(oldActivity);
  });

  it('refuses a full 500-message thread with AI_THREAD_LIMIT before provider work and leaves its activity clock unchanged', async () => {
    const { actor, token } = await freshPrincipal();
    await enableThreadHistory();
    const created = await createAiThread(actor);
    await seedThreadMessages(created.id, actor, 500);
    const oldActivity = new Date('2020-06-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: created.id }, data: { updatedAt: oldActivity } });
    const transport = vi.fn<ProviderTransport>(successTransport());
    const { app } = makeApp({ transport });

    const response = await chat(app, token, { message: 'full', threadId: created.id });
    expect(response.status).toBe(409);
    expect(response.body.code).toBe('AI_THREAD_LIMIT');
    expect(transport).not.toHaveBeenCalled();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(500);
    expect((await prisma.aiThread.findUniqueOrThrow({ where: { id: created.id } })).updatedAt).toEqual(oldActivity);
  });

  it.each([
    '/api/v1/ai/threads',
    '/api/v1/ai/threads/',
    '/API/V1/AI/THREADS',
    '/API/V1/AI/THREADS/',
  ])('keeps %s non-cacheable before the deployed auth gate', async (path) => {
    const anonymous = await request(mainApp).get(path);
    expect(anonymous.status).toBe(401);
    expect(anonymous.body.code).toBe('AUTH_REQUIRED');
    expect(anonymous.headers['cache-control']).toBe('no-store');
  });

  it('does not apply the thread no-store header to an unrelated path', async () => {
    const unrelated = await request(mainApp).get('/api/v1/ai/threads-extra');
    expect(unrelated.status).toBe(401);
    expect(unrelated.headers['cache-control']).not.toBe('no-store');
  });

  it('requires authentication for thread writes through the deployed app', async () => {
    const post = await request(mainApp).post(threadsUrl).send({ firstPrompt: THREAD_PROMPT });
    expect(post.status).toBe(401);
    expect(post.body.code).toBe('AUTH_REQUIRED');
    expect(post.headers['cache-control']).toBe('no-store');

    const remove = await request(mainApp).delete(`${threadsUrl}/missing-${randomUUID()}`);
    expect(remove.status).toBe(401);
    expect(remove.body.code).toBe('AUTH_REQUIRED');
    expect(remove.headers['cache-control']).toBe('no-store');
  });

  it('keeps every thread outcome non-cacheable through the deployed app chain', async () => {
    const analystToken = testBearer('Analyst', tenantId, analyst.id);
    const anonymous = await request(mainApp).get(threadsUrl);
    expect(anonymous.status).toBe(401);
    expect(anonymous.body.code).toBe('AUTH_REQUIRED');
    expect(anonymous.headers['cache-control']).toBe('no-store');

    const { token: viewerToken } = await freshPrincipal('Viewer');
    const viewer = await request(mainApp).get(threadsUrl).set('Authorization', viewerToken);
    expect(viewer.status).toBe(403);
    expect(viewer.body.code).toBe('AI_FORBIDDEN');
    expect(viewer.headers['cache-control']).toBe('no-store');

    const invalid = await request(mainApp).post(threadsUrl).set('Authorization', analystToken)
      .send({ firstPrompt: 'x'.repeat(4001) });
    expect(invalid.status).toBe(400);
    expect(invalid.body.code).toBe('VALIDATION');
    expect(invalid.headers['cache-control']).toBe('no-store');

    await enableThreadHistory();
    const created = await request(mainApp).post(threadsUrl).set('Authorization', analystToken)
      .send({ firstPrompt: THREAD_PROMPT });
    expect(created.status).toBe(201);
    expect(created.headers['cache-control']).toBe('no-store');
    const threadId = created.body.thread.id;

    const list = await request(mainApp).get(threadsUrl).set('Authorization', analystToken);
    expect(list.status).toBe(200);
    expect(list.headers['cache-control']).toBe('no-store');
    expect(list.body.threads.map((thread: any) => thread.id)).toEqual([threadId]);
    expect(list.body.nextCursor).toBeNull();

    const detail = await request(mainApp).get(`${threadsUrl}/${threadId}`).set('Authorization', analystToken);
    expect(detail.status).toBe(200);
    expect(detail.headers['cache-control']).toBe('no-store');
    expect(detail.body.thread.title).toBe(THREAD_PROMPT);

    const missing = await request(mainApp).get(`${threadsUrl}/missing-${randomUUID()}`).set('Authorization', analystToken);
    expect(missing.status).toBe(404);
    expect(missing.body.code).toBe('NOT_FOUND');
    expect(missing.headers['cache-control']).toBe('no-store');

    const foreign = await seedForeignThread();
    for (const method of ['get', 'delete'] as const) {
      const refused = await request(mainApp)[method](`${threadsUrl}/${foreign.id}`).set('Authorization', analystToken);
      expect(refused.status, method).toBe(404);
      expect(refused.headers['cache-control']).toBe('no-store');
    }

    const deleted = await request(mainApp).delete(`${threadsUrl}/${threadId}`).set('Authorization', analystToken);
    expect(deleted.status).toBe(204);
    expect(deleted.headers['cache-control']).toBe('no-store');
    const repeated = await request(mainApp).delete(`${threadsUrl}/${threadId}`).set('Authorization', analystToken);
    expect(repeated.status).toBe(404);
    expect(repeated.body.code).toBe('NOT_FOUND');
    expect(repeated.headers['cache-control']).toBe('no-store');
  });

  it('keeps no-store on malformed and oversized thread bodies through the deployed parser', async () => {
    const analystToken = testBearer('Analyst', tenantId, analyst.id);
    const malformed = await request(mainApp).post(threadsUrl)
      .set('Authorization', analystToken)
      .set('Content-Type', 'application/json')
      .send('{"firstPrompt":');
    expect(malformed.status).toBe(400);
    expect(malformed.body.code).toBe('VALIDATION');
    expect(malformed.headers['cache-control']).toBe('no-store');

    const oversized = await request(mainApp).post(threadsUrl)
      .set('Authorization', analystToken)
      .send({ firstPrompt: 'x'.repeat(1_100_000) });
    expect(oversized.status).toBe(413);
    expect(oversized.body.code).toBe('VALIDATION');
    expect(oversized.headers['cache-control']).toBe('no-store');
  });
});
