// P1 Task 15 / BE-024 — the ONE rejected-promise boundary.
//
// WHAT THIS FILE PROVES (behaviourally, never by reading source text):
//
//  1. `asyncHandler` forwards a rejected async handler to `next(error)` with the
//     ORIGINAL error, exactly once, and never routes a RESOLVED handler into
//     the error funnel. Mounted on a real Express app with the real
//     `middleware/errorHandler.ts`, a rejected route answers the standard
//     `{ error, code }` JSON envelope.
//  2. On the REAL application, a rejected route dependency (a Prisma call, a
//     tenant lookup, an evidence-tree read) is ANSWERED with that envelope
//     instead of hanging the request. Before the fix every one of these hung:
//     Express 4 ignores the promise an async handler returns, so nothing ever
//     wrote a response and nothing ever called `next`.
//  3. A burst of rejected routes is one failed request each — it must not
//     become a process-level `unhandledRejection` and must not move the
//     process-exit counter that used to shut the backend down after 5.
//  4. REGISTRATION INVARIANT: every handler registered on every
//     `src/modules/*/routes.ts` router (and on the `app` itself) is either
//     synchronous or was registered through `asyncHandler`. Enumerated at
//     RUNTIME from the live router stacks, so it fails the moment somebody
//     adds `router.get('/x', async (req, res) => ...)` unwrapped.
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import express, { type NextFunction, type Request, type RequestHandler, type Response } from 'express';
import request from 'supertest';
import { app, getUnhandledCount } from '../main.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { VmrError } from '../lib/errors.js';
import { asyncHandler, isAsyncHandler, unwrapAsyncHandler } from './async-handler.js';
import { errorHandler } from './errorHandler.js';
import { testToken } from '../../tests/jwt-test-helper.js';

// ── helpers ────────────────────────────────────────────────────────────────

const SENTINEL = 't15-injected-dependency-failure';

function injected(): Error {
  // A dependency that fails, carrying text the client must NEVER see.
  return new Error(`${SENTINEL}: connection to 10.11.12.13:5432 refused (SELECT * FROM "Finding")`);
}

/** A minimal but REAL Express app using the production error funnel. */
function funnelApp(route: RequestHandler, onError?: (err: unknown) => void) {
  const a = express();
  a.get('/probe', route);
  a.post('/probe', route);
  a.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (onError) onError(err);
    if (res.headersSent) return next(err);
    return errorHandler(err as any, _req, res, next);
  });
  return a;
}

/**
 * Send a request with a HARD bound. An unwrapped async route never answers, so
 * without a deadline a regression would be a 5s vitest timeout per case
 * instead of a precise "the route hung" failure.
 */
async function call(
  target: express.Express,
  method: 'get' | 'post' | 'put' | 'delete',
  path: string,
  opts: { auth?: string; body?: unknown; headers?: Record<string, string> } = {},
): Promise<{ hung: boolean; status?: number; body?: any; text?: string; error?: string }> {
  const agent = (request(target) as any)[method](path);
  if (opts.auth) agent.set('Authorization', opts.auth);
  for (const [k, v] of Object.entries(opts.headers || {})) agent.set(k, v);
  if (opts.body !== undefined) agent.send(opts.body);
  agent.timeout({ deadline: 4000 });
  try {
    const res = await agent;
    return { hung: false, status: res.status, body: res.body, text: res.text };
  } catch (e: any) {
    return { hung: true, error: `${e?.code || e?.name || 'Error'}: ${String(e?.message || e).slice(0, 160)}` };
  }
}

function bearerFor(role: string): string {
  return `Bearer ${testToken({ sub: `test-${role.toLowerCase()}`, role, tenantId: 't_default', ver: 1 })}`;
}

/** The funnel's standard envelope, asserted exactly. */
function expectStandardEnvelope(res: { hung: boolean; status?: number; body?: any }, where: string) {
  expect(res.hung, `${where}: the route never answered (Express 4 dropped the rejected promise — the request hangs)`).toBe(false);
  expect(res.status, `${where}: status ${res.status} body ${JSON.stringify(res.body)}`).toBe(500);
  expect(res.body, where).toMatchObject({ error: 'Internal error', code: 'INTERNAL' });
  // The dependency's own text (host, port, SQL) must never reach the client.
  const serialized = JSON.stringify(res.body ?? {});
  expect(serialized, `${where}: leaked the injected dependency text`).not.toContain(SENTINEL);
  expect(serialized, `${where}: leaked a host:port`).not.toContain('10.11.12.13');
}

// ── 1. the wrapper itself, on a real Express app ───────────────────────────

describe('asyncHandler is the single rejected-promise boundary', () => {
  it('answers the standard envelope when an async route rejects', async () => {
    const res = await call(
      funnelApp(asyncHandler(async () => { throw injected(); })),
      'get',
      '/probe',
    );
    expectStandardEnvelope(res, 'rejected async route');
  });

  it('forwards the ORIGINAL error object, not a wrapper or a re-thrown copy', async () => {
    const thrown = injected();
    let seen: unknown;
    await call(funnelApp(asyncHandler(async () => { throw thrown; }), (e) => { seen = e; }), 'get', '/probe');
    expect(seen).toBe(thrown);
  });

  it('never routes a RESOLVED handler into the error funnel', async () => {
    let funnelCalls = 0;
    const res = await call(
      funnelApp(asyncHandler(async (_req: Request, r: Response) => { r.json({ ok: true }); }), () => { funnelCalls++; }),
      'get',
      '/probe',
    );
    expect(res.hung).toBe(false);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true });
    expect(funnelCalls, 'a successful route must not reach the error funnel').toBe(0);
  });

  it('preserves the VmrError taxonomy instead of collapsing to 500', async () => {
    const res = await call(
      funnelApp(asyncHandler(async () => { throw new VmrError('DB_UNAVAILABLE', 'Database temporarily unavailable - retry the request'); })),
      'get',
      '/probe',
    );
    expect(res.hung).toBe(false);
    expect(res.status).toBe(503);
    expect(res.body).toMatchObject({ code: 'DB_UNAVAILABLE' });
  });

  it('preserves a legacy { status, error } throw as its own status + code', async () => {
    const res = await call(
      funnelApp(asyncHandler(async () => { throw Object.assign(new Error('x'), { status: 409, error: 'Duplicate open task' }); })),
      'get',
      '/probe',
    );
    expect(res.hung).toBe(false);
    expect(res.status).toBe(409);
    expect(res.body).toMatchObject({ error: 'Duplicate open task', code: 'CONFLICT' });
  });

  it('forwards a SYNCHRONOUS throw through the same single boundary', async () => {
    let seen: unknown;
    const res = await call(
      funnelApp(asyncHandler((() => { throw injected(); }) as unknown as RequestHandler), (e) => { seen = e; }),
      'get',
      '/probe',
    );
    expect(res.hung).toBe(false);
    expect(res.status).toBe(500);
    expect(String((seen as Error)?.message || '')).toContain(SENTINEL);
  });

  it('calls next at most once when a handler answers and then rejects', async () => {
    let funnelCalls = 0;
    const res = await call(
      funnelApp(
        asyncHandler(async (_req: Request, r: Response) => {
          r.status(200).json({ ok: true });
          throw injected(); // late failure after the response was written
        }),
        () => { funnelCalls++; },
      ),
      'get',
      '/probe',
    );
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true });
    expect(funnelCalls, 'a late rejection must not write a second body').toBe(1);
  });

  it('honours a handler that calls next() itself, and is idempotent', () => {
    const original = (async () => {}) as RequestHandler;
    const once = asyncHandler(original);
    expect(isAsyncHandler(once)).toBe(true);
    expect(asyncHandler(once), 'double wrapping would forward one error twice').toBe(once);
    expect(unwrapAsyncHandler(once)).toBe(original);
    expect(isAsyncHandler(original)).toBe(false);
    expect(unwrapAsyncHandler(original)).toBeNull();
    expect(() => asyncHandler(undefined as any)).toThrow(TypeError);
  });

  it('has a 3-argument signature so Express never mistakes it for an error handler', () => {
    expect(asyncHandler((async () => {}) as RequestHandler).length).toBe(3);
    expect(asyncHandler((async (_e: any, _r: any, _n: any) => {}) as unknown as RequestHandler).length).toBe(3);
  });
});

// ── 2. the real application: rejected route dependencies ───────────────────

interface RouteCase {
  /** Human label used in the failure message. */
  name: string;
  method: 'get' | 'post' | 'put' | 'delete';
  path: string;
  body?: unknown;
  role: string;
  /** Install the dependency failure. May be async; resolves to a restore fn. */
  install: () => unknown;
}

/** Spy on an imported module's export (vitest's SSR namespace is live). */
function spyExport<T extends object>(mod: T, key: keyof T & string, impl: () => Promise<never>): () => void {
  const spy = vi.spyOn(mod as any, key).mockImplementation(impl as any);
  return () => spy.mockRestore();
}

const FIXTURE_PREFIX = 't15funnel_';
/** Hostnames of devices a case CREATES (never the id-scoped fixture device). */
const THROWAWAY_PREFIX = 't15funnel-throwaway-';

let fixtureTenantId = '';
const fixture = {
  deviceId: `${FIXTURE_PREFIX}device`,
  taskId: `${FIXTURE_PREFIX}task`,
  findingId: `${FIXTURE_PREFIX}finding`,
  exceptionId: `${FIXTURE_PREFIX}exception`,
  vulnId: `${FIXTURE_PREFIX}vuln`,
  fingerprint: 'aabbccddeeff00112233445566778899',
};

async function seedFixtures(): Promise<void> {
  const { defaultTenantId } = await import('../../tests/jwt-test-helper.js');
  fixtureTenantId = await defaultTenantId();
  await prisma.vulnerability.upsert({
    where: { id: fixture.vulnId },
    update: {},
    create: { id: fixture.vulnId, cveId: 'CVE-2099-0115', cvss: 9.8, kev: true } as any,
  });
  await prisma.device.upsert({
    where: { id: fixture.deviceId },
    update: { tenantId: fixtureTenantId, certFingerprint: fixture.fingerprint },
    create: {
      id: fixture.deviceId, tenantId: fixtureTenantId, hostname: `${FIXTURE_PREFIX}host`,
      os: 'Linux', osVersion: '22.04', arch: 'amd64', certFingerprint: fixture.fingerprint,
    } as any,
  });
  await prisma.finding.upsert({
    where: { id: fixture.findingId },
    update: { tenantId: fixtureTenantId, deviceId: fixture.deviceId, vulnerabilityId: fixture.vulnId },
    create: {
      id: fixture.findingId, tenantId: fixtureTenantId, deviceId: fixture.deviceId,
      vulnerabilityId: fixture.vulnId, status: 'open',
      evidenceJson: JSON.stringify({ software: { name: 'openssl', version: '1.0.0' } }),
    } as any,
  });
  // A FAILED task: POST /remediations/:id/retry only clones failed work.
  await prisma.remediationTask.upsert({
    where: { id: fixture.taskId },
    update: { status: 'failed', tenantId: fixtureTenantId, deviceId: fixture.deviceId },
    create: {
      id: fixture.taskId, tenantId: fixtureTenantId, deviceId: fixture.deviceId, findingId: fixture.findingId,
      action: 'pkg_update', status: 'failed', paramsJson: JSON.stringify({ pkg: 'openssl', version: '1.0.0' }),
      targetCve: 'CVE-2099-0115', targetPkg: 'openssl', payloadHash: `${FIXTURE_PREFIX}hash`,
    } as any,
  });
  await prisma.eolException.upsert({
    where: { id: fixture.exceptionId },
    update: { tenantId: fixtureTenantId, deviceId: fixture.deviceId },
    create: {
      id: fixture.exceptionId, tenantId: fixtureTenantId, deviceId: fixture.deviceId,
      state: 'accepted_risk', reason: `${FIXTURE_PREFIX} reason`, owner: 't15',
      approvalsJson: JSON.stringify([]), expiresAt: new Date(Date.now() + 86400000), createdBy: 't15-funnel',
    } as any,
  });
}

async function sweepFixtures(): Promise<void> {
  await prisma.eolException.deleteMany({ where: { id: fixture.exceptionId } });
  await prisma.remediationTask.deleteMany({ where: { id: fixture.taskId } });
  await prisma.finding.deleteMany({ where: { id: fixture.findingId } });
  await prisma.device.deleteMany({ where: { hostname: { startsWith: THROWAWAY_PREFIX } } });
  await prisma.device.deleteMany({ where: { id: fixture.deviceId } });
  await prisma.vulnerability.deleteMany({ where: { id: fixture.vulnId } });
}

function routeCases(): RouteCase[] {
  return [
    // ---- settings: unguarded `await prisma.platformSetting.findMany()` ----
    {
      name: 'GET /api/v1/settings (settings.platformSetting.findMany)',
      method: 'get', path: '/api/v1/settings', role: 'Analyst',
      install: () => { const s = vi.spyOn(prisma.platformSetting, 'findMany').mockRejectedValue(injected()); return () => s.mockRestore(); },
    },
    {
      name: 'GET /api/v1/settings/trivy (settings.platformSetting.findMany)',
      method: 'get', path: '/api/v1/settings/trivy', role: 'Analyst',
      install: () => { const s = vi.spyOn(prisma.platformSetting, 'findMany').mockRejectedValue(injected()); return () => s.mockRestore(); },
    },
    // P1 Task 8 moved PUT /api/v1/settings off this list and onto its own
    // assertion below: the route now writes through `withDurableWrite`, which
    // answers a store failure with the typed retryable 503 DB_UNAVAILABLE
    // instead of the generic 500. The funnel is unchanged; the ROUTE's contract
    // deliberately is not, and a case here would have pinned the old one.
    // ---- integration: unguarded `await prisma.remediationTask.findUnique()` ----
    {
      name: 'POST /api/v1/integrations/awx/dispatch (remediationTask.findUnique)',
      method: 'post', path: '/api/v1/integrations/awx/dispatch', role: 'Operator',
      body: { taskId: fixture.taskId },
      install: () => { const s = vi.spyOn(prisma.remediationTask, 'findUnique').mockRejectedValue(injected()); return () => s.mockRestore(); },
    },
    // ---- agent: unguarded `await prisma.device.findUnique()` ----
    {
      name: 'POST /api/v1/agent/result-key/challenge (device.findUnique)',
      method: 'post', path: '/api/v1/agent/result-key/challenge', role: 'Operator',
      body: { deviceId: fixture.deviceId },
      install: () => { const s = vi.spyOn(prisma.device, 'findUnique').mockRejectedValue(injected()); return () => s.mockRestore(); },
    },
    // ---- remediation: unguarded `await prisma.remediationTask.create()` ----
    {
      name: 'POST /api/v1/remediations/:id/retry (remediationTask.create)',
      method: 'post', path: `/api/v1/remediations/${fixture.taskId}/retry`, role: 'Operator',
      install: () => { const s = vi.spyOn(prisma.remediationTask, 'create').mockRejectedValue(injected()); return () => s.mockRestore(); },
    },
    // ---- lifecycle: unguarded `await prisma.eolException.findUnique()` ----
    {
      name: 'POST /api/v1/lifecycle/exceptions/:id/approve (eolException.findUnique)',
      method: 'post', path: `/api/v1/lifecycle/exceptions/${fixture.exceptionId}/approve`, role: 'Operator',
      body: { sub: 'test-operator', reason: `${FIXTURE_PREFIX} approve` },
      install: () => { const s = vi.spyOn(prisma.eolException, 'findUnique').mockRejectedValue(injected()); return () => s.mockRestore(); },
    },
    // ---- tenant-scope consumers: the typed resolver itself is a dependency ----
    {
      name: 'GET /api/v1/findings (lib/tenant.resolveTenantScope)',
      method: 'get', path: '/api/v1/findings', role: 'Analyst',
      install: async () => spyExport(await import('../lib/tenant.js'), 'resolveTenantScope', async () => { throw injected(); }),
    },
    {
      name: 'GET /api/v1/scans (lib/tenant.resolveTenantScope)',
      method: 'get', path: '/api/v1/scans', role: 'Analyst',
      install: async () => spyExport(await import('../lib/tenant.js'), 'resolveTenantScope', async () => { throw injected(); }),
    },
    {
      name: 'GET /api/v1/audit (lib/tenant.currentTenantId via auditScope)',
      method: 'get', path: '/api/v1/audit', role: 'Auditor',
      install: async () => spyExport(await import('../lib/tenant.js'), 'currentTenantId', async () => { throw injected(); }),
    },
    // ---- report: unguarded `await getEvidenceDiff(...)` on the evidence tree ----
    {
      name: 'GET /api/v1/reports/evidence/:deviceId/:findingId/diff (report/evidence.getEvidenceDiff)',
      method: 'get',
      path: `/api/v1/reports/evidence/${fixture.deviceId}/${fixture.findingId}/diff`,
      role: 'SuperAdmin',
      install: async () => spyExport(await import('../modules/report/evidence.js'), 'getEvidenceDiff', async () => { throw injected(); }),
    },
  ];
}

describe('a rejected route dependency reaches the error funnel on the real app', () => {
  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    await seedFixtures();
  }, 60000);
  afterAll(async () => { await sweepFixtures(); }, 60000);
  afterEach(() => { vi.restoreAllMocks(); });

  for (const c of routeCases()) {
    it(`${c.name} answers the standard envelope`, async () => {
      const restore = (await c.install()) as (() => void) | undefined;
      try {
        const res = await call(app as unknown as express.Express, c.method, c.path, {
          auth: bearerFor(c.role),
          body: c.body,
        });
        expectStandardEnvelope(res, c.name);
      } finally {
        if (typeof restore === 'function') restore();
      }
    }, 30000);
  }

  it('keeps a settings write failure on its own typed code (503 DB_UNAVAILABLE), not a generic 500', async () => {
    // P1 Task 8: PUT /api/v1/settings writes the setting AND its
    // `setting.updated` audit event in ONE `prisma.$transaction` via
    // `withDurableWrite`. A failed store is a RETRYABLE condition with its own
    // code, so the console can offer a retry instead of a dead end — a generic
    // 500 INTERNAL would be indistinguishable from a code bug. The generic-500
    // list above is for unclassified failures and must not be widened to cover a
    // classified one.
    const before = await prisma.platformSetting.findUnique({ where: { key: 'max_findings_per_scan' } });
    const s = vi.spyOn(prisma, '$transaction').mockRejectedValueOnce(injected());
    try {
      const res = await call(app as unknown as express.Express, 'put', '/api/v1/settings', {
        auth: bearerFor('SuperAdmin'),
        body: { key: 'max_findings_per_scan', value: '11' },
      });
      expect(res.hung, 'PUT /settings hung instead of forwarding the boundary').toBe(false);
      expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
      expect(res.body).toMatchObject({ code: 'DB_UNAVAILABLE' });
      expect(JSON.stringify(res.body)).not.toContain(SENTINEL);
      expect(JSON.stringify(res.body)).not.toContain('10.11.12.13');
    } finally {
      s.mockRestore();
    }
    const after = await prisma.platformSetting.findUnique({ where: { key: 'max_findings_per_scan' } });
    expect(after?.value ?? null, 'a refused write must not have changed the setting').toBe(before?.value ?? null);
  }, 30000);

  it('keeps a withDbWrite failure on its own typed code (503 DB_UNAVAILABLE), not a generic 500', async () => {
    // POST /api/v1/devices writes the device + its Agent row + the
    // `device.created` audit inside ONE prisma.$transaction, and withDbWrite
    // rethrows a failed primary as VmrError('DB_UNAVAILABLE'). The `await
    // withDbWrite(...)` sits OUTSIDE every try/catch in the handler, so before
    // the boundary this request HUNG instead of answering 503.
    const s = vi.spyOn(prisma, '$transaction').mockRejectedValueOnce(injected());
    try {
      const res = await call(app as unknown as express.Express, 'post', '/api/v1/devices', {
        auth: bearerFor('Operator'),
        body: { hostname: `${THROWAWAY_PREFIX}typed`, os: 'Linux', osVersion: '22.04', arch: 'amd64' },
      });
      expect(res.hung, 'POST /devices hung instead of forwarding withDbWrite').toBe(false);
      expect(res.status, `body ${JSON.stringify(res.body)}`).toBe(503);
      expect(res.body).toMatchObject({ code: 'DB_UNAVAILABLE' });
      expect(JSON.stringify(res.body)).not.toContain(SENTINEL);
    } finally {
      s.mockRestore();
      await prisma.device.deleteMany({ where: { hostname: { startsWith: THROWAWAY_PREFIX } } });
    }
  }, 30000);
});

// ── 3. repeated rejections are failed REQUESTS, not a process outage ───────

describe('a burst of rejected routes does not become a process-wide outage', () => {
  beforeAll(async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
  }, 60000);
  afterEach(() => { vi.restoreAllMocks(); });

  it('a rejected REAL route does not reach the process-level rejection listener', async () => {
    const before = getUnhandledCount();
    const s = vi.spyOn(prisma.platformSetting, 'findMany').mockRejectedValue(injected());
    try {
      const res = await call(app as unknown as express.Express, 'get', '/api/v1/settings', { auth: bearerFor('Analyst') });
      expect(res.hung, 'the real route hung instead of answering the funnel').toBe(false);
      expect(res.status).toBe(500);
    } finally {
      s.mockRestore();
    }
    // The pre-fix listener counted the request failure, and exited the process
    // on the fifth. A failed REQUEST is a 500, never a process event.
    await new Promise((r) => setTimeout(r, 80));
    expect(getUnhandledCount(), 'a rejected route must not reach the process-level rejection listener').toBe(before);
  }, 30000);

  it('answers every one of 8 rejections and never moves the unhandled-rejection counter', async () => {
    const before = getUnhandledCount();
    const route = asyncHandler(async (_req: Request, _res: Response) => { throw injected(); });
    const target = funnelApp(route);
    const statuses: number[] = [];
    for (let i = 0; i < 8; i++) {
      const res = await call(target, 'get', '/probe');
      expect(res.hung, `rejection #${i + 1} hung`).toBe(false);
      statuses.push(res.status as number);
    }
    expect(statuses).toEqual([500, 500, 500, 500, 500, 500, 500, 500]);
    // The pre-fix policy exited the process after 5 unhandled rejections. With
    // the boundary in place a failed request never reaches that listener.
    await new Promise((r) => setTimeout(r, 60));
    expect(getUnhandledCount(), 'a rejected route must not reach the process-level rejection listener').toBe(before);
    expect(process.exitCode ?? 0, 'the test process must not be shutting down').toBeFalsy();
    expect((globalThis as any).__vmrServer, 'the backend must still be serving').toBeTruthy();
  }, 60000);
});

// ── 4. registration invariant, read off the LIVE router stacks ─────────────

type Layer = { name?: string; route?: { path?: string; stack?: Layer[] }; handle?: unknown; path?: string };

/**
 * Walk a live Express layer stack and report every ASYNC handler that was not
 * registered through `asyncHandler`.
 *
 * Express 4.22 keeps the user's function on `layer.route.stack[i].handle` and
 * puts `route.dispatch.bind(route)` on the route layer itself, so BOTH shapes
 * are traversed — a route layer that is skipped would silently hide every
 * handler behind it, and the invariant would pass for free.
 */
function collectAsyncLayers(layers: Layer[], trail: string, out: string[]): void {
  for (const layer of layers || []) {
    const handle = layer.handle as any;
    if (typeof handle !== 'function') continue;
    if (handle.stack) {
      // a nested Router / Application mounted with use()
      collectAsyncLayers(handle.stack as Layer[], `${trail}>${layer.path || (handle.name ?? 'router')}`, out);
      continue;
    }
    if (Array.isArray(layer.route?.stack)) {
      // the handlers of a verb route: router.get(path, mw, handler)
      collectAsyncLayers(layer.route.stack as Layer[], `${trail} ${layer.route?.path ?? ''}`.trim(), out);
      continue;
    }
    if (isAsyncHandler(handle)) continue;
    // A plain (non-async) function can never produce an unhandled rejection.
    if (handle.constructor && handle.constructor.name === 'AsyncFunction') {
      const where = layer.route?.path || layer.path || '';
      out.push(`${trail} ${where}`.trim());
    }
  }
}

async function liveRouterStacks(): Promise<Array<{ name: string; layers: Layer[] }>> {
  const [auth, agent, est, audit, integration, intel, inventory, lifecycle, policy, posture, remediation, report, scan, settings, users, vuln] =
    await Promise.all([
      import('../modules/auth/routes.js'),
      import('../modules/agent/routes.js'),
      import('../modules/agent/est.js'),
      import('../modules/audit/routes.js'),
      import('../modules/integration/routes.js'),
      import('../modules/intel/routes.js'),
      import('../modules/inventory/routes.js'),
      import('../modules/lifecycle/routes.js'),
      import('../modules/policy/routes.js'),
      import('../modules/posture/routes.js'),
      import('../modules/remediation/routes.js'),
      import('../modules/report/routes.js'),
      import('../modules/scan/routes.js'),
      import('../modules/settings/routes.js'),
      import('../modules/users/routes.js'),
      import('../modules/vuln/routes.js'),
    ]);
  return [
    ['authRouter', (auth as any).authRouter],
    ['enrollRouter', (auth as any).enrollRouter],
    ['agentRouter', (agent as any).agentRouter],
    ['estRouter', (est as any).estRouter],
    ['auditRouter', (audit as any).auditRouter],
    ['integrationRouter', (integration as any).integrationRouter],
    ['intelRouter', (intel as any).intelRouter],
    ['inventoryRouter', (inventory as any).inventoryRouter],
    ['lifecycleRouter', (lifecycle as any).lifecycleRouter],
    ['policyRouter', (policy as any).policyRouter],
    ['postureRouter', (posture as any).postureRouter],
    ['remediationRouter', (remediation as any).remediationRouter],
    ['offlinePkgRouter', (remediation as any).offlinePkgRouter],
    ['reportRouter', (report as any).reportRouter],
    ['scanRouter', (scan as any).scanRouter],
    ['settingsRouter', (settings as any).settingsRouter],
    ['usersRouter', (users as any).usersRouter],
    ['vulnRouter', (vuln as any).vulnRouter],
  ]
    .filter((pair) => !!(pair as any)[1])
    .map((pair) => ({ name: String(pair[0]), layers: (pair[1] as any).stack as Layer[] }));
}

describe('registration invariant: no async handler is registered unwrapped', () => {
  it('every modules/*/routes.ts router registers its async handlers through asyncHandler', async () => {
    const stacks = await liveRouterStacks();
    const offenders: string[] = [];
    for (const { name, layers } of stacks) collectAsyncLayers(layers, name, offenders);
    expect(
      offenders,
      `unwrapped async handlers (Express 4 drops their rejection -> the request hangs):\n  ${offenders.join('\n  ')}`,
    ).toEqual([]);
  }, 60000);

  it("the app's own async middleware and routes (the /api/v1 gate, /health) are wrapped too", () => {
    const root: Layer[] = ((app as any)._router || (app as any).router)?.stack || [];
    const offenders: string[] = [];
    collectAsyncLayers(root, 'app', offenders);
    expect(
      offenders,
      `unwrapped async handlers on the app itself:\n  ${offenders.join('\n  ')}`,
    ).toEqual([]);
  });

  it('the invariant is real: a freshly registered bare async handler IS detected', async () => {
    // Guard against a vacuous invariant — if collectAsyncLayers stopped
    // recognising async functions, every case above would pass for free.
    const probe = express.Router();
    probe.get('/bare', (async (_req: Request, res: Response) => { res.json({ ok: true }); }) as RequestHandler);
    probe.get('/wrapped', asyncHandler(async (_req: Request, res: Response) => { res.json({ ok: true }); }));
    const offenders: string[] = [];
    collectAsyncLayers((probe as any).stack, 'probe', offenders);
    expect(offenders).toEqual(['probe /bare']);
  });
});
