/**
 * P1 Task 8 — durable writes and durable audit appends.
 *
 * WHAT THIS SUITE IS, AND WHAT IT IS NOT
 *
 * The plan's Step 1 for this task pre-writes an example that returns
 * `{ status: failWrite ? 503 : 200, body: { route, source: failWrite ? 'memory' : 'db' } }`
 * from a helper that calls no route, no Prisma client and no worker. Such a
 * test passes with `withDbWrite` entirely absent, which is the exact defect the
 * task exists to close. Everything below instead:
 *
 *   - boots the REAL app (`src/main.ts`),
 *   - drives the REAL route over HTTP with a REAL request,
 *   - fails the primary store for real, at the Prisma call boundary, and
 *   - asserts on what the DATABASE and the RESPONSE actually say.
 *
 * HOW THE FAILURE IS INJECTED
 *
 * `src/lib/prisma.ts` is replaced with a proxy over the REAL Prisma client. The
 * proxy forwards every read to the live client and throws on the mutating
 * operations of the models under test, including inside `$transaction` (the
 * interactive-transaction client is wrapped too, or a transaction-scoped write
 * would slip past). This is a genuine store outage from the route's point of
 * view: the connection is up, the query is refused, and nothing is stubbed
 * above the database boundary.
 *
 * Two properties make the assertions non-vacuous:
 *
 *   1. `trips` records every injected failure. A test that asserts `trips`
 *      is non-empty has proved the request actually REACHED the write, so a
 *      refusal from some earlier gate (an auth check, a 404, a tenant guard)
 *      cannot make it pass for the wrong reason.
 *   2. the memory fallback stores are sampled before and after, so "it answered
 *      from memory" is asserted as a FAILURE, not merely as a 2xx.
 *
 * Everything is torn down in `afterAll`, and the suite never touches
 * `prisma/dev.db` (it resolves the throwaway per-run test database through
 * Prisma like every other suite).
 */
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import { testBearer, ensureTestUser, defaultTenantId } from '../../tests/jwt-test-helper.js';

const WRITE_OPS = new Set([
  'create', 'createMany', 'createManyAndReturn', 'update', 'updateMany',
  'updateManyAndReturn', 'upsert', 'delete', 'deleteMany', 'deleteManyAndReturn',
]);

/**
 * The fault. `arm: null` means the primary is healthy. `models: null` means
 * every model. Each injected failure is recorded so a test can prove the write
 * was attempted.
 */
const fault: { arm: 'writes' | 'models' | null; models: Set<string> | null; ops: Set<string> | null; trips: Array<{ model: string; op: string }> } = {
  arm: null,
  models: null,
  ops: null,
  trips: [],
};

class InjectedStoreFailure extends Error {
  constructor(model: string, op: string) {
    super(`injected primary failure: ${model}.${op}`);
    this.name = 'InjectedStoreFailure';
  }
}

function shouldFail(model: string, op: string): boolean {
  if (!fault.arm) return false;
  if (fault.arm === 'writes') return true;
  return (!fault.models || fault.models.has(model)) && (!fault.ops || fault.ops.has(op));
}

function faultyClient(client: any): any {
  return new Proxy(client, {
    get(target: any, prop: string) {
      if (prop === '$transaction') {
        // The interactive-transaction client must be wrapped too, otherwise a
        // write inside `$transaction` (every `withDurableWrite` boundary, and
        // the audit append) is never faulted and the rollback test is vacuous.
        return (arg: any, opts: any) =>
          typeof arg === 'function'
            ? target.$transaction((tx: any) => arg(faultyClient(tx)), opts)
            : target.$transaction(arg, opts);
      }
      const model = target[prop];
      if (!model || typeof model !== 'object' || typeof model.create !== 'function') return model;
      return new Proxy(model, {
        get(m: any, op: string) {
          const fn = m[op];
          if (typeof fn !== 'function' || !WRITE_OPS.has(op)) return fn;
          return (...args: any[]) => {
            if (shouldFail(prop, op)) {
              fault.trips.push({ model: prop, op });
              throw new InjectedStoreFailure(prop, op);
            }
            return fn.apply(m, args);
          };
        },
      });
    },
  });
}

let app: any;
let db: any;
let tenantId = '';
let deviceId = '';
let findingId = '';
let vulnId = '';
let postureRemediationId = '';
let policyId = '';
let adminAuth = '';
let opAuth = '';
let savedFetch: any;
let savedAllowUnsigned: string | undefined;

const uid = () => Math.random().toString(36).slice(2, 10);
const isSqlite = () => String(process.env.DATABASE_URL || '').startsWith('file:');

/**
 * Arm the fault, run one request, always disarm.
 *
 * A throw from `fn` PROPAGATES (after disarming) rather than being returned: a
 * swallowed fault is a test that proved nothing, and it must be a hard failure.
 */
async function withStoreFailure<T>(mode: 'writes' | 'models', models: string[] | null, fn: () => Promise<T>, operations?: string[]): Promise<{ result: T; trips: Array<{ model: string; op: string }> }> {
  fault.arm = mode;
  fault.models = models ? new Set(models) : null;
  fault.ops = operations ? new Set(operations) : null;
  fault.trips = [];
  try {
    const result = await fn();
    return { result, trips: [...fault.trips] };
  } finally {
    fault.arm = null;
    fault.models = null;
    fault.ops = null;
    fault.trips = [];
  }
}

function assertNoDurableSuccess(
  label: string,
  status: number,
  body: any,
  trips: Array<{ model: string; op: string }>,
): void {
  // 1. The request really reached a write. Without this, an earlier refusal
  //    (auth, 404, tenant guard) would satisfy every other assertion.
  expect(trips.length, `${label}: the request never reached a write, so this proves nothing`).toBeGreaterThan(0);
  // 2. A store outage is the TYPED retryable failure, not merely "something
  //    >= 500". A bare 500 here would mean an unrecognised throw — e.g. a
  //    missing export — and `>= 500` would wave that through, which is how a
  //    revert of the boundary could still read green.
  expect(status, `${label}: answered ${status} ${JSON.stringify(body)}`).toBe(503);
  expect(body?.code, `${label}: body ${JSON.stringify(body)}`).toBe('DB_UNAVAILABLE');
  expect(String(body?.error ?? ''), `${label}: the refusal must say it is retryable`).toMatch(/retry|temporarily unavailable/i);
  // 3. The body must not claim a durable success or a memory success. This is
  //    the literal shape the old code produced (`source: 'fallback'` over a
  //    201), stated as a fact about the RESPONSE.
  const text = JSON.stringify(body ?? {});
  expect(text, `${label}: reported a memory/fallback source`).not.toMatch(/"source"\s*:\s*"(memory|fallback)"/);
  expect(text, `${label}: claimed ok/success`).not.toMatch(/"(ok|success|accepted|upserted|refreshed)"\s*:\s*true/);
  expect(text, `${label}: claimed an upgrade was applied`).not.toMatch(/"(status|upgraded)"\s*:\s*"(approved|applied|dispatched|installed)"/);
}

beforeAll(async () => {
  const actual: any = await vi.importActual<any>('./prisma.js');
  db = actual.prisma;
  savedFetch = (globalThis as any).fetch;
  savedAllowUnsigned = process.env.VMR_ALLOW_UNSIGNED_BUNDLES;
  process.env.VMR_ALLOW_UNSIGNED_BUNDLES = '1';
  // Replace the module every layer imports. Reads still hit the live client.
  vi.doMock('./prisma.js', () => ({ ...actual, prisma: faultyClient(actual.prisma) }));
  vi.resetModules();
  ({ app } = await import('../main.js'));

  expect(await actual.isDbAvailable(), 'this suite only means something with a working database').toBe(true);
  expect(String(process.env.DATABASE_URL || ''), 'never the live dev.db').not.toContain('dev.db');

  tenantId = await defaultTenantId();
  await ensureTestUser('t8-superadmin', 'SuperAdmin', { tenantId });
  await ensureTestUser('t8-operator', 'Operator', { tenantId });
  adminAuth = testBearer('SuperAdmin', tenantId, 't8-superadmin');
  opAuth = testBearer('Operator', tenantId, 't8-operator');

  const dev: any = await db.device.create({
    data: { id: 'dev_t8_' + uid(), tenantId, hostname: 't8-host-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  deviceId = dev.id;
  const vuln: any = await db.vulnerability.create({
    data: { cveId: 'CVE-2098-T8' + uid().toUpperCase().slice(0, 5), cvss: 9.1, description: 'write-durability fixture', fixedVersion: '3.0.14', aliases: 'openssl' } as any,
  });
  vulnId = vuln.id;
  await db.software.create({ data: { deviceId, name: 'openssl', version: '3.0.2', vendor: 't8' } as any });
  const evidence = { software: { name: 'openssl', version: '3.0.2' } };
  const finding: any = await db.finding.create({
    data: {
      tenantId, deviceId, vulnerabilityId: vuln.id, status: 'open', riskScore: 90,
      evidenceJson: (isSqlite() ? JSON.stringify(evidence) : evidence) as any,
      slaDue: new Date(Date.now() + 86400000),
    } as any,
  });
  findingId = finding.id;
  const rem: any = await db.postureRemediation.create({
    data: { deviceId, checkId: 'KRNL-5820', title: 'limits.conf hardening', action: 'sysctl', status: 'proposed', requestedBy: 't8-operator', paramsJson: '{}' } as any,
  });
  postureRemediationId = rem.id;
  // A second catalogued Linux check with a live failing audit, so the PROPOSE
  // route reaches its write instead of refusing on "not failing in the latest
  // audit" (a refusal would satisfy the status assertion while proving nothing).
  const audit: any = await db.postureAudit.create({
    data: { deviceId, tool: 'lynis', toolVersion: '3.0.1', score: 62, grade: 'C', passedCount: 4, failedCount: 2, warnedCount: 0 } as any,
  });
  await db.postureFinding.create({
    data: { auditId: audit.id, deviceId, tool: 'lynis', checkId: 'AUTH-9328', title: 'propose probe', severity: 'medium', status: 'fail' } as any,
  });
  const pol: any = await db.policy.create({
    data: { tenantId, type: 'exclusion', name: 't8 ' + uid(), enabled: true, configJson: (isSqlite() ? JSON.stringify({ cve: 'CVE-2098-T8', reason: 'fixture' }) : { cve: 'CVE-2098-T8', reason: 'fixture' }) as any } as any,
  });
  policyId = pol.id;
}, 120000);

afterEach(() => {
  fault.arm = null;
  fault.models = null;
  fault.ops = null;
  fault.trips = [];
});

afterAll(async () => {
  (globalThis as any).fetch = savedFetch;
  if (savedAllowUnsigned === undefined) delete process.env.VMR_ALLOW_UNSIGNED_BUNDLES;
  else process.env.VMR_ALLOW_UNSIGNED_BUNDLES = savedAllowUnsigned;
  vi.doUnmock('./prisma.js');
  vi.resetModules();
  if (!db) return;
  const cleanup = async (fn: () => Promise<any>) => { try { await fn(); } catch { /* fixture already gone */ } };
  await cleanup(() => db.postureRemediation.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.postureFinding.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.postureAudit.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.remediationTask.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.finding.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.software.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.scan.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.agent.deleteMany({ where: { deviceId } }));
  await cleanup(() => db.device.deleteMany({ where: { id: deviceId } }));
  await cleanup(() => db.vulnerability.deleteMany({ where: { id: vulnId } }));
  await cleanup(() => db.policy.deleteMany({ where: { id: policyId } }));
  await cleanup(() => db.user.deleteMany({ where: { id: { in: ['t8-superadmin', 't8-operator'] } } }));
}, 60000);

/**
 * "The request reached a write on the AUDIT model." This is the positive control
 * for every negative claim below: without it, a 503 from an unrelated gate (an
 * auth check, a 404, a tenant guard) satisfies every other assertion.
 *
 * It deliberately asserts on the MODEL and not the operation. `DELETE /users/:id`
 * touches `auditEvent.updateMany` before it reaches the append, and
 * `POST /lifecycle/exceptions` has no prior audit write at all, so pinning
 * `op === 'create'` would be an assertion about one route's statement order
 * rather than about the boundary.
 */
function assertReachedAuditWrite(trips: Array<{ model: string; op: string }>, label: string): void {
  expect(
    trips.filter((t) => t.model === 'auditEvent'),
    `${label}: the request never reached a write on the audit model, so this is not the boundary being tested`,
  ).not.toEqual([]);
}

/** The in-memory stores each converted route would have written to instead. */async function memoryStores() {
  const policy: any = await import('../modules/policy/routes.js');
  const vuln: any = await import('../modules/vuln/routes.js');
  const scan: any = await import('../modules/scan/routes.js');
  const inventory: any = await import('../modules/inventory/routes.js');
  const posture: any = await import('../modules/posture/routes.js');
  const remediation: any = await import('../modules/remediation/routes.js');
  // F-18: these stores moved into extracted modules and are re-exported from
  // the routers. If a re-export (or the memory-ledger accessor) went missing,
  // both this snapshot and its comparison would read 0 and the test would pass
  // with the ledger disconnected — so prove reachability before counting.
  expect(Array.isArray(inventory.devices), 'fallback device store not re-exported from inventory/routes.ts').toBe(true);
  expect(Array.isArray((remediation.remediationRouter as any)?.memoryTasks), 'memory ledger accessor missing on remediationRouter').toBe(true);
  return {
    policies: (policy.policies || []).length,
    findings: (vuln.findings || []).length,
    scans: (scan.scans || []).length,
    devices: (inventory.devices || []).length,
    postureRemediations: (posture.postureRemediations || []).length,
    tasks: ((remediation.remediationRouter as any)?.memoryTasks || []).length,
  };
}

describe('a failing primary never becomes a durable-looking success', () => {
  it('policy-create: 201 from the memory store is a policy nobody enforces', async () => {
    const before = await db.policy.count({ where: { tenantId, type: 'exclusion', name: { startsWith: 't8-fault' } } });
    const mem = await memoryStores();
    const out = await withStoreFailure('models', ['policy'], () =>
      request(app)
        .post('/api/v1/policies')
        .set('Authorization', adminAuth)
        .send({ type: 'exclusion', name: 't8-fault-' + uid(), configJson: { cve: 'CVE-2098-T8', reason: 'must not persist' }, enabled: true }));
    assertNoDurableSuccess('policy-create', out.result.status, out.result.body, out.trips);
    expect(await db.policy.count({ where: { tenantId, type: 'exclusion', name: { startsWith: 't8-fault' } } })).toBe(before);
    expect(await memoryStores()).toEqual(mem);
  }, 60000);

  it('policy-patch: a rename that never reached the database', async () => {
    const before = await db.policy.findUnique({ where: { id: policyId } });
    const out = await withStoreFailure('models', ['policy'], () =>
      request(app).patch(`/api/v1/policies/${policyId}`).set('Authorization', adminAuth).send({ name: 't8-renamed' }));
    assertNoDurableSuccess('policy-patch', out.result.status, out.result.body, out.trips);
    const after = await db.policy.findUnique({ where: { id: policyId } });
    expect(after.name).toBe(before.name);
  }, 60000);

  it('policy-delete: a deletion that never reached the database', async () => {
    const out = await withStoreFailure('models', ['policy'], () =>
      request(app).delete(`/api/v1/policies/${policyId}`).set('Authorization', adminAuth));
    assertNoDurableSuccess('policy-delete', out.result.status, out.result.body, out.trips);
    expect(await db.policy.findUnique({ where: { id: policyId } })).toBeTruthy();
  }, 60000);

  it('finding-triage: a dismissal that never reached the database', async () => {
    const mem = await memoryStores();
    const out = await withStoreFailure('models', ['finding'], () =>
      request(app).post(`/api/v1/findings/${findingId}/triage`).set('Authorization', adminAuth).send({ status: 'dismissed', dismissedReason: 'not exploitable here' }));
    assertNoDurableSuccess('finding-triage', out.result.status, out.result.body, out.trips);
    const after = await db.finding.findUnique({ where: { id: findingId } });
    expect(after.status, 'the finding must still be open').toBe('open');
    expect(await memoryStores()).toEqual(mem);
  }, 60000);

  it('bulk-triage: a per-row "refused" verdict is not a database verdict', async () => {
    const out = await withStoreFailure('models', ['finding'], () =>
      request(app).post('/api/v1/findings/bulk').set('Authorization', adminAuth).send({ ids: [findingId], action: 'dismiss', reason: 'bulk fault probe' }));
    assertNoDurableSuccess('bulk-triage', out.result.status, out.result.body, out.trips);
    const after = await db.finding.findUnique({ where: { id: findingId } });
    expect(after.status).toBe('open');
  }, 60000);

  it('remediation-create: a queued patch that would never be dispatched', async () => {
    const tasks = () => db.remediationTask.count({ where: { deviceId } });
    const before = await tasks();
    const mem = await memoryStores();
    const out = await withStoreFailure('models', ['remediationTask'], () =>
      request(app).post('/api/v1/remediations').set('Authorization', opAuth).send({
        deviceId, findingId, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
      }));
    assertNoDurableSuccess('remediation-create', out.result.status, out.result.body, out.trips);
    expect(await tasks()).toBe(before);
    expect(await memoryStores()).toEqual(mem);
  }, 60000);

  it('scan-trigger: 201 for a scan row the scheduler will never see', async () => {
    const before = await db.scan.count({ where: { deviceId } });
    const mem = await memoryStores();
    const out = await withStoreFailure('models', ['scan'], () =>
      request(app).post('/api/v1/scans/trigger').set('Authorization', opAuth).send({ deviceId }));
    assertNoDurableSuccess('scan-trigger', out.result.status, out.result.body, out.trips);
    expect(await db.scan.count({ where: { deviceId } })).toBe(before);
    expect(await memoryStores()).toEqual(mem);
  }, 60000);

  it('posture-propose: a queued change with nothing to show for it', async () => {
    const out = await withStoreFailure('models', ['postureRemediation'], () =>
      request(app).post(`/api/v1/posture/devices/${deviceId}/remediations`).set('Authorization', opAuth).send({ checkId: 'AUTH-9328' }));
    assertNoDurableSuccess('posture-propose', out.result.status, out.result.body, out.trips);
    expect(await db.postureRemediation.count({ where: { deviceId, checkId: 'AUTH-9328' } })).toBe(0);
  }, 60000);

  it('posture-approve: an approval that would execute a change on the host', async () => {
    const out = await withStoreFailure('models', ['postureRemediation'], () =>
      request(app).post(`/api/v1/posture/remediations/${postureRemediationId}/approve`).set('Authorization', opAuth).send({}));
    assertNoDurableSuccess('posture-approve', out.result.status, out.result.body, out.trips);
    const after = await db.postureRemediation.findUnique({ where: { id: postureRemediationId } });
    expect(after.status, 'the remediation must still be proposed').toBe('proposed');
  }, 60000);

  it('posture-reject: an operator refusal that never landed', async () => {
    const out = await withStoreFailure('models', ['postureRemediation'], () =>
      request(app).post(`/api/v1/posture/remediations/${postureRemediationId}/reject`).set('Authorization', opAuth).send({ reason: 'not this quarter' }));
    assertNoDurableSuccess('posture-reject', out.result.status, out.result.body, out.trips);
    const after = await db.postureRemediation.findUnique({ where: { id: postureRemediationId } });
    expect(after.status).toBe('proposed');
  }, 60000);

  it('inventory-ingest: 200 accepted for a payload that was thrown away', async () => {
    const before = await db.software.count({ where: { deviceId, name: 'must-not-persist' } });
    const mem = await memoryStores();
    const out = await withStoreFailure('models', ['device'], () =>
      request(app).post(`/api/v1/devices/${deviceId}/inventory`).set('Authorization', opAuth).send({
        hostname: 't8-host', os: 'Linux', osVersion: '22.04', arch: 'x64',
        collectors: { software: [{ name: 'must-not-persist', version: '1.0' }] },
      }));
    assertNoDurableSuccess('inventory-ingest', out.result.status, out.result.body, out.trips);
    expect(await db.software.count({ where: { deviceId, name: 'must-not-persist' } })).toBe(before);
    // The rejected package must not have leaked anywhere in the answer either.
    expect(JSON.stringify(out.result.body || {})).not.toContain('must-not-persist');
    expect(await memoryStores()).toEqual(mem);
  }, 60000);

  it('heartbeat: 200 with an empty command list reads as "this host has nothing to do"', async () => {
    const before = await db.device.findUnique({ where: { id: deviceId } });
    const out = await withStoreFailure('models', ['device'], () =>
      request(app).post(`/api/v1/agents/${deviceId}/heartbeat`).set('Authorization', opAuth).send({ status: 'online' }));
    assertNoDurableSuccess('heartbeat', out.result.status, out.result.body, out.trips);
    const after = await db.device.findUnique({ where: { id: deviceId } });
    expect(after.lastSeen.getTime(), 'the heartbeat was not recorded').toBe(before.lastSeen.getTime());
  }, 60000);

  it('posture-ingest: a stored audit count for a report that was not stored', async () => {
    const before = await db.postureAudit.count({ where: { deviceId } });
    const out = await withStoreFailure('models', ['postureAudit'], () =>
      request(app).post(`/api/v1/devices/${deviceId}/posture`).set('Authorization', opAuth).send({
        tool: 'lynis', toolVersion: '3.0.1', score: 70, passed: 1, failed: 1, warned: 0,
        findings: [{ checkId: 'KRNL-5820', title: 'limits', severity: 'medium', status: 'fail' }],
      }));
    assertNoDurableSuccess('posture-ingest', out.result.status, out.result.body, out.trips);
    expect(await db.postureAudit.count({ where: { deviceId } })).toBe(before);
  }, 60000);

  it('device-create: a host in the fleet list that has no row', async () => {
    const before = await db.device.count({ where: { id: { startsWith: 'dev_t8fault' } } });
    const out = await withStoreFailure('models', ['device'], () =>
      request(app).post('/api/v1/devices').set('Authorization', adminAuth).send({ hostname: 't8-fault-host', os: 'Linux', osVersion: '22.04' }));
    assertNoDurableSuccess('device-create', out.result.status, out.result.body, out.trips);
    expect(await db.device.count({ where: { id: { startsWith: 'dev_t8fault' } } })).toBe(before);
  }, 60000);

  it('device-update: a rename and regroup that never landed', async () => {
    const before = await db.device.findUnique({ where: { id: deviceId } });
    const out = await withStoreFailure('models', ['device'], () =>
      request(app).put(`/api/v1/devices/${deviceId}`).set('Authorization', adminAuth).send({ hostname: 't8-renamed-host' }));
    assertNoDurableSuccess('device-update', out.result.status, out.result.body, out.trips);
    const after = await db.device.findUnique({ where: { id: deviceId } });
    expect(after.hostname).toBe(before.hostname);
  }, 60000);

  it('settings-update: a platform-wide auto-remediation toggle flipped with no record', async () => {
    const before = await db.platformSetting.findUnique({ where: { key: 'auto_remediation_enabled' } });
    const out = await withStoreFailure('models', ['platformSetting'], () =>
      request(app).put('/api/v1/settings').set('Authorization', adminAuth).send({ key: 'auto_remediation_enabled', value: 'false' }));
    assertNoDurableSuccess('settings-update', out.result.status, out.result.body, out.trips);
    const after = await db.platformSetting.findUnique({ where: { key: 'auto_remediation_enabled' } });
    expect(after?.value ?? null).toBe(before?.value ?? null);
  }, 60000);

  it('device-delete: a 200 that removed nothing (the failover-404 family)', async () => {
    // A dedicated throwaway host: the real delete CASCADES, so faulting it on the
    // shared fixture would be indistinguishable from a passing test that
    // destroyed its own preconditions.
    const victim: any = await db.device.create({
      data: { id: 'dev_t8del_' + uid(), tenantId, hostname: 't8-delete-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    try {
      const out = await withStoreFailure('models', ['device'], () =>
        request(app).delete(`/api/v1/devices/${victim.id}`).set('Authorization', adminAuth));
      assertNoDurableSuccess('device-delete', out.result.status, out.result.body, out.trips);
      expect(await db.device.findUnique({ where: { id: victim.id } }), 'the host must still exist').toBeTruthy();
    } finally {
      await db.device.deleteMany({ where: { id: victim.id } }).catch(() => {});
    }
  }, 60000);

  it('posture-audit-request: a queued host audit that was never queued', async () => {
    const before = await db.postureAuditRequest.count({ where: { deviceId } });
    const out = await withStoreFailure('models', ['postureAuditRequest'], () =>
      request(app).post(`/api/v1/posture/devices/${deviceId}/audit-request`).set('Authorization', opAuth).send({}));
    assertNoDurableSuccess('posture-audit-request', out.result.status, out.result.body, out.trips);
    expect(await db.postureAuditRequest.count({ where: { deviceId } })).toBe(before);
  }, 60000);

  it('intel-refresh: refreshed:true for a catalog that learned nothing', async () => {
    // A grammatically valid CVE: the refresh loop skips anything that is not
    // `CVE-<year>-<digits>`, so a probe id with letters would exercise the skip
    // path and never reach the write this test is about.
    const cve = `CVE-2097-${1000 + Math.floor(Math.random() * 8999)}`;
    (globalThis as any).fetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ vulnerabilities: [{ cveID: cve, shortDescription: 'probe', dueDate: '2027-01-01', vendorProject: 't8', product: 't8' }] }),
    });
    const out = await withStoreFailure('models', ['vulnerability'], () =>
      request(app).post('/api/v1/intel/refresh').set('Authorization', adminAuth).send({}));
    (globalThis as any).fetch = savedFetch;
    assertNoDurableSuccess('intel-refresh', out.result.status, out.result.body, out.trips);
    expect(await db.vulnerability.count({ where: { cveId: cve } })).toBe(0);
  }, 60000);

  it('intel-import: ok:true for a bundle that stored nothing', async () => {
    const cve = `CVE-2096-${1000 + Math.floor(Math.random() * 8999)}`;
    const out = await withStoreFailure('models', ['vulnerability'], () =>
      request(app)
        .post('/api/v1/intel/import')
        .set('Authorization', adminAuth)
        .attach('bundle', Buffer.from(JSON.stringify([{ cveId: cve, cvss: 7.5 }])), 'bundle.json'));
    assertNoDurableSuccess('intel-import', out.result.status, out.result.body, out.trips);
    expect(await db.vulnerability.count({ where: { cveId: cve } })).toBe(0);
  }, 60000);

  /**
   * THE WK-012 RESERVATION ARM. This case exists because a classification went
   * STALE without going wrong enough to fail, which is the failure class worth
   * naming.
   *
   * `POST /remediations/:id/fallback-resolve` was classified NOT_A_DURABLE_WRITE
   * with the reason "the mirror lookup is an external/filesystem read the
   * transaction cannot cover". That stayed true of the LOOKUP and stopped being
   * true of the ROUTE: `reserveResolvedOfflineBundle` now CREATES an
   * `offline_pkg_install` task through `withDbWrite`, and the reason string is
   * an allowlist entry, so a reason that no longer describes the route keeps the
   * suite green — the entry is keyed on the route EXISTING, not on the reason
   * being true. Nothing would have told anyone.
   *
   * So the route is driven with a genuinely failing primary, which is the only
   * thing that makes the classification a claim rather than a label. The
   * alternative was to re-word the reason and leave it just as unfalsifiable,
   * which is the defect.
   *
   * WHY THE FIXTURE IS AS LARGE AS IT IS, so the next reader does not read it as
   * ceremony: the route resolves upstream before it looks at the mirror, so a
   * fetch stub is unavoidable; and if the resolved sha is not already staged the
   * route STREAMS the artifact, which is the one arm that is genuinely
   * non-transactional and is not what this case is about. Staging the exact sha
   * the stub resolves to short-circuits the download, so the only durable write
   * left in the route is the reservation — which is the claim.
   */
  it('fallback-resolve: a reservation task for bytes nothing will hold', async () => {
    const nodeFs = await import('node:fs');
    const nodePath = await import('node:path');
    const nodeCrypto = await import('node:crypto');
    const { signCommand } = await import('../lib/pki.js');

    // The stub body is fixed per run so its digest — and therefore the staged
    // directory name — is deterministic within the case. A CONSTANT FIXTURE
    // VALUE would collide across lanes sharing one per-run database, so the
    // package name and version carry the per-run uid.
    const tag = uid();
    const pkg = `vmr-op032-${tag}`;
    const body = Buffer.from(`op032 reservation fixture ${tag}\n`);
    const sha = nodeCrypto.createHash('sha256').update(body).digest('hex');

    const host: any = await db.device.create({
      data: { id: 'dev_op032_' + tag, tenantId, hostname: 'op032-' + tag, os: 'Ubuntu', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
    });
    // The route's first durable step is the reservation, and the reservation is
    // the row that pins the bytes: the sha is named by nothing else, and
    // `worker/offline-bundle-gc.ts` builds its reference set from tasks. A 200
    // naming a reservation that does not exist leaves those bytes collectable.
    const payloadHash = `op032-${tag}`;
    const source: any = await db.remediationTask.create({
      data: {
        tenantId, deviceId: host.id, action: 'pkg_update',
        paramsJson: (isSqlite() ? JSON.stringify({ pkg, targetVersion: '1.2.3' }) : { pkg, targetVersion: '1.2.3' }) as any,
        payloadHash, signature: signCommand(payloadHash), status: 'failed', dryRun: false,
        resultJson: (isSqlite() ? JSON.stringify({ exitCode: 100, stdout: `E: Unable to locate package ${pkg}` }) : { exitCode: 100, stdout: `E: Unable to locate package ${pkg}` }) as any,
      } as any,
    });

    // Derived from `import.meta.url`, never `process.cwd()`: the root and
    // workspace vitest configs collect this same file and a cwd-derived path has
    // two answers for one file.
    const bundleDir = nodePath.resolve(
      nodePath.dirname(fileURLToPath(import.meta.url)),
      '..', '..', 'data', 'offline-pkg', sha,
    );
    let staged = false;
    const savedFetchHere = (globalThis as any).fetch;
    try {
      nodeFs.mkdirSync(bundleDir, { recursive: true });
      nodeFs.writeFileSync(nodePath.join(bundleDir, 'package.deb'), body);
      nodeFs.writeFileSync(nodePath.join(bundleDir, 'meta.json'), JSON.stringify({
        sha256: sha, size: body.length, kind: 'deb', pkg, targetVersion: '1.2.3',
        storedAt: new Date().toISOString(),
      }));
      staged = true;
      // `noRedirectUpstreamFetch` bottoms out in `globalThis.fetch`, which is the
      // instrument BE-026 measured: `vi.spyOn` does not reach a static ESM
      // import, and patching the `node:fs` CJS exports object does not either.
      (globalThis as any).fetch = async () => ({
        ok: true, status: 200, url: 'https://deb.debian.org/debian/pool/x/x.deb',
        headers: { get: (n: string) => (String(n).toLowerCase() === 'content-length' ? String(body.length) : null) },
        arrayBuffer: async () => body, text: async () => body.toString('utf8'), blob: async () => body,
      });

      const resolve = () =>
        request(app).post(`/api/v1/remediations/${source.id}/fallback-resolve`).set('Authorization', opAuth).send({});

      // ---- POSITIVE CONTROL, same body, same store. Establishes the route
      // reaches its reservation write and commits it. Without it, the 503 below
      // is equally true of a route that 503s on an unrelated gate, and
      // "no task was created" is equally true of a route that creates nothing.
      const control = await resolve();
      expect(control.status, `control run answered ${control.status} ${JSON.stringify(control.body).slice(0, 300)}`).toBe(200);
      const controlId = control.body?.reservationTaskId;
      expect(controlId, `the control run reserved no task: ${JSON.stringify(control.body).slice(0, 300)}`).toBeTruthy();
      expect(
        await db.remediationTask.count({ where: { id: controlId, deviceId: host.id, action: 'offline_pkg_install' } }),
        'the control run wrote no reservation row, so the refusal below proves nothing',
      ).toBe(1);
      // Clean the control's row so the negative case counts a real delta. A task
      // row, not an audit row, so this delete is not a tamper of the hash chain.
      await db.remediationTask.deleteMany({ where: { id: controlId } });

      const reservations = () => db.remediationTask.count({ where: { deviceId: host.id, action: 'offline_pkg_install' } });
      const before = await reservations();
      const out = await withStoreFailure('models', ['remediationTask'], resolve);
      assertNoDurableSuccess('fallback-resolve-reservation', out.result.status, out.result.body, out.trips);
      // THE CLAIM: the response must not NAME a reservation that is not there.
      // A body carrying `reservationTaskId` over a refused write is the whole
      // defect — the operator is told a task now pins these bytes, and nothing
      // does, so the sweeper's reference set does not contain them either.
      expect(
        JSON.stringify(out.result.body ?? {}),
        'a refused primary still answered with a reservation naming a task that was never written',
      ).not.toMatch(/reservationTaskId/);
      expect(await reservations(), 'a reservation row exists that no response names and no reference set contains').toBe(before);
    } finally {
      (globalThis as any).fetch = savedFetchHere;
      if (staged) { try { nodeFs.rmSync(bundleDir, { recursive: true, force: true }); } catch { /* best effort */ } }
      await db.remediationTask.deleteMany({ where: { deviceId: host.id } }).catch(() => {});
      await db.device.deleteMany({ where: { id: host.id } }).catch(() => {});
    }
  }, 120000);
});

describe('a security-relevant mutation never commits without its durable audit', () => {
  /**
   * The plan's own RED sketch for this assertion. It is restated here against
   * real code: a triage is the security-relevant mutation, and the audit append
   * is the second statement of the SAME transaction. Faulting only
   * `auditEvent.create` leaves the business write perfectly healthy, so the only
   * thing that can stop the dismissal is the transaction.
   */
  it('finding triage rolls back when its audit append cannot be made durable', async () => {
    const auditBefore = await db.auditEvent.count({ where: { action: 'finding.triage', targetId: findingId } });
    const out = await withStoreFailure('models', ['auditEvent'], () =>
      request(app).post(`/api/v1/findings/${findingId}/triage`).set('Authorization', adminAuth).send({ status: 'risk_accepted', dismissedReason: 'accepted for the quarter' }));
    assertNoDurableSuccess('triage-without-audit', out.result.status, out.result.body, out.trips);
    // The mutation is gone, not merely unreported.
    const after = await db.finding.findUnique({ where: { id: findingId } });
    expect(after.status, 'a risk acceptance committed with no audit is the unbacked claim this closes').toBe('open');
    expect(await db.auditEvent.count({ where: { action: 'finding.triage', targetId: findingId } })).toBe(auditBefore);
  }, 60000);

  it('posture approval rolls back when its audit append cannot be made durable', async () => {
    const auditBefore = await db.auditEvent.count({ where: { action: { in: ['posture.remediation_approved', 'posture.remediation_first_approval'] }, targetId: deviceId } });
    const out = await withStoreFailure('models', ['auditEvent'], () =>
      request(app).post(`/api/v1/posture/remediations/${postureRemediationId}/approve`).set('Authorization', opAuth).send({}));
    assertNoDurableSuccess('approve-without-audit', out.result.status, out.result.body, out.trips);
    const after = await db.postureRemediation.findUnique({ where: { id: postureRemediationId } });
    expect(after.status, 'an approval must not commit without its event').toBe('proposed');
    expect(await db.auditEvent.count({ where: { action: { in: ['posture.remediation_approved', 'posture.remediation_first_approval'] }, targetId: deviceId } })).toBe(auditBefore);
  }, 60000);

  it('posture rejection rolls back when its audit append cannot be made durable', async () => {
    const auditBefore = await db.auditEvent.count({ where: { action: 'posture.remediation_rejected', targetId: deviceId } });
    const out = await withStoreFailure('models', ['auditEvent'], () =>
      request(app).post(`/api/v1/posture/remediations/${postureRemediationId}/reject`).set('Authorization', opAuth).send({ reason: 'not this quarter' }));
    assertNoDurableSuccess('reject-without-audit', out.result.status, out.result.body, out.trips);
    const after = await db.postureRemediation.findUnique({ where: { id: postureRemediationId } });
    expect(after.status).toBe('proposed');
    expect(await db.auditEvent.count({ where: { action: 'posture.remediation_rejected', targetId: deviceId } })).toBe(auditBefore);
  }, 60000);

  it('a settings change rolls back when its audit append cannot be made durable', async () => {
    const before = await db.platformSetting.findUnique({ where: { key: 'max_findings_per_scan' } });
    const auditBefore = await db.auditEvent.count({ where: { action: 'setting.updated', targetId: 'max_findings_per_scan' } });
    const out = await withStoreFailure('models', ['auditEvent'], () =>
      request(app).put('/api/v1/settings').set('Authorization', adminAuth).send({ key: 'max_findings_per_scan', value: '7' }));
    assertNoDurableSuccess('settings-without-audit', out.result.status, out.result.body, out.trips);
    const after = await db.platformSetting.findUnique({ where: { key: 'max_findings_per_scan' } });
    expect(after?.value ?? null).toBe(before?.value ?? null);
    expect(await db.auditEvent.count({ where: { action: 'setting.updated', targetId: 'max_findings_per_scan' } })).toBe(auditBefore);
  }, 60000);

  it('a device rename rolls back when its audit append cannot be made durable', async () => {
    const before = await db.device.findUnique({ where: { id: deviceId } });
    const auditBefore = await db.auditEvent.count({ where: { action: 'device.updated', targetId: deviceId } });
    const out = await withStoreFailure('models', ['auditEvent'], () =>
      request(app).put(`/api/v1/devices/${deviceId}`).set('Authorization', adminAuth).send({ group: 'quarantine' }));
    assertNoDurableSuccess('device-update-without-audit', out.result.status, out.result.body, out.trips);
    const after = await db.device.findUnique({ where: { id: deviceId } });
    expect(after.group).toBe(before.group);
    expect(await db.auditEvent.count({ where: { action: 'device.updated', targetId: deviceId } })).toBe(auditBefore);
  }, 60000);

  // ---------------------------------------------------------------------------
  // BE-013: the CALLERS. Everything above proves the boundary works. These prove
  // the specific sites the reconciliation lane refused to close over actually go
  // THROUGH it, and each one carries its own POSITIVE CONTROL in the same body —
  // a healthy-store run of the identical request that must commit the row AND
  // land the event. Without that control every assertion below would also pass if
  // the route were simply broken, missing, or answering 500 for an unrelated
  // reason: "the user row is absent" is equally true of a handler that never ran.
  // ---------------------------------------------------------------------------

  it('a user account is not created when its `user.created` event cannot be made durable', async () => {
    const controlEmail = `be013-create-${uid()}@test.local`;
    const victimEmail = `be013-victim-${uid()}@test.local`;
    // POSITIVE CONTROL, same body: with a healthy store the SAME request commits
    // the row and lands exactly one event. Nothing below is meaningful without it.
    const ok = await request(app).post('/api/v1/users').set('Authorization', adminAuth).send({ email: controlEmail, password: 'Operator123!', role: 'Operator' });
    expect(ok.status, `control run answered ${ok.status} ${JSON.stringify(ok.body)}`).toBe(201);
    const controlUser = ok.body?.user;
    expect(controlUser?.id, 'the control run created no user, so the rollback proves nothing').toBeTruthy();
    expect(await db.auditEvent.count({ where: { action: 'user.created', targetId: controlUser.id } }), 'the control run left no event, so the rollback proves nothing').toBe(1);
    try {
      const out = await withStoreFailure('models', ['auditEvent'], () =>
        request(app).post('/api/v1/users').set('Authorization', adminAuth).send({ email: victimEmail, password: 'Operator123!', role: 'Operator' }));
      // The trips assertion inside assertNoDurableSuccess proves the request
      // REACHED the audit write, so the 503 is not some earlier gate refusing.
      assertNoDurableSuccess('user-create-without-audit', out.result.status, out.result.body, out.trips);
      assertReachedAuditWrite(out.trips, 'user-create-without-audit');
      // THE ASSERTION THAT MATTERS: the row does not exist. Not a status code.
      expect(await db.user.findUnique({ where: { email: victimEmail } }), 'a credential committed with no record of who minted it').toBeNull();
    } finally {
      await db.user.deleteMany({ where: { email: { in: [controlEmail, victimEmail] } } }).catch(() => {});
      // BE-055: the control's `user.created` event STAYS. Deleting an audit row
      // from the middle of a hash chain is the tamper the chain verifier exists
      // to detect, so the cleanup used to break the ledger for every suite that
      // ran after this one — `GET /api/v1/audit/verify` answering
      // `chainValid:false` on a platform nobody had tampered with, with this
      // file three steps and four minutes upstream. This file's own probe rows
      // are already permanent for that reason (see the cleanup note at the end
      // of the chain-intactness suite below); these are the same rule applied
      // to the control rows. The database is per-run and disposable, so a
      // permanent event costs nothing.
    }
  }, 60000);

  it('a role change is not committed when its `user.updated` event cannot be made durable', async () => {
    const id = `be013-actor-${uid()}`;
    const email = `${id}@test.local`;
    await db.user.create({ data: { id, email, passwordHash: 'x', role: 'Viewer', tenantId } as any });
    try {
      // POSITIVE CONTROL: the identical PATCH commits the role change and lands
      // the event. Establishes the route works and the event is normally written.
      const ok = await request(app).patch(`/api/v1/users/${id}`).set('Authorization', adminAuth).send({ role: 'Analyst' });
      expect(ok.status, `control run answered ${ok.status} ${JSON.stringify(ok.body)}`).toBe(200);
      expect(ok.body?.user?.role).toBe('Analyst');
      expect(await db.auditEvent.count({ where: { action: 'user.updated', targetId: id } }), 'the control run left no event, so the rollback proves nothing').toBe(1);
      await db.user.update({ where: { id }, data: { role: 'Viewer' } });
      // BE-055: this used to DELETE the control's event here so the assertion
      // below could read `count === 0`. That is the delete that broke the hash
      // chain for the rest of the run, and the count was a weaker assertion for
      // it: a leak still shows up as a count that GREW, whereas a delete can
      // also hide a leak. So the claim is now a before/after delta — the idiom
      // this same file already uses at its `finding.triage` and
      // `setting.updated` cases — and the event stays on the ledger.
      const eventsBeforeRoleChange = await db.auditEvent.count({ where: { action: 'user.updated', targetId: id } });

      const out = await withStoreFailure('models', ['auditEvent'], () =>
        request(app).patch(`/api/v1/users/${id}`).set('Authorization', adminAuth).send({ role: 'SuperAdmin' }));
      assertNoDurableSuccess('user-update-without-audit', out.result.status, out.result.body, out.trips);
      assertReachedAuditWrite(out.trips, 'be013-callers');
      // The claim: a privilege escalation, or the revocation that rides one,
      // must not be visible without its event. The row is the state, so the row
      // is what is asserted.
      const after = await db.user.findUnique({ where: { id } });
      expect(after.role, 'a demotion committed with no event is the unbacked claim this closes').toBe('Viewer');
      expect(
        await db.auditEvent.count({ where: { action: 'user.updated', targetId: id } }),
        'the role change committed without an event naming it',
      ).toBe(eventsBeforeRoleChange);
    } finally {
      await db.user.deleteMany({ where: { id } }).catch(() => {});
      // The `user.updated` event stays: see the note above.
    }
  }, 60000);

  it('an account and its finding assignments are not deleted when its `user.deleted` event cannot be made durable', async () => {
    const id = `be013-doomed-${uid()}`;
    const controlId = `be013-control-${uid()}`;
    await db.user.create({ data: { id, email: `${id}@test.local`, passwordHash: 'x', role: 'Viewer', tenantId } as any });
    await db.user.create({ data: { id: controlId, email: `${controlId}@test.local`, passwordHash: 'x', role: 'Viewer', tenantId } as any });
    try {
      // POSITIVE CONTROL: with a healthy store the SAME delete removes the
      // account, clears its finding assignment, and lands exactly one event.
      await db.finding.update({ where: { id: findingId }, data: { assigneeId: controlId } });
      const ok = await request(app).delete(`/api/v1/users/${controlId}`).set('Authorization', adminAuth);
      expect(ok.status, `control run answered ${ok.status} ${JSON.stringify(ok.body)}`).toBe(200);
      expect(await db.user.findUnique({ where: { id: controlId } }), 'the control run did not delete the account, so the rollback proves nothing').toBeNull();
      expect((await db.finding.findUnique({ where: { id: findingId }, select: { assigneeId: true } }))?.assigneeId,
        'the control run did not clear the assignment, so the rollback proves nothing').toBeNull();
      expect(await db.auditEvent.count({ where: { action: 'user.deleted', targetId: controlId } }), 'the control run left no event, so the rollback proves nothing').toBe(1);
      // BE-055: no delete here. The assertion below counts events for the
      // VICTIM's id, which never had a `user.deleted` event at all, so the old
      // `deleteMany({targetId: controlId})` was removing a row from the middle
      // of the hash chain to satisfy nothing. The control's event stays.
      const victimEventsBefore = await db.auditEvent.count({ where: { action: 'user.deleted', targetId: id } });
      await db.finding.update({ where: { id: findingId }, data: { assigneeId: id } });

      // Fail the APPEND, not the earlier auditEvent.updateMany FK touch-up. This
      // makes the user.delete and finding cleanup execute before the fault, so
      // their rollback is actually being proved.
      const out = await withStoreFailure('models', ['auditEvent'], () =>
        request(app).delete(`/api/v1/users/${id}`).set('Authorization', adminAuth), ['create']);
      assertNoDurableSuccess('user-delete-without-audit', out.result.status, out.result.body, out.trips);
      expect(out.trips, 'the request must reach the audit append, not merely the pre-delete audit touch-up')
        .toContainEqual({ model: 'auditEvent', op: 'create' });
      // The row is gone and the event is the ONLY durable answer to "who removed
      // this account", so losing it is unrecoverable. Assert the row survives.
      expect(await db.user.findUnique({ where: { id } }), 'the account was destroyed with no record of who destroyed it').toBeTruthy();
      expect((await db.finding.findUnique({ where: { id: findingId }, select: { assigneeId: true } }))?.assigneeId,
        'the assignment was cleared even though the account delete rolled back').toBe(id);
      expect(
        await db.auditEvent.count({ where: { action: 'user.deleted', targetId: id } }),
        'the account was removed with no event naming who removed it',
      ).toBe(victimEventsBefore);
    } finally {
      // Rollback restored the victim id; remove that scalar reference before the
      // shared finding fixture is used by later tests. Raw SQL keeps cleanup from
      // advancing lastSeen, just like the production assignment cleanup.
      await db.$executeRaw`UPDATE "Finding" SET "assigneeId" = NULL WHERE "id" = ${findingId}`;
      await db.user.deleteMany({ where: { id: { in: [id, controlId] } } }).catch(() => {});
      // The `user.deleted` events stay: see the note above.
    }
  }, 60000);

  it('a scan row is not created when its `scan.requested` event cannot be made durable', async () => {
    // POSITIVE CONTROL: the same trigger on a healthy store creates the row and
    // lands the event.
    const ok = await request(app).post('/api/v1/scans/trigger').set('Authorization', opAuth).send({ deviceId });
    expect(ok.status, `control run answered ${ok.status} ${JSON.stringify(ok.body)}`).toBe(201);
    const controlScanId = ok.body?.scans?.[0]?.id;
    expect(controlScanId, 'the control run created no scan, so the rollback proves nothing').toBeTruthy();
    expect(await db.auditEvent.count({ where: { action: 'scan.requested', targetId: controlScanId } }), 'the control run left no event, so the rollback proves nothing').toBe(1);
    await db.scan.deleteMany({ where: { id: controlScanId } });
    // BE-055: the control's `scan.requested` event stays. Nothing below counted
    // it, so deleting it only removed a row from the middle of the hash chain.

    const before = await db.scan.count({ where: { deviceId } });
    const out = await withStoreFailure('models', ['auditEvent'], () =>
      request(app).post('/api/v1/scans/trigger').set('Authorization', opAuth).send({ deviceId }));
    assertNoDurableSuccess('scan-trigger-without-audit', out.result.status, out.result.body, out.trips);
    expect(out.trips.some((t) => t.model === 'auditEvent' && t.op === 'create'), 'the audit append was never attempted').toBe(true);
    // Not a status code: the row itself.
    expect(await db.scan.count({ where: { deviceId } }), 'a scan row exists that no event names and no scheduler recorded').toBe(before);
  }, 60000);

  it('an end-of-life exception is not filed when its `lifecycle.exception_created` event cannot be made durable', async () => {
    const eolDevice: any = await db.device.create({
      data: { id: 'dev_be013eol_' + uid(), tenantId, hostname: 'be013-eol-' + uid(), os: 'Ubuntu', osVersion: '20.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    const body = { deviceId: eolDevice.id, state: 'accepted-risk', reason: 'be013 fixture reason long enough to pass', owner: 'be013', expiresAt: new Date(Date.now() + 86400000).toISOString() };
    try {
      // POSITIVE CONTROL: the same request files the exception and lands the event.
      const control = await request(app).post('/api/v1/lifecycle/exceptions').set('Authorization', opAuth).send(body);
      expect(control.status, `control run answered ${control.status} ${JSON.stringify(control.body)}`).toBe(201);
      const controlId = control.body?.exception?.id;
      expect(controlId, 'the control run filed no exception, so the rollback proves nothing').toBeTruthy();
      expect(await db.auditEvent.count({ where: { action: 'lifecycle.exception_created', targetId: controlId } }), 'the control run left no event, so the rollback proves nothing').toBe(1);
      await db.eolException.deleteMany({ where: { id: controlId } });
      // BE-055: the control's `lifecycle.exception_created` event stays, and the
      // negative case below compares counts instead of re-reading a deleted
      // baseline. Two defects meet here and both are fixed by the same change:
      //  - the old `deleteMany({targetId: controlId})` removed a row from the
      //    middle of the hash chain, which is the tamper `GET /audit/verify`
      //    reports — for every suite that ran afterwards, unattributably;
      //  - the old assertion counted events on `targetId: eolDevice.id`, but
      //    the route stamps the EXCEPTION id onto this action, so that count
      //    was 0 whether or not the boundary leaked. It could not fail.
      // The delta form is strictly stronger: it also catches a duplicate event,
      // which a `=== 0` assertion can be made to pass by deleting.
      const eventsBeforeDenied = await db.auditEvent.count({ where: { action: 'lifecycle.exception_created', targetId: controlId } });

      const out = await withStoreFailure('models', ['auditEvent'], () =>
        request(app).post('/api/v1/lifecycle/exceptions').set('Authorization', opAuth).send(body));
      assertNoDurableSuccess('eol-exception-create-without-audit', out.result.status, out.result.body, out.trips);
      assertReachedAuditWrite(out.trips, 'be013-callers');
      // The row. An accepted-risk exception with no event is a signed-for risk
      // nobody can attribute.
      expect(await db.eolException.findUnique({ where: { deviceId: eolDevice.id } }), 'a risk acceptance was filed with no record of who signed for it').toBeNull();
      expect(
        await db.auditEvent.count({ where: { action: 'lifecycle.exception_created', targetId: controlId } }),
        'a risk acceptance was filed with no event naming it',
      ).toBe(eventsBeforeDenied);
    } finally {
      await db.eolException.deleteMany({ where: { deviceId: eolDevice.id } }).catch(() => {});
      await db.device.deleteMany({ where: { id: eolDevice.id } }).catch(() => {});
      // The `lifecycle.exception_created` event stays: see the note above.
    }
  }, 60000);

  it('an approval vote is not cast when its `lifecycle.exception_approved` event cannot be made durable', async () => {
    const eolDevice: any = await db.device.create({
      data: { id: 'dev_be013ap_' + uid(), tenantId, hostname: 'be013-ap-' + uid(), os: 'Ubuntu', osVersion: '20.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    let exceptionId = '';
    try {
      const created = await request(app).post('/api/v1/lifecycle/exceptions').set('Authorization', opAuth).send({
        deviceId: eolDevice.id, state: 'accepted-risk', reason: 'be013 approve fixture reason', owner: 'be013',
        expiresAt: new Date(Date.now() + 86400000).toISOString(),
      });
      expect(created.status, `setup answered ${created.status} ${JSON.stringify(created.body)}`).toBe(201);
      exceptionId = created.body?.exception?.id;
      // POSITIVE CONTROL: a SECOND identity's approval commits and lands the event.
      await ensureTestUser('be013-second-approver', 'Operator', { tenantId });
      const secondAuth = testBearer('Operator', tenantId, 'be013-second-approver');
      const ok = await request(app).post(`/api/v1/lifecycle/exceptions/${exceptionId}/approve`).set('Authorization', secondAuth).send({});
      expect(ok.status, `control run answered ${ok.status} ${JSON.stringify(ok.body)}`).toBe(200);
      expect(await db.auditEvent.count({ where: { action: 'lifecycle.exception_approved', targetId: exceptionId } }), 'the control run left no event, so the rollback proves nothing').toBe(1);
      // Rewind to the single-approval state the negative case needs.
      const rewound: any = await db.eolException.findUnique({ where: { id: exceptionId } });
      const approvals = JSON.parse(rewound.approvalsJson || '[]');
      await db.eolException.update({ where: { id: exceptionId }, data: { approvalsJson: JSON.stringify(approvals.slice(0, 1)) } });
      // BE-055: no delete here. The old
      // `deleteMany({action:'lifecycle.exception_approved', targetId: exceptionId})`
      // made the assertion below read `=== 0`, but it removed a row from the
      // middle of the hash chain to do it — so a leak would have been able to
      // hide behind a delete, and every later suite's `/audit/verify` went red
      // with no evidence of which suite did it. The delta form catches the leak
      // AND a duplicate.
      const eventsBeforeDenied = await db.auditEvent.count({ where: { action: 'lifecycle.exception_approved', targetId: exceptionId } });

      const out = await withStoreFailure('models', ['auditEvent'], () =>
        request(app).post(`/api/v1/lifecycle/exceptions/${exceptionId}/approve`).set('Authorization', secondAuth).send({}));
      assertNoDurableSuccess('eol-exception-approve-without-audit', out.result.status, out.result.body, out.trips);
      assertReachedAuditWrite(out.trips, 'be013-callers');
      const after: any = await db.eolException.findUnique({ where: { id: exceptionId } });
      const afterApprovals = JSON.parse(after.approvalsJson || '[]');
      expect(afterApprovals.length, 'an approval vote was cast with no event naming who cast it').toBe(1);
      expect(
        await db.auditEvent.count({ where: { action: 'lifecycle.exception_approved', targetId: exceptionId } }),
        'an approval vote was cast with no event naming who cast it',
      ).toBe(eventsBeforeDenied);
    } finally {
      await db.eolException.deleteMany({ where: { deviceId: eolDevice.id } }).catch(() => {});
      await db.device.deleteMany({ where: { id: eolDevice.id } }).catch(() => {});
      await db.user.deleteMany({ where: { id: 'be013-second-approver' } }).catch(() => {});
      // The `lifecycle.exception_created` / `lifecycle.exception_approved`
      // events stay: see the note above.
    }
  }, 60000);

  it('a bulk-queued task is not created when its `remediation.created` event cannot be made durable', async () => {
    // POSITIVE CONTROL: the same bulk request on a healthy store creates the task
    // and lands the per-task event (this is the vocabulary the single-create route
    // already used, so bulk and single now record the same claim).
    const ok = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', adminAuth).send({ findingIds: [findingId] });
    expect(ok.status, `control run answered ${ok.status} ${JSON.stringify(ok.body)}`).toBe(200);
    const controlTaskId = ok.body?.created?.[0]?.id;
    expect(controlTaskId, `the control run queued no task: ${JSON.stringify(ok.body)}`).toBeTruthy();
    expect(await db.auditEvent.count({ where: { action: 'remediation.created', targetId: controlTaskId } }), 'the control run left no per-task event, so the rollback proves nothing').toBe(1);
    await db.remediationTask.deleteMany({ where: { id: controlTaskId } });
    // BE-055: the control's per-task event stays. The assertion below counts
    // `remediationTask` rows, not audit rows, so this delete served nothing
    // except removing a row from the middle of the hash chain.

    const before = await db.remediationTask.count({ where: { findingId } });
    const out = await withStoreFailure('models', ['auditEvent'], () =>
      request(app).post('/api/v1/remediations/bulk-create').set('Authorization', adminAuth).send({ findingIds: [findingId] }));
    assertNoDurableSuccess('bulk-create-without-audit', out.result.status, out.result.body, out.trips);
    assertReachedAuditWrite(out.trips, 'bulk-create-without-audit');
    // Not a status code: the queued patch an approver can approve and a dispatcher
    // will push to a host. A boundary failure must also ESCAPE the per-finding
    // `skipped` list — recorded there it would read as `created: []`, i.e. an
    // ineligible finding, when in fact the store refused the write.
    expect(await db.remediationTask.count({ where: { findingId } }), 'a queued patch exists that no event names').toBe(before);
  }, 60000);
});

/*
 * REMOVED, and the claim is NOT unguarded: it moved.
 *
 * This block used to hold the other half of the cross-boundary check on
 * `frontend/lib/action-result.ts`'s code->status table — it read that file as
 * TEXT (`src.indexOf('const CODE_STATUS: Record<string, number> = {')`, then a
 * regex per entry) and compared the numbers it parsed against
 * `VmrError.CODE_STATUS`, and did the same for the inverse table.
 *
 * Two reasons it is gone rather than repaired:
 *
 *   1. The instrument is the one this campaign keeps having to throw away. It
 *      compares a string it parsed out of a declaration, not the table the
 *      console reads, and it cannot see a frozen table or a computed key — so it
 *      fails on harmless edits and has to be taught a new declaration form every
 *      time the declaration is legitimately reshaped. (Its own comment claimed it
 *      was "a data extraction of a declared object, not a regex over the
 *      repository". It was a regex, over a file, and the file it pinned had just
 *      been made immutable and partly computed.)
 *   2. The frontend is the only side that can do this comparison properly, and
 *      it was the only side that was not doing it. A frontend test imports
 *      `backend/src/lib/errors.ts` as a real module and compares the live
 *      `ACTION_CODE_STATUS` object; importing a frontend module from HERE would
 *      put a file outside the backend's `rootDir` into the program. So the check
 *      moved rather than duplicated: two guards for one claim, one of them a
 *      regex over source text, is how a repo arrives at a claim nothing holds.
 *
 * WHERE IT IS NOW: `frontend/lib/action-result.contract.test.ts` —
 *   - every key the console classifies is a code `VmrError.CODE_STATUS` has;
 *   - every STATUS it maps is the status the server answers with (this is what
 *     makes those values load-bearing; nothing in-process ever read them before);
 *   - the exact slack — the codes the console deliberately does not classify —
 *     so a new server code cannot join that table unnoticed;
 *   - the inverse table agrees with the forward one, over every status.
 * It runs in the frontend CI job, which runs `npx vitest run`.
 */


describe('the classified mutation surface has no unwritten route', () => {
  /**
   * The plan asks for "a static regression that rejects new mutation handlers
   * using withDb()". A source-text scan is the wrong instrument here: this
   * campaign has already shipped a dozen vacuous tests, and a regex over a
   * routes file is the shape that produces them — it cannot tell a write from a
   * read inside a handler it only half-understands, and it fails for reasons
   * nobody can act on.
   *
   * The SAME guard is implemented behaviourally instead: the live Express router
   * stacks are enumerated to find every mutation route on the routers this task
   * classified, and each one must be a route this suite actually drives with a
   * failed primary. Add a `POST /devices/:id/explode` tomorrow and this fails
   * by name until the suite covers it — which is the regression the plan wanted,
   * and it fails for a reason a human can fix.
   */
  const MOUNTS: Record<string, string> = {
    policyRouter: '/api/v1/policies',
    vulnRouter: '/api/v1/findings',
    scanRouter: '/api/v1/scans',
    postureRouter: '/api/v1/posture',
    inventoryRouter: '/api/v1/devices',
    intelRouter: '/api/v1/intel',
    settingsRouter: '/api/v1/settings',
    // BE-013: the two routers whose routes were committing a mutation and then
    // swallowing the audit append. They are classified here for the same reason
    // the other seven are — a route added to either tomorrow must fail this
    // suite by name until it is either driven here or declared NOT_A_DURABLE_WRITE.
    usersRouter: '/api/v1/users',
    lifecycleRouter: '/api/v1/lifecycle',
  };

  /**
   * The REST of the mutation surface, enumerated for the same reason but not
   * driven with a faulted primary. Adding a router here does not claim its routes
   * are behind the boundary; it claims they are CLASSIFIED — each one is either
   * named in COVERED (driven with a genuinely failing store) or in
   * NOT_A_DURABLE_WRITE with the reason it is exempt. That distinction is the
   * point: a route that is neither is a hole, and it fails this suite BY NAME.
   */
  const ALSO_CLASSIFIED: Record<string, string> = {
    remediationRouter: '/api/v1/remediations',
    authRouter: '/api/v1/auth',
    enrollRouter: '/api/v1/enroll',
    agentRouter: '/api/v1/agent',
    reportRouter: '/api/v1/reports',
    integrationRouter: '/api/v1/integrations',
    auditRouter: '/api/v1/audit',
  };

  /** Every mutation route this suite exercises, as `METHOD /path`. */
  const COVERED = new Set<string>([
    'POST /api/v1/policies',
    'PATCH /api/v1/policies/:id',
    'DELETE /api/v1/policies/:id',
    'POST /api/v1/findings/bulk',
    'POST /api/v1/findings/:id/triage',
    'POST /api/v1/scans/trigger',
    'POST /api/v1/posture/devices/:id/remediations',
    'POST /api/v1/posture/remediations/:id/approve',
    'POST /api/v1/posture/remediations/:id/reject',
    'POST /api/v1/devices/:id/inventory',
    'POST /api/v1/devices/:id/posture',
    // The same handler is mounted twice (the agent path and the console path);
    // the case drives the agent mount, which is the one an agent uses.
    'POST /api/v1/devices/:id/heartbeat',
    'POST /api/v1/devices',
    'PUT /api/v1/devices/:id',
    'DELETE /api/v1/devices/:id',
    'PUT /api/v1/settings',
    'POST /api/v1/intel/import',
    'POST /api/v1/intel/refresh',
    'POST /api/v1/posture/devices/:id/audit-request',
    // BE-013: the three user-management writes and the two end-of-life exception
    // writes. Driven in "a security-relevant mutation never commits without its
    // durable audit" above, with a healthy-store positive control in the same body.
    'POST /api/v1/users',
    'PATCH /api/v1/users/:id',
    'DELETE /api/v1/users/:id',
    'POST /api/v1/lifecycle/exceptions',
    'POST /api/v1/lifecycle/exceptions/:id/approve',
    // BE-013: driven in the block above with a healthy-store positive control in
    // the same body. The bulk loop is the only multi-row case here: each task
    // commits in its own transaction with its own event, and the roll-up summary
    // is what stays best-effort.
    'POST /api/v1/remediations/bulk-create',
    // OP-032: driven in "a failing primary never becomes a durable-looking
    // success" with a healthy-store positive control in the same body. This route
    // was CLASSIFIED NOT_A_DURABLE_WRITE with a reason that stopped being true
    // when WK-012 gave it a durable write and could not notice, because the
    // entry is keyed on the route existing rather than on the reason being
    // right. It is here so the classification is a claim the suite checks: the
    // reservation row is what pins the bundle against the sweeper, so a refused
    // primary answering with a `reservationTaskId` would leave those bytes
    // collectable while the operator is told a task holds them.
    'POST /api/v1/remediations/:id/fallback-resolve',
  ]);

  /**
   * Routes that DO write, and DO already put the write and its event in one
   * transaction — but that this suite does not drive with a faulted primary, so
   * naming them here is a claim about the CODE and not about coverage. Each says
   * which mechanism puts it behind the boundary, so a reader can check.
   */
  const ALREADY_BEHIND_THE_BOUNDARY = new Map<string, string>([
    ['POST /api/v1/auth/enroll', 'auth/routes.ts enrollDevice: the device row and `device.enrolled` are written with appendAuditDurable(tx, …) in ONE transaction (P1 Task 6)'],
    ['POST /api/v1/enroll', 'the same enrollDevice handler, mounted a second time on the enroll router'],
    ['POST /api/v1/enroll/enroll', 'the same enrollDevice handler, mounted a third time (enrollRouter registers both `/` and `/enroll`)'],
    ['POST /api/v1/devices', 'inventory/routes.ts: prisma.$transaction with appendAuditDurable(tx, …) for the device, its Agent row and `device.created`'],
    ['PUT /api/v1/devices/:id', 'inventory/routes.ts: withDurableWrite, `device.updated` in the same transaction (P1 Task 8)'],
    ['PUT /api/v1/settings', 'settings/routes.ts: withDurableWrite, `setting.updated` in the same transaction (P1 Task 8)'],
    ['PUT /api/v1/settings/integrations/:provider', 'settings/routes.ts -> lib/integration-credentials.ts -> lib/vault.ts setSecretAudited/deleteSecretAudited: the SecretVault mutation and `integration.credential_set`/`integration.credential_cleared` audit commit in ONE transaction (F-14)'],
    ['POST /api/v1/findings/:id/triage', 'vuln/routes.ts: withDurableWrite, `finding.triage` in the same transaction (P1 Task 8)'],
    ['POST /api/v1/findings/assign', 'vuln/routes.ts assignFindingById: withDurableWrite, `finding.assigned` in the same transaction (F-06)'],
    ['PATCH /api/v1/findings/:id/assign', 'vuln/routes.ts assignFindingById: withDurableWrite, `finding.assigned` in the same transaction (F-06)'],
    ['POST /api/v1/posture/devices/:id/remediations', 'posture/routes.ts: withDurableWrite on the propose arm'],
    ['POST /api/v1/posture/remediations/:id/approve', 'posture/routes.ts: withDurableWrite on the two-person approval arm'],
    ['POST /api/v1/posture/remediations/:id/reject', 'posture/routes.ts: withDurableWrite on the refusal arm'],
    ['POST /api/v1/posture/devices/:id/audit-request', 'posture/routes.ts: withDurableWrite on the request arm'],
    ['PUT /api/v1/reports/schedule', 'reports/routes.ts: withDurableWrite upserts the ReportSchedule and appends `report.schedule_updated` in ONE transaction'],
    ['POST /api/v1/reports/schedule/run', 'reports/routes.ts: withDurableWrite records lastRunAt/status and appends `report.scheduled_sent|failed` in ONE transaction after the SMTP attempt; the email itself cannot roll back, so the response reports `recorded` separately'],
    ['POST /api/v1/audit', 'the manual append door itself: appendAudit is fail-closed, so a failed append throws rather than landing in the memory chain'],
    // F-07: the link/event row and its audit entry share one transaction. The
    // provider call necessarily precedes the row (a key the provider did not
    // issue is never stored), so an external ticket can exist unlinked if the
    // persist fails; the API returns 503 and serves no link.
    ['POST /api/v1/integrations/ticketing/:provider/tickets', 'integration/ticketing-routes.ts: withDurableWrite inserts the TicketLink and `ticket.linked` in ONE transaction after a provider-issued key exists'],
    ['POST /api/v1/integrations/ticketing/tickets/:id/comment', 'integration/ticketing-routes.ts: withDurableWrite appends the outbound event and `ticket.commented` together after a provider 2xx'],
    ['POST /api/v1/integrations/ticketing/tickets/:id/close', 'integration/ticketing-routes.ts: withDurableWrite updates the link state, appends the event and `ticket.closed` in ONE transaction after a provider 2xx'],
    ['POST /api/v1/integrations/ticketing/webhook/:provider', 'integration/ticketing-routes.ts: the idempotent inbound event and `ticket.synced_inbound` commit in ONE withDurableWrite transaction; the HMAC over the exact raw body is the pre-auth credential'],
  ]);

  /**
   * Routes whose mutation is NOT a durable write of the platform's own state, so
   * "a failed primary must not look like success" does not apply — plus the routes
   * this lane classified and deliberately did NOT make transactional. Every entry
   * states the reason, because an unexplained exclusion is a hole wearing a label.
   */
  const NOT_A_DURABLE_WRITE = new Map<string, string>([
    // Pure reads expressed as POST because they take a body (correlation,
    // previews, resolution hints). No row changes, so there is nothing to make
    // durable and nothing for a 503 to protect.
    ['POST /api/v1/findings/correlate', 'a pure read: it correlates in memory and returns candidates. No row changes'],
    // The state change is an EXTERNAL orchestrator job (an AWX playbook run),
    // not a platform row. The route reads a policy and best-effort audits the
    // launch; with no primary outage the AWX adapter has its own answer, and
    // P2 Task 4 owns its durable job.
    ['POST /api/v1/policies/:id/trigger', 'the state change is an EXTERNAL orchestrator job (an AWX playbook run), not a platform row; P2 Task 4 owns its durable job'],
    // Stages installer BYTES into the filesystem mirror.
    ['POST /api/v1/settings/packages/stage', 'BE-013 made this FAIL-LOUD instead of transactional: the write is FILESYSTEM state (`fs.copyFileSync` + packages-meta.json) and a database transaction cannot share a fate with it, so `withDurableWrite` here would be a ceremonial transaction holding no state. A failed `package.staged` append now answers a typed 503 whose retry is idempotent (same app+version resolve to the same file and digest), instead of a 200 for bytes the chain never recorded'],
    // Destructive fleet reset. It has its own gate and its own suite
    // (src/modules/settings/reset.test.ts, through tests/destructive-db.ts), and
    // a faulted store there is a refusal it already answers with its own
    // before-deleting confirmation. Not duplicated here on purpose: running it
    // twice in one process is how the fleet-wipe gate was bypassed before.
    ['POST /api/v1/settings/reset', 'destructive fleet reset with its own gate and its own suite (settings/reset.test.ts through tests/destructive-db.ts); running it twice in one process is how the fleet-wipe gate was bypassed before. The durable `system.reset` already commits INSIDE the run transaction (appendAuditDurable on ctx.tx) and BE-013 made the `system.reset_requested` intent record fail-LOUD, so the wipe cannot start unrecorded'],
    // Queries upstream for engine/DB updates and drives the release worker. The
    // route writes no platform row of its own; the negative-cache durability is
    // P1 Task 20's subject.
    ['POST /api/v1/settings/trivy/check', 'queries upstream and drives the release worker; the route writes no platform row of its own, and the negative-cache durability is P1 Task 20'],
    // Stages engine BYTES into the filesystem mirror. Same shape as
    // /settings/packages/stage above, one release newer.
    ['POST /api/v1/settings/trivy/install', 'the mutation is FILESYSTEM state — the engine binary and trivy-meta.json — published by a DETACHED job this request answers 202 for, so no database transaction can share its fate. The route refuses BEFORE touching anything (unknown tool, unparseable version, a version that is not newer, an install already in flight), the publish is a single atomic rename, and an agent therefore never reads a half-staged engine. trivy_meta is a file, not a row'],
    // F-10: checkpointing is an idempotent maintenance pass over audit-derived
    // state. Each signed row is inserted with a unique seq (an identical retry
    // returns the existing row), and a failed insert leaves no checkpoint for
    // the worker to retry. It does not mutate business state; its audit trail is
    // the chain it attests.
    ['POST /api/v1/audit/checkpoints/run', 'an idempotent maintenance pass over audit-derived state: each signed checkpoint is inserted with a unique seq (an identical retry returns the existing row), a failed insert leaves no checkpoint for the worker to retry, and no business row is mutated'],
    ['POST /api/v1/audit/archives/run', 'a bounded copy-on-write maintenance pass: identical archives are idempotent, conflicts and failed writes are refused, no AuditEvent row is deleted or rewritten, and the signed archive is its own evidence'],
    ['POST /api/v1/reports/schedule/test', 'it sends one SMTP test message and changes no row; the audit append is fail-closed but cannot un-send a delivered message, so the durable effect is the external email, not a database write'],
    // Rotation is an idempotent maintenance pass over ciphertext, not a
    // business-state mutation. Every row is compare-and-set on its exact old
    // ciphertext, and a failed/conflicting row is reported in `counts` (the route
    // answers 409 VAULT_ROTATION_INCOMPLETE rather than a false 200). The
    // completion audit is fail-closed (503 AUDIT_UNAVAILABLE), but it is a
    // separate append after the rewraps, so this route does NOT meet the
    // one-transaction contract of ALREADY_BEHIND_THE_BOUNDARY.
    ['POST /api/v1/settings/vault/rotate', 'an idempotent maintenance pass: each row is compare-and-set on its exact old ciphertext, incomplete runs are counted and answered 409 VAULT_ROTATION_INCOMPLETE, and the post-completion audit is fail-closed but NOT in the same transaction as the rewraps'],
    // Same shape as the trivy install above, but PER TOOL: one of two
    // independently versioned auditors at a time, and Apotrope bytes are published
    // only after matching the release SHA256SUMS manifest.
    ['POST /api/v1/settings/posture/install', 'the mutation is FILESYSTEM state (a Lynis tarball or apotrope.exe, plus posture-meta.json), published by a DETACHED job this request answers 202 for, so no database transaction can share its fate. It installs ONE tool at a time and refuses before touching anything (unknown tool, unparseable version, a version that is not newer, a tool already in flight); Apotrope bytes are published only after matching the release SHA256SUMS manifest; the superseded Lynis tarball is reaped by exact `lynis-<semver>.tar.gz` shape and only after both the new file and the new meta are published. posture_meta is a file, not a row'],
    // BE-013: drives the MSRC CVE->KB mapping worker and reports its counters.
    ['POST /api/v1/lifecycle/msrc/refresh', 'drives the MSRC CVE->KB mapping worker and reports its counters; the route writes no row and the worker owns the claim rows it creates'],
    // BE-013: asks for an MSU file to be fetched by a DETACHED job.
    ['POST /api/v1/lifecycle/kb-fetch/:kb', 'the durable record is the job row `submitMsuFetchJob` writes, and the completion event rides the job\'s own settle hook (lifecycle.msu_fetch_ready/failed) — not this request, which deliberately answers 202 before the transfer runs. The `lifecycle.msu_fetch_started` pre-event is written BEFORE the job is submitted, so there is no mutation to roll back with it'],
    // BE-013: the air-gap upload path.
    ['POST /api/v1/lifecycle/msu-upload', 'the air-gap path: `ingestMsu` moves BYTES and writes the catalog entry — filesystem state — so no database transaction can share its fate. The route is fail-LOUD rather than transactional, and the completion event is not this request\'s to carry'],
    // BE-013: re-runs the ingest-time Windows OS evaluation for one host.
    ['POST /api/v1/lifecycle/evaluate/:deviceId', 're-runs the ingest-time Windows OS evaluation; the detection and resolution writes it performs are already in ONE transaction with their own events (lib/lifecycle-sync.ts uses appendAuditDurable on both arms), and the route itself creates no row'],

    // ---- auth: the identity surface. BE-013 found THREE of these UNAUDITED. ----
    // They are listed with their reason rather than left out, because a route that
    // is neither driven nor declared is a hole and a route that is declared with
    // a reason is a decision a reader can disagree with. Turning MFA OFF is the
    // highest-value attribution claim in the product and nothing in the hash chain
    // records it. Closing it means choosing an event vocabulary, which
    // policy/routes.ts already declines to do in prose for the same reason
    // ("inventing event vocabulary is a product decision, not a durability fix"),
    // so the hole is named here and in the report rather than papered over with a
    // ceremonial event.
    ['POST /api/v1/auth/mfa/setup', 'UNAUDITED, NOT FIXED HERE: user.update({mfaSecret, mfaEnabled:false}) with no event at all. Staging a second factor is a security-relevant claim; adding an event means choosing a vocabulary, which policy/routes.ts already declines to do for the same reason'],
    ['POST /api/v1/auth/mfa/enable', 'UNAUDITED, NOT FIXED HERE: user.update({mfaEnabled:true}) with no event at all. Same vocabulary decision as /mfa/setup'],
    ['POST /api/v1/auth/mfa/disable', 'UNAUDITED, NOT FIXED HERE: user.update({mfaEnabled:false, mfaSecret:null}) with no event at all. It IS honest about durability — P1 Task 4 / BE-007 reads the row back and answers 503 MFA_PERSIST_FAILED rather than claiming a second factor is off when nothing was written — so this is a TRAIL gap, not a write gap. Turning MFA off is the single most security-relevant unattributed change the API can make'],
    //
    // The rest of /auth is genuinely not a durable write of platform state:
    ['POST /api/v1/auth/login', 'verifies a credential and signs an 8h JWT. No row changes; the rate limiter is process-local. A successful login is not a mutation that needs a trail, and a FAILED one is a refusal, which the funnel already answers with its own code'],
    ['POST /api/v1/auth/logout', 'revokes the presented credential into the cache blacklist (Redis or an in-process map). The revocation entry IS the record; there is no platform row to lose'],
    ['POST /api/v1/auth/enroll-token', 'signs a 15-minute enrollment JWT. The token is returned to the caller and is the artefact; nothing is stored'],
    ['POST /api/v1/auth/enroll/validate', 'pure read: validates a CSR/enrollment payload and returns the result'],
    ['POST /api/v1/enroll/enroll/validate', 'the same validate handler on the enroll mount'],
    ['POST /api/v1/auth/verify-cert', 'pure read: verifies a presented certificate against the trust material'],

    // ---- agent ----
    ['POST /api/v1/agent/result-key/challenge', 'pure read: mints and returns a nonce bound to a device. The nonce is the response body, not a stored row'],
    ['POST /api/v1/agent/result-key', 'reads the device row, then registers key material through lib/command-store. It writes no table of its own and emits no audit event, so there is no claim here that a lost append would falsify'],

    // ---- report ----
    ['POST /api/v1/reports/evidence', 'a POST that takes a body and RETURNS an evidence tree. No row changes'],
    ['POST /api/v1/reports/compliance/persist', 'UNAUDITED: writes a complianceReport row (report/routes.ts:710) with no event. A compliance SNAPSHOT is a derived report artefact rather than a security claim, and the row is itself the record; but it is a row with no trail, and it is named here rather than left for a reader to discover'],

    // ---- integration: the state change is an EXTERNAL orchestrator, not a row ----
    ['POST /api/v1/integrations/awx/dispatch', 'launches an AWX playbook. The state change is an external job, not a platform row; the route reads a policy and best-effort audits the launch, and P2 Task 4 owns the durable job'],
    ['POST /api/v1/integrations/:provider/dispatch', 'the provider-generic twin of the AWX dispatch, with the same external-job reasoning'],
    ['POST /api/v1/integrations/webhooks', 'registers a webhook in the module\'s in-process store (routes.ts:39). Nothing durable is written, so nothing durable can be lost'],
    ['POST /api/v1/integrations/webhooks/:id/test', 'fires a test delivery at an external endpoint. No platform row changes'],
    ['POST /api/v1/integrations/ticketing/jira', 'pushes to Jira. The state change is a Jira issue, not a platform row'],
    ['POST /api/v1/integrations/n8n/test', 'fires a test webhook at an external endpoint. No platform row changes'],

    // ---- remediation: the state machine. BE-015 owns it, not BE-013. ----
    // These transitions are a MULTI-ATTEMPT optimistic read-merge-write-verify
    // loop under an in-process lock, and the event must describe the MERGED
    // outcome, which is only known after the verifying re-read. Putting the
    // append in the same transaction as the write would mean holding one across
    // the whole merge loop, which changes the concurrency semantics — that is
    // BE-015's compare-and-set subject, and conflating the two would fix neither.
    // The `audit()` helper behind them is best-effort telemetry, and its loss is
    // NOT invisible: appendAudit counts it into auditDegradedState(), which
    // GET /audit/verify exposes.
    ['POST /api/v1/remediations', 'behind withDbWrite; `remediation.created` is best-effort telemetry. NOT folded in deliberately: the Idempotency-Key reservation is a SEPARATE write (lib/idempotency.ts, BE-014), so pairing only the event with the task would leave the (task, key) pair split across two fates while making the route LOOK atomic. Fixing that atomically is BE-014'],
    ['POST /api/v1/remediations/preview', 'a pure read: runs the schedule-time gates dry so approvers see blockers before approving. Writes nothing'],
    ['POST /api/v1/remediations/bulk', 'bulk approve/reject over EXISTING tasks; each per-task transition is the same state machine as the single door below'],
    ['POST /api/v1/remediations/:id/approve', 'the two-person quorum merge loop described above (BE-015)'],
    ['POST /api/v1/remediations/:id/reject', 'the same merge loop shape: read the row, decide, write, then best-effort audit'],
    ['POST /api/v1/remediations/:id/cancel', 'a status transition with an in-process lock and a post-write re-read'],
    ['POST /api/v1/remediations/:id/rollback', 'creates an INVERSE task and re-signs a command envelope; the write and the dispatch side effect are already coupled by the command store'],
    ['POST /api/v1/remediations/:id/retry', 'clones a failed task into a new row; the uniqueness of that clone is BE-015'],
    ['POST /api/v1/remediations/:id/verify', 'an evidence-bearing status transition; the evidence payload is computed by a multi-source resolver before the write'],
    ['POST /api/v1/remediations/:id/result','the AGENT result door: it accepts a device-signed proof and runs the uninstall_agent cascade. Its events are agent-path telemetry; the task row and the conditional updates that accept or refuse the result ARE the record'],
    ['POST /api/v1/remediations/:id/schedule', 'dispatchTaskCore — the ONE dispatch core shared by the manual route and worker/auto-dispatch. Its own gate is BE-015; the command store already records the attempt that makes the dispatch durable'],
    ['POST /api/v1/remediations/breaker/reset', 'BE-013 made this FAIL-LOUD rather than transactional: the breaker is a process-local circuit breaker, not a row, so a withDurableWrite around the reset would be a ceremonial transaction holding no state. The record is now appended BEFORE the interlock is released, and a failed append refuses the reset'],
  ]);

  /** Express mounts a router root as `/`; the console addresses it without one. */
  function normalisePath(p: string): string {
    if (p.length > 1 && p.endsWith('/')) return p.slice(0, -1);
    return p;
  }

  it('every mutation route on the classified routers is covered here', async () => {
    const [policy, vuln, scan, posture, inventory, intel, settings, users, lifecycle, remediation, auth, agent, report, ticketing, integration, audit] = await Promise.all([
      import('../modules/policy/routes.js'),
      import('../modules/vuln/routes.js'),
      import('../modules/scan/routes.js'),
      import('../modules/posture/routes.js'),
      import('../modules/inventory/routes.js'),
      import('../modules/intel/routes.js'),
      import('../modules/settings/routes.js'),
      import('../modules/users/routes.js'),
      import('../modules/lifecycle/routes.js'),
      import('../modules/remediation/routes.js'),
      import('../modules/auth/routes.js'),
      import('../modules/agent/routes.js'),
      import('../modules/report/routes.js'),
      import('../modules/integration/ticketing-routes.js'),
      import('../modules/integration/routes.js'),
      import('../modules/audit/routes.js'),
    ]);
    // backend-splits: the agent aggregator mounts subject routers. The guard
    // reads top-level routers only, so the router that owns the two POST
    // endpoints is enumerated explicitly, and the mount order is asserted below.
    const [agentInstaller, agentBootstrap, agentMsu, agentTrivyMirror, agentPostureMirror, agentManagerMirror, agentPackageMirror, agentResultKey] = await Promise.all([
      import('../modules/agent/installer.js'),
      import('../modules/agent/bootstrap.js'),
      import('../modules/agent/msu.js'),
      import('../modules/agent/trivy-mirror.js'),
      import('../modules/agent/posture-mirror.js'),
      import('../modules/agent/manager-mirror.js'),
      import('../modules/agent/package-mirror.js'),
      import('../modules/agent/result-key.js'),
    ]);
    const routers: Array<[string, any, Record<string, string>]> = [
      ['policyRouter', (policy as any).policyRouter, MOUNTS],
      ['vulnRouter', (vuln as any).vulnRouter, MOUNTS],
      ['scanRouter', (scan as any).scanRouter, MOUNTS],
      ['postureRouter', (posture as any).postureRouter, MOUNTS],
      ['inventoryRouter', (inventory as any).inventoryRouter, MOUNTS],
      // F-18 stage 7: device lifecycle/heartbeat/self-update live in their own
      // router, mounted under the inventory router. The guard reads top-level
      // routers only, so the extracted router is listed explicitly with the
      // same effective mount path.
      ['deviceManagementRouter', (inventory as any).deviceManagementRouter, { ...MOUNTS, deviceManagementRouter: '/api/v1/devices' }],
      ['intelRouter', (intel as any).intelRouter, MOUNTS],
      ['settingsRouter', (settings as any).settingsRouter, MOUNTS],
      ['usersRouter', (users as any).usersRouter, MOUNTS],
      ['lifecycleRouter', (lifecycle as any).lifecycleRouter, MOUNTS],
      ['remediationRouter', (remediation as any).remediationRouter, ALSO_CLASSIFIED],
      // F-18 stages 8-9: the task lifecycle and agent routes live in their own
      // routers, mounted under the remediation root. They are listed explicitly
      // because the guard reads top-level routers only.
      ['taskRouter', (remediation as any).taskRouter, { ...ALSO_CLASSIFIED, taskRouter: '/api/v1/remediations' }],
      ['resultRouter', (remediation as any).resultRouter, { ...ALSO_CLASSIFIED, resultRouter: '/api/v1/remediations' }],
      ['verifyRouter', (remediation as any).verifyRouter, { ...ALSO_CLASSIFIED, verifyRouter: '/api/v1/remediations' }],
      ['offlineRouter', (remediation as any).offlineRouter, { ...ALSO_CLASSIFIED, offlineRouter: '/api/v1/remediations' }],
      // The aggregator is enumerated too so a future direct mutation route on
      // it cannot disappear from this classification; its three subject
      // routers are listed above because this loop does not recurse into use().
      ['agentAggregatorRouter', (remediation as any).agentRouter, { ...ALSO_CLASSIFIED, agentAggregatorRouter: '/api/v1/remediations' }],
      ['authRouter', (auth as any).authRouter, ALSO_CLASSIFIED],
      ['enrollRouter', (auth as any).enrollRouter, ALSO_CLASSIFIED],
      ['agentRouter', (agent as any).agentRouter, ALSO_CLASSIFIED],
      // backend-splits: result-key enrollment lives in its own router mounted
      // under the agent root. It is the agent aggregator's only mutation
      // surface, and its routes are classified in NOT_A_DURABLE_WRITE below.
      ['agentResultKeyRouter', (agentResultKey as any).resultKeyRouter, { ...ALSO_CLASSIFIED, agentResultKeyRouter: '/api/v1/agent' }],
      ['reportRouter', (report as any).reportRouter, ALSO_CLASSIFIED],
      // F-18 stage 1: the F-07 routes live in their own router, mounted under
      // the integration router. The guard reads routers by their mount path, so
      // an extracted router is listed here explicitly rather than disappearing.
      ['ticketingRouter', (ticketing as any).ticketingRouter, { ...ALSO_CLASSIFIED, ticketingRouter: '/api/v1/integrations/ticketing' }],
      ['integrationRouter', (integration as any).integrationRouter, ALSO_CLASSIFIED],
      ['auditRouter', (audit as any).auditRouter, ALSO_CLASSIFIED],
    ];
    const discovered: string[] = [];
    for (const [name, router, mounts] of routers) {
      expect(router, `${name} did not load — this assertion would compare nothing`).toBeTruthy();
      const mount = mounts[name];
      expect(mount, `${name} has no mount path declared — the discovered path would be wrong`).toBeTruthy();
      for (const layer of (router.stack || []) as any[]) {
        const route = layer.route;
        if (!route?.methods) continue;
        const verbs = Object.keys(route.methods || {}).map((m: string) => m.toUpperCase());
        if (!verbs.some((v) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(v))) continue;
        for (const verb of verbs) {
          if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(verb)) continue;
          discovered.push(`${verb} ${normalisePath(`${mount}${route.path}`)}`);
        }
      }
    }
    // Non-vacuity: the enumeration must actually find the classified surface.
    const remediationMounts = ((remediation.remediationRouter as any).stack || [])
      .filter((layer: any) => layer.name === 'router')
      .map((layer: any) => layer.handle);
    expect(remediationMounts, 'task/agent routers are not mounted on the remediation root in order').toEqual([
      (remediation as any).taskRouter,
      (remediation as any).agentRouter,
    ]);
    // backend-splits: the agent aggregator must mount its subject routers in
    // the order the original file registered their routes. A reordering is a
    // behaviour change (`/managers/manifest` before `/managers/:kind` is what
    // makes the manifest reachable), so the order is asserted by identity.
    const agentMounts = ((agent.agentRouter as any).stack || [])
      .filter((layer: any) => layer.name === 'router')
      .map((layer: any) => layer.handle);
    expect(agentMounts, 'agent subject routers are not mounted in registration order').toEqual([
      (agentInstaller as any).installerRouter,
      (agentBootstrap as any).bootstrapRouter,
      (agentMsu as any).msuRouter,
      (agentTrivyMirror as any).trivyRouter,
      (agentPostureMirror as any).postureRouter,
      (agentManagerMirror as any).managerRouter,
      (agentPackageMirror as any).packageRouter,
      (agentResultKey as any).resultKeyRouter,
    ]);
    expect(discovered.length, 'no mutation routes were discovered — the guard would pass for free').toBeGreaterThan(10);
    expect(discovered).toContain('POST /api/v1/policies');
    expect(discovered).toContain('PUT /api/v1/settings');
    // BE-013: the newly classified routers must actually be reached, or the
    // extension above would be a comment rather than a guard.
    expect(discovered, 'the users router contributed no mutation route — the BE-013 extension is vacuous').toContain('POST /api/v1/users');
    expect(discovered, 'the lifecycle router contributed no mutation route — the BE-013 extension is vacuous').toContain('POST /api/v1/lifecycle/exceptions');
    expect(discovered, 'the remediation router contributed no mutation route — the BE-013 extension is vacuous').toContain('POST /api/v1/remediations');
    expect(discovered, 'the auth router contributed no mutation route — the BE-013 extension is vacuous').toContain('POST /api/v1/auth/login');
    expect(discovered, 'the integration router contributed no mutation route — the BE-013 extension is vacuous').toContain('POST /api/v1/integrations/awx/dispatch');

    const uncovered = discovered
      .filter((p) => !COVERED.has(p) && !NOT_A_DURABLE_WRITE.has(p) && !ALREADY_BEHIND_THE_BOUNDARY.has(p))
      .sort();
    // Print the whole discovered surface when it fails: the operator needs to see
    // what EXISTS, not only what is missing.
    expect(
      uncovered,
      `mutation route(s) on a classified router that this suite neither drives with a failed primary nor classifies.\n` +
      `  missing: ${uncovered.join('\n  ')}\n` +
      `  discovered surface:\n  ${discovered.sort().join('\n  ')}\n` +
      `Add a case: fault the store, assert a retryable failure, and assert the row did not change. ` +
      `A route that writes and already shares a transaction with its event goes in ALREADY_BEHIND_THE_BOUNDARY ` +
      `with the mechanism named. A route that is genuinely not a durable write goes in NOT_A_DURABLE_WRITE with ` +
      `the reason.`,
    ).toEqual([]);

    // A stale classification is a hole that has learned to look deliberate: an
    // entry for a route that no longer exists is a claim about a surface that
    // moved, and it would keep the count green while the real route went unclassified.
    const live = new Set(discovered);
    const stale = [...COVERED, ...NOT_A_DURABLE_WRITE.keys(), ...ALREADY_BEHIND_THE_BOUNDARY.keys()]
      .filter((p) => !live.has(p))
      .sort();
    expect(stale, `classification entr(ies) for route(s) that no longer exist — delete them or re-point them\n  ${stale.join('\n  ')}`).toEqual([]);
    // Every exemption must CARRY its reason. An unexplained exemption is a hole
    // wearing a label, so an empty string is a failure rather than a nit.
    const unreasoned = [
      ...[...NOT_A_DURABLE_WRITE].filter(([k, v]) => !v || !v.trim()),
      ...[...ALREADY_BEHIND_THE_BOUNDARY].filter(([k, v]) => !v || !v.trim()),
    ];
    expect(unreasoned, 'a classification entry has no reason').toEqual([]);
  }, 60000);
});

/**
 * BE-013, second half — and a note on WHY it is narrow.
 *
 * The guard above can only see a route that exists on a router it classifies, and
 * it classifies nine. The sites this finding is about were commit-then-swallow
 * INSIDE handlers. A structural scan of every route module finds 46 of them, and
 * 46 allowances with 46 hand-written reasons is a LIST, not a gate: it would be
 * maintained by adding a line whenever a sweep is added, and it would report green
 * on a module it has stopped reading. It is also the exact instrument this repo
 * has been bitten by — a regex over a routes file cannot tell a write from a read
 * inside a handler it only half-understands. So it is not used as a repo-wide net.
 *
 * It IS used where it can be exact: the two routers this lane converted, where
 * every mutation route is now either driven above or declared NOT_A_DURABLE_WRITE
 * with a reason. There, "no swallowed audit append" is a two-module claim with no
 * exceptions, so it is a gate rather than a list. The other routers are held by the
 * router enumeration above, which fails BY NAME when a route is added and cannot
 * be appeased by a comment.
 */
describe('the routers this lane converted cannot swallow an audit append again', () => {
  /**
   * The rule, stated precisely so a reader can disagree with it:
   *   a `try` block that contains an audit append, and whose recovery path does
   *   NOT rethrow, is a swallow. So is `appendX(...).catch(...)`.
   * A `catch` that rethrows is the boundary working, not a bypass.
   */
  const APPEND = /\b(?:appendAudit|appendAuditDurable|appendAuditSafe|auditDevice|auditFeed)\s*\(/;

  /** Brace-match forward from the `{` at `open`. Returns the index after `}`. */
  function matchBraces(src: string, open: number): number {
    let depth = 0;
    for (let i = open; i < src.length; i++) {
      if (src[i] === '{') depth++;
      else if (src[i] === '}') { depth--; if (depth === 0) return i + 1; }
    }
    return -1;
  }

  function findSwallowedAppends(src: string): Array<{ at: number; why: string }> {
    const hits: Array<{ at: number; why: string }> = [];
    // (a) the promise-chain swallow: `appendX(...).catch(...)`.
    const chained = /\b(?:appendAudit|appendAuditDurable|appendAuditSafe|auditDevice|auditFeed)\s*\(/g;
    for (let m: RegExpExecArray | null; (m = chained.exec(src)); ) {
      const tail = src.slice(m.index);
      const close = tail.indexOf(')');
      if (close < 0) continue;
      const after = tail.slice(close, close + 60);
      if (!/^\s*\)?\s*\.catch\s*\(/.test(after)) continue;
      const cb = after.indexOf('=>');
      const rethrows = cb >= 0 && after.slice(cb, cb + 60).includes('throw');
      if (!rethrows) hits.push({ at: m.index, why: 'promise-chain .catch() that does not rethrow' });
    }
    // (b) a `try` block containing an append whose catch does not rethrow.
    const tryRe = /\btry\s*\{/g;
    for (let m: RegExpExecArray | null; (m = tryRe.exec(src)); ) {
      const open = src.indexOf('{', m.index);
      const end = matchBraces(src, open);
      if (end < 0) continue;
      const body = src.slice(open, end);
      if (!APPEND.test(body)) continue;
      const after = src.slice(end, end + 200);
      const catchOpen = after.search(/\bcatch\b/);
      if (catchOpen >= 0) {
        const cb = after.indexOf('{', catchOpen);
        if (cb >= 0 && cb < 160) {
          const cbEnd = matchBraces(src, end + cb);
          if (cbEnd > 0 && !/\bthrow\b/.test(src.slice(end + cb, cbEnd))) {
            hits.push({ at: m.index, why: 'try/catch that discards an audit-append failure' });
          }
          continue;
        }
      }
      const finOpen = after.search(/\bfinally\b/);
      if (finOpen >= 0) {
        const fb = after.indexOf('{', finOpen);
        const fbEnd = fb >= 0 ? matchBraces(src, end + fb) : -1;
        if (fbEnd > 0 && /\bthrow\b/.test(src.slice(end + fb, fbEnd))) continue;
      }
      hits.push({ at: m.index, why: 'try block with an audit append and no rethrowing recovery' });
    }
    return hits;
  }

  it('the extractor detects the defect, and the two converted routers no longer contain it', async () => {
    // ---- POSITIVE CONTROL, part 1: the two real spellings must be detected, in
    // the EXACT shape the converted routes used to have. A detector that cannot
    // detect them has already passed. ----
    const swallowTry = `const user = await prisma.user.create({ data: x });\ntry { const a: any = await import('../audit/routes.js'); await a.appendAudit({ action: 'user.created', targetType: 'user', targetId: user.id }); } catch {}\n`;
    const swallowChain = `await appendAudit({ action: 'lifecycle.exception_approved', targetId: row.id }).catch(() => {});\n`;
    expect(findSwallowedAppends(swallowTry).length, 'the extractor cannot see the try/catch swallow it exists to find').toBeGreaterThan(0);
    expect(findSwallowedAppends(swallowChain).length, 'the extractor cannot see the promise-chain swallow it exists to find').toBeGreaterThan(0);
    // ---- POSITIVE CONTROL, part 2: the FIXED shapes must NOT be flagged, or
    // this would be a tripwire on correctness rather than on the defect. ----
    const durable = `const user = await withDurableWrite(\n  (tx) => tx.user.create({ data: x }),\n  (_tx, r) => ({ action: 'user.created', targetType: 'user', targetId: r.id }),\n  usersRequireDb,\n);\n`;
    expect(findSwallowedAppends(durable), 'the extractor flags the durable boundary, which is the FIX not the defect').toEqual([]);
    const rethrown = `try { await appendAudit(e); } catch (e) { throw e; }\n`;
    expect(findSwallowedAppends(rethrown), 'the extractor flags a rethrow as a swallow').toEqual([]);
    const auditedButNotSwallowed = `await appendAudit({ action: 'lifecycle.msu_uploaded', targetType: 'msu', targetId: kb });\n`;
    expect(findSwallowedAppends(auditedButNotSwallowed), 'the extractor flags a loud, unswallowed append').toEqual([]);

    // ---- THE CLAIM: the two converted route modules contain no swallow. ----
    // ONE allowance exists, anchored to a literal so it cannot excuse a swallow
    // added anywhere else in either file. A MSU fetch job is DETACHED: the
    // request that started it answered 202 before the transfer ran, so by the
    // time `onSettled` fires there is no caller left to retry — and letting the
    // rejection escape would be strictly worse than a counted loss, because an
    // unhandled rejection can take the process down and would take the JOB
    // RECORD with it. The loss is not invisible: appendAudit counts it into
    // auditDegradedState(), which GET /audit/verify exposes.
    const ALLOW: Array<{ at: string; literal: string; why: string }> = [
      { at: 'lifecycle/routes.ts', literal: 'lifecycle.msu_fetch_ready', why: 'a DETACHED job\'s settle hook: the request answered 202 before the transfer ran, so there is no caller to retry, and an escaping rejection could take the process and the job record with it' },
    ];
    const CONVERTED = ['users', 'lifecycle'];
    const fs = await import('node:fs');
    const path = await import('node:path');
    const offenders: string[] = [];
    const lineStartsFor = (code: string): number[] => {
      const out = [0];
      for (let i = 0; i < code.length; i++) if (code[i] === '\n') out.push(i + 1);
      return out;
    };
    for (const m of CONVERTED) {
      const file = path.resolve(__dirname, '..', 'modules', m, 'routes.ts');
      expect(fs.existsSync(file), `route module missing at ${file}`).toBe(true);
      const src = fs.readFileSync(file, 'utf8');
      // Strip comments so a sentence that NAMES the pattern cannot trip the guard
      // (and so a future explanatory comment about this fix stays writable).
      const code = src
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/(^|[^:])\/\/.*$/gm, '$1');
      const lineStarts = lineStartsFor(code);
      for (const hit of findSwallowedAppends(code)) {
        const ctx = code.slice(Math.max(0, hit.at - 500), hit.at + 500);
        if (ALLOW.some((a) => a.at === `${m}/routes.ts` && ctx.includes(a.literal))) continue;
        offenders.push(`${m}/routes.ts:${lineStarts.filter((p) => p <= hit.at).length} (${hit.why})`);
      }
    }
    expect(CONVERTED.length, 'no module was scanned, so the claim compares nothing').toBeGreaterThan(0);
    expect(
      offenders,
      `a router this lane converted swallows an audit append again (${offenders.length}).\n  ${offenders.join('\n  ')}\n` +
      `BE-013: a business write that commits and then loses its record is an unbacked claim. Route it through ` +
      `withDurableWrite, or — where no transaction is possible (a filesystem write, a background sweep with no ` +
      `caller to retry) — stop swallowing the failure and let the typed 503 out.`,
    ).toEqual([]);
  }, 60000);
});

describe('every event the boundary writes stays verifiable by the chain gate', () => {
  /**
   * WHY THIS EXISTS, and how the defect was actually found.
   *
   * `appendAuditDurable` takes its hash over the in-memory entry and inserts that
   * same entry. Those two must be the SAME SHAPE, because the operator gate
   * (`GET /audit/verify`, and `scripts/chain-check.ts` through the same
   * `lib/audit-chain.ts`) recomputes every hash from the STORED row. They were
   * not: a caller that omitted `actorId` left the key absent from the hashed
   * payload (`JSON.stringify` drops `undefined`) while the stored column was
   * NULL, so the recomputation could never match. `GET /audit/verify` therefore
   * reported `chainValid: false` on a platform nobody had tampered with — a
   * false alarm from the one endpoint an operator uses to decide whether the
   * trail is trustworthy.
   *
   * This suite found it, not reading: stale `device.created` rows in a reused
   * test database failed `chain.test.ts` and `t01-t10.e2e.test.ts`. The first
   * theory was a chain FORK from `withDurableWrite` running outside the append
   * queue, and serializing the two paths changed the result by zero rows — so
   * that change was REVERTED rather than shipped, and `lib/db.ts` is untouched.
   * The discontinuity is a function of whether the CALLER passed the key, so it
   * reproduces deterministically on a fresh database with a single writer, and
   * that is what this test pins.
   *
   * The probe rows are PERMANENT, deliberately: deleting rows from the middle of
   * a hash chain is exactly the tamper the verifier exists to detect. This is
   * the same contract `modules/audit/chain.test.ts` states for its own events.
   */
  it('an event written without an explicit actorId still hashes what the row holds', async () => {
    const chain: any = await import('../lib/audit-chain.js');
    const crypto = await import('node:crypto');
    const parse = (v: any) => (typeof v === 'string' ? (v ? JSON.parse(v) : null) : (v ?? null));

    // Walk a chain the way the operator gate does, seeded with the head the
    // caller supplies. `fromHead` is what makes this test SCOPED: it judges the
    // rows this test caused to be written, not the whole table. A pre-existing
    // discontinuity elsewhere in a long-lived audit database is a different
    // finding and must not be able to make this one pass or fail for the wrong
    // reason.
    const walk = (rows: any[], fromHead: string): { forks: number; mismatches: number; firstBad: number } => {
      let prev = fromHead;
      let forks = 0;
      let mismatches = 0;
      let firstBad = -1;
      for (let i = 0; i < rows.length; i++) {
        const r = rows[i];
        const ev = {
          id: r.id, tenantId: r.tenantId, actorId: r.actorId, action: r.action,
          targetType: r.targetType, targetId: r.targetId,
          beforeJson: parse(r.beforeJson), afterJson: parse(r.afterJson),
          createdAt: new Date(r.createdAt).toISOString(), prevHash: prev,
        };
        const want = crypto.createHash('sha256').update(chain.chainPayload(ev, prev)).digest('hex');
        const bad = String(r.prevHash) !== prev || String(r.hashChain) !== want;
        if (String(r.prevHash) !== prev) forks++;
        else if (String(r.hashChain) !== want) mismatches++;
        if (bad && firstBad < 0) firstBad = i;
        prev = r.hashChain;
      }
      return { forks, mismatches, firstBad };
    };

    const headNow = async (): Promise<string> => {
      const top: any = await db.auditEvent.findFirst({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
      return top?.hashChain || chain.CHAIN_GENESIS;
    };

    // ---- POSITIVE CONTROL, in the same body: the instrument MUST detect both
    // failure shapes. A verifier that cannot find either is a verifier that has
    // already passed. Both forgeries are in-memory copies: writing them would be
    // the tamper the gate exists to catch.
    const ctrlTag = `be013-ctrl-${uid()}`;
    const auditMod: any = await import('../modules/audit/routes.js');
    const seed0 = await headNow();
    await auditMod.appendAudit({ action: `${ctrlTag}.a`, targetType: 'test', targetId: ctrlTag, afterJson: { i: 0 } });
    await auditMod.appendAudit({ action: `${ctrlTag}.b`, targetType: 'test', targetId: ctrlTag, afterJson: { i: 1 } });
    const ctrlRows: any[] = await db.auditEvent.findMany({
      where: { action: { startsWith: ctrlTag } },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    expect(ctrlRows.length, `the control minted ${ctrlRows.length} rows, so the instrument check compares nothing`).toBe(2);
    expect(walk(ctrlRows, seed0), 'the control rows are not a clean two-link continuation, so the control is meaningless').toEqual({ forks: 0, mismatches: 0, firstBad: -1 });
    // Forge 1: a straddled head read — the second row claims the first row's prevHash.
    const forked = JSON.parse(JSON.stringify(ctrlRows));
    forked[1].prevHash = forked[0].prevHash;
    expect(walk(forked, seed0).forks, 'the instrument cannot see a fork, so the claim below compares nothing').toBeGreaterThan(0);
    // Forge 2: the actorId omission this lane fixed — a row whose hash was taken
    // over a payload that lacked a key the stored row has.
    const unnormalised = JSON.parse(JSON.stringify(ctrlRows));
    delete unnormalised[1].actorId;
    expect(walk(unnormalised, seed0).mismatches, 'the instrument cannot see an omitted-key mismatch, so the actorId claim compares nothing').toBeGreaterThan(0);
    expect(walk(ctrlRows, seed0).forks, 'the instrument reports the untouched control as broken').toBe(0);

    // ---- THE CLAIM: interleave the two append paths and demand linearity. ----
    const tag = `be013-fork-${uid()}`;
    const N = 10;
    const headBefore = await headNow();
    const work: Array<Promise<any>> = [];
    for (let i = 0; i < N; i++) {
      // (a) the standalone path: no prior write, so no write lock before the read.
      work.push(auditMod.appendAudit({ action: `${tag}.plain`, targetType: 'test', targetId: `${tag}-${i}`, afterJson: { i } }));
      // (b) the boundary path: a business write, then the append in the SAME
      // transaction, with NO actorId — the shape that used to break the chain.
      work.push(import('./db.js').then((dbm: any) =>
        dbm.withDurableWrite(
          (tx: any) => tx.platformSetting.upsert({
            where: { key: `${tag}-${i}` }, update: { value: String(i) }, create: { key: `${tag}-${i}`, value: String(i) },
          }),
          (_tx: any, row: any) => ({ action: `${tag}.durable`, targetType: 'setting', targetId: row.key, afterJson: { value: row.value } }),
          async () => { throw new Error('demo arm is unreachable in this suite'); },
          { op: 'be013:chain-probe' },
        )));
    }
    const settled = await Promise.allSettled(work);
    const rejected = settled.filter((s) => s.status === 'rejected');
    expect(rejected, `a probe append was refused: ${rejected.map((r: any) => String(r.reason)).join('; ')}`).toEqual([]);
    // The probes really landed — otherwise "the chain is still verifiable" is vacuous.
    expect(await db.auditEvent.count({ where: { action: { startsWith: tag } } }), 'the probes did not land, so the claim compares nothing').toBe(N * 2);

    // Only the rows written FROM `headBefore` onwards: this test judges what the
    // boundary WROTE. Slicing at the recorded head is what makes the claim
    // scoped — walking the whole table from a mid-chain seed would report every
    // earlier row as a discontinuity, which is an artifact of the slicing and not
    // a property of anything this test did.
    const all: any[] = await db.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
    const headIndex = all.findIndex((r) => String(r.hashChain) === headBefore);
    expect(headIndex, 'the recorded chain head is not in the table, so the slice point cannot be found').toBeGreaterThanOrEqual(0);
    const rows = all.slice(headIndex + 1);
    expect(rows.length, 'no rows were written after the recorded head, so the claim compares nothing').toBeGreaterThanOrEqual(N * 2);
    const report = walk(rows, headBefore);
    // The named claim: the gate that tells an operator whether the trail is
    // trustworthy must not cry wolf about a platform that changed nothing.
    expect(report.forks, `the chain forked at index ${report.firstBad} of this test's own rows — two share a prevHash`).toBe(0);
    expect(report.mismatches, `a row's hash does not cover the row that was stored, first at index ${report.firstBad} of this test's own rows`).toBe(0);
    // Cleanup is limited to the probe's SETTING rows. Its audit rows stay, on
    // purpose: removing rows from the middle of a hash chain is the tamper the
    // verifier detects.
    await db.platformSetting.deleteMany({ where: { key: { startsWith: tag } } }).catch(() => {});
  }, 120000);
});

describe('appendAudit never redirects a failed durable append into the memory chain', () => {
  it('a configured database answers a retryable failure and counts the loss', async () => {
    const mod: any = await import('../modules/audit/routes.js');
    mod.__resetAuditDegradedForTests();
    // BE-055: scoped to THIS probe's action, not the whole table. A table-wide
    // count is a load-dependent assertion — any event another suite or a
    // background worker appends between the two reads moves it, which is the
    // same intermittency class as the chain break, in a smaller costume. The
    // scoped form says exactly what this test means: this probe's event is not
    // in the ledger.
    const before = await db.auditEvent.count({ where: { action: 't8.degraded_probe' } });
    const out = await withStoreFailure('models', ['auditEvent'], async () => {
      const thrown = await mod.appendAudit({ action: 't8.degraded_probe', targetType: 'test', targetId: 't8' }).then(
        () => null,
        (e: any) => e,
      );
      return { thrown };
    });
    expect(out.result.thrown, 'a failed durable append must be visible to its caller').toBeTruthy();
    expect(out.result.thrown.code).toBe('DB_UNAVAILABLE');
    expect(out.result.thrown.status).toBe(503);
    expect(await db.auditEvent.count({ where: { action: 't8.degraded_probe' } }), 'a failed durable append reached the ledger anyway').toBe(before);
    const state = mod.auditDegradedState();
    expect(state.degraded, 'the degraded state must be exposed, not silent').toBe(true);
    expect(state.durableFailures).toBeGreaterThan(0);
    // The memory chain is for demo mode only, so a configured deployment must
    // not have grown it.
    const memChain: any = await mod.getAuditChain();
    expect(memChain.some((e: any) => e.action === 't8.degraded_probe')).toBe(false);
  }, 60000);

  it('reports a durable append as durable on the happy path', async () => {
    const mod: any = await import('../modules/audit/routes.js');
    mod.__resetAuditDegradedForTests();
    const entry: any = await mod.appendAudit({ action: 't8.durable_probe', targetType: 'test', targetId: 't8' });
    expect(entry.id).toBeTruthy();
    expect(entry.durable).toBe(true);
    expect(entry.degraded).toBe(false);
    expect(await db.auditEvent.count({ where: { action: 't8.durable_probe' } })).toBe(1);
  }, 60000);
});
