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
const fault: { arm: 'writes' | 'models' | null; models: Set<string> | null; trips: Array<{ model: string; op: string }> } = {
  arm: null,
  models: null,
  trips: [],
};

class InjectedStoreFailure extends Error {
  constructor(model: string, op: string) {
    super(`injected primary failure: ${model}.${op}`);
    this.name = 'InjectedStoreFailure';
  }
}

function shouldFail(model: string): boolean {
  if (!fault.arm) return false;
  if (fault.arm === 'writes') return true;
  return !fault.models || fault.models.has(model);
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
            if (shouldFail(prop)) {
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
async function withStoreFailure<T>(mode: 'writes' | 'models', models: string[] | null, fn: () => Promise<T>): Promise<{ result: T; trips: Array<{ model: string; op: string }> }> {
  fault.arm = mode;
  fault.models = models ? new Set(models) : null;
  fault.trips = [];
  try {
    const result = await fn();
    return { result, trips: [...fault.trips] };
  } finally {
    fault.arm = null;
    fault.models = null;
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

/** The in-memory stores each converted route would have written to instead. */
async function memoryStores() {
  const policy: any = await import('../modules/policy/routes.js');
  const vuln: any = await import('../modules/vuln/routes.js');
  const scan: any = await import('../modules/scan/routes.js');
  const inventory: any = await import('../modules/inventory/routes.js');
  const posture: any = await import('../modules/posture/routes.js');
  const remediation: any = await import('../modules/remediation/routes.js');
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
});

describe('the frontend ActionResult vocabulary is the server taxonomy', () => {
  /**
   * `frontend/lib/action-result.ts` cannot import `lib/errors.ts` (separate
   * workspace, separate build), so its code→status table is a declared copy. A
   * copy is only acceptable while something proves the two agree.
   *
   * DIRECTION: this runs here, in the backend suite, for the same reason the Go
   * redaction comparison runs in the Go suite — the backend owns the taxonomy
   * and can read a tracked file in the frontend; a frontend test asserting the
   * server's codes would have to parse the backend's source, which is the wrong
   * way round. It is a data extraction of a declared object, not a regex over
   * the repository, and a table that stops being a literal object fails loudly
   * here rather than silently comparing nothing.
   */
  it('every code maps to the status the server answers it with, and vice versa', async () => {
    const errors: any = await import('./errors.js');
    const fs = await import('node:fs');
    const path = await import('node:path');
    const file = path.resolve(__dirname, '..', '..', '..', 'frontend', 'lib', 'action-result.ts');
    expect(fs.existsSync(file), `frontend contract missing at ${file}`).toBe(true);
    const src = fs.readFileSync(file, 'utf8');

    const start = src.indexOf('const CODE_STATUS: Record<string, number> = {');
    expect(start, 'action-result.ts no longer declares CODE_STATUS as a literal object').toBeGreaterThan(-1);
    const open = src.indexOf('{', start);
    const close = src.indexOf('};', open);
    expect(close, 'CODE_STATUS is not a single literal object any more').toBeGreaterThan(open);
    const body = src.slice(open + 1, close);
    const frontend: Record<string, number> = {};
    for (const raw of body.split(',')) {
      const part = raw.trim();
      if (!part) continue;
      const m = /^([A-Z_0-9]+):\s*([0-9]+)$/.exec(part);
      expect(m, `unparseable CODE_STATUS entry: ${part}`).toBeTruthy();
      frontend[m![1]] = Number(m![2]);
    }
    expect(Object.keys(frontend).length, 'CODE_STATUS parsed empty, which would compare nothing').toBeGreaterThan(0);

    const server: Record<string, number> = errors.VmrError.CODE_STATUS;
    const serverCodes = Object.keys(server).sort();
    // The frontend table is a deliberate SUBSET (the codes a console mutation
    // can see), so only require that everything it claims is real and correct.
    for (const [code, status] of Object.entries(frontend)) {
      expect(server[code], `${code} is not a server error code`).toBe(status);
    }
    // ...and that it is a real subset, not a stale rename: every non-warning
    // code the mapper is expected to classify must be reachable.
    for (const code of ['VALIDATION', 'FORBIDDEN', 'NOT_FOUND', 'CONFLICT', 'DUPLICATE_OPEN_TASK', 'RATE_LIMITED', 'DB_UNAVAILABLE', 'INTERNAL', 'WINDOW_BLOCKED', 'FROZEN', 'PRECHECK_FAILED', 'NOT_APPLICABLE', 'TIMEOUT', 'AUTH_REQUIRED']) {
      expect(frontend[code], `${code} is missing from the frontend table but exists on the server (${serverCodes.includes(code) ? 'server code' : 'unknown'})`).toBe(server[code]);
    }

    // The INVERSE table (`CANONICAL_CODE_BY_STATUS`), which exists because the
    // forward map is many-to-one and therefore not derivable. Each entry must
    // name a real code at the status it claims, or the mapper mislabels a real
    // answer the moment a body arrives without a code.
    const invStart = src.indexOf('const CANONICAL_CODE_BY_STATUS: Record<number, string> = {');
    expect(invStart, 'action-result.ts no longer declares CANONICAL_CODE_BY_STATUS as a literal object').toBeGreaterThan(-1);
    const invOpen = src.indexOf('{', invStart);
    const invClose = src.indexOf('};', invOpen);
    expect(invClose).toBeGreaterThan(invOpen);
    const inverse: Record<number, string> = {};
    for (const raw of src.slice(invOpen + 1, invClose).split(',')) {
      const part = raw.trim();
      if (!part) continue;
      const m = /^([0-9]+):\s*'([A-Z_0-9]+)'$/.exec(part);
      expect(m, `unparseable CANONICAL_CODE_BY_STATUS entry: ${part}`).toBeTruthy();
      inverse[Number(m![1])] = m![2];
    }
    expect(Object.keys(inverse).length, 'the inverse table parsed empty, which would compare nothing').toBeGreaterThan(0);
    for (const [status, code] of Object.entries(inverse)) {
      expect(server[code], `canonical code ${code} for ${status} is not a server code`).toBe(Number(status));
    }
  });
});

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
  ]);

  /**
   * Routes whose mutation is NOT a durable write of the platform's own state, so
   * "a failed primary must not look like success" does not apply. Each exclusion
   * states the reason; an unexplained exclusion is a hole, not a decision.
   */
  const NOT_A_DURABLE_WRITE = new Set<string>([
    // Pure reads expressed as POST because they take a body (correlation,
    // previews, resolution hints). No row changes, so there is nothing to make
    // durable and nothing for a 503 to protect.
    'POST /api/v1/findings/correlate',
    // The state change is an EXTERNAL orchestrator job (an AWX playbook run),
    // not a platform row. The route reads a policy and best-effort audits the
    // launch; with no primary outage the AWX adapter has its own answer, and
    // P2 Task 4 owns its durable job.
    'POST /api/v1/policies/:id/trigger',
    // Stages installer BYTES into the filesystem mirror. The store under test
    // here is the database; a staged file with no `package.staged` audit is a
    // different (filesystem) durability question.
    'POST /api/v1/settings/packages/stage',
    // Destructive fleet reset. It has its own gate and its own suite
    // (src/modules/settings/reset.test.ts, through tests/destructive-db.ts), and
    // a faulted store there is a refusal it already answers with its own
    // before-deleting confirmation. Not duplicated here on purpose: running it
    // twice in one process is how the fleet-wipe gate was bypassed before.
    'POST /api/v1/settings/reset',
    // Queries upstream for engine/DB updates and drives the release worker. The
    // route writes no platform row of its own; the negative-cache durability is
    // P1 Task 20's subject.
    'POST /api/v1/settings/trivy/check',
  ]);

  /** Express mounts a router root as `/`; the console addresses it without one. */
  function normalisePath(p: string): string {
    if (p.length > 1 && p.endsWith('/')) return p.slice(0, -1);
    return p;
  }

  it('every mutation route on the classified routers is covered here', async () => {
    const [policy, vuln, scan, posture, inventory, intel, settings] = await Promise.all([
      import('../modules/policy/routes.js'),
      import('../modules/vuln/routes.js'),
      import('../modules/scan/routes.js'),
      import('../modules/posture/routes.js'),
      import('../modules/inventory/routes.js'),
      import('../modules/intel/routes.js'),
      import('../modules/settings/routes.js'),
    ]);
    const routers: Array<[string, any]> = [
      ['policyRouter', (policy as any).policyRouter],
      ['vulnRouter', (vuln as any).vulnRouter],
      ['scanRouter', (scan as any).scanRouter],
      ['postureRouter', (posture as any).postureRouter],
      ['inventoryRouter', (inventory as any).inventoryRouter],
      ['intelRouter', (intel as any).intelRouter],
      ['settingsRouter', (settings as any).settingsRouter],
    ];
    const discovered: string[] = [];
    for (const [name, router] of routers) {
      expect(router, `${name} did not load — this assertion would compare nothing`).toBeTruthy();
      for (const layer of (router.stack || []) as any[]) {
        const route = layer.route;
        if (!route?.methods) continue;
        const verbs = Object.keys(route.methods || {}).map((m: string) => m.toUpperCase());
        if (!verbs.some((v) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(v))) continue;
        for (const verb of verbs) {
          if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(verb)) continue;
          discovered.push(`${verb} ${normalisePath(`${MOUNTS[name]}${route.path}`)}`);
        }
      }
    }
    // Non-vacuity: the enumeration must actually find the classified surface.
    expect(discovered.length, 'no mutation routes were discovered — the guard would pass for free').toBeGreaterThan(10);
    expect(discovered).toContain('POST /api/v1/policies');
    expect(discovered).toContain('PUT /api/v1/settings');

    const uncovered = discovered
      .filter((p) => !COVERED.has(p) && !NOT_A_DURABLE_WRITE.has(p))
      .sort();
    // Print the whole discovered surface when it fails: the operator needs to see
    // what EXISTS, not only what is missing.
    expect(
      uncovered,
      `mutation route(s) on a classified router that this suite never drives with a failed primary.\n` +
      `  missing: ${uncovered.join('\n  ')}\n` +
      `  discovered surface:\n  ${discovered.sort().join('\n  ')}\n` +
      `Add a case: fault the store, assert a retryable failure, and assert the row did not change. ` +
      `Routes that are genuinely not a durable write belong in NOT_A_DURABLE_WRITE with a reason.`,
    ).toEqual([]);
  }, 60000);
});

describe('appendAudit never redirects a failed durable append into the memory chain', () => {
  it('a configured database answers a retryable failure and counts the loss', async () => {
    const mod: any = await import('../modules/audit/routes.js');
    mod.__resetAuditDegradedForTests();
    const before = await db.auditEvent.count();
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
    expect(await db.auditEvent.count()).toBe(before);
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
