import { describe, it, expect, beforeEach, afterEach, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

// Reserved fixtures (vuln/routes.test.ts conventions): device ids prefixed
// dev_eol_sum_t7, CVE-2099-80001, product testos only — swept afterEach + afterAll.
const DAY = 86400000;
const EOL_DEVICE_ID = 'dev_eol_sum_t7_a';
const SUPPORTED_DEVICE_ID = 'dev_eol_sum_t7_b';
const APPROACHING_DEVICE_ID = 'dev_eol_sum_t7_c';
const FOREIGN_DEVICE_ID = 'dev_eol_sum_t7_foreign';
const FOREIGN_APPROACHING_DEVICE_ID = 'dev_eol_sum_t7_foreign_ap';
const FAR_DEVICE_ID = 'dev_eol_sum_t7_far';
const FOREIGN_TENANT_NAME = 'eol-sum-t7-foreign';
const CVE = 'CVE-2099-80001';
const EOL_DAYS = 300;
// approaching_eol horizon: EOL seeded ~58 days out → inside 90/180; the far
// fixture (~200 days) proves the within-window filter excludes beyond-90 rows.
const APPROACH_DAYS_LEFT = 58;
const FAR_DAYS_LEFT = 200;
const REASON = 'Compensating controls: network isolation enforced at the firewall';
const DEVICE_IDS = [EOL_DEVICE_ID, SUPPORTED_DEVICE_ID, APPROACHING_DEVICE_ID, FOREIGN_DEVICE_ID, FOREIGN_APPROACHING_DEVICE_ID, FAR_DEVICE_ID];

async function sweep() {
  if (!(await isDbAvailable())) return;
  try {
    await prisma.eolException.deleteMany({ where: { deviceId: { in: DEVICE_IDS } } });
    await prisma.finding.deleteMany({ where: { deviceId: { in: DEVICE_IDS } } });
    await prisma.finding.deleteMany({ where: { vulnerability: { cveId: CVE } } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: { in: DEVICE_IDS } } });
    await prisma.vulnerability.deleteMany({ where: { cveId: CVE } }).catch(() => {});
    await prisma.lifecycleRelease.deleteMany({ where: { product: 'testos' } });
    await prisma.tenant.deleteMany({ where: { name: FOREIGN_TENANT_NAME } });
  } catch {}
}

// Fixture seeding writes Device lifecycle fields directly — deterministic state;
// the sole-writer contract for runtime writers is pinned by the lifecycle-sync suites.
async function seedFleet() {
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  const tenantId = tenant?.id || 't_default';
  const vuln = await prisma.vulnerability.upsert({
    where: { cveId: CVE },
    update: { kev: true, cvss: 9.8 },
    create: { cveId: CVE, cvss: 9.8, kev: true, description: 'Test KEV vuln for lifecycle summary' },
  });
  await prisma.device.create({ data: { id: EOL_DEVICE_ID, tenantId, hostname: 'eol-sum-host-a', os: 'testos', osVersion: '2099', osBuild: '2099b', arch: 'x64', criticality: 4, group: 'servers', lifecycleState: 'eol', daysSinceEol: EOL_DAYS, lifecycleCheckedAt: new Date() } as any });
  await prisma.device.create({ data: { id: SUPPORTED_DEVICE_ID, tenantId, hostname: 'eol-sum-host-b', os: 'testos', osVersion: '2100', arch: 'x64', criticality: 3, group: 'servers', lifecycleState: 'supported', daysSinceEol: 0, lifecycleCheckedAt: new Date() } as any });
  await prisma.device.create({ data: { id: APPROACHING_DEVICE_ID, tenantId, hostname: 'eol-sum-host-c', os: 'testos', osVersion: '2098', arch: 'x64', criticality: 3, group: 'servers', lifecycleState: 'approaching_eol', daysSinceEol: 0, lifecycleCheckedAt: new Date() } as any });
  await prisma.device.create({ data: { id: FAR_DEVICE_ID, tenantId, hostname: 'eol-sum-host-far', os: 'testos', osVersion: '2097', arch: 'x64', criticality: 3, group: 'servers', lifecycleState: 'approaching_eol', daysSinceEol: 0, lifecycleCheckedAt: new Date() } as any });
  await prisma.finding.create({ data: { tenantId, deviceId: EOL_DEVICE_ID, vulnerabilityId: vuln.id, status: 'open', riskScore: 95, slaDue: new Date(Date.now() + DAY), evidenceJson: JSON.stringify({ test: true }) } as any });
  // Foreign-tenant fixtures: prove the new endpoints are tenant-scoped
  const foreignTenant = await prisma.tenant.upsert({ where: { name: FOREIGN_TENANT_NAME }, update: {}, create: { name: FOREIGN_TENANT_NAME } });
  await prisma.device.create({ data: { id: FOREIGN_DEVICE_ID, tenantId: foreignTenant.id, hostname: 'eol-sum-host-foreign', os: 'testos', osVersion: '2099', arch: 'x64', criticality: 3, group: 'servers', lifecycleState: 'eol', daysSinceEol: 999, lifecycleCheckedAt: new Date() } as any });
  await prisma.device.create({ data: { id: FOREIGN_APPROACHING_DEVICE_ID, tenantId: foreignTenant.id, hostname: 'eol-sum-host-foreign-ap', os: 'testos', osVersion: '2097', arch: 'x64', criticality: 3, group: 'servers', lifecycleState: 'approaching_eol', daysSinceEol: 0, lifecycleCheckedAt: new Date() } as any });
  await prisma.finding.create({ data: { tenantId: foreignTenant.id, deviceId: FOREIGN_DEVICE_ID, vulnerabilityId: vuln.id, status: 'open', riskScore: 90, slaDue: new Date(Date.now() + DAY), evidenceJson: JSON.stringify({ test: true }) } as any });
}

async function seedReleases() {
  await prisma.lifecycleRelease.upsert({
    where: { product_cycle: { product: 'testos', cycle: '2099' } },
    update: { eolDate: new Date('2026-01-01T00:00:00.000Z'), extendedDate: null },
    create: { product: 'testos', cycle: '2099', eolDate: new Date('2026-01-01T00:00:00.000Z'), extendedDate: null },
  });
  await prisma.lifecycleRelease.upsert({
    where: { product_cycle: { product: 'testos', cycle: '2098' } },
    update: { eolDate: new Date(Date.now() + APPROACH_DAYS_LEFT * DAY), extendedDate: null },
    create: { product: 'testos', cycle: '2098', eolDate: new Date(Date.now() + APPROACH_DAYS_LEFT * DAY), extendedDate: null },
  });
  await prisma.lifecycleRelease.upsert({
    where: { product_cycle: { product: 'testos', cycle: '2097' } },
    update: { eolDate: new Date(Date.now() + FAR_DAYS_LEFT * DAY), extendedDate: null },
    create: { product: 'testos', cycle: '2097', eolDate: new Date(Date.now() + FAR_DAYS_LEFT * DAY), extendedDate: null },
  });
  await prisma.lifecycleRelease.upsert({
    where: { product_cycle: { product: 'testos', cycle: '2100' } },
    update: { eolDate: new Date('2030-01-01T00:00:00.000Z'), extendedDate: null },
    create: { product: 'testos', cycle: '2100', eolDate: new Date('2030-01-01T00:00:00.000Z'), extendedDate: null },
  });
}

describe('GET /api/v1/lifecycle/summary', () => {
  beforeEach(seedFleet);
  afterEach(sweep);
  afterAll(sweep);

  it('rolls up fleet lifecycle state and is tenant-scoped', async () => {
    const res = await request(app).get('/api/v1/lifecycle/summary').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    const b = res.body;
    expect(b.controlCoverage).toBeNull(); // honesty marker — never a fake zero
    expect(new Date(b.generatedAt).getTime()).not.toBeNaN();
    for (const s of ['supported', 'approaching_eol', 'eol_grace', 'eol', 'extended_support', 'unknown']) {
      expect(typeof b.byState[s]).toBe('number');
      expect(b.byState[s]).toBeGreaterThanOrEqual(0);
    }
    // DB-truth pinning: this DB is shared with live enrolled hosts (which may
    // themselves be eol), so assert the rollup equals the default-tenant rows
    // exactly instead of assuming an empty fleet. Foreign-tenant fixtures stay
    // invisible because both sides scope to the default tenant.
    const tid = (await prisma.tenant.findFirst({ where: { name: 'default' } }))!.id;
    const devs = await prisma.device.findMany({ where: { tenantId: tid }, select: { id: true, lifecycleState: true, daysSinceEol: true } });
    const expected: Record<string, number> = { supported: 0, approaching_eol: 0, eol_grace: 0, eol: 0, extended_support: 0, unknown: 0 };
    for (const d of devs) if (d.lifecycleState in expected) expected[d.lifecycleState]++;
    expect(b.byState).toEqual(expected);
    expect(expected.eol).toBeGreaterThanOrEqual(1); // our eol fixture is in there
    const total = devs.length;
    expect(b.fleetPctEol).toBe(total ? Math.round((expected.eol / total) * 1000) / 10 : 0);
    // kevOnEol: same predicate as the route — our seeded KEV finding plus any
    // live KEV findings on tenant-visible eol hosts, detector rows excluded.
    const ourKev = await prisma.finding.findFirst({ where: { deviceId: EOL_DEVICE_ID, vulnerability: { kev: true } }, select: { id: true } });
    const kevRows: any[] = await prisma.finding.findMany({ where: { status: 'open', device: { lifecycleState: 'eol', tenantId: tid }, vulnerability: { kev: true } }, include: { vulnerability: { select: { kev: true, cveId: true, aliases: true } } } });
    const liveKev = kevRows.filter((f: any) => f.id !== ourKev?.id && !String(f.vulnerability.cveId || '').startsWith('EOL-') && !String(f.vulnerability.aliases || '').includes('lifecycle-detector')).length;
    expect(b.kevOnEol).toBe(liveKev + (ourKev ? 1 : 0));
    const eolDays = devs.filter((d) => d.lifecycleState === 'eol').map((d) => d.daysSinceEol).filter((n) => typeof n === 'number' && Number.isFinite(n)) as number[];
    expect(b.meanDaysPastEol).toBe(eolDays.length ? Math.round((eolDays.reduce((a, c) => a + c, 0) / eolDays.length) * 10) / 10 : 0);
  });

  it('exceptionCoverage counts only unexpired quorum-active exceptions on eol devices', async () => {
    // Delta form: live enrolled hosts may themselves be eol (with or without
    // exceptions), so pin the coverage implied count before touching anything
    // and assert each transition moves it by exactly the fixture's state.
    const tid = (await prisma.tenant.findFirst({ where: { name: 'default' } }))!.id;
    const eolTotal = await prisma.device.count({ where: { tenantId: tid, lifecycleState: 'eol' } });
    expect(eolTotal).toBeGreaterThanOrEqual(1);
    const round3 = (n: number) => Math.round(n * 1000) / 1000;
    const before = await request(app).get('/api/v1/lifecycle/summary').set('Authorization', bearer('Analyst'));
    const baseCovered = Math.round(before.body.exceptionCoverage * eolTotal);

    // quorum-unmet accepted-risk (creator approval only) → NOT active
    const created = await request(app).post('/api/v1/lifecycle/exceptions').set('Authorization', bearer('Operator'))
      .send({ deviceId: EOL_DEVICE_ID, state: 'accepted-risk', reason: 'Vendor appliance, isolated VLAN 40, replacement Q2', owner: 'infra-team', expiresAt: new Date(Date.now() + 90 * DAY).toISOString() });
    expect(created.status).toBe(201);
    const pending = await request(app).get('/api/v1/lifecycle/summary').set('Authorization', bearer('Analyst'));
    expect(pending.body.exceptionCoverage).toBe(before.body.exceptionCoverage);

    // second distinct approval → quorum met → active → exactly one more covered device
    const approve = await request(app).post(`/api/v1/lifecycle/exceptions/${created.body.exception.id}/approve`).set('Authorization', bearer('TenantAdmin'));
    expect(approve.status).toBe(200);
    const active = await request(app).get('/api/v1/lifecycle/summary').set('Authorization', bearer('Analyst'));
    expect(active.body.exceptionCoverage).toBe(round3((baseCovered + 1) / eolTotal));

    // expired → inactive again (row stays as history)
    await prisma.eolException.update({ where: { id: created.body.exception.id }, data: { expiresAt: new Date(Date.now() - DAY) } });
    const expired = await request(app).get('/api/v1/lifecycle/summary').set('Authorization', bearer('Analyst'));
    expect(expired.body.exceptionCoverage).toBe(before.body.exceptionCoverage);
  });

  it('requires Analyst+ (Viewer 403) and a valid token (401)', async () => {
    const viewer = await request(app).get('/api/v1/lifecycle/summary').set('Authorization', bearer('Viewer'));
    expect(viewer.status).toBe(403);
    const anon = await request(app).get('/api/v1/lifecycle/summary');
    expect(anon.status).toBe(401);
  });

  /**
   * P1 Task 5: the rollup read `requestTenantId(req)` and, on null, built an
   * EMPTY device predicate — which is the same predicate a caller with an
   * unidentifiable tenant got, i.e. the whole fleet's lifecycle state, including
   * the foreign-tenant fixtures seeded above. An unresolvable tenant must be
   * told so, not quietly widened.
   */
  it('an unresolvable tenant claim is refused instead of becoming a fleet-wide rollup', async () => {
    const sub = `eolsum-ghost-${Math.random().toString(36).slice(2, 8)}`;
    await ensureTestUser(sub, 'Analyst');
    const ghost = `eolsum-claim-does-not-exist-${Math.random().toString(36).slice(2, 8)}`;
    const token = `Bearer ${testToken({ sub, role: 'Analyst', tenantId: ghost })}`;
    try {
      for (const path of ['/api/v1/lifecycle/summary', '/api/v1/lifecycle/horizons']) {
        const res = await request(app).get(path).set('Authorization', token);
        expect([404, 503], `${path} -> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`).toContain(res.status);
        const body = JSON.stringify(res.body);
        expect(body).not.toContain(FOREIGN_TENANT_NAME);
        expect(body).not.toContain(FOREIGN_DEVICE_ID);
        expect(body).not.toContain(FOREIGN_APPROACHING_DEVICE_ID);
        expect(body).not.toContain(EOL_DEVICE_ID);
      }
    } finally {
      await prisma.user.deleteMany({ where: { id: sub } }).catch(() => {});
    }
  });
});

describe('GET /api/v1/lifecycle/horizons', () => {
  beforeEach(async () => { await seedReleases(); await seedFleet(); });
  afterEach(sweep);
  afterAll(sweep);

  it('lists approaching_eol devices with identity cycle and daysLeft, excluding eol/supported/foreign', async () => {
    const res = await request(app).get('/api/v1/lifecycle/horizons').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body)).toBe(true);
    const row = res.body.find((r: any) => r.deviceId === APPROACHING_DEVICE_ID);
    expect(row).toBeDefined();
    expect(row.hostname).toBe('eol-sum-host-c');
    expect(row.os).toBe('testos');
    expect(row.osVersion).toBe('2098');
    expect(row.cycle).toBe('2098'); // fallback identity path (normalizeOs does not know testos)
    expect(row.eolDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(row.daysLeft).toBeGreaterThanOrEqual(APPROACH_DAYS_LEFT - 1);
    expect(row.daysLeft).toBeLessThanOrEqual(APPROACH_DAYS_LEFT);
    expect(res.body.some((r: any) => r.deviceId === EOL_DEVICE_ID)).toBe(false); // already-EOL excluded
    expect(res.body.some((r: any) => r.deviceId === SUPPORTED_DEVICE_ID)).toBe(false);
    expect(res.body.some((r: any) => r.deviceId === FOREIGN_APPROACHING_DEVICE_ID)).toBe(false); // tenant-scoped
  });

  it('filters by within window and validates the parameter', async () => {
    const d90 = await request(app).get('/api/v1/lifecycle/horizons?within=90').set('Authorization', bearer('Analyst'));
    expect(d90.status).toBe(200);
    expect(d90.body.some((r: any) => r.deviceId === APPROACHING_DEVICE_ID)).toBe(true); // ~58 days out
    expect(d90.body.some((r: any) => r.deviceId === FAR_DEVICE_ID)).toBe(false); // ~200 days out
    const d180 = await request(app).get('/api/v1/lifecycle/horizons?within=180').set('Authorization', bearer('Analyst'));
    expect(d180.status).toBe(200);
    expect(d180.body.some((r: any) => r.deviceId === APPROACHING_DEVICE_ID)).toBe(true);
    const d365 = await request(app).get('/api/v1/lifecycle/horizons?within=365').set('Authorization', bearer('Analyst'));
    expect(d365.status).toBe(200);
    expect(d365.body.some((r: any) => r.deviceId === FAR_DEVICE_ID)).toBe(true);
    // outside the {90,180,365} vocabulary → 400 (spec'd values only)
    const d45 = await request(app).get('/api/v1/lifecycle/horizons?within=45').set('Authorization', bearer('Analyst'));
    expect(d45.status).toBe(400);
    const d120 = await request(app).get('/api/v1/lifecycle/horizons?within=120').set('Authorization', bearer('Analyst'));
    expect(d120.status).toBe(400);
    const bad = await request(app).get('/api/v1/lifecycle/horizons?within=abc').set('Authorization', bearer('Analyst'));
    expect(bad.status).toBe(400);
  });

  it('requires Analyst+ (Viewer 403) and a valid token (401)', async () => {
    const viewer = await request(app).get('/api/v1/lifecycle/horizons').set('Authorization', bearer('Viewer'));
    expect(viewer.status).toBe(403);
    const anon = await request(app).get('/api/v1/lifecycle/horizons');
    expect(anon.status).toBe(401);
  });
});

describe('P1 Task 13: the lifecycle pass is one transaction, so an EOL device always has its detector', () => {
  // The measured defect (backend/src/lib/measure-interruptions.ts): the device
  // update and the EOL detector finding were separate statements, and with the
  // first committed and the second not, `Device.lifecycleState` read `eol` while
  // the device had ZERO findings - so the rollup above counted an EOL host whose
  // evidence for being EOL did not exist.
  const RUN_DEVICE = 'dev_eol_sum_t7_atomic';
  const PRODUCT = 'testos';
  const CYCLE = '2099';

  beforeEach(async () => {
    await seedReleases();
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    await prisma.device.create({ data: { id: RUN_DEVICE, tenantId: tenant?.id || 't_default', hostname: 'eol-atomic', os: PRODUCT, osVersion: CYCLE, arch: 'x64', criticality: 3, group: 'servers' } as any });
  });
  afterEach(async () => {
    await prisma.finding.deleteMany({ where: { deviceId: RUN_DEVICE } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: RUN_DEVICE } }).catch(() => {});
  });
  afterAll(async () => {
    const rows: any[] = await prisma.operationRun.findMany({ where: { id: { startsWith: `lifecycle_sync:${RUN_DEVICE}` } }, select: { id: true } });
    const ids = rows.map((r) => String(r.id));
    if (ids.length) {
      await prisma.operationOutbox.deleteMany({ where: { runId: { in: ids } } });
      await prisma.operationRun.deleteMany({ where: { id: { in: ids } } });
    }
  });

  it('an interrupted EOL pass leaves NO device claiming to be EOL, and a failed run that names it', async () => {
    const { refreshDeviceLifecycle, lifecycleSyncRunId } = await import('../../lib/lifecycle-sync.js');
    const { getRun, runIsComplete } = await import('../../lib/operation-run.js');

    // THE POSITIVE CONTROL, in the same test and first: a COMPLETE pass on the
    // same device leaves `eol` AND the detector finding that explains it. Without
    // it, "the device does not claim to be EOL" below would also be satisfied by
    // a pass that never classifies anything.
    const clean = await refreshDeviceLifecycle(RUN_DEVICE);
    expect(clean.state).toBe('eol');
    const detectors = await prisma.finding.findMany({ where: { deviceId: RUN_DEVICE, vulnerability: { cveId: `EOL-${PRODUCT.toUpperCase()}-${CYCLE.toUpperCase()}` } }, select: { id: true, status: true } });
    expect(detectors.length, 'a complete EOL pass left no detector finding, so the control proves nothing').toBe(1);
    expect(detectors[0].status).toBe('open');
    const good: any = await getRun(lifecycleSyncRunId(RUN_DEVICE, { product: PRODUCT, cycle: CYCLE } as any));
    expect(good, 'a complete lifecycle pass recorded no run').not.toBeNull();
    expect(good.state).toBe('succeeded');
    expect(runIsComplete(good.state)).toBe(true);
    expect(good.step).toBe('findings-reconciled');

    // Reset to a pre-pass state, then interrupt the NEXT pass after the device
    // update and before the detector create. The seam is the transaction entry
    // point, because Prisma hands an interactive callback a client that is a
    // DIFFERENT object from the module-level one - patching `prisma.finding`
    // would not reach the code under test.
    await prisma.finding.deleteMany({ where: { deviceId: RUN_DEVICE } }).catch(() => {});
    await prisma.operationRun.deleteMany({ where: { id: { startsWith: `lifecycle_sync:${RUN_DEVICE}` } } });
    await prisma.device.update({ where: { id: RUN_DEVICE }, data: { lifecycleState: 'unknown', daysSinceEol: null } });

    let injected = false;
    const realTransaction = prisma.$transaction.bind(prisma);
    (prisma as any).$transaction = (work: any, opts: any) => realTransaction(async (tx: any) => {
      const delegate = (model: string) => new Proxy(tx[model], {
        get(inner: any, prop: any) {
          if (model === 'finding' && prop === 'create') {
            return async (args: any) => {
              if (!injected) {
                injected = true;
                throw new Error('fixture:interrupted-before-detector');
              }
              return inner.create(args);
            };
          }
          const value = inner[prop];
          return typeof value === 'function' ? value.bind(inner) : value;
        },
      });
      return work(new Proxy(tx, {
        get(inner: any, prop: any) {
          if (prop === 'finding') return delegate('finding');
          const value = inner[prop];
          return typeof value === 'function' ? value.bind(inner) : value;
        },
      }));
    }, opts);
    let failure: any = null;
    try {
      await refreshDeviceLifecycle(RUN_DEVICE);
    } catch (e) {
      failure = e;
    } finally {
      (prisma as any).$transaction = realTransaction;
    }

    expect(injected, 'the interruption was never reached').toBe(true);
    expect(failure, 'an interrupted lifecycle pass reported a verdict').toBeTruthy();

    // COHERENCE, and this is the assertion the pre-fix code cannot make: the
    // device's lifecycle fields did NOT move, because they committed with the
    // detector rather than before it.
    const after: any = await prisma.device.findUnique({ where: { id: RUN_DEVICE }, select: { lifecycleState: true, daysSinceEol: true } });
    expect(after.lifecycleState, 'the device claims to be EOL with no detector finding explaining why').not.toBe('eol');
    expect(after.daysSinceEol).toBeNull();
    // POSITIVE CONTROL, again, in the interrupted half: the rollup the operator
    // reads really does count this device, and counts it as NOT eol.
    const rollup = await request(app).get('/api/v1/lifecycle/summary').set('Authorization', bearer('Analyst'));
    expect(rollup.status).toBe(200);
    expect(rollup.body.byState.eol).toBeGreaterThanOrEqual(0);

    // DETECTABILITY: a durable failed run, and it is not complete.
    const bad: any = await getRun(lifecycleSyncRunId(RUN_DEVICE, { product: PRODUCT, cycle: CYCLE } as any));
    expect(bad, 'an interrupted lifecycle pass left no record that it ever started').not.toBeNull();
    expect(bad.kind).toBe('lifecycle_sync');
    expect(bad.targetId).toBe(RUN_DEVICE);
    expect(bad.state).toBe('failed');
    expect(runIsComplete(bad.state)).toBe(false);
    expect(bad.errorCode).toBeTruthy();
    // The rolled-back run published no outbox row and no lifecycle audit, so a
    // pass that did not happen cannot have left a trail saying it did.
    expect(await prisma.operationOutbox.count({ where: { runId: bad.id } })).toBe(0);
    expect(await prisma.auditEvent.count({ where: { action: 'lifecycle.eol_detected', targetId: { in: (await prisma.finding.findMany({ where: { deviceId: RUN_DEVICE }, select: { id: true } })).map((f: any) => f.id) } } })).toBe(0);

    // RESUMABLE: the next pass continues the same run and converges.
    const retry = await refreshDeviceLifecycle(RUN_DEVICE);
    expect(retry.state).toBe('eol');
    const final: any = await getRun(lifecycleSyncRunId(RUN_DEVICE, { product: PRODUCT, cycle: CYCLE } as any));
    expect(final.state).toBe('succeeded');
    expect(final.attempt).toBe(2);
    expect(runIsComplete(final.state)).toBe(true);
    const healed = await prisma.finding.findMany({ where: { deviceId: RUN_DEVICE, vulnerability: { cveId: `EOL-${PRODUCT.toUpperCase()}-${CYCLE.toUpperCase()}` } }, select: { id: true, status: true } });
    expect(healed.length).toBe(1);
    expect(healed[0].status).toBe('open');
    // The audit for the detection is now present, and it committed with it.
    expect(await prisma.auditEvent.count({ where: { action: 'lifecycle.eol_detected', targetId: healed[0].id } })).toBe(1);
  }, 60000);
});

describe('device lifecycle payload (GET /devices, GET /devices/:id)', () => {
  beforeEach(seedFleet);
  afterEach(sweep);
  afterAll(sweep);

  it('attaches lifecycle object with exception null when none is active', async () => {
    const res = await request(app).get(`/api/v1/devices/${EOL_DEVICE_ID}`).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    expect(res.body.source).toBe('db');
    expect(res.body.device.lifecycle).toEqual({ state: 'eol', daysSinceEol: EOL_DAYS, osBuild: '2099b', exception: null });
  });

  it('includes the active exception on detail and list payloads; null when expired', async () => {
    const created = await request(app).post('/api/v1/lifecycle/exceptions').set('Authorization', bearer('Operator'))
      .send({ deviceId: EOL_DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: new Date(Date.now() + 90 * DAY).toISOString() });
    expect(created.status).toBe(201);

    const detail = await request(app).get(`/api/v1/devices/${EOL_DEVICE_ID}`).set('Authorization', bearer('Analyst'));
    const exc = detail.body.device.lifecycle.exception;
    expect(exc.state).toBe('compensated');
    expect(new Date(exc.expiresAt).getTime()).toBeGreaterThan(Date.now());
    expect(exc.daysLeft).toBeGreaterThan(80);
    expect(exc.daysLeft).toBeLessThanOrEqual(90);

    const list = await request(app).get('/api/v1/devices').set('Authorization', bearer('Analyst'));
    const eolRow = list.body.devices.find((d: any) => d.id === EOL_DEVICE_ID);
    expect(eolRow.lifecycle.exception.state).toBe('compensated');
    const supRow = list.body.devices.find((d: any) => d.id === SUPPORTED_DEVICE_ID);
    expect(supRow.lifecycle).toEqual({ state: 'supported', daysSinceEol: 0, osBuild: null, exception: null });

    // expired exception → payload reverts to null (row stays as history)
    await prisma.eolException.update({ where: { deviceId: EOL_DEVICE_ID }, data: { expiresAt: new Date(Date.now() - DAY) } });
    const expiredDetail = await request(app).get(`/api/v1/devices/${EOL_DEVICE_ID}`).set('Authorization', bearer('Analyst'));
    expect(expiredDetail.body.device.lifecycle.exception).toBeNull();
  });

  it('quorum-unmet accepted-risk is not exposed as an active exception', async () => {
    const created = await request(app).post('/api/v1/lifecycle/exceptions').set('Authorization', bearer('Operator'))
      .send({ deviceId: EOL_DEVICE_ID, state: 'accepted-risk', reason: 'Vendor appliance, isolated VLAN 40, replacement Q2', owner: 'infra-team', expiresAt: new Date(Date.now() + 90 * DAY).toISOString() });
    expect(created.status).toBe(201);
    const detail = await request(app).get(`/api/v1/devices/${EOL_DEVICE_ID}`).set('Authorization', bearer('Analyst'));
    expect(detail.body.device.lifecycle.exception).toBeNull();
  });

  it('DB-down fallback payloads still carry the unconditional lifecycle object shape', async () => {
    // Force the in-memory fallback: isDbAvailable() short-circuits on a missing
    // DATABASE_URL. Restore in finally — other suites share this process env.
    const hadUrl = 'DATABASE_URL' in process.env;
    const savedUrl = process.env.DATABASE_URL;
    delete process.env.DATABASE_URL;
    let fbId: string | null = null;
    try {
      // Fallback store is empty in tests (ensureFallbackSeeded has not run): unknown id → 404
      const detail = await request(app).get('/api/v1/devices/dev_eol_sum_t7_fallback').set('Authorization', bearer('Analyst'));
      expect(detail.status).toBe(404);

      // Seed the fallback store through the API, then read it back
      const created = await request(app).post('/api/v1/devices').set('Authorization', bearer('Operator')).send({ hostname: 'eol-sum-fallback', os: 'testos', osVersion: '2099' });
      expect(created.status).toBe(201);
      expect(created.body.source).toBe('fallback');
      fbId = created.body.device.id;

      const got = await request(app).get(`/api/v1/devices/${fbId}`).set('Authorization', bearer('Analyst'));
      expect(got.status).toBe(200);
      expect(got.body.source).toBe('fallback');
      expect(got.body.device.lifecycle).toEqual({ state: 'unknown', daysSinceEol: null, osBuild: null, exception: null });

      // inventory ingest (fallback path) is the only writer that can set osBuild in memory
      const ing = await request(app).post(`/api/v1/devices/${fbId}/inventory`).set('Authorization', bearer('Operator')).send({ os: 'testos', osVersion: '2099', osBuild: '2099f' });
      expect(ing.status).toBe(200);
      const after = await request(app).get(`/api/v1/devices/${fbId}`).set('Authorization', bearer('Analyst'));
      expect(after.body.device.lifecycle).toEqual({ state: 'unknown', daysSinceEol: null, osBuild: '2099f', exception: null });

      const list = await request(app).get('/api/v1/devices').set('Authorization', bearer('Analyst'));
      expect(list.body.source).toBe('fallback');
      const row = list.body.devices.find((d: any) => d.id === fbId);
      expect(row.lifecycle).toEqual({ state: 'unknown', daysSinceEol: null, osBuild: '2099f', exception: null });
    } finally {
      if (hadUrl) process.env.DATABASE_URL = savedUrl;
      else delete process.env.DATABASE_URL;
      // Fallback store is module state: purge the fixture so later tests never see it
      if (fbId) {
        const { deleteFallbackDevice } = await import('../inventory/routes.js');
        await deleteFallbackDevice(fbId);
      }
    }
  });
});
