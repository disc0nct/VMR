/**
 * FE-002 (P0) - two remediation tasks for one finding.
 *
 * The single-create path (`POST /api/v1/remediations`) did a plain
 * `prisma.remediationTask.create` with no per-finding dedupe and no guard on
 * the finding's status, while the client's `Idempotency-Key` is minted FRESH
 * per call (`frontend/components/remediation-actions.ts`). Two genuinely
 * separate requests - two tabs, a retry, a reconnecting client - therefore
 * each created their own `pending_approval` task, and two approvals meant TWO
 * patch attempts against the same host for the same finding.
 *
 * These assert REAL backend behaviour over HTTP against the provisioned
 * isolated test.db: every request below is a separate one with its own
 * Idempotency-Key, exactly as the console mints them. The spec is
 * deliberately shaped around the failure mode (a duplicate) and around the
 * flows that must KEEP working (re-run after a failure, re-run after a
 * rollback, tasks with no finding at all), because a dedupe rule that is too
 * broad is its own outage.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import request from 'supertest';
import { app } from '../src/main.js';
import { prisma, isDbAvailable } from '../src/lib/prisma.js';
import { ensureTestUser, testBearer } from './jwt-test-helper.js';
import { OPEN_TASK_STATUSES } from '../src/lib/remediation-dedupe.js';

const uid = () => Math.random().toString(36).slice(2, 10);
const BEARER = () => testBearer('Operator');

let dev: any;
let finding: any;
let vuln: any;
let tag: string;

async function seed(status = 'open') {
  tag = uid();
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  dev = await prisma.device.create({
    data: {
      id: 'dev_fe002_' + tag, tenantId: tenant!.id, hostname: 'fe002-' + tag,
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab',
    } as any,
  });
  vuln = await prisma.vulnerability.create({
    data: { cveId: `CVE-2099-FE002-${tag}`, cvss: 7.5, kev: false, description: 'fe002 dedupe probe' } as any,
  });
  finding = await prisma.finding.create({
    data: {
      tenantId: tenant!.id, deviceId: dev.id, vulnerabilityId: vuln.id,
      status, riskScore: 70, evidenceJson: JSON.stringify({ software: { name: 'openssl', version: '3.0.2', vendor: 'debian' } }),
    } as any,
  });
}

/** One create, the way the console sends one: a FRESH idempotency key. */
function create(body: any = {}, key = 'idem-' + Math.random().toString(36).slice(2)) {
  return request(app)
    .post('/api/v1/remediations')
    .set('Authorization', BEARER())
    .set('Idempotency-Key', key)
    .send({
      deviceId: dev.id,
      findingId: finding.id,
      action: 'pkg_update',
      params: { pkg: 'openssl', targetVersion: '3.0.14', cve: vuln.cveId },
      ...body,
    });
}

const tasksFor = (id: string) =>
  prisma.remediationTask.findMany({ where: { findingId: id }, select: { id: true, status: true, action: true } });

/** Park a task in a state, so a "re-run is allowed" case can be set up. */
async function parkTask(status: string) {
  const t: any = await prisma.remediationTask.create({
    data: {
      tenantId: dev.tenantId, deviceId: dev.id, findingId: finding.id, action: 'pkg_update',
      paramsJson: JSON.stringify({ pkg: 'openssl' }), payloadHash: 'ph-' + tag, signature: 'sig-' + tag,
      status,
    } as any,
  });
  return t;
}

beforeEach(async () => {
  await ensureTestUser('test-operator', 'Operator');
});

afterEach(async () => {
  if (!dev) return;
  await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
  dev = null as any;
});

describe('FE-002 - a finding gets ONE open remediation task', () => {
  it('two separate requests create ONE task; the second is refused, not silently duplicated', async () => {
    if (!(await isDbAvailable())) return;
    await seed('open');

    const first = await create();
    expect(first.status).toBe(201);
    const firstId = first.body?.task?.id;
    expect(firstId).toBeTruthy();

    // A genuinely separate request: different body-identical payload, and a
    // DIFFERENT Idempotency-Key - so the idempotency store cannot be what
    // stops it. This is the two-tabs case from the finding.
    const second = await create({}, 'idem-' + Math.random().toString(36).slice(2));
    expect(second.status).toBe(409);
    expect(second.body?.code).toBe('DUPLICATE_OPEN_TASK');
    // Machine-readable and specific: the console can name the task to go and
    // look at, and there is no second task to look at.
    expect(second.body?.details?.existingTask?.id).toBe(firstId);
    expect(second.body?.details?.existingTask?.status).toBe('pending_approval');
    expect(second.body?.details?.findingId).toBe(finding.id);
    expect(second.body?.task).toBeUndefined();

    const rows = await tasksFor(finding.id);
    expect(rows.length).toBe(1);
    expect(rows[0].id).toBe(firstId);
  }, 30000);

  it('a repeat with the SAME Idempotency-Key is still the pre-existing CONFLICT (not a new shape)', async () => {
    if (!(await isDbAvailable())) return;
    await seed('open');
    const key = 'idem-same-' + Math.random().toString(36).slice(2);
    expect((await create({}, key)).status).toBe(201);
    const again = await create({}, key);
    expect(again.status).toBe(409);
    expect(again.body?.code).toBe('CONFLICT');
    expect((await tasksFor(finding.id)).length).toBe(1);
  }, 30000);

  it('every OPEN task state refuses a second one', async () => {
    if (!(await isDbAvailable())) return;
    for (const status of OPEN_TASK_STATUSES) {
      await seed('open');
      const parked = await parkTask(status);
      const res = await create();
      expect(res.status, `status ${status} must refuse`).toBe(409);
      expect(res.body?.code).toBe('DUPLICATE_OPEN_TASK');
      expect(res.body?.details?.existingTask?.id).toBe(parked.id);
      expect((await tasksFor(finding.id)).length).toBe(1);
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } });
      await prisma.finding.deleteMany({ where: { id: finding.id } });
      await prisma.device.deleteMany({ where: { id: dev.id } });
      await prisma.vulnerability.deleteMany({ where: { id: vuln.id } });
    }
  }, 60000);

  it('a DIFFERENT action for the same finding is still a duplicate (two tasks = two patch attempts)', async () => {
    if (!(await isDbAvailable())) return;
    await seed('open');
    await parkTask('pending_approval');
    const res = await request(app)
      .post('/api/v1/remediations')
      .set('Authorization', BEARER())
      .set('Idempotency-Key', 'idem-' + Math.random().toString(36).slice(2))
      .send({ deviceId: dev.id, findingId: finding.id, action: 'patch_install', params: { kb: '5034441' } });
    expect(res.status).toBe(409);
    expect(res.body?.code).toBe('DUPLICATE_OPEN_TASK');
    expect((await tasksFor(finding.id)).length).toBe(1);
  }, 30000);
});

describe('FE-002 - a TERMINAL finding is not re-remediated', () => {
  // `naming` is the phrase the refusal must use for that state, so the
  // message is asserted as an operator would read it rather than as the raw
  // status token.
  const CASES: ReadonlyArray<readonly [string, string]> = [
    ['dismissed', 'dismissed'],
    ['false_positive', 'false positive'],
    ['risk_accepted', 'risk-accepted'],
    ['verified_fixed', 'verified fixed'],
    ['verified', 'verified fixed'],
  ];
  for (const [status, naming] of CASES) {
    it(`refuses ${status} with a machine-readable code and creates nothing`, async () => {
      if (!(await isDbAvailable())) return;
      await seed(status);
      const res = await create();
      expect(res.status).toBe(409);
      expect(res.body?.code).toBe('FINDING_NOT_REMEDIABLE');
      expect(res.body?.details?.findingStatus).toBe(status);
      expect(res.body?.details?.findingId).toBe(finding.id);
      expect(String(res.body?.error)).toContain(naming);
      // The whole point: a terminal decision is not a licence to patch again.
      expect((await tasksFor(finding.id)).length).toBe(0);
    }, 30000);
  }
});

describe('FE-002 - the legitimate re-runs STILL work', () => {
  // The other half of the rule. A dedupe that refuses here is an outage: the
  // operator is stuck with a finding that cannot be retried.
  for (const status of ['failed', 'rolled_back', 'cancelled', 'rejected', 'success', 'verify_failed']) {
    it(`a task in ${status} does not block a fresh one`, async () => {
      if (!(await isDbAvailable())) return;
      await seed(status === 'rolled_back' ? 'open' : 'failed');
      const parked = await parkTask(status);
      const res = await create();
      expect(res.status, `status ${status} must not block`).toBe(201);
      expect(res.body?.task?.id).not.toBe(parked.id);
      const rows = await tasksFor(finding.id);
      expect(rows.length).toBe(2);
    }, 30000);
  }

  it('a task with NO finding still creates freely (device-level run_scan, manual reboot)', async () => {
    if (!(await isDbAvailable())) return;
    await seed('open');
    const body = { deviceId: dev.id, action: 'run_scan', params: {} };
    const a = await request(app).post('/api/v1/remediations').set('Authorization', BEARER())
      .set('Idempotency-Key', 'idem-a-' + uid()).send(body);
    const b = await request(app).post('/api/v1/remediations').set('Authorization', BEARER())
      .set('Idempotency-Key', 'idem-b-' + uid()).send(body);
    expect(a.status).toBe(201);
    expect(b.status).toBe(201);
    expect(a.body?.task?.id).not.toBe(b.body?.task?.id);
  }, 30000);

  it('a refusal never weakens the write-role gate', async () => {
    if (!(await isDbAvailable())) return;
    await seed('open');
    const viewer = await request(app).post('/api/v1/remediations')
      .set('Authorization', testBearer('Viewer'))
      .set('Idempotency-Key', 'idem-v-' + uid())
      .send({ deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg: 'openssl' } });
    expect(viewer.status).toBe(403);
    expect((await tasksFor(finding.id)).length).toBe(0);
  }, 30000);
});
