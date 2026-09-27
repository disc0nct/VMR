import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { FINDING_OPERATOR_CLOSED, FINDING_VERIFIED } from '../../lib/statuses.js';
import { defaultTenantId, testBearer } from '../../../tests/jwt-test-helper.js';

/**
 * The server half of remediation eligibility: `POST /remediations` must not
 * queue a task for a finding the server will never move, and
 * `POST /remediations/bulk-create` must apply the same rule.
 *
 * WHY THIS FILE IS NOT THE PLAN'S EXAMPLE
 * ---------------------------------------
 * The plan's worked example for this task re-implemented the create route
 * INSIDE the test:
 *
 *     async function createTask(input) {
 *       const finding = await prisma.finding.findUnique(...);
 *       if (finding?.status === 'dismissed') return { status: 409 };   // <-- HERE
 *       return prisma.remediationTask.create(...).then(() => ({ status: 201 }));
 *     }
 *
 * The guard it asserts is the test's OWN `if`, three lines above the call. It
 * passes with the fix entirely absent, and it passes with the route deleted.
 * AGENTS.md records a dozen shipped tests of exactly that shape, so this file
 * goes through the real router: `request(app).post('/api/v1/remediations')` with
 * a real JWT, a real device, a real finding and a real sqlite/postgres row.
 *
 * THE VACUITY TRAP, AND HOW EACH CLAIM IS PARED
 * --------------------------------------------
 * "the server refused" is satisfied by a server that refuses EVERYTHING, and
 * "a task row was written" is satisfied by a test that wrote one itself. So
 * every negative claim in this file sits beside its positive control in the
 * SAME test: the same route, the same body shape, the same device, differing
 * only in the finding's status - an `open` finding answers 201 and leaves a row
 * behind, and each refused status answers 409 and leaves NONE. If the gate were
 * removed, the `open` control would still pass and every refused status would
 * turn the file red; if the route were removed, the controls would fail first.
 *
 * The statuses are not typed out here either: they are read from the two
 * canonical sets in `lib/statuses.ts`, so a status added to
 * `FINDING_OPERATOR_CLOSED` on the server is refused here automatically, and a
 * status that quietly left the set stops being asserted.
 */
const uid = () => Math.random().toString(36).slice(2, 8);

// P1 Task 3 (BE-005): the token must belong to a principal whose User row
// EXISTS and whose `sessionVersion` matches, or the request is refused 401 and
// every assertion below would be reading a refusal for the wrong reason. Both
// principals are in the seeded catalogue (`tests/setup-test-identities.ts`),
// and the token comes from the shared helper so the secret matches the
// verifier's own source.
const auth = (role: 'Operator' | 'Viewer' = 'Operator') => testBearer(role);

const TASK_STATUS = 'pending_approval';

/** Every task that exists for a finding. The absence assertion, not a total. */
const tasksFor = (findingId: string) => prisma.remediationTask.count({ where: { findingId } });

/**
 * One device, and a DIFFERENT vulnerability per finding.
 *
 * `Finding` is unique on `(deviceId, vulnerabilityId)`, so a fixture that
 * reuses one vulnerability can only ever hold one row - the second `finding()`
 * call raises a unique-constraint error and the test dies before it asserts
 * anything. Each status under test therefore needs its own CVE, which is what a
 * fleet actually looks like anyway.
 */
async function fixture(tag: string) {
  const tenantId = await defaultTenantId();
  const dev: any = await prisma.device.create({
    data: {
      id: `dev_t29_${tag}`,
      tenantId,
      hostname: `t29-${tag}`,
      os: 'Linux',
      osVersion: '22.04',
      arch: 'x64',
      criticality: 2,
      group: 'default',
    } as any,
  });
  const vulnIds: string[] = [];
  let n = 0;
  const finding = async (status: string, over: Record<string, unknown> = {}) => {
    const vuln: any = await prisma.vulnerability.create({
      data: { cveId: `CVE-2099-${tag}-${n++}`, cvss: 7.5 } as any,
    });
    vulnIds.push(vuln.id);
    return prisma.finding.create({
      data: {
        deviceId: dev.id,
        tenantId,
        vulnerabilityId: vuln.id,
        status,
        riskScore: 60,
        // Package evidence: the single-create route does not require it, but a
        // realistic row keeps this from depending on a null-handling path.
        evidenceJson: JSON.stringify({ software: { name: 'openssl', version: '3.0.1', vendor: 'debian' } }),
        ...over,
      } as any,
    });
  };
  return { tenantId, dev, vulnIds, finding };
}

async function cleanup(devId: string, vulnIds: string[]) {
  await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  for (const id of vulnIds) await prisma.vulnerability.deleteMany({ where: { id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: devId } }).catch(() => {});
}

/** The real route, with the real body the console sends for a package row. */
function create(findingId: string, deviceId: string, role: 'Operator' | 'Viewer' = 'Operator') {
  return request(app)
    .post('/api/v1/remediations')
    .set('Authorization', auth(role))
    .send({ deviceId, findingId, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' } });
}

describe('POST /remediations refuses a finding the server will never move', () => {
  it('POSITIVE CONTROL: an open finding is created, so the refusals below cannot be a route that refuses everything', async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    const tag = uid();
    const { dev, vulnIds, finding } = await fixture(tag);
    try {
      const f = await finding('open');
      const res = await create(f.id, dev.id);
      expect(res.status, `the create route answered ${res.status} for an open finding: ${JSON.stringify(res.body)}`).toBe(201);
      expect(String(res.body?.task?.status)).toBe(TASK_STATUS);
      // The row is really in the table, not just in the response body.
      expect(await tasksFor(f.id)).toBe(1);
    } finally {
      await cleanup(dev.id, vulnIds);
    }
  }, 30000);

  it('refuses every operator-closed status, and leaves no task behind for any of them', async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    // Derived, not typed: the set the server itself declares terminal.
    expect(FINDING_OPERATOR_CLOSED.length).toBeGreaterThan(0);
    for (const status of FINDING_OPERATOR_CLOSED) {
      const tag = uid();
      const { dev, vulnIds, finding } = await fixture(tag);
      try {
        const f = await finding(status);
        // The same route, the same body, the same device as the control above:
        // the ONLY difference is the status.
        const res = await create(f.id, dev.id);
        expect([400, 409], `${status} answered ${res.status}`).toContain(res.status);
        expect(String(res.body?.code), `${status} answered code ${res.body?.code}`).toBe('FINDING_NOT_REMEDIABLE');
        // The machine-readable claim is EXACT: the refusal carries the status
        // it refused on, so automation (and the console's createRefusal) can
        // read which state closed the finding. The prose is the server's own
        // humanization of it ("marked a false positive"), so it is asserted
        // for being a real sentence rather than for containing a literal.
        expect(String(res.body?.details?.findingStatus), `${status} details carry the wrong status`).toBe(status);
        expect(String(res.body?.error), `${status} error is not a sentence`).toMatch(/terminal operator decision/i);
        // The refusal's real content: NOTHING was queued. Without this the
        // 409 would be indistinguishable from a 409 raised after a write.
        expect(await tasksFor(f.id), `a task was queued for a ${status} finding`).toBe(0);
      } finally {
        await cleanup(dev.id, vulnIds);
      }
    }
  }, 60000);

  it('refuses every verified status too, so a re-run of a proven fix is refused server-side', async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    expect(FINDING_VERIFIED.length).toBeGreaterThan(0);
    for (const status of FINDING_VERIFIED) {
      const tag = uid();
      const { dev, vulnIds, finding } = await fixture(tag);
      try {
        const f = await finding(status);
        const res = await create(f.id, dev.id);
        expect([400, 409], `${status} answered ${res.status}`).toContain(res.status);
        expect(String(res.body?.code)).toBe('FINDING_NOT_REMEDIABLE');
        expect(await tasksFor(f.id), `a task was queued for a ${status} finding`).toBe(0);
      } finally {
        await cleanup(dev.id, vulnIds);
      }
    }
  }, 60000);

  it('still creates for a FAILED finding - the one legitimate re-run - beside the refusals', async () => {
    // The negative direction needs a boundary, or "refuse everything" would
    // satisfy it. `failed` is the documented re-run case in
    // lib/remediation-dedupe.ts: no open task, not a terminal decision.
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    const tag = uid();
    const { dev, vulnIds, finding } = await fixture(tag);
    try {
      const f = await finding('failed');
      const res = await create(f.id, dev.id);
      expect(res.status, `a failed finding answered ${res.status}: ${JSON.stringify(res.body)}`).toBe(201);
      expect(await tasksFor(f.id)).toBe(1);
    } finally {
      await cleanup(dev.id, vulnIds);
    }
  }, 30000);

  it('refuses a SECOND create for a finding that already has an open task, and names the task', async () => {
    // The other half of the create guard, and the one the console cannot be
    // authoritative about: the console's task list is paginated, so this
    // refusal is the server's to make. Pairing it with the control above keeps
    // "it refused" from meaning "it refuses".
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    const tag = uid();
    const { dev, vulnIds, finding } = await fixture(tag);
    try {
      const f = await finding('open');
      const first = await create(f.id, dev.id);
      expect(first.status).toBe(201);
      const second = await create(f.id, dev.id);
      expect(second.status).toBe(409);
      expect(String(second.body?.code)).toBe('DUPLICATE_OPEN_TASK');
      expect(String(second.body?.details?.existingTask?.id)).toBe(String(first.body?.task?.id));
      // Exactly one task, not two: the whole point of the guard.
      expect(await tasksFor(f.id)).toBe(1);
    } finally {
      await cleanup(dev.id, vulnIds);
    }
  }, 30000);

  it('a read-only role is refused the create for an OPEN finding - the permission half, before any status gate', async () => {
    // The counterpart to the predicate's role rule, and a check that the
    // refusal above was about the STATUS and not about who was asking.
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    const tag = uid();
    const { dev, vulnIds, finding } = await fixture(tag);
    try {
      const f = await finding('open');
      const res = await create(f.id, dev.id, 'Viewer');
      expect(res.status).toBe(403);
      expect(await tasksFor(f.id)).toBe(0);
    } finally {
      await cleanup(dev.id, vulnIds);
    }
  }, 30000);
});

describe('POST /remediations/bulk-create applies the SAME status rule as the single door', () => {
  // The bulk door used to carry a hand-typed
  // `['open','triaged','in_progress','failed']` allowlist, one line below a
  // `FINDING_OPERATOR_CLOSED` check it subsumed - and it refused
  // `remediation_approved`, the status a finding holds precisely when it has
  // been approved and still needs the patch, which the single door accepts.
  // The two doors answered opposite ways for the same finding.
  const bulk = (findingIds: string[]) =>
    request(app).post('/api/v1/remediations/bulk-create').set('Authorization', auth()).send({ findingIds });

  it('skips an operator-closed finding and queues the eligible one beside it', async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    const tag = uid();
    const { dev, vulnIds, finding } = await fixture(tag);
    try {
      const closed = await finding('dismissed');
      const open = await finding('open');
      const res = await bulk([closed.id, open.id]);
      expect(res.status).toBe(200);
      // POSITIVE CONTROL: the eligible finding in the SAME request was queued,
      // so a run that skipped everything cannot pass as "the gate works".
      expect(res.body.created.map((c: any) => c.findingId)).toEqual([open.id]);
      expect(res.body.skipped.map((s: any) => s.findingId)).toEqual([closed.id]);
      expect(String(res.body.skipped[0].reason)).toMatch(/operator-closed/);
      expect(await tasksFor(closed.id)).toBe(0);
      expect(await tasksFor(open.id)).toBe(1);
    } finally {
      await cleanup(dev.id, vulnIds);
    }
  }, 30000);

  it('queues a remediation_approved finding - the state the old allowlist refused and the single door accepted', async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    const tag = uid();
    const { dev, vulnIds, finding } = await fixture(tag);
    try {
      const approved = await finding('remediation_approved');
      const res = await bulk([approved.id]);
      expect(res.status).toBe(200);
      // Before the fix: skipped with reason "status remediation_approved".
      expect(res.body.skipped, `a remediation_approved finding was skipped: ${JSON.stringify(res.body.skipped)}`).toEqual([]);
      expect(res.body.created.map((c: any) => c.findingId)).toEqual([approved.id]);
      expect(await tasksFor(approved.id)).toBe(1);
    } finally {
      await cleanup(dev.id, vulnIds);
    }
  }, 30000);

  it('still skips a verified finding, and still queues a failed one (the re-run)', async () => {
    expect(await isDbAvailable(), 'test.db required - refusing vacuous green').toBe(true);
    const tag = uid();
    const { dev, vulnIds, finding } = await fixture(tag);
    try {
      const verified = await finding('verified_fixed');
      const failed = await finding('failed');
      const res = await bulk([verified.id, failed.id]);
      expect(res.status).toBe(200);
      expect(res.body.created.map((c: any) => c.findingId)).toEqual([failed.id]);
      expect(res.body.skipped.map((s: any) => s.findingId)).toEqual([verified.id]);
      expect(await tasksFor(verified.id)).toBe(0);
      expect(await tasksFor(failed.id)).toBe(1);
    } finally {
      await cleanup(dev.id, vulnIds);
    }
  }, 30000);
});
