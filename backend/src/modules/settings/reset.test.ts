import { describe, it, expect, afterAll, beforeAll } from 'vitest';
import path from 'node:path';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { fleetResetRunId, runFleetReset } from './routes.js';
import { runIsComplete } from '../../lib/operation-run.js';
import { expectAuditChainIntact, expectAuditListScope, verifyEndpoint } from '../../../tests/audit-chain-assertions.js';
import {
  createDestructiveRegistry,
  resolveDestructiveTarget,
  restoreDestructiveDatabase,
  snapshotDestructiveDatabase,
  unexecutedDestructiveTests,
  type DestructiveSnapshot,
  type DestructiveTarget,
} from '../../../tests/destructive-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

const rand = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

// R6-5: DESTRUCTIVE wipe gating — and the skip that silently ate it.
//
// This file used to decide, from the SPELLING of the database, whether its
// wipe was allowed:
//
//     const isolatedTestDb = /(^|[\\/])test\.db(\?.*)?$/.test(dbUrl);
//     const itDestructive = destructive ? it : it.skip;
//     if (!isolatedTestDb || !fs.existsSync(path.join(PRISMA_DIR, 'test.db'))) return;
//
// AGENTS.md tells every parallel lane to run
// `VMR_TEST_DB=test-<lane>.db npx vitest run --fileParallelism false`, and
// backend/vitest.config.js publishes `file:./<that name>` to every worker. On a
// lane, `prisma/test.db` does not exist, the gate was false, `itDestructive`
// became `it.skip`, and the destructive test disappeared from the run while the
// suite still reported green. A green run that proves nothing is worse than a
// red one.
//
// So the target is no longer recognised by name, and there is no skip:
//
//   * `resolveDestructiveTarget()` derives the answer from
//     tests/provision-isolated-db.mjs — the module that created the file and
//     published the URL — so a lane name, the default name and a disposable
//     root are all accepted and nothing here restates the filename;
//   * it REFUSES (throws) on anything else, including a `dev.db` URL, so an
//     unrecognised target fails this file instead of quietly dropping a wipe;
//   * `snapshotDestructiveDatabase()` / `restoreDestructiveDatabase()` then
//     snapshot and roll back exactly the file the gate resolved, sidecars
//     included. Enabling the wipe without the repointed rollback is the
//     half-fix that would leave a wiped lane database behind for every later
//     file, so both halves live in one module and the snapshot is mandatory;
//   * `itDestructive` below RECORDS every destructive test that executes, and
//     the last test in the file fails if any declared destructive test did not
//     run. A re-introduced skip is then a failing suite, not a quiet one.
let destructiveTarget: DestructiveTarget | null = null;
let destructiveSnapshot: DestructiveSnapshot | null = null;
const destructiveTests = createDestructiveRegistry();

/**
 * Register a destructive test. Records the name as DECLARED and, when the body
 * actually runs, as EXECUTED. The count test at the bottom of this file turns
 * the difference into a failure — the point is that a skip is now visible.
 */
function itDestructive(name: string, body: () => Promise<void>, timeout?: number) {
  destructiveTests.declared.push(name);
  it(
    name,
    async () => {
      destructiveTests.executed.push(name);
      // The gate has already authorised this database in beforeAll, so a throw
      // here is a real failure, not a "could not run" — and the count test
      // catches it too.
      console.log(`[reset] destructive gate OPEN - target ${destructiveTarget!.databasePath} (isolated per-run database)`);
      // ONCE, for the whole run - and this was a live bug the lead found by
      // bisection, not by reading. The snapshot used to be re-taken HERE, per
      // destructive test, which meant the SECOND test snapshotted a database the
      // FIRST test had already wiped. The module-scope `destructiveSnapshot` that
      // `afterAll` restores was therefore the state AFTER a wipe, so the rollback
      // restored an empty fleet and passed its own byte verification - a
      // no-op rollback reported as a rollback, which is the exact failure the
      // gate's own comments say it prevents.
      //
      // The cost was outside this file: the shared per-run database was left with
      // ZERO devices, so a later `device.findFirst()` in another file
      // (`tests/op030-rpm-evr-audit-program.test.ts`, 3 cases) threw "the
      // provisioned throwaway database has no Device row". That file passed alone
      // and failed in the full suite, so the symptom looked like its own.
      //
      // The first snapshot is the only one that held the seeded fleet, so it is
      // the one that must survive. A snapshot that could not be taken throws, and
      // a re-snapshot after a wipe is a snapshot of the damage.
      if (!destructiveSnapshot) {
        destructiveSnapshot = snapshotDestructiveDatabase(destructiveTarget!);
      }
      return body();
    },
    timeout,
  );
}

// Resolve once, in a hook rather than at module scope, so a refusal is
// reported as a failing suite with a readable message instead of an
// unhandled collection error. beforeAll is ordered ahead of this file's tests,
// so nothing destructive runs before the target is authorised.
beforeAll(() => {
  destructiveTarget = resolveDestructiveTarget();
  const { livePath } = destructiveTarget;
  if (destructiveTarget.databasePath === livePath) {
    throw new Error(`unreachable: destructive gate resolved to the live database ${livePath}`);
  }
});

describe('settings danger-zone auth', () => {
  it('PUT/POST without token → 401', async () => {
    const put = await request(app).put('/api/v1/settings/').send({ key: 'scan_frequency_hours', value: '24' });
    expect(put.status).toBe(401);
    const post = await request(app).post('/api/v1/settings/reset').send({ scope: 'fleet' });
    expect(post.status).toBe(401);
  });

  it('non-SuperAdmin (Operator) → 403 on reset', async () => {
    const res = await request(app).post('/api/v1/settings/reset').set('Authorization', bearer('Operator')).send({ scope: 'fleet' });
    expect(res.status).toBe(403);
  });

  it('invalid scope → 400', async () => {
    for (const body of [{ scope: 'all' }, {}, { scope: '' }, { scope: 'FLEET' }]) {
      const res = await request(app).post('/api/v1/settings/reset').set('Authorization', bearer('SuperAdmin')).send(body);
      expect(res.status).toBe(400);
    }
  });
});

describe('settings fleet reset', () => {
  it('SuperAdmin preview returns numeric counts object', async () => {
    const res = await request(app).get('/api/v1/settings/reset-preview').set('Authorization', bearer('SuperAdmin'));
    expect(res.status).toBe(200);
    for (const k of ['devices', 'agents', 'software', 'findings', 'tasks', 'remediations', 'scans']) {
      expect(typeof res.body[k]).toBe('number');
    }
    expect(res.body.remediations).toBe(res.body.tasks);
  });

  // DESTRUCTIVE: registered through itDestructive, so the snapshot is taken
  // before the body runs and the executed count is recorded. See the gate block
  // at module top and tests/destructive-db.ts.
  itDestructive('SuperAdmin reset wipes canary fleet data but preserves users, policies and audit chain', async () => {
    const dbOk = await isDbAvailable();
    const tag = rand();
    let deviceId: string | null = null;
    let findingId: string | null = null;
    let taskId: string | null = null;
    let policyId: string | null = null;
    let userId: string | null = null;
    let canaryVulnId: string | null = null;
    const canaryEmail = `canary-reset-${tag}@test.local`;
    try {
      // Canary device via API (DB + fallback-memory both supported)
      const devRes = await request(app).post('/api/v1/devices').set('Authorization', bearer('SuperAdmin')).send({ hostname: `canary-reset-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 });
      expect(devRes.status).toBe(201);
      deviceId = devRes.body.device.id;

      // Canary finding linked to the canary device (reuse intel vuln — never create-then-leave intel behind)
      if (dbOk) {
        const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
        const tenantId = tenant?.id || 't_default';
        let vuln: any = await prisma.vulnerability.findFirst({});
        if (!vuln) {
          vuln = await prisma.vulnerability.create({ data: { cveId: `CVE-RESET-CANARY-${tag}`, cvss: 5.0, kev: false, description: 'reset canary' } as any });
          canaryVulnId = vuln.id;
        }
        const f: any = await prisma.finding.create({
          data: { tenantId, deviceId, vulnerabilityId: vuln.id, status: 'open', riskScore: 10, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify({ canary: 'reset' }) : { canary: 'reset' }) as any } as any,
        });
        findingId = f.id;
      } else {
        const mod: any = await import('../vuln/routes.js');
        const vuln = (mod.vulns || [])[0];
        expect(vuln).toBeDefined();
        findingId = 'f_canary_' + tag;
        mod.findings.push({ id: findingId, tenantId: 't_default', deviceId, vulnerabilityId: vuln.id, vulnerability: vuln, status: 'open', riskScore: 10, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now() + 86400000).toISOString(), evidenceJson: { canary: 'reset' } });
      }

      // Canary remediation task via API (DB + fallback-memory both supported)
      const taskRes = await request(app).post('/api/v1/remediations').set('Authorization', bearer('SuperAdmin')).send({ deviceId, action: 'pkg_update', params: { pkg: 'canary-reset-pkg' } });
      expect(taskRes.status).toBe(201);
      taskId = taskRes.body.task.id;

      // Canary policy (must survive) via API — works in both modes
      const polRes = await request(app).post('/api/v1/policies').set('Authorization', bearer('SuperAdmin')).send({ type: 'canary_reset_probe', name: `canary-reset-${tag}`, configJson: { canary: true }, enabled: true });
      expect(polRes.status).toBe(201);
      policyId = polRes.body.policy.id;

      // Canary user (must survive) — users management requires DB
      if (dbOk) {
        const uRes = await request(app).post('/api/v1/users').set('Authorization', bearer('SuperAdmin')).send({ email: canaryEmail, password: 'Canary123!', role: 'Operator' });
        expect(uRes.status).toBe(201);
        userId = uRes.body.user.id;
      }

      // Reset (fleet wipe now requires explicit confirm + fresh re-auth token —
      // bearer() signs iat=now, so the 5-minute freshness check passes).
      const reset = await request(app).post('/api/v1/settings/reset').set('Authorization', bearer('SuperAdmin')).send({ scope: 'fleet', confirm: 'RESET' });
      expect(reset.status).toBe(200);
      for (const k of ['devices', 'findings', 'tasks', 'scans']) {
        expect(typeof reset.body.deleted[k]).toBe('number');
      }

      // Canary fleet data is gone
      if (dbOk) {
        expect(await prisma.finding.findUnique({ where: { id: findingId! } })).toBeNull();
        expect(await prisma.remediationTask.findUnique({ where: { id: taskId! } })).toBeNull();
        expect(await prisma.device.findUnique({ where: { id: deviceId! } })).toBeNull();
      } else {
        const vmod: any = await import('../vuln/routes.js');
        expect((vmod.findings || []).find((f: any) => f.id === findingId)).toBeUndefined();
        const rmod: any = await import('../remediation/routes.js');
        const mem = rmod.remediationRouter?.memoryTasks ?? rmod.memoryTasks ?? [];
        expect(mem.find((t: any) => t.id === taskId)).toBeUndefined();
        // Fallback device store is module-private in inventory/routes.ts — not assertable here.
      }

      // Canary policy preserved
      const pols = await request(app).get('/api/v1/policies').set('Authorization', bearer('SuperAdmin'));
      expect(pols.status).toBe(200);
      expect((pols.body.policies || []).find((p: any) => p.id === policyId)).toBeDefined();

      // Users preserved: canary user + seeded admin still listed (DB mode; users API is DB-only)
      if (dbOk) {
        const users = await request(app).get('/api/v1/users').set('Authorization', bearer('SuperAdmin'));
        expect(users.status).toBe(200);
        const emails = (users.body.users || []).map((u: any) => u.email);
        expect(emails).toContain(canaryEmail);
        expect(emails).toContain('admin@vmr.local');
      }

      // Audit chain valid and reset itself is logged (both modes).
      // The chain claim belongs on the scope-INDEPENDENT endpoint; the list
      // endpoint answers null by design when the page is not a certifiable
      // contiguous slice. See tests/audit-chain-assertions.ts.
      await expectAuditChainIntact(
        await verifyEndpoint(bearer('SuperAdmin')),
        'settings/reset.test.ts: the fleet wipe must not fork the audit chain',
      );
      const audit = await request(app).get('/api/v1/audit').set('Authorization', bearer('SuperAdmin'));
      expectAuditListScope(audit, 'settings/reset.test.ts: list scope after the wipe');
      const resetEvents = await request(app).get('/api/v1/audit?action=system.reset').set('Authorization', bearer('SuperAdmin'));
      expect(resetEvents.status).toBe(200);
      expect((resetEvents.body.events || []).some((e: any) => e.action === 'system.reset')).toBe(true);
    } finally {
      // Cleanup: never leave canary residue behind
      if (policyId) {
        if (dbOk) { try { await prisma.policy.delete({ where: { id: policyId } }); } catch {} }
        try { await request(app).delete(`/api/v1/policies/${policyId}`).set('Authorization', bearer('SuperAdmin')); } catch {}
        try { const m: any = await import('../policy/routes.js'); const i = (m.policies || []).findIndex((p: any) => p.id === policyId); if (i >= 0) m.policies.splice(i, 1); } catch {}
      }
      if (userId && dbOk) { try { await request(app).delete(`/api/v1/users/${userId}`).set('Authorization', bearer('SuperAdmin')); } catch {} try { await prisma.user.deleteMany({ where: { email: canaryEmail } }); } catch {} }
      if (dbOk) {
        try { if (findingId) await prisma.finding.deleteMany({ where: { id: findingId } }); } catch {}
        try { if (taskId) await prisma.remediationTask.deleteMany({ where: { id: taskId } }); } catch {}
        try { if (deviceId) await prisma.device.deleteMany({ where: { id: deviceId } }); } catch {}
        try { if (canaryVulnId) await prisma.vulnerability.delete({ where: { id: canaryVulnId } }); } catch {}
      } else {
        try { const m: any = await import('../vuln/routes.js'); const i = (m.findings || []).findIndex((f: any) => f.id === findingId); if (i >= 0) m.findings.splice(i, 1); } catch {}
        try { const m: any = await import('../remediation/routes.js'); const t = m.remediationRouter?.memoryTasks ?? m.memoryTasks ?? []; const i = t.findIndex((x: any) => x.id === taskId); if (i >= 0) t.splice(i, 1); } catch {}
      }
    }
  }, 20000);
});

describe('P1 Task 13: the fleet wipe is one resumable run, not five statements', () => {
  // DESTRUCTIVE, like the wipe it exercises: registered through `itDestructive`,
  // so the snapshot is taken before the body runs and the executed count is
  // recorded. A second route to the wipe would be a second way to reach a
  // destructive operation, which is the thing the ONE gate exists to prevent.
  itDestructive('an interrupted wipe leaves the fleet WHOLE and a failed run that names it', async () => {
    const dbOk = await isDbAvailable();
    expect(dbOk, 'this case is about the durable run and needs a real database').toBe(true);
    const tag = rand();
    const runId = fleetResetRunId(`p1t13-press-${tag}`);
    const auth = bearer('SuperAdmin');
    let deviceId = '';
    try {
      // A canary device, so "the fleet is untouched" is a claim about a row that
      // demonstrably existed rather than an empty-table tautology. The id comes
      // from the response, never from a name this test picked.
      const created = await request(app).post('/api/v1/devices').set('Authorization', auth).send({ hostname: `p1t13-reset-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 });
      expect(created.status).toBe(201);
      deviceId = created.body.device.id;

      // THE POSITIVE CONTROL, and it is the whole point of the shape: a complete
      // wipe of a fleet that contains our canary removes it and records a
      // `succeeded` run. Without this, "the canary survived the failed wipe"
      // below could be satisfied by the canary never having been written.
      const good = await request(app).post('/api/v1/settings/reset').set('Authorization', auth).send({ scope: 'fleet', confirm: 'RESET' });
      expect(good.status).toBe(200);
      expect(good.body.durable).toBe(true);
      expect(good.body.run.state).toBe('succeeded');
      expect(good.body.run.attempt).toBe(1);
      expect(good.body.deleted.devices).toBeGreaterThanOrEqual(1);
      expect(await prisma.device.findUnique({ where: { id: deviceId } })).toBeNull();
      const goodRun: any = await prisma.operationRun.findUnique({ where: { id: good.body.run.id } });
      expect(goodRun.state).toBe('succeeded');
      expect(goodRun.step, 'the wipe did not record the last stage that committed').toBe('audit-appended');
      // The success audit committed WITH the wipe, and the run's post-commit
      // effect is queued rather than fired.
      expect(await prisma.auditEvent.count({ where: { action: 'system.reset' } })).toBeGreaterThanOrEqual(1);
      const queued = await prisma.operationOutbox.findMany({ where: { runId: goodRun.id, kind: 'fleet-reset-complete' } });
      expect(queued.length).toBe(1);

      // Re-seed the canary for the interrupted half.
      const again = await request(app).post('/api/v1/devices').set('Authorization', auth).send({ hostname: `p1t13-reset-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 });
      expect(again.status).toBe(201);
      deviceId = again.body.device.id;

      // THE INTERRUPTION, injected at the call the production code really makes.
      //
      // Why `prisma.$transaction` and not `prisma.device`: the wipe runs inside
      // an interactive transaction, and Prisma hands the callback a client that
      // is a DIFFERENT object from the module-level one - patching
      // `prisma.device.deleteMany` is not reaching the code under test, and a
      // patch that does not reach it is a test that cannot fail. Wrapping the
      // transaction entry point and proxying the delegate the work resolves is
      // the honest seam: the production code asks Prisma for a transaction and
      // uses whatever client it is given.
      let injected = false;
      const realTransaction = prisma.$transaction.bind(prisma);
      (prisma as any).$transaction = (work: any, opts: any) => realTransaction(async (tx: any) => {
        const delegate = (model: string) => new Proxy(tx[model], {
          get(inner: any, prop: any) {
            if (model === 'device' && prop === 'deleteMany') {
              return async (args: any) => {
                // The fleet wipe issues exactly one `device.deleteMany({})` - a
                // whole-table delete, no predicate - so the first call IS the
                // last step. Injecting here is "the process died immediately
                // before the final statement", which is the point at which the
                // pre-fix code had already committed four other deletes.
                if (!injected) {
                  injected = true;
                  throw new Error('fixture:interrupted-mid-wipe');
                }
                return inner.deleteMany(args);
              };
            }
            const value = inner[prop];
            return typeof value === 'function' ? value.bind(inner) : value;
          },
        });
        return work(new Proxy(tx, {
          get(inner: any, prop: any) {
            if (prop === 'device') return delegate('device');
            const value = inner[prop];
            return typeof value === 'function' ? value.bind(inner) : value;
          },
        }));
      }, opts);
      let failure: any = null;
      try {
        await runFleetReset(runId, { scope: 'fleet', confirm: 'RESET' }, 'test-superadmin');
      } catch (e) {
        failure = e;
      } finally {
        (prisma as any).$transaction = realTransaction;
      }
      expect(injected, 'the interruption was never reached, so nothing was interrupted').toBe(true);
      expect(failure, 'the interrupted wipe reported success').toBeTruthy();
      expect(String(failure?.details ?? failure?.message ?? '')).toContain('fixture:interrupted-mid-wipe');

      // COHERENCE: the canary is still there. Before this change the four
      // earlier deletes had each committed on their own.
      expect(await prisma.device.findUnique({ where: { id: deviceId } })).not.toBeNull();

      // DETECTABILITY, with the row read back rather than assumed: an
      // interrupted wipe is a durable `failed` run, and it is NOT complete.
      const failedRun: any = await prisma.operationRun.findUnique({ where: { id: runId } });
      expect(failedRun, 'an interrupted wipe left no record that it ever started').not.toBeNull();
      expect(failedRun.kind).toBe('fleet_reset');
      expect(failedRun.state).toBe('failed');
      expect(runIsComplete(failedRun.state)).toBe(false);
      expect(failedRun.errorCode).toBeTruthy();
      // And the wipe's post-commit effect was NOT enqueued, because the
      // transaction rolled back with it.
      expect(await prisma.operationOutbox.count({ where: { runId } })).toBe(0);
      // The run record itself survived the deletion it describes - the whole
      // reason tenantId/targetId carry no foreign key.
      expect(failedRun.targetId).toBe('fleet');

      // RESUMABLE: the same run id continues the same run and converges.
      // The EXPLICIT resume path: a body naming the interrupted run continues it
      // instead of starting a second wipe, and that is what the operator (or an
      // operator's tooling) must be able to ask for.
      const resumedRunId = fleetResetRunId('p1t13-press-2', runId);
      expect(resumedRunId, 'resumeOf did not select the run to continue').toBe(runId);
      const resumed = await runFleetReset(resumedRunId, { scope: 'fleet', confirm: 'RESET', resumeOf: runId }, 'test-superadmin');
      expect(resumed.state).toBe('succeeded');
      expect(resumed.attempt).toBe(2);
      expect(resumed.resumed).toBe(true);
      expect(await prisma.device.findUnique({ where: { id: deviceId } })).toBeNull();
      const after: any = await prisma.operationRun.findUnique({ where: { id: runId } });
      expect(after.state).toBe('succeeded');
      expect(runIsComplete(after.state)).toBe(true);
    } finally {
      // The wipe above removed the fleet this database holds; the gate's
      // afterAll snapshot/restore puts it back for every later file.
      try { await prisma.operationOutbox.deleteMany({ where: { runId: { startsWith: 'fleet_reset:' } } }); } catch {}
      try { await prisma.operationRun.deleteMany({ where: { id: { startsWith: 'fleet_reset:' } } }); } catch {}
    }
  }, 60000);

  // Not destructive: no wipe happens. The demo-mode answer must be labelled, or
  // an operator running the air-gapped demo reads a memory wipe as a recorded
  // one.
  it('the memory arm reports durable:false and no run, instead of looking like a recorded wipe', async () => {
    const hadUrl = 'DATABASE_URL' in process.env;
    const savedUrl = process.env.DATABASE_URL;
    let fbId: string | null = null;
    try {
      delete process.env.DATABASE_URL;
      // Seed the fallback device store through the API, then wipe it.
      const created = await request(app).post('/api/v1/devices').set('Authorization', bearer('SuperAdmin')).send({ hostname: `p1t13-memreset-${rand()}`, os: 'Linux', osVersion: '22.04' });
      expect(created.status).toBe(201);
      expect(created.body.source).toBe('fallback');
      fbId = created.body.device.id;
      const reset = await request(app).post('/api/v1/settings/reset').set('Authorization', bearer('SuperAdmin')).send({ scope: 'fleet', confirm: 'RESET' });
      expect(reset.status).toBe(200);
      // POSITIVE CONTROL: the response DOES carry the durability marker, so
      // `durable === false` below is the marker being read and not a field that
      // is simply absent.
      expect(Object.prototype.hasOwnProperty.call(reset.body, 'durable')).toBe(true);
      expect(reset.body.durable).toBe(false);
      expect(reset.body.run, 'a memory wipe reported a run').toBeNull();
    } finally {
      if (hadUrl) process.env.DATABASE_URL = savedUrl;
      else delete process.env.DATABASE_URL;
      if (fbId) {
        const { deleteFallbackDevice } = await import('../inventory/routes.js');
        await deleteFallbackDevice(fbId).catch(() => {});
      }
    }
  });
});

describe('settings destructive-run bookkeeping', () => {
  // The regression this file exists to prevent, turned into a test. A skip is
  // not a passing outcome for a destructive suite, so the count of destructive
  // tests that ACTUALLY EXECUTED is asserted, not just the count that were
  // collected. Re-introducing `it.skip` in itDestructive, or routing the
  // destructive test around the registry, fails here.
  it('every destructive test in this file actually executed', () => {
    expect(
      destructiveTests.declared.length,
      'no destructive test is registered in reset.test.ts — the registry is the thing that ' +
        'catches a vanished wipe, so an empty registry is a broken guard, not a clean file',
    ).toBeGreaterThan(0);
    expect(unexecutedDestructiveTests(destructiveTests)).toEqual([]);
  });

  it('ran against the isolated per-run database, not a file named test.db', () => {
    // The recognition is derived, so assert the DERIVED facts rather than the
    // spelling: the target is the file the provisioner published for this run's
    // VMR_TEST_DB, and it is not the live database.
    expect(destructiveTarget).not.toBeNull();
    expect(destructiveTarget!.databaseName).toBe(process.env.VMR_TEST_DB || 'test.db');
    expect(destructiveTarget!.databasePath).toBe(
      path.join(destructiveTarget!.root, destructiveTarget!.databaseName),
    );
    expect(destructiveTarget!.databasePath).not.toBe(destructiveTarget!.livePath);
    expect(destructiveTarget!.observedUrl).toBe(destructiveTarget!.expectedUrl);
  });
});

afterAll(async () => {
  // R6-5: drop the worker's connection first (Windows holds SQLite handles for
  // a moment past $disconnect), THEN roll the resolved per-run database back so
  // the NEXT test file's fresh process sees the seeded fleet again. The
  // restore verifies the bytes it put back and throws if it did not, so a
  // no-op rollback cannot pass as a rollback.
  try { await prisma.$disconnect(); } catch {}
  // A throw here is a FAILED ROLLBACK — a wiped lane database for every file
  // after this one — so it is deliberately not swallowed.
  if (destructiveTarget) restoreDestructiveDatabase(destructiveTarget, destructiveSnapshot);
});
