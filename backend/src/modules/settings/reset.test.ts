import { describe, it, expect, afterAll, beforeAll } from 'vitest';
import path from 'node:path';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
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
      console.log(`[reset] destructive gate OPEN — target ${destructiveTarget!.databasePath} (isolated per-run database)`);
      destructiveSnapshot = snapshotDestructiveDatabase(destructiveTarget!);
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

      // Audit chain valid and reset itself is logged (both modes)
      const audit = await request(app).get('/api/v1/audit').set('Authorization', bearer('SuperAdmin'));
      expect(audit.status).toBe(200);
      expect(audit.body.chainValid).toBe(true);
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
