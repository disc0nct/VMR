import { describe, it, expect, afterAll } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

const rand = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

// R6-5: DESTRUCTIVE wipe gating. vitest workers get DATABASE_URL=file:./test.db
// (global-setup copies dev.db per run; each test FILE is its own process), so
// running the reset there can never touch the real dev DB. We still snapshot
// test.db before the wipe and restore it in afterAll (after disconnect) so the
// later files see the copied fleet. VMR_TEST_DESTRUCTIVE=1 against any other
// DB stays an explicit operator-driven live proof with no restore.
const dbUrl = String(process.env.DATABASE_URL || '');
const isolatedTestDb = /(^|[\\/])test\.db(\?.*)?$/.test(dbUrl);
const destructive = process.env.VMR_TEST_DESTRUCTIVE === '1' || isolatedTestDb;
const itDestructive = destructive ? it : it.skip;
// T2: anchor to THIS file's location — vitest cwd is the repo root, not
// backend/, so a cwd-relative 'prisma' silently no-ops the snapshot while
// the destructive wipe still executes (wiping test.db for every later file).
// backend/src/modules/settings -> 3x up = backend/ -> prisma/.
const PRISMA_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'prisma');
let snapDir: string | null = null;
function snapshotTestDb() {
  if (!isolatedTestDb || !fs.existsSync(path.join(PRISMA_DIR, 'test.db'))) return;
  snapDir = path.join(PRISMA_DIR, 'test.db.r6snap');
  fs.rmSync(snapDir, { recursive: true, force: true });
  fs.mkdirSync(snapDir, { recursive: true });
  for (const f of ['test.db', 'test.db-wal', 'test.db-shm']) {
    if (fs.existsSync(path.join(PRISMA_DIR, f))) fs.copyFileSync(path.join(PRISMA_DIR, f), path.join(snapDir, f));
  }
}
function restoreTestDb() {
  if (!snapDir || !fs.existsSync(snapDir)) return;
  // QA F5.1: Windows can briefly hold file handles past $disconnect (engine
  // shutdown races). Retry the whole restore instead of cascading a wiped
  // test.db into every later file.
  const attempt = () => {
    for (const f of ['test.db-wal', 'test.db-shm']) { try { if (fs.existsSync(path.join(PRISMA_DIR, f)) && !fs.existsSync(path.join(snapDir!, f))) fs.rmSync(path.join(PRISMA_DIR, f), { force: true }); } catch {} }
    for (const f of fs.readdirSync(snapDir!)) fs.copyFileSync(path.join(snapDir!, f), path.join(PRISMA_DIR, f));
  };
  let lastErr: unknown = null;
  for (let i = 0; i < 6; i++) {
    try { attempt(); lastErr = null; break; } catch (e) { lastErr = e; const t = Date.now(); while (Date.now() - t < 200) { /* spin */ } }
  }
  if (lastErr) throw lastErr;
  fs.rmSync(snapDir, { recursive: true, force: true });
  snapDir = null;
}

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

  // DESTRUCTIVE: see gate + snapshot/restore helpers at module top (R6-5).
  itDestructive('SuperAdmin reset wipes canary fleet data but preserves users, policies and audit chain', async () => {
    snapshotTestDb();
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

afterAll(async () => {
  // R6-5: drop the worker's connection first (Windows file locks), then roll
  // the isolated test.db back so the NEXT test file's fresh process sees the
  // copied fleet again.
  try { await prisma.$disconnect(); } catch {}
  restoreTestDb();
});
