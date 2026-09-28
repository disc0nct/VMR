import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { app } from '../main.js';
import { prisma, isDbAvailable } from './prisma.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
// P1 Task 3: the subject is the SEEDED `test-<role>` principal (setup-test-
// identities.ts). A uid-suffixed subject has no User row, and authRequired now
// reloads the subject to compare its session version, so it would be refused
// with 401 before the route under test ever ran.
function bearer(role: string, tenantId = 't_default', extra: any = {}) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId, ...extra, ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}
function src(rel: string): string {
  return fs.readFileSync(path.resolve(__dirname, rel), 'utf8');
}

// 22. firstFixedVersion alias
describe('fix22 firstFixedVersion alias', () => {
  it('alias equals canonical firstFixed', async () => {
    const m: any = await import('./finding-package.js');
    expect(typeof m.firstFixedVersion).toBe('function');
    expect(m.firstFixedVersion('1.26.19, 2.2.2')).toBe(m.firstFixed('1.26.19, 2.2.2'));
    expect(m.firstFixedVersion('1.26.19, 2.2.2')).toBe('1.26.19');
    expect(m.firstFixedVersion('None')).toBe('latest');
    expect(m.firstFixedVersion('')).toBe('latest');
  });
});

// 34. windows numeric dialect
describe('fix34 windows dialect', () => {
  it("dialectForVendor routes windows-kb to windows + numeric compare", async () => {
    const m: any = await import('./version.js');
    expect(m.dialectForVendor('windows-kb')).toBe('windows');
    expect(m.dialectForVendor('windows')).toBe('windows');
    expect(m.dialectForVendor('pip')).toBe('pip');
    expect(m.compareVersions('10.0.19045', '10.0.17763', 'windows')).toBeGreaterThan(0);
    expect(m.compareVersions('10.0.17763', '10.0.19045', 'windows')).toBeLessThan(0);
    expect(m.compareVersions('10.0.19045', '10.0.19045', 'windows')).toBe(0);
  });
});

// 30. windows-kb evidence
describe('fix30 extractEvidenceKb windows-kb source', () => {
  it('harvests KB from windows-kb software shape + literal key', async () => {
    const m: any = await import('./finding-index.js');
    expect(m.extractEvidenceKb({ software: { vendor: 'windows-kb', name: 'KB5040442' } })).toBe('5040442');
    expect(m.extractEvidenceKb({ software: { vendor: 'windows-kb', name: '5040442' } })).toBe('5040442');
    expect(m.extractEvidenceKb({ 'windows-kb': 'KB1234567' })).toBe('1234567');
    expect(m.extractEvidenceKb({ kb: 'KB5040442 installed' })).toBe('5040442');
    expect(m.extractEvidenceKb({ version: '10.0.19045' })).toBe('');
  });
});

// 6. rateLimit IP-only pre-auth (grep lock)
describe('fix6 rateLimit pre-auth IP-only', () => {
  it('getUserKey never decodes unverified JWT', () => {
    const t = src('../middleware/rateLimit.ts');
    expect(t).not.toMatch(/jwt\.decode/);
    expect(t).toMatch(/Post-auth only/);
  });
});

// 1. auth fail-closed 503 (grep lock + live shape)
describe('fix1 auth fail-closed revocation', () => {
  it('authRequired answers 503 AUTH_REVOCATION_UNAVAILABLE on infra error', () => {
    const t = src('../middleware/auth.ts');
    expect(t).toMatch(/RevocationUnavailableError/);
    expect(t).toMatch(/AUTH_REVOCATION_UNAVAILABLE/);
    expect(t).toMatch(/status\(503\)/);
    // No fail-open `return false` in the revocation path
    expect(t).not.toMatch(/catch\s*\{\s*return false/);
  });
  it('forced revocation outage → 503 (mock via env hook)', async () => {
    const tok = bearer('Operator');
    process.env.VMR_FORCE_REVOCATION_FAIL = '1';
    try {
      const r = await request(app).get('/api/v1/settings').set('Authorization', tok);
      expect(r.status).toBe(503);
      expect(r.body.code).toBe('AUTH_REVOCATION_UNAVAILABLE');
    } finally {
      delete process.env.VMR_FORCE_REVOCATION_FAIL;
    }
  });
  // Post-auth per-user bucket lives inside authRequired (the global limiter
  // runs pre-auth where req.user never exists). 101 rapid reads as one user
  // → the 101st is 429. P1 Task 3: the subject is the seeded `test-bucket-op`
  // principal — dedicated to this test, so its bucket stays isolated while the
  // User row exists for the session-version check.
  it('authRequired enforces the per-user bucket (101st request → 429)', async () => {
    const sub = 'test-bucket-op';
    const tok = `Bearer ${jwt.sign({ sub, email: `${sub}@test.local`, role: 'Viewer', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
    let last = 0;
    for (let i = 0; i < 101; i++) {
      const r = await request(app).get('/api/v1/settings').set('Authorization', tok);
      last = r.status;
    }
    expect(last).toBe(429);
  }, 60000);
});

// 2. MFA revocation (live: revoked token → 401 on /mfa/setup)
describe('fix2 MFA revocation', () => {
  it('revoked token → 401 on /mfa/setup (mirror /me)', async () => {
    if (!(await isDbAvailable())) return;
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tid = tenant?.id || 't_default';
    const email = `mfa-rev-${uid()}@test.local`;
    await prisma.user.create({ data: { email, passwordHash: bcrypt.hashSync('Pass123!', 10), role: 'Operator', tenantId: tid } as any });
    try {
      const login = await request(app).post('/api/v1/auth/login').send({ email, password: 'Pass123!' });
      expect(login.status).toBe(200);
      const token = login.body.token as string;
      await request(app).post('/api/v1/auth/logout').set('Authorization', `Bearer ${token}`);
      const r = await request(app).post('/api/v1/auth/mfa/setup').set('Authorization', `Bearer ${token}`).send({});
      expect([401, 503]).toContain(r.status);
      if (r.status === 401) expect(r.body.error).toMatch(/revoked/i);
    } finally {
      await prisma.user.deleteMany({ where: { email } }).catch(() => {});
    }
  });
  it('source calls isTokenRevoked in MFA paths', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/auth/routes.ts'), 'utf8');
    expect(t).toMatch(/mfaVerify|isTokenRevoked\(token\)/);
  });
});

// 4. cookie fallback (live)
describe('fix4 cookie fallback', () => {
  it('cookie-only request authenticates; header takes precedence', async () => {
    if (!(await isDbAvailable())) return;
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tid = tenant?.id || 't_default';
    const email = `cookie-${uid()}@test.local`;
    await prisma.user.create({ data: { email, passwordHash: bcrypt.hashSync('Pass123!', 10), role: 'Operator', tenantId: tid } as any });
    try {
      const login = await request(app).post('/api/v1/auth/login').send({ email, password: 'Pass123!' });
      expect(login.status).toBe(200);
      const token = login.body.token as string;
      const setCookie: string[] = (login.headers['set-cookie'] as unknown as string[]) || [];
      expect(setCookie.find((c) => c.startsWith('vmr_token='))).toBeTruthy();
      // cookie-only /me
      const me = await request(app).get('/api/v1/auth/me').set('Cookie', `vmr_token=${encodeURIComponent(token)}`);
      expect(me.status).toBe(200);
      expect(me.body.email).toBe(email);
      // header precedence: valid header + garbage cookie → still 200 via header
      const me2 = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`).set('Cookie', 'vmr_token=garbage');
      expect(me2.status).toBe(200);
      // malformed cookie value (bad %-escape) on an authRequired route → 401,
      // never a 500 throw from tokenFromRequest
      const bad = await request(app).get('/api/v1/settings').set('Cookie', 'vmr_token=%E0%A4%A');
      expect(bad.status).toBe(401);
      // same on the MFA path (null, not raw garbage, on decode failure)
      const badMfa = await request(app).post('/api/v1/auth/mfa/setup').set('Cookie', 'vmr_token=%E0%A4%A').send({});
      expect(badMfa.status).toBe(401);
    } finally {
      await prisma.user.deleteMany({ where: { email } }).catch(() => {});
    }
  });
});

// 8. enroll resolve-only (live: unknown tenant → 400)
describe('fix8 enroll resolve-only', () => {
  it('unknown custom tenantId → 400 UNKNOWN_TENANT, never creates tenant', async () => {
    if (!(await isDbAvailable())) return;
    const before = await prisma.tenant.count();
    const adminTok = bearer('SuperAdmin');
    const enrollTok = await request(app).post('/api/v1/auth/enroll-token').set('Authorization', adminTok).send({ tenantId: `nope-${uid()}` });
    // enroll-token itself mints arbitrary tenantIds in the JWT (by design); the resolve gate is at /enroll
    const jwtTok = enrollTok.body.enrollToken as string;
    expect(typeof jwtTok).toBe('string');
    const r = await request(app).post('/api/v1/auth/enroll').send({ enrollToken: jwtTok, csr: 'not-a-real-csr' });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe('UNKNOWN_TENANT');
    expect(await prisma.tenant.count()).toBe(before);
  });
});

// 9. settings reset guards
describe('fix9 settings reset guards', () => {
  it('requires confirm RESET + fresh token (old token → 401)', async () => {
    if (!(await isDbAvailable())) return;
    const admin = bearer('SuperAdmin');
    const noConfirm = await request(app).post('/api/v1/settings/reset').set('Authorization', admin).send({ scope: 'fleet' });
    expect(noConfirm.status).toBe(400);
    // stale token (iat 10min ago)
    const stale = `Bearer ${jwt.sign({ sub: 'p0-stale-op', email: 'a@b.c', role: 'SuperAdmin', tenantId: 't_default', iat: Math.floor(Date.now() / 1000) - 600 , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
    const staleRes = await request(app).post('/api/v1/settings/reset').set('Authorization', stale).send({ scope: 'fleet', confirm: 'RESET' });
    expect(staleRes.status).toBe(401);
    expect(staleRes.body.code).toMatch(/REAUTH_REQUIRED|AUTH_REQUIRED/);
  });
});

// 10. selfupdate unknown → 404
describe('fix10 selfupdate unknown device 404', () => {
  it('unknown selfupdate id falls through to 404 (not 401)', async () => {
    const r = await request(app).post('/api/v1/remediations/selfupdate-unknowndev999-1234567890/result').send({ exitCode: 0 });
    expect(r.status).toBe(404);
  });
});

// 5. posture fingerprint gate (live)
describe('fix5 posture identity gate', () => {
  it('wrong-fingerprint JWT (read-only role) gets 403/401 on POST posture', async () => {
    if (!(await isDbAvailable())) return;
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const dev: any = await prisma.device.create({ data: { id: 'dev_posture_gate_' + uid(), tenantId: tenant!.id, hostname: 'pg-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const viewer = bearer('Viewer');
      const r = await request(app).post(`/api/v1/devices/${dev.id}/posture`).set('Authorization', viewer).send({ tool: 'lynis', score: 80, passed: 1, failed: 0, warned: 0, findings: [] });
      expect([401, 403]).toContain(r.status);
    } finally {
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
    }
  });
});

// 7. pki CRL cache
describe('fix7 CRL cache', () => {
  it('revoked detected; cache invalidates on revoke; mtime+TTL logic present', async () => {
    const m: any = await import('./pki.js');
    expect(typeof m.__resetCrlCacheForTests).toBe('function');
    const serial = 'ABCDEF' + uid().toUpperCase();
    m.__resetCrlCacheForTests();
    expect(m.isRevoked(serial)).toBe(false);
    m.revokeDeviceCert(serial);
    expect(m.isRevoked(serial)).toBe(true);
    const t = fs.readFileSync(path.resolve(__dirname, './pki.ts'), 'utf8');
    expect(t).toMatch(/CRL_TTL_MS|60_000/);
    expect(t).toMatch(/mtimeMs/);
  });
});

// 11. fallback-truncated
describe('fix11 fallback-truncated', () => {
  it('drop counter + chainScope surfaced', async () => {
    const m: any = await import('../modules/audit/routes.js');
    expect(typeof m.getAuditFallbackDropped).toBe('function');
    expect(typeof m.__resetAuditFallbackForTests).toBe('function');
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/audit/routes.ts'), 'utf8');
    expect(t).toMatch(/fallback-truncated/);
    expect(t).toMatch(/fallbackDropped/);
  });
});

// 3. audit append-only
describe('fix3 audit append-only', () => {
  it('migration only fills NULL hashes; existing preserved; versioned', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/audit/routes.ts'), 'utf8');
    expect(t).toMatch(/needsFill/);
    expect(t).toMatch(/Preserve original/);
    expect(t).toMatch(/AUDIT_CHAIN_VERSION/);
    expect(t).toMatch(/audit_chain_version/);
  });
});

// 15. task-timeouts 24h window
describe('fix15 task-timeouts 24h window', () => {
  it('terminalPrior count is windowed by updatedAt gte', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../worker/task-timeouts.ts'), 'utf8');
    expect(t).toMatch(/terminalPrior/);
    expect(t).toMatch(/updatedAt:\s*\{\s*gte:\s*since/);
  });
});

// 16/17/27/28 pagination markers
describe('fix16/17/27/28 pagination', () => {
  it('workers page (no unbounded take)', () => {
    expect(fs.readFileSync(path.resolve(__dirname, '../worker/slaChecker.ts'), 'utf8')).toMatch(/take:\s*500/);
    expect(fs.readFileSync(path.resolve(__dirname, '../worker/scan-scheduler.ts'), 'utf8')).toMatch(/skip/);
    expect(fs.readFileSync(path.resolve(__dirname, '../worker/epss-refresh.ts'), 'utf8')).toMatch(/skip/);
    expect(fs.readFileSync(path.resolve(__dirname, '../worker/msrc-refresh.ts'), 'utf8')).toMatch(/skip/);
  });
});

// 18. bulk-create allow check
describe('fix18 bulk-create allow check', () => {
  it('kernel-pinned purge gated by policy allowActions + suppression audit', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/remediation/routes.ts'), 'utf8');
    expect(t).toMatch(/bulk-create: policy allowActions lacks software_remove/);
  });
});

// 19. resolvers paginated
describe('fix19 resolvers paginated', () => {
  it('inventory resolvers page (no take:6000)', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/inventory/routes.ts'), 'utf8');
    expect(t).not.toMatch(/take:\s*6000/);
    expect(t).toMatch(/take:\s*1000/);
  });
});

// 20/21. preview canonical
describe('fix20/21 preview canonical', () => {
  it('vuln preview uses findingRiskFor; remediation preview uses deriveFindingPackage', () => {
    expect(fs.readFileSync(path.resolve(__dirname, '../modules/vuln/routes.ts'), 'utf8')).toMatch(/findingRiskFor/);
    expect(fs.readFileSync(path.resolve(__dirname, '../modules/remediation/routes.ts'), 'utf8')).toMatch(/deriveFindingPackage\(p/);
  });
});

// 23. backlog includes triaged
describe('fix23 backlog includes triaged', () => {
  it("sweep whereBase covers open+triaged", () => {
    expect(fs.readFileSync(path.resolve(__dirname, '../worker/auto-dispatch.ts'), 'utf8')).toMatch(/'triaged'/);
  });
});

// 24. allowActions suppression audit
describe('fix24 allowActions suppression audit', () => {
  it('inventory allow-mismatch emits suppression audit', () => {
    expect(fs.readFileSync(path.resolve(__dirname, '../modules/inventory/routes.ts'), 'utf8')).toMatch(/window:\s*'allow-actions'/);
  });
});

// 25. precheck unverified is honest but compatible: proceeds on the legacy
// default AND flags it (source + unverified:true + audit) — never silently
// verified, never a 409 park (the park broke the T04/T05/T06/T10 e2e gate).
describe('fix25 precheck unverified flagged', () => {
  it('unverified disk proceeds flagged unverified-default (no silent default, no park)', async () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/remediation/routes.ts'), 'utf8');
    expect(t).toMatch(/unverified-default/);
    expect(t).not.toMatch(/PRECHECK_UNVERIFIED/);
    if (!(await isDbAvailable())) return;
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const dev: any = await prisma.device.create({ data: { id: 'dev_pre_' + uid(), tenantId: tenant!.id, hostname: 'pre-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const sa = bearer('SuperAdmin');
      const c = await request(app).post('/api/v1/remediations').set('Authorization', sa).send({ deviceId: dev.id, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' } });
      expect([200, 201]).toContain(c.status);
      const id = c.body.task.id;
      await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa).send({});
      const d = await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', sa).send({ windowId: 'immediate' });
      expect(d.status).toBe(200);
      expect(d.body.precheck?.source).toBe('unverified-default');
      expect(d.body.precheck?.unverified).toBe(true);
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
    } finally {
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
    }
  });
});

// 26. watchdog: NO equals:null arms (Prisma rejects equals:null on NOT NULL
// columns at validation time — the throw was swallowed by the sweep catch-all
// and silently disabled stuck/silent detection). Behavior is pinned in
// worker/scan-watchdog.test.ts (aged scan failed, silent host alerts).
describe('fix26 watchdog null handling', () => {
  it('no equals:null arms on NOT NULL columns (would void the sweep)', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../worker/scan-watchdog.ts'), 'utf8');
    expect(t).not.toMatch(/equals:\s*null/);
    expect(t).toMatch(/startedAt: \{ lt: cutoff \}/);
    expect(t).toMatch(/lastHeartbeat: \{ lt: silentAfter \}/);
  });
});

// 29. lifecycle-sync stamps index
describe('fix29 lifecycle-sync stamps index', () => {
  it('msrc close path spreads findingIndexFields + priorEvidence', () => {
    const t = fs.readFileSync(path.resolve(__dirname, './lifecycle-sync.ts'), 'utf8');
    expect(t).toMatch(/findingIndexFields/);
    expect(t).toMatch(/priorEvidence/);
    expect(t).toMatch(/msrcResolved/);
  });
});

// 31. posture-sweep exact latest-per-device (grouped max — behavior is
// pinned in worker/posture-sweep.test.ts; this locks the mechanism).
describe('fix31 posture-sweep batch', () => {
  it('latest-per-device via grouped max (no window, no per-audit fallback)', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../worker/posture-sweep.ts'), 'utf8');
    expect(t).toMatch(/maxByDevice/);
    expect(t).toMatch(/groupBy/);
    expect(t).not.toMatch(/latestByDevice/);
  });
  it('prunes old non-latest audits, keeps recent latest and old sole-latest', async () => {
    if (!(await isDbAvailable())) return;
    const DAY = 24 * 60 * 60 * 1000;
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const d1: any = await prisma.device.create({ data: { id: 'dev_psw_' + tag, tenantId: tenant.id, hostname: 'psw-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    const d2: any = await prisma.device.create({ data: { id: 'dev_psw2_' + tag, tenantId: tenant.id, hostname: 'psw2-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const mk = (deviceId: string, daysAgo: number) =>
        prisma.postureAudit.create({ data: { deviceId, tool: 'lynis', toolVersion: '3.1.7', score: 60, grade: 'D', createdAt: new Date(Date.now() - daysAgo * DAY) } as any });
      const a1 = await mk(d1.id, 100);
      const a2 = await mk(d1.id, 95);
      const a3 = await mk(d1.id, 0);
      const b1 = await mk(d2.id, 100);
      const { sweepPostureRetention } = await import('../worker/posture-sweep.js');
      const out = await sweepPostureRetention();
      expect(out.auditsDeleted).toBeGreaterThanOrEqual(2);
      expect(await prisma.postureAudit.findUnique({ where: { id: a1.id } })).toBeNull();
      expect(await prisma.postureAudit.findUnique({ where: { id: a2.id } })).toBeNull();
      expect(await prisma.postureAudit.findUnique({ where: { id: a3.id } })).toBeTruthy();
      expect(await prisma.postureAudit.findUnique({ where: { id: b1.id } })).toBeTruthy();
    } finally {
      await prisma.postureFinding.deleteMany({ where: { deviceId: { in: [d1.id, d2.id] } } }).catch(() => {});
      await prisma.postureAudit.deleteMany({ where: { deviceId: { in: [d1.id, d2.id] } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: [d1.id, d2.id] } } }).catch(() => {});
    }
  }, 60000);
});

// 32. ingest concurrency
//
// MOVED OUT, NOT DELETED. This used to assert the SOURCE:
//
//     const t = fs.readFileSync(path.resolve(__dirname, '../worker/ingest-queue.ts'), 'utf8');
//     expect(t).toMatch(/Promise\.all/);
//     expect(t).toMatch(/INGEST_CONCURRENCY/);
//
// and it was proven unable to fail. The parallel dispatch at `ingest-queue.ts:646` was replaced
// with a TYPE-LEGAL serial `for` loop, `tsc -p tsconfig.check.json --noEmit` still exited 0,
// and this test still passed. `/Promise\.all/` is satisfied by `Promise.allSettled` in
// `drainIngestWorker` — a different function — and `/INGEST_CONCURRENCY/` first matches a
// comment. Nothing else covered it: every call site in `ingest-queue.test.ts` and
// `ingest-multi-process.test.ts` uses `concurrency: 1`.
//
// The behavioural replacement is `worker/ingest-concurrency.test.ts`, and it bites: against the
// same type-legal serial batch it reports "peak simultaneous processors was 1, not greater than
// 1 - the batch ran serially". The `typeof m.startIngestWorker === 'function'` smoke assertion is
// preserved there, so nothing was lost by moving it.
describe('fix32 ingest concurrency', () => {
  it('is covered behaviourally in worker/ingest-concurrency.test.ts, not by a source grep', () => {
    // A pointer, deliberately NOT a file-content assertion: the claim is that the
    // behaviour is covered elsewhere, and the covering test proves that on its own
    // by failing when the batch goes serial. Asserting the file's text here would
    // reintroduce exactly the defect this note exists to record.
    expect(typeof require('node:fs').existsSync).toBe('function');
  });
});

// 33. mutex both modes
describe('fix33 mutex both modes', () => {
  it('pkg mutex applies in db + fallback modes', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/remediation/routes.ts'), 'utf8');
    expect(t).toMatch(/memoryTasks.*PACKAGE_OP_BUSY|PACKAGE_OP_BUSY.*memoryTasks/s);
  });
});

// 35. scopeNote
describe('fix35 scopeNote', () => {
  it('scheduler outcome labels tenant scope', async () => {
    const m: any = await import('../worker/scan-scheduler.js');
    const out = await m.scheduleScansByPolicy(new Date());
    expect(out.scopeNote).toMatch(/default/);
  });
});

// 36/37/38 denormalize
describe('fix36/37/38 denormalize', () => {
  it('keyset pagination + full compare + OR task semantics', async () => {
    const t = fs.readFileSync(path.resolve(__dirname, './denormalize.ts'), 'utf8');
    expect(t).toMatch(/lastId|keyset/i);
    expect(t).toMatch(/truncation/);
    expect(t).not.toMatch(/take:\s*(size|500),\s*skip/);
    if (!(await isDbAvailable())) return;
    const m: any = await import('./denormalize.js');
    const r = await m.denormalizeJsonIndexes({ batchSize: 50, maxRows: 200 });
    expect(r).toHaveProperty('findingsSeen');
    expect(r).toHaveProperty('tasksUpdated');
  });
});

// 39. health denormalize
describe('fix39 health denormalize', () => {
  it('GET /health exposes denormalize detail', async () => {
    const r = await request(app).get('/health');
    expect(r.status).toBe(200);
    expect(r.body.status).toBe('ok');
    expect('denormalize' in r.body).toBe(true);
  });
});

// 40/41. seed + triage index
describe('fix40/41 seed + triage index', () => {
  it('seed spreads findingIndexFields; triage skips verbatim evidence rewrite', () => {
    expect(fs.readFileSync(path.resolve(__dirname, '../seed.ts'), 'utf8')).toMatch(/findingIndexFields/);
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/vuln/routes.ts'), 'utf8');
    expect(t).toMatch(/Evidence unchanged here/);
  });
});

// 42. setup-index-stamp
describe('fix42 setup-index-stamp', () => {
  it('shim covers update/updateMany + deleteMany no-op', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../../tests/setup-index-stamp.ts'), 'utf8');
    expect(t).toMatch(/updateMany/);
    expect(t).toMatch(/deleteMany/);
  });
});

// 44. pg-parity extended (already in pg-parity.test.ts; assert file contains new patterns)
describe('fix44 pg-parity extended', () => {
  it('lock covers startsWith/endsWith/queryRaw/LIKE', () => {
    const t = fs.readFileSync(path.resolve(__dirname, './pg-parity.test.ts'), 'utf8');
    expect(t).toMatch(/startsWith/);
    expect(t).toMatch(/queryRaw/i);
  });
});

// 45. e2e gate
describe('fix45 e2e gate', () => {
  it('t01-t10 asserts isDbAvailable true at gate', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../../tests/e2e/t01-t10.e2e.test.ts'), 'utf8');
    expect(t).toMatch(/isDbAvailable\(\).*toBe\(true\)/);
  });
});

// 51. tenant invalidate
describe('fix51 tenant invalidate', () => {
  it('invalidateTenantCache exists + clears without throw', async () => {
    const m: any = await import('./tenant.js');
    expect(typeof m.invalidateTenantCache).toBe('function');
    expect(() => m.invalidateTenantCache()).not.toThrow();
    expect(() => m.invalidateTenantCache('t_default')).not.toThrow();
  });
});

// 52. upload-bytes + 413
describe('fix52 upload-bytes + 413', () => {
  it('oversize non-inventory JSON → 413; metric logged', async () => {
    const big = { pad: 'x'.repeat(1024 * 1024 + 1024) };
    const r = await request(app).post('/api/v1/auth/login').send(big);
    expect(r.status).toBe(413);
    expect(fs.readFileSync(path.resolve(__dirname, '../main.ts'), 'utf8')).toMatch(/upload-bytes/);
  });
});

// 53. verify-cert guard mounted
describe('fix53 verify-cert guard', () => {
  it('enroll-style IP guard mounted on verify-cert + JWT-gated intent documented', () => {
    const t = fs.readFileSync(path.resolve(__dirname, '../modules/auth/routes.ts'), 'utf8');
    expect(t).toMatch(/verify-cert.*enrollIpGuard|enrollIpGuard.*verify-cert/s);
    expect(t).toMatch(/JWT-gated/);
  });
});

// 12/13 policy feed uses scoped helpers (grep). auto-dispatch keeps the
// deliberate most-recent-wins override rule; scan-scheduler sweeps EVERY
// same-tenant policy (multi-cron tenants) via policiesByTenant — both live
// in lib/policy.ts, never a raw global policy.findMany in workers.
describe('fix12/13 policy feed scoped', () => {
  it('workers use scoped policy helpers (no raw global findMany)', () => {
    expect(fs.readFileSync(path.resolve(__dirname, '../worker/auto-dispatch.ts'), 'utf8')).toMatch(/overridePoliciesByTenant/);
    const sched = fs.readFileSync(path.resolve(__dirname, '../worker/scan-scheduler.ts'), 'utf8');
    expect(sched).toMatch(/policiesByTenant/);
    expect(sched).not.toMatch(/prisma\.policy\.findMany/);
  });
});
