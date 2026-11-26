/**
 * Canonical finding-status vocabulary - the BEHAVIOURAL lock.
 *
 * What this file used to be: a source-grep contract. It read
 * `src/modules/vuln/routes.ts`, `src/modules/remediation/routes.ts`,
 * `src/modules/report/routes.ts` and `src/lib/auto-verify.ts` off disk and
 * asserted that certain characters appeared (or did not appear) somewhere in
 * them - `toMatch(/FINDING_STATUSES/)`,
 * `not.toMatch(/\['dismissed', 'false_positive', 'risk_accepted'\]/)`. Those
 * assertions could not see the real defect they were written for: a status
 * emitted from a differently-shaped array, a status built at runtime, a second
 * module restating the list, or a route that produced a status no list
 * contains. Deleting the array from a route and re-adding it two lines below
 * kept the file green.
 *
 * What it is now: `src/lib/statuses.ts` is the single derivation (AGENTS.md
 * forbids restating the vocabulary anywhere else), so the honest test asserts
 * the REAL exported values and then proves the behaviour that depends on them:
 * the routes accept exactly that vocabulary, refuse everything outside it,
 * never overwrite an operator-closed row, reopen exactly the states they claim
 * to, and count report KPIs with the canonical sets. A restated array in any
 * route now fails a request, not a grep.
 *
 * Only ONE assertion in this file is not behavioural, and it is labelled: none.
 * (The repo-wide "no raw global policy read" lock lives in
 * src/lib/policy-scope.test.ts; here the same rule is proven by its
 * consequence - another tenant's policy must not govern this one.)
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../src/main.js';
import { prisma, isDbAvailable } from '../src/lib/prisma.js';
import { isSqliteUrl } from '../src/lib/db.js';
import { signCommand } from '../src/lib/pki.js';
import { autoVerifySuccessTasks, MAX_AUTO_VERIFY_ATTEMPTS } from '../src/lib/auto-verify.js';
import { deriveFindingPackage } from '../src/lib/finding-package.js';
import { getRemediationBreaker } from '../src/modules/remediation/breaker-instance.js';
import {
  FINDING_STATUSES,
  FINDING_OPERATOR_CLOSED,
  FINDING_VERIFIED,
  FINDING_SETTLED,
  FINDING_AUTOMATION_MUTABLE,
} from '../src/lib/statuses.js';
import { ensureTestUser, testToken, defaultTenantId } from './jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const json = (v: any) => (isSqliteUrl() ? JSON.stringify(v) : v) as any;

/** Refuse to pass vacuously: every test below needs the provisioned test.db. */
async function requireDb(): Promise<string> {
  const ok = await isDbAvailable();
  expect(ok, 'test.db required - refusing a vacuous green').toBe(true);
  return defaultTenantId();
}

// ------------------------------------------------------------------ fixtures

const owned: { devices: string[]; tenants: string[]; vulns: string[]; policies: string[]; users: string[] } = {
  devices: [], tenants: [], vulns: [], policies: [], users: [],
};

async function mkTenant(prefix: string): Promise<string> {
  const t: any = await prisma.tenant.create({ data: { name: `${prefix}-${uid()}` } as any });
  owned.tenants.push(String(t.id));
  return String(t.id);
}

async function mkOperator(tenantId: string, sub: string): Promise<string> {
  owned.users.push(sub);
  await ensureTestUser(sub, 'Operator', { tenantId });
  return `Bearer ${testToken({ sub, role: 'Operator', tenantId })}`;
}

async function mkDevice(tenantId: string, opts: { agent?: boolean; disk?: boolean } = {}): Promise<any> {
  const d: any = await prisma.device.create({
    data: { id: `dev_sv_${uid()}`, tenantId, hostname: `sv-${uid()}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'sv' } as any,
  });
  owned.devices.push(String(d.id));
  if (opts.agent !== false) {
    // A fresh heartbeat + free disk: the dispatch-time gates treat "unknown"
    // as deployable, and the preview candidate gate needs a live agent.
    const data: any = { deviceId: d.id, version: 'test', status: 'online', lastHeartbeat: new Date() };
    if (opts.disk !== false) data.diskJson = JSON.stringify({ freeMb: 5000, at: new Date().toISOString() });
    await prisma.agent.create({ data } as any).catch(() => {});
  }
  return d;
}

async function mkVuln(): Promise<any> {
  const v: any = await prisma.vulnerability.create({
    data: { cveId: `CVE-2099-SV${uid().toUpperCase()}`, cvss: 9.1, fixedVersion: '2.0', aliases: `svpkg${uid()}` } as any,
  });
  owned.vulns.push(String(v.id));
  return v;
}

async function mkFinding(
  tenantId: string,
  deviceId: string,
  status: string,
  opts: { risk?: number; evidence?: any; vulnId?: string; slaPast?: boolean } = {},
): Promise<any> {
  const vulnId = opts.vulnId ?? (await mkVuln()).id;
  const f: any = await prisma.finding.create({
    data: {
      tenantId,
      deviceId,
      vulnerabilityId: vulnId,
      status,
      riskScore: opts.risk ?? 85,
      slaDue: new Date(Date.now() + (opts.slaPast ? -86400000 : 86400000 * 30)),
      evidenceJson: json(opts.evidence ?? { scanner: 'correlation', software: { name: `svpkg${uid()}`, version: '1.0' } }),
    } as any,
  });
  return f;
}

async function mkTask(
  tenantId: string,
  deviceId: string,
  opts: { findingId?: string | null; status?: string; action?: string; params?: any; result?: any; rollback?: any; dryRun?: boolean } = {},
): Promise<any> {
  const params = opts.params ?? { pkg: `svpkg${uid()}`, targetVersion: '2.0' };
  const payloadHash = `sv-${uid()}`;
  const data: any = {
    tenantId,
    deviceId,
    findingId: opts.findingId ?? null,
    action: opts.action ?? 'pkg_update',
    paramsJson: json(params),
    payloadHash,
    signature: signCommand(payloadHash),
    status: opts.status ?? 'success',
    dryRun: opts.dryRun ?? false,
    resultJson: json(opts.result ?? { exitCode: 0, stdout: 'upgraded', preHash: 'sha256:a', postHash: 'sha256:b' }),
  };
  if (opts.rollback) data.rollbackJson = json(opts.rollback);
  return prisma.remediationTask.create({ data } as any);
}

async function statusOf(findingId: string): Promise<string | undefined> {
  const f: any = await prisma.finding.findUnique({ where: { id: findingId }, select: { status: true } });
  return f?.status;
}

async function triage(findingId: string, status: string, auth: string, reason = 'operator decision recorded') {
  return request(app).post(`/api/v1/findings/${findingId}/triage`).set('Authorization', auth).send({
    status,
    dismissedReason: reason,
    // F-05: the vocabulary test drives every real member through the route; the
    // new member carries the evidence the production contract requires.
    ...(status === 'mitigated' ? { mitigation: { controlType: 'waf', reference: 'vocab-control' } } : {}),
  });
}

let prevAutoRem: string | null = null;
let prevAutoVerify: string | null = null;

beforeAll(async () => {
  try {
    prevAutoRem = (await prisma.platformSetting.findUnique({ where: { key: 'auto_remediation_enabled' } } as any))?.value ?? null;
    prevAutoVerify = (await prisma.platformSetting.findUnique({ where: { key: 'auto_verify_remediation' } } as any))?.value ?? null;
  } catch { /* fall through: restored to null (deleted) in afterAll */ }
});

afterAll(async () => {
  for (const d of owned.devices) {
    await prisma.remediationTask.deleteMany({ where: { deviceId: d } }).catch(() => {});
    await prisma.finding.deleteMany({ where: { deviceId: d } }).catch(() => {});
    await prisma.software.deleteMany({ where: { deviceId: d } }).catch(() => {});
    await prisma.scan.deleteMany({ where: { deviceId: d } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: d } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: d } }).catch(() => {});
  }
  for (const v of owned.vulns) {
    await prisma.patch.deleteMany({ where: { vulnerabilityId: v } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { id: v } }).catch(() => {});
  }
  for (const p of owned.policies) await prisma.policy.deleteMany({ where: { id: p } }).catch(() => {});
  for (const u of owned.users) await prisma.user.deleteMany({ where: { id: u } }).catch(() => {});
  for (const t of owned.tenants) await prisma.tenant.deleteMany({ where: { id: t } }).catch(() => {});
  for (const [key, prev] of [['auto_remediation_enabled', prevAutoRem], ['auto_verify_remediation', prevAutoVerify]] as const) {
    if (prev === null) await prisma.platformSetting.deleteMany({ where: { key } }).catch(() => {});
    else await prisma.platformSetting.update({ where: { key }, data: { value: prev } }).catch(() => {});
  }
  getRemediationBreaker().reset();
});

// ------------------------------------------------------- the vocabulary itself

describe('lib/statuses.ts is the vocabulary, and its derived sets agree with it', () => {
  it('FINDING_STATUSES is exactly the documented lifecycle', () => {
    expect([...FINDING_STATUSES]).toEqual([
      'open', 'triaged', 'remediation_approved', 'in_progress',
      // F-05: evidenced compensating control; not settled, not fixed.
      'mitigated',
      'verified_fixed', 'verified', 'failed',
      'dismissed', 'false_positive', 'risk_accepted',
    ]);
  });

  it('the derived sets are dup-free subsets, the terminal halves are disjoint, and every token is an identifier', () => {
    expect([...FINDING_OPERATOR_CLOSED].sort()).toEqual(['dismissed', 'false_positive', 'risk_accepted']);
    expect([...FINDING_VERIFIED]).toEqual(['verified_fixed', 'verified']);
    for (const s of [...FINDING_OPERATOR_CLOSED, ...FINDING_VERIFIED, ...FINDING_AUTOMATION_MUTABLE, ...FINDING_SETTLED]) {
      expect([...FINDING_STATUSES], `${s} is used somewhere but is not in FINDING_STATUSES`).toContain(s);
    }
    expect(new Set(FINDING_STATUSES).size, 'FINDING_STATUSES has a duplicate').toBe(FINDING_STATUSES.length);
    expect(FINDING_VERIFIED.filter((s) => FINDING_OPERATOR_CLOSED.includes(s))).toEqual([]);
    expect([...FINDING_SETTLED].sort()).toEqual([...new Set([...FINDING_VERIFIED, ...FINDING_OPERATOR_CLOSED])].sort());
    // Automation may only promote non-terminal rows, or a scan could silently
    // overturn an operator decision.
    expect(FINDING_AUTOMATION_MUTABLE.filter((s) => FINDING_OPERATOR_CLOSED.includes(s))).toEqual([]);
    for (const s of FINDING_STATUSES) expect(String(s)).toMatch(/^[a-z][a-z0-9_]*$/);
  });
});

// ------------------------------------------------- triage: the write surface

describe('POST /findings/:id/triage accepts exactly the canonical vocabulary', () => {
  it('accepts every member of FINDING_STATUSES and persists it', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-triage-op');
    const dev = await mkDevice(tenantId);
    for (const status of FINDING_STATUSES) {
      const f = await mkFinding(tenantId, dev.id, 'open');
      const r = await triage(f.id, status, auth);
      expect(r.status, `triage to "${status}" was refused: ${JSON.stringify(r.body)}`).toBe(200);
      expect(r.body.finding.status).toBe(status);
      expect(await statusOf(f.id)).toBe(status);
    }
  });

  it('refuses a status outside the vocabulary (task states and junk), and moves nothing', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-triage-op');
    const dev = await mkDevice(tenantId);
    // Every one of these is either a RemediationTask status or nonsense; none
    // is a Finding status, so the route must not mint one.
    for (const status of ['rolled_back', 'pending_approval', 'success', 'scheduled', 'cancelled', 'verify_failed', 'rejected', 'dispatched', 'not_a_status']) {
      const f = await mkFinding(tenantId, dev.id, 'open');
      const r = await triage(f.id, status, auth);
      expect(r.status, `triage accepted the non-vocabulary status "${status}"`).toBe(400);
      expect(await statusOf(f.id)).toBe('open');
    }
  });

  it('records a written justification for an operator-closed decision and drops it otherwise', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-triage-op');
    const dev = await mkDevice(tenantId);
    const closed = await mkFinding(tenantId, dev.id, 'open');
    const ok = await triage(closed.id, 'dismissed', auth, 'vendor backported the fix');
    expect(ok.status).toBe(200);
    expect(ok.body.finding.dismissedReason).toBe('vendor backported the fix');
    const reopened = await triage(closed.id, 'triaged', auth);
    expect(reopened.status).toBe(200);
    expect(reopened.body.finding.dismissedReason ?? null).toBeNull();
  });
});

describe('POST /findings/bulk maps actions only onto canonical statuses', () => {
  it('each documented action lands a canonical status', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-triage-op');
    const dev = await mkDevice(tenantId);
    const expected: Record<string, string> = {
      dismiss: 'dismissed', dismissed: 'dismissed', reopen: 'open', triage: 'triaged',
      false_positive: 'false_positive', risk_accepted: 'risk_accepted',
    };
    for (const [action, want] of Object.entries(expected)) {
      const f = await mkFinding(tenantId, dev.id, 'open');
      const r = await request(app).post('/api/v1/findings/bulk').set('Authorization', auth).send({ ids: [f.id], action, reason: 'bulk decision recorded' });
      expect(r.status, `bulk ${action} failed: ${JSON.stringify(r.body)}`).toBe(200);
      expect(r.body.results[0]).toMatchObject({ id: f.id, ok: true, status: want });
      expect(FINDING_STATUSES, `bulk ${action} produced a status outside the vocabulary`).toContain(r.body.results[0].status);
      expect(await statusOf(f.id)).toBe(want);
    }
  });

  it('refuses an action outside the map before touching a row', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-triage-op');
    const dev = await mkDevice(tenantId);
    const f = await mkFinding(tenantId, dev.id, 'open');
    const r = await request(app).post('/api/v1/findings/bulk').set('Authorization', auth).send({ ids: [f.id], action: 'archive', reason: 'nope' });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe('VALIDATION');
    expect(await statusOf(f.id)).toBe('open');
  });
});

// ------------------------------------------- terminal findings are not re-worked

describe('POST /remediations queues work only outside the terminal/verified sets', () => {
  it('refuses every operator-closed finding and every verified finding', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-create-op');
    const dev = await mkDevice(tenantId);
    for (const status of [...FINDING_OPERATOR_CLOSED, ...FINDING_VERIFIED]) {
      const f = await mkFinding(tenantId, dev.id, status);
      const r = await request(app).post('/api/v1/remediations').set('Authorization', auth).send({
        deviceId: dev.id, findingId: f.id, action: 'pkg_update', params: { pkg: `svpkg${uid()}`, targetVersion: '2.0' },
      });
      expect(r.status, `a remediation task was queued for a "${status}" finding`).toBe(409);
      expect(r.body.code).toBe('FINDING_NOT_REMEDIABLE');
      expect(await prisma.remediationTask.count({ where: { deviceId: dev.id } })).toBe(0);
    }
  });

  it('still queues for the statuses an operator may act on (control)', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-create-op');
    const dev = await mkDevice(tenantId);
    for (const status of FINDING_AUTOMATION_MUTABLE) {
      const f = await mkFinding(tenantId, dev.id, status);
      const r = await request(app).post('/api/v1/remediations').set('Authorization', auth).send({
        deviceId: dev.id, findingId: f.id, action: 'pkg_update', params: { pkg: `svpkg${uid()}`, targetVersion: '2.0' },
      });
      expect(r.status, `create was refused for a "${status}" finding: ${JSON.stringify(r.body)}`).toBe(201);
    }
  });
});

// ------------------------------------------- auto-verify (the shared core)

describe('auto-verify never overwrites an operator decision', () => {
  it('a verified task flips an open finding and leaves a dismissed one alone', async () => {
    const tenantId = await requireDb();
    await prisma.platformSetting.upsert({ where: { key: 'auto_verify_remediation' }, create: { key: 'auto_verify_remediation', value: 'true' }, update: { value: 'true' } });
    const open = await mkDevice(tenantId);
    const closed = await mkDevice(tenantId);
    const results: Array<[string, string, any, any]> = [];
    for (const [dev, status] of [[open, 'open'], [closed, 'dismissed']] as const) {
      const pkg = `svauto${uid()}`;
      const f = await mkFinding(tenantId, dev.id, status, { evidence: { software: { name: pkg, version: '1.0' } } });
      const t = await mkTask(tenantId, dev.id, { findingId: f.id, params: { pkg, targetVersion: '2.0' } });
      // Installed >= target, so the semantic verdict is "fixed" for both rows.
      await prisma.software.create({ data: { deviceId: dev.id, name: pkg, version: '2.5', vendor: 'test' } as any });
      results.push([String(dev.id), status, f, t]);
    }

    for (const [deviceId, , , t] of results) {
      const n = await autoVerifySuccessTasks(deviceId);
      expect(n, 'auto-verify did not verify the task').toBe(1);
      const row: any = await prisma.remediationTask.findUnique({ where: { id: (t as any).id } });
      expect(row.status, 'the task itself is still verified').toBe('verified');
    }
    expect(await statusOf((results[0] as any)[2].id)).toBe('verified_fixed');
    expect(await statusOf((results[1] as any)[2].id), 'a dismissed finding was resurrected by auto-verify').toBe('dismissed');
  });

  it('the verify-loop park falls back to failed, except on operator-closed and already-proven rows', async () => {
    const tenantId = await requireDb();
    await prisma.platformSetting.upsert({ where: { key: 'auto_verify_remediation' }, create: { key: 'auto_verify_remediation', value: 'true' }, update: { value: 'true' } });
    const cases: Array<[string, string]> = [['open', 'failed'], ['dismissed', 'dismissed'], ['false_positive', 'false_positive'], ['risk_accepted', 'risk_accepted'], ['verified_fixed', 'verified_fixed'], ['mitigated', 'mitigated']];
    for (const [from, want] of cases) {
      const dev = await mkDevice(tenantId);
      const f = await mkFinding(tenantId, dev.id, from);
      const t = await mkTask(tenantId, dev.id, {
        findingId: f.id,
        result: { exitCode: 0, verificationAttempts: MAX_AUTO_VERIFY_ATTEMPTS },
      });
      await autoVerifySuccessTasks(dev.id);
      const row: any = await prisma.remediationTask.findUnique({ where: { id: t.id } });
      expect(row.status, `a parked task for a "${from}" finding`).toBe('verify_failed');
      expect(await statusOf(f.id), `parking moved a "${from}" finding`).toBe(want);
    }
  });
});

// ------------------------------------------- POST /:id/verify (HTTP surface)

describe('POST /remediations/:id/verify does not resurrect an operator-closed finding', () => {
  it('the same verified verdict flips an open finding and spares a dismissed one', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-verify-op');
    const run = async (status: string) => {
      const dev = await mkDevice(tenantId);
      const pkg = `svver${uid()}`;
      const f = await mkFinding(tenantId, dev.id, 'open', { evidence: { software: { name: pkg, version: '1.0' } } });
      const c = await request(app).post('/api/v1/remediations').set('Authorization', auth).send({
        deviceId: dev.id, findingId: f.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' },
      });
      expect(c.status).toBe(201);
      const id = c.body.task.id;
      expect((await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', auth).send({})).status).toBe(200);
      const s = await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', auth).send({ windowId: 'immediate', force: true });
      expect(s.status).toBe(200);
      expect((await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', auth).send({ exitCode: 0, stdout: 'upgraded' })).status).toBe(200);
      await prisma.software.upsert({ where: { id: `${dev.id}:${pkg}` as any }, create: { id: `${dev.id}:${pkg}`, deviceId: dev.id, name: pkg, version: '2.5', vendor: 'test' } as any, update: { version: '2.5' } as any }).catch(async () => {
        await prisma.software.create({ data: { deviceId: dev.id, name: pkg, version: '2.5', vendor: 'test' } as any });
      });
      await prisma.scan.updateMany({ where: { deviceId: dev.id }, data: { status: 'completed', finishedAt: new Date() } as any }).catch(() => {});
      // The operator closes the finding while the task is in flight.
      if (status !== 'open') await prisma.finding.update({ where: { id: f.id }, data: { status } as any });
      const v = await request(app).post(`/api/v1/remediations/${id}/verify`).set('Authorization', auth).send({});
      expect(v.status, `verify failed: ${JSON.stringify(v.body)}`).toBe(200);
      expect(v.body.verified, 'the semantic verdict itself must not depend on the finding status').toBe(true);
      return statusOf(f.id);
    };

    expect(await run('open'), 'a verified finding was not flipped to verified_fixed').toBe('verified_fixed');
    expect(await run('dismissed'), 'verify overwrote an operator decision').toBe('dismissed');
  }, 60000);
});

// ------------------------------------------- rollback's from-set

describe('POST /remediations/:id/rollback reopens exactly the states it claims', () => {
  it('every FINDING_VERIFIED spelling goes back to open', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-rollback-op');
    for (const status of FINDING_VERIFIED) {
      const dev = await mkDevice(tenantId);
      const pkg = `svrb${uid()}`;
      const f = await mkFinding(tenantId, dev.id, status, { evidence: { software: { name: pkg, version: '1.0' } } });
      // dryRun: the simulated inverse must not re-promote the finding to
      // in_progress, so the assertion sees the reopen and nothing else.
      const t = await mkTask(tenantId, dev.id, {
        findingId: f.id, status: 'success', dryRun: true,
        params: { pkg, targetVersion: '2.0' },
        rollback: { preState: { pkg, version: '1.0' } },
      });
      const r = await request(app).post(`/api/v1/remediations/${t.id}/rollback`).set('Authorization', auth).send({ reason: 'operator rollback' });
      expect(r.status, `rollback of a "${status}" finding failed: ${JSON.stringify(r.body)}`).toBe(200);
      expect(await statusOf(f.id), `rollback did not reopen a "${status}" finding`).toBe('open');
    }
  }, 60000);

  it('a finding outside that set is left exactly where it was', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-rollback-op');
    // 'triaged' is a live status a rollback does not claim; the three
    // operator-closed ones are terminal and must never be reopened either.
    for (const status of ['triaged', 'dismissed', 'false_positive', 'risk_accepted', 'mitigated']) {
      const dev = await mkDevice(tenantId);
      const pkg = `svrb${uid()}`;
      const f = await mkFinding(tenantId, dev.id, status, { evidence: { software: { name: pkg, version: '1.0' } } });
      const t = await mkTask(tenantId, dev.id, {
        findingId: f.id, status: 'success', dryRun: true,
        params: { pkg, targetVersion: '2.0' },
        rollback: { preState: { pkg, version: '1.0' } },
      });
      const r = await request(app).post(`/api/v1/remediations/${t.id}/rollback`).set('Authorization', auth).send({ reason: 'operator rollback' });
      expect(r.status).toBe(200);
      expect(await statusOf(f.id), `rollback moved a "${status}" finding it does not own`).toBe(status);
    }
  }, 60000);
});

// ------------------------------------------- report KPIs

describe('GET /reports/summary counts with the canonical sets', () => {
  it('fixed7d/criticalFixed are the FINDING_VERIFIED members; criticalOpen excludes FINDING_SETTLED', async () => {
    await requireDb();
    const tenantId = await mkTenant('sv-report');
    const auth = await mkOperator(tenantId, 'sv-report-op');
    const dev = await mkDevice(tenantId);
    for (const status of FINDING_STATUSES) await mkFinding(tenantId, dev.id, status, { risk: 95 });

    const r = await request(app).get('/api/v1/reports/summary?period=30d').set('Authorization', auth);
    expect(r.status).toBe(200);
    expect(r.body.source).toBe('db');
    expect(r.body.findings.total).toBe(FINDING_STATUSES.length);
    expect(r.body.findings.fixed7d, 'the 7-day fixed count is not the FINDING_VERIFIED population').toBe(FINDING_VERIFIED.length);
    expect(r.body.findings.criticalFixed).toBe(FINDING_VERIFIED.length);
    expect(r.body.findings.criticalOpen, 'a settled row is still counted as critical-open').toBe(FINDING_STATUSES.length - FINDING_SETTLED.length);
    expect(r.body.findings.overdue).toBe(0);
  }, 60000);

  it('reappeared counts only verified -> open transitions', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-report-op');
    const dev = await mkDevice(tenantId);
    const reappeared = async (): Promise<number> => {
      const r = await request(app).get('/api/v1/reports/summary?period=30d').set('Authorization', auth);
      expect(r.status).toBe(200);
      return Number(r.body.findings.reappeared);
    };

    const before = await reappeared();
    // A verified finding reopened by triage is a reappearance.
    const verified = await mkFinding(tenantId, dev.id, 'verified_fixed');
    expect((await triage(verified.id, 'open', auth)).status).toBe(200);
    // The legacy alias counts too - it is in FINDING_VERIFIED.
    const legacy = await mkFinding(tenantId, dev.id, 'verified');
    expect((await triage(legacy.id, 'open', auth)).status).toBe(200);
    // A triaged row reopened is NOT a reappearance: 'triaged' is not a
    // verified state, and a restated/over-wide pair would count it.
    const triaged = await mkFinding(tenantId, dev.id, 'triaged');
    expect((await triage(triaged.id, 'open', auth)).status).toBe(200);
    // Nor is an operator-closed row.
    const dismissed = await mkFinding(tenantId, dev.id, 'dismissed');
    expect((await triage(dismissed.id, 'open', auth, 'reopened by triage')).status).toBe(200);

    expect(await reappeared() - before).toBe(2);
  }, 60000);
});

// ------------------------------------------- policy scoping (no raw global read)

describe('a remediation route reads policies scoped to the caller, never globally', () => {
  it('POST /remediations/preview: another tenant\'s auto_remediate policy never reaches this caller', async () => {
    await requireDb();
    const tenantId = await mkTenant('sv-policy');
    const auth = await mkOperator(tenantId, 'sv-policy-op');
    const dev = await mkDevice(tenantId);
    const pkg = `svpv${uid()}`;
    const f = await mkFinding(tenantId, dev.id, 'open', { risk: 95, evidence: { scanner: 'correlation', software: { name: pkg, version: '1.0' } } });

    // The leak vector is planted explicitly: ANOTHER tenant owns an
    // auto_remediate policy that WOULD qualify this very finding, so a raw
    // global `policy.findMany` in the route would answer with it.
    const foreignTenant = await mkTenant('sv-foreign');
    const foreign: any = await prisma.policy.create({
      data: { tenantId: foreignTenant, type: 'auto_remediate', name: `sv-foreign-${uid()}`, enabled: true, configJson: JSON.stringify({ riskThreshold: 10, requireApproval: true, allowActions: ['pkg_update'] }) } as any,
    });
    owned.policies.push(String(foreign.id));
    const foreignCfg = JSON.parse(String(foreign.configJson));
    expect(foreignCfg.allowActions).toContain('pkg_update');
    expect(Number(foreignCfg.riskThreshold)).toBeLessThanOrEqual(95);

    await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
    getRemediationBreaker().reset();

    // No policy of its own -> the caller sees no policy and no candidates,
    // even though a qualifying policy exists for another tenant.
    const before = await request(app).post('/api/v1/remediations/preview').set('Authorization', auth).send({});
    expect(before.status).toBe(200);
    expect(before.body.policy, 'another tenant\'s policy leaked into this caller\'s preview').toBeNull();
    expect(before.body.wouldCreate).toEqual([]);

    // Its own policy -> the same route now proposes the finding, and answers
    // with ITS policy (not the newer foreign one).
    const pol: any = await prisma.policy.create({
      data: { tenantId, type: 'auto_remediate', name: `sv-policy-${uid()}`, enabled: true, configJson: JSON.stringify({ riskThreshold: 10, requireApproval: true, allowActions: ['pkg_update'] }) } as any,
    });
    owned.policies.push(String(pol.id));
    // Make the foreign policy the most recently touched row: an unscoped read
    // (ordered updatedAt desc) would now return the WRONG tenant's policy.
    await prisma.policy.update({ where: { id: foreign.id }, data: { name: `${foreign.name}-touched` } as any });

    const after = await request(app).post('/api/v1/remediations/preview').set('Authorization', auth).send({});
    expect(after.status).toBe(200);
    expect(after.body.policy?.id, 'preview answered with a policy this caller does not own').toBe(pol.id);
    const entry = (after.body.wouldCreate || []).find((e: any) => e.deviceId === dev.id);
    expect(entry, "the caller's own policy did not qualify its own finding").toBeTruthy();
    expect(entry.pkg).toBe(pkg);
    expect(entry.cve).toBe((await prisma.vulnerability.findUnique({ where: { id: f.vulnerabilityId } } as any))?.cveId);
  }, 60000);
});

// ------------------------------------------- the canonical package derivation

describe('finding suggestions follow the canonical package derivation', () => {
  it('suggests the row whose deriveFindingPackage matches, not the one that merely mentions the package', async () => {
    const tenantId = await requireDb();
    const auth = await mkOperator(tenantId, 'sv-suggest-op');
    const dev = await mkDevice(tenantId);
    // No software.name, so the canonical order is pkg > priorEvidence.{software,pkg}.
    // A restated `software?.name || priorEvidence?.pkg` chain answers
    // `priorPkg` here and would suggest the wrong identity.
    const pkg = `svsg${uid()}`;
    const priorPkg = `svsg${uid()}old`;
    const ev = { scanner: 'correlation', pkg, priorEvidence: { software: { name: priorPkg, version: '0.9' } } };
    expect(deriveFindingPackage(ev), 'the test fixture no longer exercises the canonical precedence').toBe(pkg);
    const f = await mkFinding(tenantId, dev.id, 'open', { evidence: ev });

    const hit = await request(app).post('/api/v1/remediations').set('Authorization', auth).send({
      deviceId: dev.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' },
    });
    expect(hit.status).toBe(201);
    expect(hit.body.suggestedFindingIds, 'the finding whose canonical package matches was not suggested').toContain(f.id);

    // The prior-evidence spelling is NOT this finding's package.
    const miss = await request(app).post('/api/v1/remediations').set('Authorization', auth).send({
      deviceId: dev.id, action: 'pkg_update', params: { pkg: priorPkg, targetVersion: '2.0' },
    });
    expect(miss.status).toBe(201);
    expect(miss.body.suggestedFindingIds ?? []).not.toContain(f.id);
  }, 60000);
});
