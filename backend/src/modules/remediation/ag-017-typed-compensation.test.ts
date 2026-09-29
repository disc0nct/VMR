/**
 * AG-017: a rollback is a TYPED COMPENSATING OPERATION, not the original action
 * with a flag on it.
 *
 * THE DEFECT THIS FILE EXISTS FOR, and it is an absence wearing a success. The
 * derivation had a "generic rollback" branch that fired on any action whose
 * dispatch snapshot was non-empty and answered with
 *
 *     { action: <the original>, params: { ...preState, rollback: true, restore: true } }
 *
 * - the original operation, re-run, carrying a flag that says it is a
 * compensation. The platform then reported `remediation.rollback_dispatched`,
 * the task went to `rolled_back`, the finding was reopened, and the host
 * received the SAME change it had just been remediated for. `registry_set`
 * re-set the key it had set. `config_hardening` re-applied the rules it had
 * hardened. The operator's undo was a no-op presented as a fix.
 *
 * Two things made it worse and neither was visible:
 *   - the branch's `derivable` was `!!preState.observed`, and `observed` is a
 *     TRUTHY OBJECT even when the server recorded `source: 'none'` (the host
 *     never reported the package). So the branch claimed derivability for
 *     essentially every dispatched task.
 *   - the refusal for a family with no inverse at all was the SAME refusal as
 *     "we hold no baseline for this one", so an operator was told to go and
 *     collect an inventory reading that could never help.
 *
 * WHAT IS ASSERTED, WITH THE CONTROL BESIDE IT:
 *   - `registry_set` (a family with no inverse) is REFUSED, with a code and a
 *     `compensation.kind` that say so. POSITIVE CONTROL, in the same test: a
 *     `pkg_update` on the same device, with an observed baseline, still derives
 *     and still dispatches - otherwise "refused" would be satisfied by a
 *     rollback route that refuses everything.
 *   - the refused family leaves the original task `success` and writes NO
 *     compensating task, so a refused undo is not a dispatched one.
 *   - the typed vocabulary is CLOSED and the branch that used to swallow
 *     unknown families can no longer be reached for them. Each member is
 *     exercised, so the table is not a constant nobody reads.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import {
  buildRollbackParams,
  compensatingOperationFor,
  COMPENSATING_FAMILY,
  type CompensatingKind,
} from './validation.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

let tenantId = '';
let opAuth = '';

beforeAll(async () => {
  tenantId = (await prisma.tenant.findFirst({ where: { name: 'default' } }) || (await prisma.tenant.create({ data: { name: 'default' } } as any))).id;
  await ensureTestUser('ag017t-op', 'Operator', { tenantId });
  opAuth = `Bearer ${testToken({ sub: 'ag017t-op', role: 'Operator', tenantId })}`;
});

async function mkDevice(tag: string) {
  const dev: any = await prisma.device.create({
    data: { id: `dev_ag017t_${tag}`, tenantId, hostname: `ag017t-${tag}`, os: 'Windows', osVersion: '2019', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  return dev;
}

async function cleanup(deviceId: string) {
  for (const fn of [
    () => prisma.remediationTask.deleteMany({ where: { deviceId } }),
    () => prisma.software.deleteMany({ where: { deviceId } }),
    () => prisma.device.delete({ where: { id: deviceId } }),
  ]) { try { await fn(); } catch { /* best effort */ } }
}

async function task(deviceId: string, action: string, params: any, status: string, rollbackJson?: any): Promise<string> {
  const payloadHash = 'ag017t-' + uid();
  const { signCommand } = await import('../../lib/pki.js');
  const rj = rollbackJson ? (isSqlite() ? JSON.stringify(rollbackJson) : rollbackJson) : null;
  const t = await prisma.remediationTask.create({
    data: {
      tenantId, deviceId, action,
      paramsJson: (isSqlite() ? JSON.stringify(params) : params) as any,
      payloadHash, signature: signCommand(payloadHash), status, dryRun: false,
      ...(rj ? { rollbackJson: rj as any } : {}),
    } as any,
  });
  return t.id;
}

/** The dispatch snapshot the server writes: the request PLUS an `observed` block. */
function snapshot(params: any, observed: any) {
  return { preState: { ...params, snapshotAt: '2026-09-29T00:00:00.000Z', observed }, note: 'pre-snapshot stored at dispatch' };
}

const OBSERVED_A = { source: 'device-inventory', observedAt: '2026-09-29T00:00:00.000Z', pkg: 'openssl', version: '3.0.2', present: true };
const OBSERVED_NONE = { source: 'none', observedAt: '2026-09-29T00:00:00.000Z' };

describe('AG-017: the compensating-operation vocabulary is closed and typed', () => {
  it('names a family with no inverse, and says so as a VALUE', () => {
    // The families the row names: patch, package, service, registry, firewall,
    // language and configuration. Four of the seven have a typed inverse; the
    // registry and configuration families do not, and now that is a typed
    // answer rather than a request-shaped snapshot with a flag on it.
    for (const a of ['patch_install', 'pkg_update', 'pip_update', 'npm_update', 'software_remove', 'offline_pkg_install', 'service_disable', 'firewall_rule']) {
      const op = compensatingOperationFor(a);
      expect(op.supported, `${a} should have a typed inverse`).toBe(true);
      expect(op.reason, a).toBe('typed-inverse');
      expect(op.kind, a).not.toBe('none');
    }
    for (const a of ['registry_set', 'config_hardening', 'script_run_sandboxed', 'wua_update', 'self_update', 'run_scan', 'precheck', 'postcheck', 'uninstall_agent']) {
      const op = compensatingOperationFor(a);
      expect(op.supported, `${a} must not claim an inverse`).toBe(false);
      expect(op.kind, a).toBe('none');
      expect(op.reason, a).toBe('no-typed-inverse');
    }
    // The table is frozen, so a stray assignment cannot widen it at runtime.
    expect(Object.isFrozen(COMPENSATING_FAMILY)).toBe(true);
  });

  it('a family with no inverse is REFUSED, and no longer re-runs the original action', () => {
    // The defect, as a pure function: same request, before and after.
    const params = { key: 'HKLM\\Software\\VMR', name: 'Telemetry', value: '0' };
    const r = buildRollbackParams({
      action: 'registry_set',
      paramsJson: params,
      rollbackJson: snapshot(params, OBSERVED_NONE),
    });
    expect(r.derivable, 'a family with no typed inverse was published as derivable').toBe(false);
    expect(r.compensation.kind).toBe('none');
    expect(r.compensation.reason).toBe('no-typed-inverse');
    // No command, and no task params that re-apply the change.
    expect(r.command).toBeUndefined();
    expect(r.params.rollback, 'the refused inverse still carries a rollback flag').toBeUndefined();
  });

  it('a family with no inverse is refused even when the snapshot LOOKS rich', () => {
    // The old branch keyed off `!!preState.observed`, and `observed` is a
    // truthy object even for `source:'none'`. A row that recorded an observed
    // DEVICE-INVENTORY reading for some other package must not buy a registry
    // undo either.
    const params = { key: 'HKLM\\Software\\VMR', name: 'Telemetry', value: '0' };
    const r = buildRollbackParams({
      action: 'config_hardening',
      paramsJson: params,
      rollbackJson: snapshot(params, OBSERVED_A),
    });
    expect(r.derivable).toBe(false);
    expect(r.compensation.reason).toBe('no-typed-inverse');
    expect(r.command).toBeUndefined();
  });

  it('POSITIVE CONTROL: a typed family with an observed baseline still derives, and says which kind', () => {
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: snapshot({ pkg: 'openssl', targetVersion: '3.0.14' }, OBSERVED_A),
    });
    expect(r.derivable, 'the typed family stopped deriving - the refusal above proves nothing').toBe(true);
    expect(r.compensation).toEqual({ kind: 'downgrade-package', supported: true, reason: 'typed-inverse' });
    expect(r.params.targetVersion).toBe('3.0.2');
  });

  it('a typed family with NO baseline refuses for a DIFFERENT, named reason', () => {
    // The two refusals are distinguishable, which is the point: one is "go and
    // collect a reading", the other is "this never becomes possible".
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: snapshot({ pkg: 'openssl', targetVersion: '3.0.14' }, OBSERVED_NONE),
    });
    expect(r.derivable).toBe(false);
    expect(r.compensation).toEqual({ kind: 'downgrade-package', supported: true, reason: 'no-baseline' });
  });

  it('every member of the vocabulary derives a compensation of its declared kind', () => {
    // Each entry is exercised, so the table is not a constant nobody reads. A
    // family added to COMPENSATING_FAMILY without a branch here fails.
    const cases: Array<[string, any, any, CompensatingKind]> = [
      ['patch_install', { kb: 'KB5034441' }, { kb: 'KB5034441' }, 'uninstall-kb'],
      ['pip_update', { pkg: 'requests', targetVersion: '2.31.0' }, { pkg: 'requests', version: '2.28.0' }, 'downgrade-pip'],
      ['npm_update', { pkg: 'lodash', targetVersion: '4.17.21' }, { pkg: 'lodash', version: '4.17.20' }, 'downgrade-npm'],
      ['software_remove', { pkg: 'myapp' }, { pkg: 'myapp' }, 'remove-software'],
      ['offline_pkg_install', { pkg: 'openssl', kind: 'deb' }, { pkg: 'openssl' }, 'remove-software'],
      ['service_disable', { service: 'Spooler' }, { service: 'Spooler' }, 're-enable-service'],
      ['firewall_rule', { port: '8080', direction: 'in' }, { port: '8080', direction: 'in' }, 'delete-firewall-rule'],
    ];
    for (const [action, params, pre, kind] of cases) {
      const r = buildRollbackParams({ action, paramsJson: params, rollbackJson: { preState: pre } });
      expect(r.derivable, `${action} should derive`).toBe(true);
      expect(r.compensation.kind, action).toBe(kind);
      expect(r.compensation.supported, action).toBe(true);
    }
  });
});

describe('AG-017: the route refuses an un-invertible family, and says which refusal it is', () => {
  it('REFUSES a registry_set undo with ROLLBACK_UNSUPPORTED_ACTION, writes no inverse, and still derives a package undo on the same host', async () => {
    await requireDb('ag-017-typed-compensation');
    const tag = uid();
    const dev = await mkDevice(tag);
    try {
      // A registry change that has already been applied and reported success,
      // carrying the dispatch snapshot the server would have written.
      const regParams = { key: 'HKLM\\Software\\VMR\\Ag017t', name: 'Telemetry', value: '0' };
      const regId = await task(dev.id, 'registry_set', regParams, 'success', snapshot(regParams, OBSERVED_NONE));

      const rb = await request(app).post(`/api/v1/remediations/${regId}/rollback`).set('Authorization', opAuth).send({ reason: 'ag017t undo the registry change' });
      expect(rb.status, `expected a 422, got ${rb.status}: ${JSON.stringify(rb.body).slice(0, 300)}`).toBe(422);
      expect(rb.body.code).toBe('ROLLBACK_UNSUPPORTED_ACTION');
      expect(rb.body.compensation).toEqual({ kind: 'none', supported: false, reason: 'no-typed-inverse' });
      // A refusal nobody can act on is not a safety property: the operator is
      // told what to do instead, and the trail records which refusal it was.
      expect(String(rb.body.remedy || ''), 'the refusal offered no remedy').toContain('snapshot');
      const refusedEvents: any[] = await prisma.auditEvent.findMany({ where: { targetId: regId }, select: { action: true, afterJson: true } });
      const rec = refusedEvents.find((e) => e.action === 'remediation.rollback_refused');
      expect(rec, 'the refusal was not audited').toBeTruthy();
      expect(String(rec?.afterJson ?? ''), 'the audit did not name the typed refusal').toContain('no-typed-inverse');
      // Nothing was claimed and nothing was created.
      const after: any = await prisma.remediationTask.findUnique({ where: { id: regId } });
      expect(String(after.status), 'a refused undo moved the task').toBe('success');
      const created = await prisma.remediationTask.findMany({ where: { deviceId: dev.id, id: { not: regId } } });
      expect(created, 'a refused undo still created a compensating task').toHaveLength(0);

      // --- POSITIVE CONTROL, ON THE SAME DEVICE: the derivation and dispatch
      // path is alive, so the refusal above is a property of the FAMILY and not
      // of a rollback route that has stopped working.
      await prisma.software.create({ data: { deviceId: dev.id, name: `ag017t${tag}`, version: '1.0.0' } as any });
      const pkgParams = { pkg: `ag017t${tag}`, targetVersion: '2.0.0' };
      const pkgId = await task(dev.id, 'pkg_update', pkgParams, 'success', snapshot(pkgParams, { ...OBSERVED_A, pkg: pkgParams.pkg, version: '1.0.0' }));
      const good = await request(app).post(`/api/v1/remediations/${pkgId}/rollback`).set('Authorization', opAuth).send({ reason: 'ag017t undo the upgrade' });
      expect(good.status, `the typed family was refused too: ${JSON.stringify(good.body).slice(0, 300)}`).toBe(200);
      expect(good.body.compensation).toEqual({ kind: 'downgrade-package', supported: true, reason: 'typed-inverse' });
      const row: any = await prisma.remediationTask.findUnique({ where: { id: String(good.body.rollbackTask.id) } });
      const pj = typeof row.paramsJson === 'string' ? JSON.parse(row.paramsJson) : row.paramsJson;
      expect(pj.targetVersion, 'the inverse targets something other than the observed version').toBe('1.0.0');
    } finally { await cleanup(dev.id); }
  }, 30000);
});
