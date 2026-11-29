/**
 * Auto-remediation must not queue a finding that is already closed.
 *
 * THE DEFECT. Ingest called `maybeAutoRemediate()` the instant a finding was
 * created, BEFORE the same request's version-compare / scanner-absence passes
 * ran. A host that was already patched therefore got a remediation task for a
 * vulnerability the same inventory POST then marked `verified_fixed`. The live
 * campaign saw an automatic pkg_update queued for a finding that was already
 * closed, and the operator had to cancel it.
 *
 * WHAT IS ASSERTED. The trigger is driven for real against a real database with
 * the finding in a terminal state, and NO task may exist afterwards.
 *
 * THE POSITIVE CONTROL is the second case: the SAME fixture with the finding
 * `open` must produce a task. Without it, "no task was created" would also be
 * satisfied by a trigger that never ran at all - which is exactly how this
 * class of test goes green with the fix absent.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { maybeAutoRemediate, processInventoryJob } from './routes.js';

const uid = () => Math.random().toString(36).slice(2, 9);
const PKG = 'openssl';

const fixtures: any[] = [];

async function fixture(status: string, evidenceKind: 'correlation' | 'trivy' = 'trivy') {
  requireDb();
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const device: any = await prisma.device.create({
    data: {
      id: 'dev_autostatus_' + uid(), tenantId: tenant.id, hostname: 'autostatus-' + uid(),
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'autostatus',
    } as any,
  });
  await prisma.agent.create({ data: { deviceId: device.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  const cve = 'CVE-2099-AUTOST' + uid().toUpperCase();
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: cve, cvss: 9.8, fixedVersion: '3.0.1', aliases: `trivy,${PKG}` } as any,
  });
  const finding: any = await prisma.finding.create({
    data: {
      tenantId: tenant.id, deviceId: device.id, vulnerabilityId: vuln.id, status, riskScore: 99,
      evidenceKind,
      evidenceJson: JSON.stringify({ software: { name: PKG, version: '3.0.0', vendor: 'debian' }, matchedAlias: true }),
    } as any,
  });
  const policyName = 'autostatus-' + uid();
  await prisma.policy.create({
    data: {
      tenantId: tenant.id, type: 'auto_remediate', name: policyName, enabled: true,
      configJson: JSON.stringify({ riskThreshold: 50, allowActions: ['pkg_update'], requireApproval: true }),
    } as any,
  });
  await prisma.platformSetting.upsert({
    where: { key: 'auto_remediation_enabled' },
    create: { key: 'auto_remediation_enabled', value: 'true' },
    update: { value: 'true' },
  });
  const f = { tenant: tenant.id, device, finding, cve, policyName };
  fixtures.push(f);
  return f;
}

async function integrationFixture() {
  requireDb();
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const device: any = await prisma.device.create({
    data: {
      id: 'dev_autosource_' + uid(), tenantId: tenant.id, hostname: 'autosource-' + uid(),
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'autosource',
    } as any,
  });
  await prisma.agent.create({ data: { deviceId: device.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  const cve = 'CVE-2099-AUTOSRC' + uid().toUpperCase();
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: cve, cvss: 9.8, fixedVersion: '3.0.1', aliases: `trivy,${PKG}` } as any,
  });
  const policyName = 'autosource-' + uid();
  await prisma.policy.create({
    data: {
      tenantId: tenant.id, type: 'auto_remediate', name: policyName, enabled: true,
      configJson: JSON.stringify({ riskThreshold: 50, allowActions: ['pkg_update'], requireApproval: true }),
    } as any,
  });
  await prisma.platformSetting.upsert({
    where: { key: 'auto_remediation_enabled' },
    create: { key: 'auto_remediation_enabled', value: 'true' },
    update: { value: 'true' },
  });
  const f = { tenant: tenant.id, device, finding: null, cve, vuln, policyName };
  fixtures.push(f);
  return f;
}

function inventoryBody(device: any, collectors: any) {
  return { hostname: device.hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', collectors };
}

async function weakMatchAudit(deviceId: string, cve: string) {
  const audits = await prisma.auditEvent.findMany({
    where: { action: 'remediation.auto_suppressed_recent', targetId: deviceId },
    select: { afterJson: true },
  });
  return audits.some((a: any) => {
    try {
      const j = typeof a.afterJson === 'string' ? JSON.parse(a.afterJson) : a.afterJson;
      return j?.window === 'weak-match' && String(j?.cve || '') === cve;
    } catch { return false; }
  });
}

afterEach(async () => {
  for (const f of fixtures.splice(0)) {
    await prisma.operationRun.deleteMany({ where: { targetId: f.device.id } }).catch(() => {});
    await prisma.remediationTask.deleteMany({ where: { deviceId: f.device.id } }).catch(() => {});
    await prisma.software.deleteMany({ where: { deviceId: f.device.id } }).catch(() => {});
    await prisma.operationRun.deleteMany({ where: { id: { startsWith: `auto_remediate:${f.device.id}:` } } }).catch(() => {});
    await prisma.finding.deleteMany({ where: { deviceId: f.device.id } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: f.device.id } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: f.device.id } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { cveId: f.cve } }).catch(() => {});
    await prisma.policy.deleteMany({ where: { name: f.policyName } }).catch(() => {});
    await prisma.platformSetting.update({ where: { key: 'auto_remediation_enabled' }, data: { value: 'false' } }).catch(() => {});
  }
});

async function evaluate(f: any, source?: 'correlation' | 'trivy') {
  await maybeAutoRemediate({
    device: f.device,
    agentHeartbeat: new Date(),
    tenantId: f.tenant,
    createdFindingId: f.finding.id,
    cveId: f.cve,
    pkgRaw: PKG,
    targetVersionRaw: '3.0.1',
    risk: 99,
    vendorRaw: 'debian',
    source,
  });
}

describe('auto-remediation open-status guard', () => {
  it('creates no task for a finding that is already verified_fixed', async () => {
    const f = await fixture('verified_fixed');
    await evaluate(f);
    const tasks = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id } });
    expect(tasks, 'a task was queued for a finding the platform already closed').toHaveLength(0);
  }, 30_000);

  it('creates no task for an operator-closed finding', async () => {
    const f = await fixture('false_positive');
    await evaluate(f);
    const tasks = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id } });
    expect(tasks, 'a task was queued for a finding an operator closed').toHaveLength(0);
  }, 30_000);

  it('POSITIVE CONTROL: the same fixture with an open finding does create a task', async () => {
    const f = await fixture('open');
    await evaluate(f, 'trivy');
    const tasks = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id } });
    expect(tasks.length, 'the trigger did not run at all - the negative cases above prove nothing').toBeGreaterThan(0);
    expect(String(tasks[0].action)).toBe('pkg_update');
  }, 30_000);

  it('suppresses a persisted correlation-only weak match and audits why, even with matchedAlias set', async () => {
    const f = await fixture('open', 'correlation');
    await evaluate(f);
    const tasks = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id } });
    expect(tasks, 'a weak/alias match was auto-remediated without analyst confirmation').toHaveLength(0);
    const audits = await prisma.auditEvent.findMany({
      where: { action: 'remediation.auto_suppressed_recent', targetId: f.device.id },
      select: { afterJson: true },
    });
    const weak = audits.some((a: any) => {
      try {
        const j = typeof a.afterJson === 'string' ? JSON.parse(a.afterJson) : a.afterJson;
        return j?.window === 'weak-match' && String(j?.cve || '') === f.cve;
      } catch { return false; }
    });
    expect(weak, 'the weak-match suppression was not audited').toBe(true);
  }, 30_000);
});

describe('auto-remediation source wiring through the real ingest pipeline', () => {
  it('suppresses a correlation-only inventory finding and audits the weak match', async () => {
    const f = await integrationFixture();
    await processInventoryJob(f.device.id, inventoryBody(f.device, {
      software: [{ name: PKG, version: '3.0.0', vendor: 'debian' }],
    }));
    const finding = await prisma.finding.findFirst({ where: { deviceId: f.device.id } });
    expect(finding?.evidenceKind).toBe('correlation');
    expect(await prisma.remediationTask.count({ where: { deviceId: f.device.id } })).toBe(0);
    expect(await weakMatchAudit(f.device.id, f.cve)).toBe(true);
  }, 60_000);

  it('POSITIVE CONTROL: a scanner-confirmed inventory finding still creates a task', async () => {
    const f = await integrationFixture();
    await processInventoryJob(f.device.id, inventoryBody(f.device, {
      software: [{ name: PKG, version: '3.0.0', vendor: 'debian' }],
      trivy: [{ cve: f.cve, pkg: PKG, installed: '3.0.0', fixed: '3.0.1', cvss: 9.8, severity: 'CRITICAL' }],
    }));
    const finding = await prisma.finding.findFirst({ where: { deviceId: f.device.id } });
    expect(finding?.evidenceKind).toBe('trivy');
    expect(await prisma.remediationTask.count({ where: { deviceId: f.device.id } })).toBeGreaterThan(0);
  }, 60_000);

  it('promotes a correlation finding when a later trivy scan corroborates it, then auto-remediates', async () => {
    const f = await integrationFixture();
    await processInventoryJob(f.device.id, inventoryBody(f.device, {
      software: [{ name: PKG, version: '3.0.0', vendor: 'debian' }],
    }));
    expect(await prisma.remediationTask.count({ where: { deviceId: f.device.id } })).toBe(0);
    await processInventoryJob(f.device.id, inventoryBody(f.device, {
      trivy: [{ cve: f.cve, pkg: PKG, installed: '3.0.0', fixed: '3.0.1', cvss: 9.8, severity: 'CRITICAL' }],
    }));
    const finding = await prisma.finding.findFirst({ where: { deviceId: f.device.id } });
    expect(finding?.evidenceKind).toBe('trivy');
    expect(await prisma.remediationTask.count({ where: { deviceId: f.device.id } })).toBeGreaterThan(0);
    const audits = await prisma.auditEvent.findMany({ where: { action: 'finding.scanner_corroborated', targetId: finding!.id }, select: { afterJson: true } });
    expect(audits.length).toBeGreaterThan(0);
  }, 60_000);
});
