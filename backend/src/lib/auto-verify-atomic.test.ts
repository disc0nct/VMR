import { describe, it, expect } from 'vitest';
import { prisma } from './prisma.js';
import { isSqliteUrl } from './db.js';
import { autoVerifySuccessTasks, verifyPackageFindings, MAX_AUTO_VERIFY_ATTEMPTS } from './auto-verify.js';
import { requireDb } from '../../tests/require-db.js';

const uid = () => Math.random().toString(36).slice(2, 10);
const json = (value: any) => isSqliteUrl() ? JSON.stringify(value) : value;

async function fixture(tag: string) {
  await requireDb('lib/auto-verify-atomic.test.ts');
  const tenant: any = await prisma.tenant.create({ data: { name: `auto-verify-audit-${tag}-${uid()}` } as any });
  const device: any = await prisma.device.create({
    data: {
      id: `dev_auto_verify_audit_${tag}_${uid()}`,
      tenantId: tenant.id,
      hostname: `auto-verify-audit-${tag}`,
      os: 'Linux',
      osVersion: '22.04',
      arch: 'x64',
      criticality: 2,
      group: 'default',
    } as any,
  });
  return { tenant, device };
}

async function taskFixture(tenantId: string, deviceId: string, tag: string, attempts = 0) {
  const pkg = `auto-verify-audit-${tag}-${uid()}`;
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: `CVE-2099-AUTO-AUDIT-${uid().toUpperCase()}`, cvss: 7.5, fixedVersion: '2.0' } as any,
  });
  const finding: any = await prisma.finding.create({
    data: {
      tenantId,
      deviceId,
      vulnerabilityId: vuln.id,
      status: 'open',
      riskScore: 70,
      evidenceKind: 'correlation',
      evidenceJson: json({ software: { name: pkg, version: '1.0', vendor: 'debian' }, matchedAlias: true }),
    } as any,
  });
  const task: any = await prisma.remediationTask.create({
    data: {
      tenantId,
      deviceId,
      findingId: finding.id,
      action: 'pkg_update',
      paramsJson: json({ pkg, targetVersion: '2.0' }),
      payloadHash: 'sha256:test',
      signature: 'test',
      status: 'success',
      dryRun: false,
      resultJson: json({ exitCode: 0, stdout: 'inconclusive', verificationAttempts: attempts, verification: { cve: vuln.cveId } }),
    } as any,
  });
  return { tenantId, deviceId, pkg, vuln, finding, task };
}

async function rejectAuditInsert(action: string, targetId: string): Promise<string> {
  if (!/^[A-Za-z0-9_-]+$/.test(targetId)) throw new Error('unsafe audit trigger target');
  const trigger = `auto_verify_audit_reject_${uid().replace(/[^A-Za-z0-9_]/g, '')}`;
  await prisma.$executeRawUnsafe(
    `CREATE TRIGGER "${trigger}" BEFORE INSERT ON "AuditEvent" ` +
    `WHEN NEW.action = '${action}' AND NEW.targetId = '${targetId}' ` +
    `BEGIN SELECT RAISE(ABORT, 'audit-write-sentinel'); END`,
  );
  return trigger;
}

async function dropTrigger(trigger: string | null): Promise<void> {
  if (!trigger) return;
  await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "${trigger}"`).catch(() => {});
}

async function cleanup(deviceId: string, vulnIds: string[]) {
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.remediationTask.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.software.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: { in: vulnIds } } }).catch(() => {});
}

describe('auto-verify automatic transitions are atomic with their audits', () => {
  it('attempt-cap parking emits finding.auto_failed with null actor and the real tenant', async () => {
    const { tenant, device } = await fixture('cap-event');
    const item = await taskFixture(tenant.id, device.id, 'cap-event', MAX_AUTO_VERIFY_ATTEMPTS);
    try {
      await autoVerifySuccessTasks(device.id);
      expect(String((await prisma.remediationTask.findUnique({ where: { id: item.task.id } }))?.status)).toBe('verify_failed');
      expect(String((await prisma.finding.findUnique({ where: { id: item.finding.id } }))?.status)).toBe('failed');
      const audit: any = await prisma.auditEvent.findFirst({ where: { action: 'finding.auto_failed', targetId: item.finding.id } });
      expect(audit, 'the finding flip at the attempt cap had no finding.auto_failed event').toBeTruthy();
      expect(audit.actorId).toBeNull();
      expect(audit.tenantId).toBe(tenant.id);
      const afterJson = typeof audit.afterJson === 'string' ? JSON.parse(audit.afterJson) : audit.afterJson;
      expect(afterJson).toMatchObject({ status: 'failed', taskId: item.task.id, deviceId: device.id });
    } finally {
      await cleanup(device.id, [item.vuln.id]);
    }
  }, 60000);

  it('does not emit finding.auto_failed when a settled finding loses the status CAS', async () => {
    const { tenant, device } = await fixture('cap-loser');
    const item = await taskFixture(tenant.id, device.id, 'cap-loser', MAX_AUTO_VERIFY_ATTEMPTS);
    try {
      await prisma.finding.update({ where: { id: item.finding.id }, data: { status: 'dismissed' } });

      await autoVerifySuccessTasks(device.id);

      expect(String((await prisma.remediationTask.findUnique({ where: { id: item.task.id } }))?.status)).toBe('verify_failed');
      expect(String((await prisma.finding.findUnique({ where: { id: item.finding.id } }))?.status), 'an operator decision must survive the cap').toBe('dismissed');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.auto_failed', targetId: item.finding.id } })).toBe(0);
      expect(await prisma.auditEvent.count({ where: { action: 'remediation.needs_attention', targetId: item.task.id } })).toBe(1);
    } finally {
      await cleanup(device.id, [item.vuln.id]);
    }
  }, 60000);

  it('attempt-cap parking rolls back the task and finding when finding.auto_failed cannot be written', async () => {
    const { tenant, device } = await fixture('cap-rollback');
    const control = await taskFixture(tenant.id, device.id, 'cap-control', MAX_AUTO_VERIFY_ATTEMPTS);
    const failing = await taskFixture(tenant.id, device.id, 'cap-failing', MAX_AUTO_VERIFY_ATTEMPTS);
    let trigger: string | null = null;
    try {
      trigger = await rejectAuditInsert('finding.auto_failed', failing.finding.id);
      await autoVerifySuccessTasks(device.id);

      expect(String((await prisma.remediationTask.findUnique({ where: { id: control.task.id } }))?.status)).toBe('verify_failed');
      expect(String((await prisma.finding.findUnique({ where: { id: control.finding.id } }))?.status)).toBe('failed');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.auto_failed', targetId: control.finding.id } })).toBe(1);

      expect(String((await prisma.remediationTask.findUnique({ where: { id: failing.task.id } }))?.status), 'the task survived its failed audit').toBe('success');
      expect(String((await prisma.finding.findUnique({ where: { id: failing.finding.id } }))?.status), 'the finding survived its failed audit').toBe('open');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.auto_failed', targetId: failing.finding.id } })).toBe(0);
      expect(await prisma.auditEvent.count({ where: { action: 'remediation.needs_attention', targetId: failing.task.id } })).toBe(0);
    } finally {
      await dropTrigger(trigger);
      await cleanup(device.id, [control.vuln.id, failing.vuln.id]);
    }
  }, 60000);

  it('batch package verification rolls back findings and linked tasks when their audit cannot be written', async () => {
    const controlFixture = await fixture('package-control');
    const control = await taskFixture(controlFixture.tenant.id, controlFixture.device.id, 'package-control');
    const failingFixture = await fixture('package-failing');
    const failing = await taskFixture(failingFixture.tenant.id, failingFixture.device.id, 'package-failing');
    let trigger: string | null = null;
    try {
      const controlOut = await verifyPackageFindings(control.deviceId, control.pkg, '2.0', 'debian');
      expect(controlOut.verifiedFindings).toContain(control.finding.id);
      expect(String((await prisma.finding.findUnique({ where: { id: control.finding.id } }))?.status)).toBe('verified_fixed');
      expect(String((await prisma.remediationTask.findUnique({ where: { id: control.task.id } }))?.status)).toBe('verified');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.verified', targetId: control.finding.id } })).toBe(1);

      trigger = await rejectAuditInsert('finding.verified', failing.finding.id);
      await expect(verifyPackageFindings(failing.deviceId, failing.pkg, '2.0', 'debian')).rejects.toThrow();
      expect(String((await prisma.finding.findUnique({ where: { id: failing.finding.id } }))?.status), 'the finding survived its failed audit').toBe('open');
      expect(String((await prisma.remediationTask.findUnique({ where: { id: failing.task.id } }))?.status), 'the linked task survived its failed audit').toBe('success');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.verified', targetId: failing.finding.id } })).toBe(0);
      expect(await prisma.auditEvent.count({ where: { action: 'remediation.auto_verified', targetId: failing.task.id } })).toBe(0);
    } finally {
      await dropTrigger(trigger);
      await cleanup(control.deviceId, [control.vuln.id]);
      await cleanup(failingFixture.device.id, [failing.vuln.id]);
    }
  }, 60000);
});
