import { describe, it, expect } from 'vitest';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { autoVerifySuccessTasks } from './auto-verify.js';

const uid = () => Math.random().toString(36).slice(2, 8);

/**
 * F-02: a `pkg_update` that exits 0 because the manager had NOTHING to install
 * ("already the newest version") used to leave the task at `success` while the
 * finding went `failed`. The queue read "Pending verify" and an operator could
 * not tell the two verdicts apart. The first such scan now parks the task as
 * `verify_failed` with the reason and audits the automatic transition.
 *
 * The verified arm is the positive control: on the same device, a task whose
 * installed version really meets the fix must still reach `verified` and flip
 * its finding - so "everything parks" cannot pass this test.
 */
describe('auto-verify: no-op update is a terminal verification failure (F-02)', () => {
  it('parks the no-op task and verifies the real fix on the same device', async () => {
    await requireDb('lib/auto-verify-noop.test.ts');
    if (!(await isDbAvailable())) throw new Error('db unavailable');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_av_' + tag, tenantId: tenant.id, hostname: 'av-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    const vulnIds: string[] = [];
    try {
      // Two installed packages, same device: one truly old, one already fixed.
      await prisma.software.createMany({
        data: [
          { deviceId: dev.id, name: `noop-${tag}`, version: '1.0', vendor: 'debian' },
          { deviceId: dev.id, name: `fixed-${tag}`, version: '2.1', vendor: 'debian' },
        ] as any,
      });
      const noopV: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-AV-NOOP-${tag}`, cvss: 8.0, fixedVersion: '2.0', description: 'no-op probe' } as any });
      const fixedV: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-AV-FIX-${tag}`, cvss: 8.0, fixedVersion: '2.0', description: 'verified probe' } as any });
      vulnIds.push(noopV.id, fixedV.id);
      const mkFinding = (v: any, pkg: string, version: string) => prisma.finding.create({
        data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 80, slaDue: new Date(Date.now() + 86400000), evidenceJson: JSON.stringify({ software: { name: pkg, version, vendor: 'debian' }, matchedAlias: true }) } as any,
      });
      const noopFinding: any = await mkFinding(noopV, `noop-${tag}`, '1.0');
      const fixedFinding: any = await mkFinding(fixedV, `fixed-${tag}`, '2.1');

      const mkTask = (finding: any, pkg: string, stdout: string) => prisma.remediationTask.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, findingId: finding.id, action: 'pkg_update',
          paramsJson: JSON.stringify({ pkg, targetVersion: '2.0', cve: finding.id }),
          payloadHash: 'sha256:test', status: 'success',
          resultJson: JSON.stringify({ exitCode: 0, stdout }),
        } as any,
      });
      const noopTask: any = await mkTask(noopFinding, `noop-${tag}`, `${`noop-${tag}`} is already the newest version (1.0).`);
      const fixedTask: any = await mkTask(fixedFinding, `fixed-${tag}`, `Setting up fixed-${tag} (2.1)...`);

      await autoVerifySuccessTasks(dev.id);

      const noopAfter: any = await prisma.remediationTask.findUnique({ where: { id: noopTask.id }, select: { status: true, resultJson: true } });
      expect(noopAfter.status, 'the no-op task stayed success / pending verify').toBe('verify_failed');
      const parsed = JSON.parse(String(noopAfter.resultJson));
      expect(parsed.verifyFailed?.reason).toBe('no-op-update');
      const noopFindingAfter: any = await prisma.finding.findUnique({ where: { id: noopFinding.id }, select: { status: true } });
      expect(noopFindingAfter.status).toBe('failed');
      const parkAudit: any[] = await prisma.auditEvent.findMany({ where: { action: 'remediation.verify_failed', targetId: noopTask.id } });
      expect(parkAudit.length, 'the verify failure was not audited').toBeGreaterThanOrEqual(1);

      // Positive control: the genuinely fixed package must still verify.
      const fixedAfter: any = await prisma.remediationTask.findUnique({ where: { id: fixedTask.id }, select: { status: true } });
      expect(fixedAfter.status, 'a real fix was parked instead of verified').toBe('verified');
      const fixedFindingAfter: any = await prisma.finding.findUnique({ where: { id: fixedFinding.id }, select: { status: true } });
      expect(fixedFindingAfter.status).toBe('verified_fixed');
      const resolveAudit: any[] = await prisma.auditEvent.findMany({ where: { action: 'finding.auto_resolved', targetId: fixedFinding.id } });
      expect(resolveAudit.length, 'the automatic closure was not audited').toBeGreaterThanOrEqual(1);
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      for (const id of vulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
      // Audit rows are intentionally left in place: deleting them would break
      // the hash chain (the next append chains from the removed row's hash) in
      // a database other assertions share. The test DB is disposable per run.
    }
  }, 60000);
});
