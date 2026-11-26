import { describe, it, expect, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import * as auditRoutes from '../modules/audit/routes.js';
import { expireDismissals } from './exception-expiry.js';

const uid = () => Math.random().toString(36).slice(2, 8);

/**
 * F-04: `dismissedUntil` existed in both schemas and nothing read or wrote it.
 * This is the other half of the triage contract: when the window closes the
 * finding reopens with an audit row, and a window still in the future is left
 * alone (the positive control).
 */
describe('exception expiry (F-04)', () => {
  it('reopens only the window that has closed, and audits it', async () => {
    await requireDb('worker/exception-expiry.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_exp_' + tag, tenantId: tenant.id, hostname: 'exp-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    let vulnId = '';
    const extraVulnIds: string[] = [];
    let expiredId = '';
    let futureId = '';
    let permanentId = '';
    try {
      const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-EXP-${tag}`, cvss: 6.0, description: 'expiry probe' } as any });
      vulnId = v.id;
      const v2: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-EXP2-${tag}`, cvss: 6.0, description: 'expiry probe 2' } as any });
      const v3: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-EXP3-${tag}`, cvss: 6.0, description: 'expiry probe 3' } as any });
      extraVulnIds.push(v2.id, v3.id);
      const base = { tenantId: tenant.id, deviceId: dev.id, riskScore: 50, slaDue: new Date(Date.now() + 86400000) };
      const expired: any = await prisma.finding.create({
        data: { ...base, vulnerabilityId: v.id, status: 'risk_accepted', dismissedReason: 'short exception', dismissedUntil: new Date(Date.now() - 3600000), evidenceJson: JSON.stringify({ probe: 'expired' }) } as any,
      });
      expiredId = expired.id;
      const future: any = await prisma.finding.create({
        data: { ...base, vulnerabilityId: v2.id, status: 'risk_accepted', dismissedReason: 'still active', dismissedUntil: new Date(Date.now() + 30 * 86400000), evidenceJson: JSON.stringify({ probe: 'future' }) } as any,
      });
      futureId = future.id;
      const permanent: any = await prisma.finding.create({
        data: { ...base, vulnerabilityId: v3.id, status: 'dismissed', dismissedReason: 'no window', dismissedUntil: null, evidenceJson: JSON.stringify({ probe: 'permanent' }) } as any,
      });
      permanentId = permanent.id;

      const out = await expireDismissals(new Date());
      expect(out.ran).toBe(true);
      expect(out.expired).toBeGreaterThanOrEqual(1);

      const after = async (id: string) => prisma.finding.findUnique({ where: { id }, select: { status: true, dismissedUntil: true } });
      const expiredRow: any = await after(expiredId);
      expect(expiredRow.status, 'the closed window did not reopen the finding').toBe('open');
      expect(expiredRow.dismissedUntil).toBeNull();

      // Positive controls: the future window and the permanent dismissal are
      // untouched, so "everything reopened" cannot pass this test.
      const futureRow: any = await after(futureId);
      expect(futureRow.status).toBe('risk_accepted');
      expect(futureRow.dismissedUntil).not.toBeNull();
      const permanentRow: any = await after(permanentId);
      expect(permanentRow.status).toBe('dismissed');

      const audits: any[] = await prisma.auditEvent.findMany({ where: { action: 'finding.exception_expired', targetId: expiredId } });
      expect(audits.length, 'the reopen was not audited').toBeGreaterThanOrEqual(1);
      expect(audits[0].tenantId).toBe(tenant.id);
      expect(audits[0].actorId).toBeNull();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      if (vulnId) await prisma.vulnerability.delete({ where: { id: vulnId } }).catch(() => {});
      for (const id of extraVulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
      // Audit rows stay: deleting them would break the shared hash chain.
    }
  }, 60000);

  it('reopens a mitigated finding when its control review date passes (F-05)', async () => {
    await requireDb('worker/exception-expiry.test.ts');
    const tenant: any = (await prisma.tenant.findFirst({ where: { name: 'default' } })) || (await prisma.tenant.create({ data: { name: 'default' } as any }));
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_mexp_' + tag, tenantId: tenant.id, hostname: 'mexp-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 2, group: 'default' } as any });
    let vulnId = '';
    let futureVulnId = '';
    let expiredId = '';
    let futureId = '';
    try {
      const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-MEXP-${tag}`, cvss: 7.0, description: 'mitigation expiry probe' } as any });
      vulnId = v.id;
      const evidence = JSON.stringify({ controlType: 'waf', reference: 'WAF-expiry', notes: null, expiresAt: new Date(Date.now() - 3600000).toISOString() });
      const expired: any = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'mitigated', riskScore: 70, slaDue: new Date(Date.now() + 86400000), mitigationJson: evidence, mitigationExpiresAt: new Date(Date.now() - 3600000), evidenceJson: JSON.stringify({ probe: 'mit-expired' }) } as any });
      expiredId = expired.id;
      const v2: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-MEXP2-${tag}`, cvss: 7.0, description: 'mitigation future probe' } as any });
      const future: any = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v2.id, status: 'mitigated', riskScore: 70, slaDue: new Date(Date.now() + 86400000), mitigationJson: JSON.stringify({ controlType: 'network', reference: 'NET-future' }), mitigationExpiresAt: new Date(Date.now() + 30 * 86400000), evidenceJson: JSON.stringify({ probe: 'mit-future' }) } as any });
      futureId = future.id;
      futureVulnId = v2.id;

      const out = await expireDismissals(new Date());
      expect(out.ran).toBe(true);
      expect(out.expired).toBeGreaterThanOrEqual(1);

      const expiredRow: any = await prisma.finding.findUnique({ where: { id: expiredId }, select: { status: true, mitigationJson: true, mitigationExpiresAt: true } });
      expect(expiredRow.status, 'the control review date did not return the finding to open').toBe('open');
      expect(expiredRow.mitigationJson).toBeNull();
      expect(expiredRow.mitigationExpiresAt).toBeNull();

      // Positive control: a control whose review date is still future stays.
      const futureRow: any = await prisma.finding.findUnique({ where: { id: futureId }, select: { status: true } });
      expect(futureRow.status).toBe('mitigated');

      const audits: any[] = await prisma.auditEvent.findMany({ where: { action: 'finding.mitigation_expired', targetId: expiredId } });
      expect(audits.length, 'the mitigation expiry was not audited').toBeGreaterThanOrEqual(1);
      expect(audits[0].tenantId).toBe(tenant.id);
      expect(audits[0].actorId).toBeNull();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      if (vulnId) await prisma.vulnerability.delete({ where: { id: vulnId } }).catch(() => {});
      if (futureVulnId) await prisma.vulnerability.delete({ where: { id: futureVulnId } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 60000);

  it('rolls the reopen back when its audit append fails, while a control row still expires', async () => {
    await requireDb('worker/exception-expiry.test.ts');
    const tenant: any = (await prisma.tenant.findFirst({ where: { name: 'default' } })) || (await prisma.tenant.create({ data: { name: 'default' } as any }));
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_exprb_' + tag, tenantId: tenant.id, hostname: 'exprb-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 2, group: 'default' } as any });
    const vulnIds: string[] = [];
    const findingIds: string[] = [];
    try {
      for (const suffix of ['control', 'rollback']) {
        const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-EXPRB-${tag}-${suffix}`, cvss: 6.0, description: 'expiry rollback probe' } as any });
        vulnIds.push(v.id);
        const f: any = await prisma.finding.create({
          data: {
            tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'risk_accepted', riskScore: 50,
            dismissedReason: `window-${suffix}`, dismissedUntil: new Date(Date.now() - 60_000),
            evidenceJson: JSON.stringify({ probe: suffix }),
          } as any,
        });
        findingIds.push(f.id);
      }
      const [controlId, rollbackId] = findingIds;
      const real = (auditRoutes as any).appendAuditDurable;
      const spy = vi.spyOn(auditRoutes as any, 'appendAuditDurable').mockImplementation(async (client: any, event: any) => {
        if (event?.action === 'finding.exception_expired' && event?.targetId === rollbackId) {
          throw new Error('expiry-audit-sentinel');
        }
        return real(client, event);
      });
      let out: any;
      try {
        out = await expireDismissals(new Date());
      } finally {
        spy.mockRestore();
      }

      expect(out.ran).toBe(true);
      expect((await prisma.finding.findUnique({ where: { id: controlId } }))?.status).toBe('open');
      const rolledBack: any = await prisma.finding.findUnique({ where: { id: rollbackId } });
      expect(rolledBack.status).toBe('risk_accepted');
      expect(rolledBack.dismissedUntil).not.toBeNull();
      expect(rolledBack.dismissedReason).toBe('window-rollback');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.exception_expired', targetId: rollbackId } })).toBe(0);
      expect(await prisma.auditEvent.count({ where: { action: 'finding.exception_expired', targetId: controlId } })).toBe(1);
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      for (const id of vulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 60000);
});
