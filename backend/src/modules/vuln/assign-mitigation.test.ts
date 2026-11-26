import { describe, it, expect } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { assignFindingById, triageFindingById } from './routes.js';

const uid = () => Math.random().toString(36).slice(2, 8);

/**
 * F-05/F-06: a mitigation is an EVIDENCED operator decision, and an assignee is
 * a user in the finding's own tenant. Both writes are audited and both refuse
 * to overwrite a status the caller no longer sees.
 */
describe('finding assignment and mitigation (F-05/F-06)', () => {
  it('assigns only same-tenant users, unassigns, and audits both', async () => {
    await requireDb('vuln/assign-mitigation.test.ts');
    const tenant: any = (await prisma.tenant.findFirst({ where: { name: 'default' } })) || (await prisma.tenant.create({ data: { name: 'default' } as any }));
    const otherTenant: any = await prisma.tenant.create({ data: { name: 'assign-other-' + uid() } as any });
    const admin: any = await prisma.user.findFirst({ where: { tenantId: tenant.id } });
    if (!admin) throw new Error('the provisioned admin user is missing');
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_asg_' + tag, tenantId: tenant.id, hostname: 'asg-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 2, group: 'default' } as any });
    const peer: any = await prisma.user.create({ data: { id: 'usr_peer_' + tag, tenantId: tenant.id, email: `peer-${tag}@test.local`, passwordHash: 'x', role: 'Analyst' } as any });
    const foreign: any = await prisma.user.create({ data: { id: 'usr_foreign_' + tag, tenantId: otherTenant.id, email: `foreign-${tag}@test.local`, passwordHash: 'x', role: 'Analyst' } as any });
    let vulnId = '';
    let findingId = '';
    try {
      const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-ASG-${tag}`, cvss: 8.0, description: 'assign/mitigate probe' } as any });
      vulnId = v.id;
      const f: any = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 70, slaDue: new Date(Date.now() + 86400000), evidenceJson: JSON.stringify({ probe: 'assign' }) } as any });
      findingId = f.id;

      // Same-tenant assignment.
      const assigned: any = await assignFindingById(findingId, { role: 'SuperAdmin', actorId: admin.id, assigneeId: peer.id });
      expect(assigned.finding.assigneeId).toBe(peer.id);
      const row: any = await prisma.finding.findUnique({ where: { id: findingId }, select: { assigneeId: true } });
      expect(row.assigneeId).toBe(peer.id);
      const a1: any[] = await prisma.auditEvent.findMany({ where: { action: 'finding.assigned', targetId: findingId } });
      expect(a1.length, 'the assignment was not audited').toBeGreaterThanOrEqual(1);

      // Cross-tenant assignment is refused before any write.
      await expect(assignFindingById(findingId, { role: 'SuperAdmin', actorId: admin.id, assigneeId: foreign.id }))
        .rejects.toMatchObject({ status: 400 });
      const still: any = await prisma.finding.findUnique({ where: { id: findingId }, select: { assigneeId: true } });
      expect(still.assigneeId).toBe(peer.id);

      // A stale tab cannot overwrite a status it did not see.
      await expect(assignFindingById(findingId, { role: 'SuperAdmin', actorId: admin.id, assigneeId: peer.id, expectedStatus: 'triaged' }))
        .rejects.toMatchObject({ status: 409 });

      // Unassign.
      const cleared: any = await assignFindingById(findingId, { role: 'SuperAdmin', actorId: admin.id, assigneeId: null });
      expect(cleared.finding.assigneeId).toBeNull();
      expect((await prisma.finding.findUnique({ where: { id: findingId }, select: { assigneeId: true } }))?.assigneeId).toBeNull();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      if (vulnId) await prisma.vulnerability.delete({ where: { id: vulnId } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
      await prisma.user.deleteMany({ where: { id: { in: [peer.id, foreign.id] } } }).catch(() => {});
      await prisma.tenant.delete({ where: { id: otherTenant.id } }).catch(() => {});
    }
  }, 60000);

  it('requires control evidence for mitigated, persists it, and clears it on reopen', async () => {
    await requireDb('vuln/assign-mitigation.test.ts');
    const tenant: any = (await prisma.tenant.findFirst({ where: { name: 'default' } })) || (await prisma.tenant.create({ data: { name: 'default' } as any }));
    const admin: any = await prisma.user.findFirst({ where: { tenantId: tenant.id } });
    if (!admin) throw new Error('the provisioned admin user is missing');
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_mit_' + tag, tenantId: tenant.id, hostname: 'mit-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 2, group: 'default' } as any });
    let vulnId = '';
    let findingId = '';
    try {
      const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-MIT-${tag}`, cvss: 8.0, description: 'mitigation probe' } as any });
      vulnId = v.id;
      const f: any = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 80, slaDue: new Date(Date.now() + 86400000), evidenceJson: JSON.stringify({ probe: 'mitigate' }) } as any });
      findingId = f.id;

      const future = new Date(Date.now() + 30 * 86400000).toISOString();
      const r: any = await triageFindingById(findingId, {
        role: 'SuperAdmin', actorId: admin.id, status: 'mitigated',
        mitigation: { controlType: 'waf', reference: 'WAF-rule-42', notes: 'edge rule covering the path', expiresAt: future },
      });
      expect(r.finding.status).toBe('mitigated');
      expect(r.finding.mitigation?.reference).toBe('WAF-rule-42');
      expect(new Date(r.finding.mitigationExpiresAt).getTime()).toBe(new Date(future).getTime());

      const row: any = await prisma.finding.findUnique({ where: { id: findingId }, select: { status: true, mitigationJson: true, mitigationExpiresAt: true } });
      expect(row.status).toBe('mitigated');
      expect(JSON.parse(String(row.mitigationJson)).controlType).toBe('waf');
      expect(row.mitigationExpiresAt).toBeTruthy();
      const audit: any[] = await prisma.auditEvent.findMany({ where: { action: 'finding.triage', targetId: findingId }, orderBy: { createdAt: 'desc' } });
      expect(audit[0]?.afterJson ? JSON.stringify(audit[0].afterJson) : '').toContain('WAF-rule-42');

      // Evidence is mandatory, and a past review date is refused.
      await expect(triageFindingById(findingId, { role: 'SuperAdmin', actorId: admin.id, status: 'mitigated' }))
        .rejects.toMatchObject({ status: 400 });
      await expect(triageFindingById(findingId, {
        role: 'SuperAdmin', actorId: admin.id, status: 'mitigated',
        mitigation: { controlType: 'waf', reference: 'WAF-1', expiresAt: new Date(Date.now() - 86400000).toISOString() },
      })).rejects.toMatchObject({ status: 400 });

      // Reopening clears the claim so it cannot outlive the decision.
      const reopened: any = await triageFindingById(findingId, { role: 'SuperAdmin', actorId: admin.id, status: 'open', expectedStatus: 'mitigated' });
      expect(reopened.finding.status).toBe('open');
      expect(reopened.finding.mitigation ?? null).toBeNull();
      expect(reopened.finding.mitigationExpiresAt ?? null).toBeNull();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      if (vulnId) await prisma.vulnerability.delete({ where: { id: vulnId } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 60000);
});
