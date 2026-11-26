import { describe, it, expect } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { triageFindingById } from './routes.js';

const uid = () => Math.random().toString(36).slice(2, 8);

/**
 * F-04 / F-12: the triage write now persists the bounded-exception window and
 * refuses a decision made against a status the caller no longer sees.
 */
describe('triage: expiry and optimistic concurrency', () => {
  it('persists dismissedUntil for risk acceptance and clears it on reopen', async () => {
    await requireDb('vuln/triage-expiry.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_tri_' + tag, tenantId: tenant.id, hostname: 'tri-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    let vulnId = '';
    let findingId = '';
    try {
      const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-TRI-${tag}`, cvss: 7.0, description: 'triage probe' } as any });
      vulnId = v.id;
      const f: any = await prisma.finding.create({
        data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 55, slaDue: new Date(Date.now() + 86400000), evidenceJson: JSON.stringify({ probe: 'triage' }) } as any,
      });
      findingId = f.id;

      const until = new Date(Date.now() + 14 * 86400000).toISOString();
      const r: any = await triageFindingById(findingId, {
        role: 'SuperAdmin', actorId: 'test-operator', status: 'risk_accepted',
        dismissedReason: 'accepted for the migration window', dismissedUntil: until,
      });
      expect(r.finding.dismissedUntil).toBe(until);
      const row: any = await prisma.finding.findUnique({ where: { id: findingId }, select: { status: true, dismissedUntil: true, dismissedReason: true } });
      expect(row.status).toBe('risk_accepted');
      expect(row.dismissedUntil?.toISOString()).toBe(until);

      // F-12: the dialog was opened against `open`; it is now `risk_accepted`,
      // so a second tab's write must be refused rather than silently overriding.
      await expect(triageFindingById(findingId, {
        role: 'SuperAdmin', actorId: 'second-tab', status: 'false_positive',
        dismissedReason: 'stale decision', expectedStatus: 'open',
      })).rejects.toMatchObject({ status: 409 });

      // A past window is refused, not stored (it would reopen on the next tick).
      await expect(triageFindingById(findingId, {
        role: 'SuperAdmin', actorId: 'test-operator', status: 'risk_accepted',
        dismissedReason: 'past window', dismissedUntil: new Date(Date.now() - 86400000).toISOString(),
      })).rejects.toMatchObject({ status: 400 });

      // Reopening clears the expiry so it cannot resurface a second time.
      await triageFindingById(findingId, { role: 'SuperAdmin', actorId: 'test-operator', status: 'open', expectedStatus: 'risk_accepted' });
      const reopened: any = await prisma.finding.findUnique({ where: { id: findingId }, select: { status: true, dismissedUntil: true } });
      expect(reopened.status).toBe('open');
      expect(reopened.dismissedUntil).toBeNull();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      if (vulnId) await prisma.vulnerability.delete({ where: { id: vulnId } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 60000);
});
