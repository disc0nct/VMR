import { describe, it, expect } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { checkOverdue } from './slaChecker.js';

// Keyset-walk pin: 501 overdue findings must ALL surface (a take:500 +
// skip loop that dropped the tail, or an offset race, would lose the 501st).
// 501 sequential creates ≈ seconds on local sqlite; worth it for the only
// loop whose truncation silently drops SLA notifications.
const uid = () => Math.random().toString(36).slice(2, 8);
const N = 501;

describe('slaChecker keyset walk', () => {
  it('surfaces all 501 overdue findings (no 500-row tail loss)', async () => {
    // BE-036: this returned early when the probe missed, so the ONE loop whose
    // truncation silently drops SLA notifications reported success having
    // asserted nothing about the 501st finding.
    await requireDb('worker/slaChecker.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_sla_' + tag, tenantId: tenant.id, hostname: 'sla-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'default' } as any });
    const past = new Date(Date.now() - 3600000);
    const ids: string[] = [];
    try {
      for (let i = 0; i < N; i++) {
        const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-SLA-${tag}-${i}`, cvss: 9.0, kev: false, description: 'sla keyset probe' } as any });
        const f: any = await prisma.finding.create({
          data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 90, slaDue: past, evidenceJson: JSON.stringify({ probe: 'sla-keyset' }) } as any,
        });
        ids.push(f.id);
      }
      const { overdue } = await checkOverdue();
      const seen = new Set(overdue.map((o) => o.id));
      const missing = ids.filter((id) => !seen.has(id));
      expect(missing).toEqual([]);
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: `CVE-2099-SLA-${tag}-` } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 120000);
});
