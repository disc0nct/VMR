import { describe, it, expect } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { checkOverdue, classifyDispatchResults } from './slaChecker.js';

const uid = () => Math.random().toString(36).slice(2, 8);

/**
 * F-01: a finding on the CISA KEV list whose KEV deadline has passed is
 * overdue even when its internal SLA is still in the future. Before this the
 * sweep only looked at `slaDue`, so the fleet reported `0 overdue` while 250
 * KEV rows carried deadlines already in the past.
 *
 * POSITIVE CONTROL: the same fixture is proven open (status + future SLA), and a
 * settled copy with the same past KEV date is proven ABSENT - so "it was found"
 * cannot be satisfied by sweeping everything.
 */
describe('slaChecker: KEV deadline drives overdue (F-01)', () => {
  it('detects a past KEV due date with a future SLA and skips the settled copy', async () => {
    await requireDb('worker/sla-kev-due.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_kev_' + tag, tenantId: tenant.id, hostname: 'kev-' + tag, os: 'Linux', osVersion: '12', arch: 'x64', criticality: 4, group: 'default' } as any,
    });
    const pastKev = new Date(Date.now() - 48 * 3600 * 1000);
    const futureSla = new Date(Date.now() + 7 * 24 * 3600 * 1000);
    let openId = '';
    let settledId = '';
    let vulnId = '';
    const vulnIds: string[] = [];
    try {
      const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-KEV-${tag}`, cvss: 9.8, kev: true, kevDueDate: pastKev, description: 'kev overdue probe' } as any });
      vulnId = v.id;
      const vSettled: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-KEV-SET-${tag}`, cvss: 9.8, kev: true, kevDueDate: pastKev, description: 'kev settled probe' } as any });
      const open: any = await prisma.finding.create({
        data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 95, slaDue: futureSla, evidenceJson: JSON.stringify({ probe: 'kev-due' }) } as any,
      });
      openId = open.id;
      const settled: any = await prisma.finding.create({
        data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vSettled.id, status: 'verified_fixed', riskScore: 95, slaDue: futureSla, evidenceJson: JSON.stringify({ probe: 'kev-due-settled' }) } as any,
      });
      settledId = settled.id;
      vulnIds.push(vSettled.id);

      const out = await checkOverdue();
      const row = out.overdue.find((o) => o.id === openId);
      expect(row, 'a past KEV deadline with a future SLA was not reported overdue').toBeTruthy();
      expect(row?.dueSource).toBe('kev');
      expect(row?.kevDue?.getTime()).toBe(pastKev.getTime());
      expect(out.kevOverdue).toBeGreaterThanOrEqual(1);
      expect(out.ids, 'a settled finding must never breach an SLA it already met').not.toContain(settledId);
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      if (vulnId) await prisma.vulnerability.delete({ where: { id: vulnId } }).catch(() => {});
      for (const id of vulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 60000);
});

describe('slaChecker: stub delivery is not a notification (F-08)', () => {
  it('separates a real channel from a simulated .local stub', () => {
    const stub = classifyDispatchResults([
      { webhookId: 'wh_demo', ok: true, status: 200, stub: true },
      { webhookId: 'wh_real', ok: true, status: 200 },
      { webhookId: 'wh_broken', ok: false, status: 0 },
    ]);
    expect(stub.channels).toBe(3);
    expect(stub.delivered).toBe(1);
    expect(stub.simulated).toBe(1);

    // Positive control: with no stub in the list, the same helper reports a
    // real delivery - so `delivered: 0` cannot be a constant.
    const real = classifyDispatchResults([{ ok: true, status: 200 }]);
    expect(real.delivered).toBe(1);
    expect(real.simulated).toBe(0);

    // And an empty/missing result list is zero, not an invented delivery.
    expect(classifyDispatchResults(undefined)).toEqual({ delivered: 0, simulated: 0, channels: 0 });
  });
});
