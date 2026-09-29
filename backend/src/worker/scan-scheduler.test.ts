import { describe, it, expect } from "vitest";
import { prisma } from "../lib/prisma.js";
import { requireDb } from '../../tests/require-db.js';
import { scheduleScansByPolicy } from "./scan-scheduler.js";

// GAP8 (production readiness 2026-09-15): scan_freq policies were stored,
// rendered in the UI, and honored by NOTHING (the agent's 6h ticker was the
// only cadence). The scheduler now requests scans per policy cron, scoped by
// group + minimum criticality, one in-flight scan per device.
const uid = () => Math.random().toString(36).slice(2, 8);
let tenantId = '';
const deviceIds: string[] = [];
const policyIds: string[] = [];

async function dev(group: string, criticality: number) {
  let t = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!t) t = await prisma.tenant.create({ data: { name: 'default' } as any });
  tenantId = t.id;
  const d: any = await prisma.device.create({ data: { id: 'dev_sch_' + uid(), tenantId, hostname: 'sched-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality, group } as any });
  deviceIds.push(d.id);
  return d;
}
async function pol(config: any) {
  const p: any = await prisma.policy.create({ data: { tenantId, type: 'scan_freq', name: 'sched-test-' + uid(), enabled: true, configJson: JSON.stringify(config) } as any });
  policyIds.push(p.id);
  return p;
}

describe('scan_freq scheduler', () => {
  it('sweeps EVERY same-tenant policy (multi-cron tenants keep all cadences)', async () => {
    await requireDb('worker/scan-scheduler.test.ts');
    const group = 'ft-sch-multi-' + uid();
    const d = await dev(group, 4);
    // A matches (crit>=1), B is NEWER but requires crit 9 (no match). A
    // most-recent-wins collapse would sweep only B and schedule nothing.
    const a = await pol({ group, cron: '* * * * *', timezone: 'UTC', durationHours: 1, criticality: 1 });
    const b = await pol({ group, cron: '* * * * *', timezone: 'UTC', durationHours: 1, criticality: 9 });
    // Force B strictly newer (same-ms updatedAt ties would make the
    // collapse-order ambiguous and the test vacuous).
    await prisma.policy.update({ where: { id: b.id }, data: { name: 'sched-test-newer-' + uid() } as any });
    void a;
    await scheduleScansByPolicy();
    const mine: any = await prisma.scan.findMany({ where: { deviceId: d.id, policyId: { in: policyIds } } });
    expect(mine.length).toBeGreaterThanOrEqual(1);
  }, 20000);

  it('requests a scan for in-scope devices when the cron tick passed', async () => {
    await requireDb('worker/scan-scheduler.test.ts');
    const group = 'ft-sch-' + uid();
    const d = await dev(group, 4);
    await pol({ group, cron: '* * * * *', timezone: 'UTC', durationHours: 1 });
    const out = await scheduleScansByPolicy();
    expect(out.requested).toBeGreaterThanOrEqual(1);
    const s: any = await prisma.scan.findFirst({ where: { deviceId: d.id, status: 'requested' } });
    expect(s).toBeTruthy();
    // second tick: the open requested scan suppresses duplicates
    const out2 = await scheduleScansByPolicy();
    const open: any = await prisma.scan.findMany({ where: { deviceId: d.id, status: { in: ['requested', 'running'] } } });
    expect(open.length).toBe(1);
    void out2;
    // fresh COMPLETED scan newer than the last cron tick => nothing due
    await prisma.scan.update({ where: { id: s.id }, data: { status: 'completed', finishedAt: new Date(Date.now() + 5000) } as any });
    const out3 = await scheduleScansByPolicy();
    const open2: any = await prisma.scan.findMany({ where: { deviceId: d.id, status: { in: ['requested', 'running'] } } });
    expect(open2.length).toBe(0);
    void out3;
  }, 20000);

  it('honors group scope and minimum criticality', async () => {
    await requireDb('worker/scan-scheduler.test.ts');
    const group = 'ft-sch-' + uid();
    const low = await dev(group, 2);
    const high = await dev(group, 4);
    const other = await dev('ft-sch-other-' + uid(), 4);
    await pol({ group, cron: '* * * * *', timezone: 'UTC', durationHours: 1, criticality: 4 });
    await scheduleScansByPolicy();
    const a: any = await prisma.scan.findMany({ where: { deviceId: low.id } });
    const b: any = await prisma.scan.findMany({ where: { deviceId: other.id } });
    const c: any = await prisma.scan.findMany({ where: { deviceId: high.id } });
    expect(c.length).toBe(1); // positive control: in-scope device IS scheduled
    expect(a.length).toBe(0); // below min criticality
    expect(b.length).toBe(0); // different group
  }, 20000);

  it("group '*' covers every device", async () => {
    await requireDb('worker/scan-scheduler.test.ts');
    const d = await dev('ft-sch-any-' + uid(), 1);
    await pol({ group: '*', cron: '* * * * *', timezone: 'UTC', durationHours: 1, criticality: 1 });
    const out = await scheduleScansByPolicy();
    expect(out.requested).toBeGreaterThanOrEqual(1);
    const s: any = await prisma.scan.findMany({ where: { deviceId: d.id } });
    expect(s.length).toBe(1);
  }, 20000);
});
