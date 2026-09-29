import { describe, it, expect, afterEach } from "vitest";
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

// WK-037: this file collected `deviceIds` and `policyIds` and never deleted
// anything, so every case left an ENABLED `scan_freq` policy behind in the shared
// per-run database (`fileParallelism: false` means every suite in the run shares
// one). `scan-scheduler.ts` reads them through its own `policyCovered` set, and
// the last case below creates a `group: '*'`, `criticality: 1` policy - which
// covers EVERY device in the tenant and therefore silently removes every device
// from the platform-default cadence path's eligibility. So one file's fixtures
// decided whether another file's cases ran at all: `wk036_default_cadence_claim`
// was blocked by exactly this, and had to leave a defensive query in its own
// fixture that refused with a message naming the leak.
//
// The teardown below is what `wk010_scan_claim.test.ts` already had, and the two
// cases at the bottom of this file are what it did not have: a positive control
// that the rows are really in the database, and an assertion that the teardown
// really removed them. A teardown nobody checks is a teardown that silently
// stops running - this campaign has already paid for exactly that in a removed
// hook.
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

/**
 * WK-037: delete what this file created, after every case.
 *
 * THE ORDER IS NOT COSMETIC. `Scan.device` is `onDelete: Cascade` and
 * `Scan.policyId` is a bare `String?` with no relation, so scans do not actually
 * block the policy delete - but the rows are removed explicitly anyway, because a
 * teardown whose correctness depends on a cascade nobody has verified is a
 * teardown that stops cleaning when a schema changes. `OperationRun` has no
 * relation to `Device` at all (its `targetId` is a plain column), so the claim
 * rows this file's dispatches take survive a device delete and are deleted by
 * `targetId` explicitly.
 *
 * NOTHING HERE IS `.catch()`-GUARDED, and that is the point of the difference from
 * `wk010`'s. A swallowed delete failure is a leaked row reported as a clean
 * teardown - the absence this row is about, one level down. If a delete cannot
 * happen, the run must be red. The one write that legitimately cannot be undone
 * is the audit trail (`scan.scheduled` / `scan.dispatch_claim_refused`), which
 * `lib/audit-chain-append-only.ts` refuses to delete under VITEST because a
 * mid-chain deletion is the tamper the hash chain exists to detect. Those rows
 * are left in place deliberately - the database is per-run and disposable, and
 * every device id this file creates is unique, so a leftover audit event can
 * never satisfy another case's `findMany`.
 *
 * The `default` TENANT is not deleted: `dev()` finds it by name and creates it
 * only if absent, and it is the row the provisioner seeds and every tenant
 * resolver looks up. Deleting it would break every later suite in the run.
 */
async function teardown() {
  const devices = deviceIds.splice(0);
  const policies = policyIds.splice(0);
  for (const id of devices) {
    await prisma.scan.deleteMany({ where: { deviceId: id } });
    await prisma.operationRun.deleteMany({ where: { targetId: id } });
  }
  for (const id of policies) {
    await prisma.policy.deleteMany({ where: { id } });
  }
  for (const id of devices) {
    await prisma.device.deleteMany({ where: { id } });
  }
}

describe('scan_freq scheduler', () => {
  // Wired to EVERY case in this file, including the two WK-037 cases below.
  afterEach(async () => { await teardown(); });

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

  // ---- WK-037: does the teardown above actually run, and does it actually delete? ----
  //
  // IT IS TWO CASES BECAUSE AN `afterEach` CANNOT OBSERVE ITSELF. A single case that
  // created a row and then asserted the row was gone would be asserting about a
  // teardown that has not happened yet at the point the assertion runs - it would
  // pass with no teardown at all. So the first case creates the rows, asserts they
  // are REALLY THERE (the positive control), and publishes their ids; the second
  // case, which runs after the first case's `afterEach` has fired, asserts they are
  // GONE. Delete the `afterEach` and the second case fails. Make the teardown body a
  // no-op and it fails too. That is the difference between a teardown that exists and
  // a teardown that runs, and this campaign has already shipped the second reading of
  // a teardown as a passing suite.
  //
  // The rows are the LEAKING shape specifically - an enabled `scan_freq` policy with
  // `group: '*'` and `criticality: 1` in the `default` tenant - because that is the
  // shape that covers another file's device and removes it from `policyCovered`. A
  // teardown proven only against a narrow policy would still be the teardown that
  // leaks the dangerous one.
  let leakedProbe: { device: string; policy: string } | null = null;

  it('WK-037 POSITIVE CONTROL: the rows a case creates are really in the database', async () => {
    await requireDb('worker/scan-scheduler.test.ts');
    const d = await dev('ft-sch-leak-' + uid(), 1);
    const p = await pol({ group: '*', cron: '* * * * *', timezone: 'UTC', durationHours: 1, criticality: 1 });
    leakedProbe = { device: d.id, policy: p.id };
    // Positive control FIRST and in the same case as the absence claim below. Without
    // it, "the policy is gone" is satisfied by a policy that was never created - which
    // is exactly what a teardown that throws on every call would produce, and it would
    // read as a passing leak test.
    expect(
      await prisma.policy.count({ where: { id: p.id } }),
      'the policy this case created is not in the database, so the next case\'s "it was ' +
        'deleted" assertion would be satisfied by a row that never existed',
    ).toBe(1);
    expect(await prisma.device.count({ where: { id: d.id } })).toBe(1);
  }, 20000);

  it('WK-037: the teardown deleted the previous case\'s rows, so no other file inherits them', async () => {
    await requireDb('worker/scan-scheduler.test.ts');
    const probe = leakedProbe;
    expect(
      probe,
      'the positive-control case did not run, so this case would assert nothing and pass ' +
        'for the wrong reason - it is the unfailable shape this campaign keeps finding',
    ).toBeTruthy();
    const { device, policy } = probe!;

    const survivors: string[] = [];
    if (await prisma.policy.count({ where: { id: policy } }) > 0) survivors.push(`policy ${policy}`);
    if (await prisma.device.count({ where: { id: device } }) > 0) survivors.push(`device ${device}`);
    if (await prisma.scan.count({ where: { deviceId: device } }) > 0) survivors.push(`scan rows for ${device}`);
    if (await prisma.operationRun.count({ where: { targetId: device } }) > 0) survivors.push(`claim rows for ${device}`);

    expect(
      survivors,
      `the teardown left ${survivors.join(', ')} behind. An enabled scan_freq policy with ` +
        `group='*' and criticality=1 covers EVERY device in its tenant, so scan-scheduler.ts ` +
        `adds another suite's devices to policyCovered and the platform-default cadence path ` +
        `then skips them - one file's fixtures deciding whether another file's cases run at all`,
    ).toEqual([]);
  }, 20000);
});
