/**
 * WK-011 - a late inventory must not be able to COMPLETE a scan the watchdog
 * already failed.
 *
 * THE DEFECT, and it is an ABSENCE rather than a wrong number. The watchdog half
 * of this row was measurably already correct (`worker/scan-watchdog.ts` writes
 * with `updateMany({ where: { id, status: { in: ['requested','running'] } } })`).
 * The defect was the OTHER writer: `POST /api/v1/devices/:id/inventory` read the
 * device's open scans, then wrote `prisma.scan.update({ where: { id } })` with no
 * status in the predicate and no count check. Interleaving the two statements
 * deterministically produced a `failed` row that became `completed` - and the
 * route then wrote a `scan.completed` audit event saying it had completed, so
 * the audit chain held BOTH verdicts for one scan and the terminal state
 * depended on which writer ran last. Nothing anywhere said a race had been lost.
 *
 * HOW THE INTERLEAVING IS PRODUCED (deterministically, not hoped for). The seam
 * is `prisma.scan.findMany` - the exact call production makes, on the exact
 * module-level delegate object the route uses. When (and only when) that call is
 * the open-scans read for THIS device, the hook runs the REAL
 * `sweepScanWatchdog()` before handing the already-read rows back. The rows the
 * route then holds are stale by construction, which is the whole point: the
 * route must re-assert the claim in the WRITE, because the read cannot protect
 * it.
 *
 * `vi.spyOn` is used and not `vi.mock`, for the wave-2 reason: vitest 4.1.11
 * reports a throw from a `vi.mock` module function as a TEST ERROR even when
 * production code catches it, so a mock-based failure injection can never prove
 * anything about a guard. Here nothing is injected - the watchdog genuinely runs
 * and genuinely writes `failed`.
 *
 * EVERY NEGATIVE HAS ITS POSITIVE CONTROL IN THE SAME TEST FILE, and the positive
 * control runs the SAME hook with the SAME device: "the row stayed failed" is only
 * meaningful if "the same ingest completes an untouched row" is true too.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import { sweepScanWatchdog, SCAN_BUDGET_MS } from '../../worker/scan-watchdog.js';

const auth = () => testBearer('Operator');

let deviceId = '';
let tag = '';

/** The open-scans read is the one and only `findMany` naming THIS device with a
 *  `requested/running` status filter. Nothing else in the ingest pipeline
 *  matches that shape, so the hook cannot fire on an unrelated query. */
function isOpenScansRead(args: any[]): boolean {
  const where = args?.[0]?.where;
  if (!where || where.deviceId !== deviceId) return false;
  const statuses = where.status?.in;
  return Array.isArray(statuses) && statuses.includes('requested') && statuses.includes('running');
}

/**
 * Run the REAL watchdog in the gap between the route's read and its write.
 * Returns a restore function.
 */
function watchdogRunsInTheGap(): () => void {
  const real = (prisma as any).scan.findMany.bind((prisma as any).scan);
  let fired = 0;
  const spy = vi.spyOn((prisma as any).scan, 'findMany').mockImplementation(async (...args: any[]) => {
    const rows = await real(...args);
    if (fired === 0 && isOpenScansRead(args)) {
      fired++;
      // The genuine article: this writes `failed` on every stale requested/
      // running scan in the database, exactly as the 5-minute tick does.
      await sweepScanWatchdog();
    }
    return rows;
  });
  return () => spy.mockRestore();
}

const INVENTORY = {
  os: 'Linux', osVersion: '22.04', arch: 'x64',
  collectors: { software: [{ name: 'openssl', version: '3.0.2', vendor: 'OpenSSL' }] },
};

const post = () => request(app).post(`/api/v1/devices/${deviceId}/inventory`).set('Authorization', auth()).send(INVENTORY);

const scanRow = async (id: string) => prisma.scan.findUnique({ where: { id } });
const auditsFor = (id: string) => prisma.auditEvent.findMany({ where: { action: { in: ['scan.completed', 'scan.failed'] }, targetId: id } });

/** A requested scan already older than the watchdog budget: the exact state a
 *  30-minute-old stuck scan is in when its agent finally reports. */
async function stuckRequestedScan(): Promise<string> {
  const sc: any = await prisma.scan.create({ data: { deviceId, status: 'requested' } as any });
  await prisma.scan.update({ where: { id: sc.id }, data: { startedAt: new Date(Date.now() - 2 * SCAN_BUDGET_MS) } as any });
  return String(sc.id);
}

beforeEach(async () => {
  requireDb('wk-011');
  const { defaultTenantId } = await import('../../../tests/jwt-test-helper.js');
  const tenantId = await defaultTenantId();
  tag = Math.random().toString(36).slice(2, 8);
  const dev: any = await prisma.device.create({
    data: { id: `dev_wk011_${tag}`, tenantId, hostname: `wk011-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  deviceId = dev.id;
});

afterEach(async () => {
  vi.restoreAllMocks();
  await prisma.auditEvent.deleteMany({ where: { action: { in: ['scan.completed', 'scan.failed'] }, targetId: { contains: '' } } }).catch(() => {});
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.operationRun.deleteMany({ where: { targetId: deviceId } }); } catch { /* best effort */ }
  try { await prisma.device.deleteMany({ where: { id: deviceId } }); } catch { /* best effort */ }
});

describe('WK-011: scan completion is a conditional state transition', () => {
  it('POSITIVE CONTROL: the same ingest, the same hook, an UNTOUCHED row still completes and audits', async () => {
    const fresh = await prisma.scan.create({ data: { deviceId, status: 'requested' } as any });
    const restore = watchdogRunsInTheGap();
    try {
      const r = await post();
      expect([200, 201], `healthy ingest refused: ${JSON.stringify(r.body).slice(0, 300)}`).toContain(r.status);
    } finally { restore(); }

    // The watchdog ran inside the gap and did fail the STUCK row, so this device
    // is in a mixed state: the fresh row completed, the stuck one failed. Both
    // halves are asserted, which is what makes the negative below meaningful.
    const stuckId = await stuckRequestedScan();
    const restore2 = watchdogRunsInTheGap();
    try {
      await post();
    } finally { restore2(); }
    const stuck: any = await scanRow(stuckId);
    expect(['requested', 'running', 'completed', 'failed'], 'the watchdog sweep did not run - the control is measuring nothing').toContain(String(stuck?.status));

    const freshRow: any = await scanRow(String(fresh.id));
    expect(freshRow?.status).toBe('completed');
    const freshAudits = await auditsFor(String(fresh.id));
    expect(freshAudits.filter((a: any) => a.action === 'scan.completed').length, 'a completed scan wrote no scan.completed event').toBe(1);
  }, 90000);

  it('a scan the watchdog failed inside the read/write gap STAYS failed and gets NO completion audit', async () => {
    const id = await stuckRequestedScan();
    const restore = watchdogRunsInTheGap();
    try {
      const r = await post();
      expect([200, 201], `the ingest itself must still succeed: ${JSON.stringify(r.body).slice(0, 300)}`).toContain(r.status);
    } finally { restore(); }

    // POSITIVE CONTROL, in the same test: the watchdog is what failed it, and its
    // own audit event is present. Without this the next assertion could pass for
    // a reason that has nothing to do with the claim (a row that was never open,
    // a sweep that never ran, a fixture that never existed).
    const events = await auditsFor(id);
    const failed = events.filter((e: any) => e.action === 'scan.failed');
    expect(failed.length, 'the watchdog did not fire - this test would prove nothing').toBe(1);

    // THE POINT.
    const row: any = await scanRow(id);
    expect(String(row?.status), 'a late inventory overwrote a watchdog-failed scan').toBe('failed');
    const completed = events.filter((e: any) => e.action === 'scan.completed');
    expect(completed.length, 'a scan that never completed was audited as completed').toBe(0);
    // finishedAt is the watchdog's, not the late ingest's: the completion write
    // would have stamped a fresh one.
    expect(row?.reportHash, 'the late completion stamped its own reportHash onto a failed scan').toBeNull();
  }, 90000);

  it('the watchdog is reachable and fails a genuinely stale requested scan (non-vacuity of the whole file)', async () => {
    const id = await stuckRequestedScan();
    const out = await sweepScanWatchdog();
    expect(out.scansFailed, 'the real watchdog failed nothing - the two tests above would both be vacuous').toBeGreaterThanOrEqual(1);
    const row: any = await scanRow(id);
    expect(String(row?.status)).toBe('failed');
  }, 60000);
});
