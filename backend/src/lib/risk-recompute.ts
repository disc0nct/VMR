import { prisma } from './prisma.js';
import { findingRiskFor, isDetectorVuln, nextSlaDue, RISK_RECOMPUTABLE_STATUSES } from './finding-risk.js';

/** Measured operator-save cap: 5,000 rows, ten keyset pages of 500. This keeps
 * PUT latency bounded; a larger fleet is reconciled by the normal workers
 * instead of turning one form save into an unbounded scan. */
export const DEVICE_RISK_RECOMPUTE_CAP = 5000;
const PAGE_SIZE = 500;

export interface DeviceRiskRecomputeClient {
  finding: {
    findMany(args: any): Promise<any[]>;
    update(args: any): Promise<unknown>;
  };
}

export interface DeviceRiskRecomputeResult {
  status: 'ok';
  scanned: number;
  updated: number;
  unchanged: number;
  skipped: number;
  failed: number;
  deadlineTightened: number;
  deadlinePreserved: number;
  capReached: boolean;
}

/** Keyset, bounded recompute for one device. The caller invokes this AFTER the
 * context transaction commits, so a failure cannot roll back the operator's
 * saved context. Protected statuses are excluded by the query; detectors are
 * skipped again at the row boundary. */
export async function recomputeDeviceRisks(
  deviceId: string,
  options: { client?: DeviceRiskRecomputeClient; device: any; now?: Date },
): Promise<DeviceRiskRecomputeResult> {
  const client = options.client ?? (prisma as unknown as DeviceRiskRecomputeClient);
  const now = options.now ?? new Date();
  const out: DeviceRiskRecomputeResult = {
    status: 'ok', scanned: 0, updated: 0, unchanged: 0, skipped: 0, failed: 0,
    deadlineTightened: 0, deadlinePreserved: 0, capReached: false,
  };
  let lastId = '';
  let lastPageFull = false;
  while (out.scanned < DEVICE_RISK_RECOMPUTE_CAP) {
    const take = Math.min(PAGE_SIZE, DEVICE_RISK_RECOMPUTE_CAP - out.scanned);
    const rows = await client.finding.findMany({
      where: {
        deviceId,
        status: { in: [...RISK_RECOMPUTABLE_STATUSES] },
        ...(lastId ? { id: { gt: lastId } } : {}),
      },
      include: { vulnerability: true },
      take,
      orderBy: { id: 'asc' },
    });
    if (!rows.length) break;
    lastPageFull = rows.length === take;
    for (const finding of rows) {
      lastId = String(finding.id);
      out.scanned++;
      if (isDetectorVuln(finding.vulnerability)) { out.skipped++; continue; }
      const computed = findingRiskFor(finding.vulnerability, options.device, { now });
      const slaDue = nextSlaDue(finding.slaDue, computed.slaDue);
      if (finding.slaDue != null && Number.isFinite(new Date(finding.slaDue).getTime())) {
        if (slaDue.getTime() < new Date(finding.slaDue).getTime()) out.deadlineTightened++;
        else out.deadlinePreserved++;
      }
      const sameDue = finding.slaDue != null && new Date(finding.slaDue).getTime() === slaDue.getTime();
      if (finding.riskScore === computed.riskScore && sameDue) { out.unchanged++; continue; }
      try {
        await client.finding.update({ where: { id: finding.id }, data: { riskScore: computed.riskScore, slaDue } });
        out.updated++;
      } catch {
        out.failed++;
      }
    }
    if (rows.length < take) break;
  }
  // Exactly CAP eligible rows with no successor is NOT a truncated run: only
  // claim the cap when a one-row probe past the last scanned id finds more.
  out.capReached = false;
  if (out.scanned >= DEVICE_RISK_RECOMPUTE_CAP && lastPageFull) {
    const probe = await client.finding.findMany({
      where: {
        deviceId,
        status: { in: [...RISK_RECOMPUTABLE_STATUSES] },
        ...(lastId ? { id: { gt: lastId } } : {}),
      },
      take: 1,
      orderBy: { id: 'asc' },
    });
    out.capReached = probe.length > 0;
  }
  return out;
}
