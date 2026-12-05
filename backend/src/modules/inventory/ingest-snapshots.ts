// Pure inventory projections and plausibility helpers: ports/services
// snapshots, ecosystem-name normalization and hotfix coverage.
import { isDbAvailable, prisma } from '../../lib/prisma.js';

const DAY_MS = 86400000;
export { DAY_MS };

// Pip/npm case-insensitive normalization: PEP 503 / npm both treat names
// case-insensitively (`Django` == `django`). The agent may report `Django`
// from one interpreter and `django` from another in the same payload, and
// historic rows carry the original casing. Normalizing pip/npm names to
// lowercase at ingest reconciles `Django 2.2` + `django 4.2.30` to one row
// (newest version wins). Non-ecosystem software keeps its original case.
export function isEcosystemRow(vendor: unknown): boolean {
  const v = String(vendor || '').trim().toLowerCase();
  return v === 'pip' || v === 'npm';
}

export function normalizeEcosystemName(name: string, vendor: unknown): string {
  const raw = String(name || '');
  return isEcosystemRow(vendor) ? raw.trim().toLowerCase() : raw;
}

// ── Ports/services snapshots (latest-only retention) ─────────────────────
// The agent reports listening ports + running services every cycle
// (collectors.ports/services, plus the osquery enrichment collectors). The
// backend accepts them in the ingest schema but historically dropped them.
// They are now persisted as the LATEST snapshot on the Device row
// (portsJson/servicesJson): each ingest overwrites, nothing historical is
// kept, and a cycle that omits the collectors leaves the previous snapshot
// untouched (partial reporters must not wipe a good snapshot). Snapshots are
// entry-capped so a pathological host cannot bloat the row. Pure + exported
// for unit tests.
export const MAX_PORTS_SNAPSHOT = 500;
export const MAX_SERVICES_SNAPSHOT = 500;

export function pickPortsSnapshot(collectors: any): any[] | null {
  const cands = [collectors?.ports, collectors?.osquery?.ports];
  for (const c of cands) {
    if (Array.isArray(c)) return c.slice(0, MAX_PORTS_SNAPSHOT);
  }
  return null;
}

export function pickServicesSnapshot(collectors: any): any[] | null {
  const cands = [collectors?.services, collectors?.osquery?.services];
  for (const c of cands) {
    if (Array.isArray(c)) return c.slice(0, MAX_SERVICES_SNAPSHOT);
  }
  return null;
}

// ── Hotfix-coverage plausibility heuristic (live E2E finding) ─────────────
// A Windows host carrying many OS-build findings while reporting only a
// couple of KB rows means the collector is missing cumulatives (1507 RTM
// showed 1174 vulns vs 2 helper KBs; Win7 SP1 showed zero OS KBs). Rather
// than blocking ingest, the device payloads surface a structured warning the
// UI/ops can act on (fix the collector, don't trust "patched" appearance).
// Pure + exported for unit tests.
export interface HotfixCoverage {
  kbCount: number;
  openOsFindingCount: number | null; // null when not computed (list path)
  implausible: boolean;
  reason: string | null;
}

// Heuristic thresholds: any real Windows install has SOME QFE rows; a host
// with open OS findings (KB/CPE evidence) but fewer than 3 KBs is almost
// certainly under-collecting. Pure + exported for unit tests.
export function evaluateHotfixCoverage(
  os: string | null | undefined,
  kbCount: number,
  openOsFindingCount: number | null
): HotfixCoverage {
  const isWindows = String(os || '').toLowerCase().includes('win');
  if (!isWindows) return { kbCount, openOsFindingCount, implausible: false, reason: null };
  if (kbCount >= 3) return { kbCount, openOsFindingCount, implausible: false, reason: null };
  // < 3 KB rows on a Windows host: suspicious only when there is evidence of
  // OS-level exposure. List path passes null (finding counts not loaded);
  // device detail passes the real count.
  const osFindings = openOsFindingCount ?? 0;
  if (osFindings >= 20) {
    return {
      kbCount,
      openOsFindingCount,
      implausible: true,
      reason: `Only ${kbCount} KB hotfix${kbCount === 1 ? '' : 'es'} reported against ${osFindings} open OS findings — hotfix inventory is likely incomplete (collector may be missing cumulative updates).`,
    };
  }
  // No finding counts available (list path): still flag a total absence of
  // KB rows on a Windows host — no real install has zero QFE history.
  if (openOsFindingCount === null && kbCount === 0) {
    return {
      kbCount,
      openOsFindingCount,
      implausible: true,
      reason: 'Windows host reports zero KB hotfix rows — hotfix inventory is likely incomplete (collector may be missing cumulative updates).',
    };
  }
  return { kbCount, openOsFindingCount, implausible: false, reason: null };
}

// Batched hotfix-coverage computation for the device list. KB rows hide in
// names like "Update for Windows 10 (KB4480730)" — SQLite `contains` is
// case-insensitive LIKE but has no regex, so load the WINDOWS devices'
// software names and count with a real regex in JS. Linux devices are
// skipped (heuristic is Windows-only).
export async function hotfixCoverageForDevices(deviceIds: string[], osByDevice: Map<string, string>): Promise<Map<string, HotfixCoverage>> {
  const map = new Map<string, HotfixCoverage>();
  const winIds = deviceIds.filter((id) => String(osByDevice.get(id) || '').toLowerCase().includes('win'));
  for (const id of deviceIds) {
    if (!winIds.includes(id)) map.set(id, evaluateHotfixCoverage(osByDevice.get(id) || null, 0, null));
  }
  if (!winIds.length || !(await isDbAvailable())) return map;
  try {
    const nameRows: any[] = await prisma.software.findMany({
      where: { deviceId: { in: winIds } },
      select: { deviceId: true, name: true },
    });
    const kbByDevice = new Map<string, number>();
    for (const row of nameRows) {
      if (/\bKB\d{6,8}\b/i.test(String(row.name || ''))) {
        kbByDevice.set(row.deviceId, (kbByDevice.get(row.deviceId) || 0) + 1);
      }
    }
    const findingRows: any[] = await prisma.finding.groupBy({
      by: ['deviceId'],
      where: { deviceId: { in: winIds }, status: 'open', OR: [
        { vulnerability: { fixedVersion: { startsWith: 'KB' } } },
        { evidenceKind: { in: ['windows-os', 'correlation'] } },
      ] },
      _count: { id: true },
    }).catch(() => [] as any[]);
    const findingsByDevice = new Map<string, number>();
    for (const row of findingRows) findingsByDevice.set(row.deviceId, row._count?.id || 0);
    for (const id of winIds) {
      const os = osByDevice.get(id) || null;
      map.set(id, evaluateHotfixCoverage(os, kbByDevice.get(id) || 0, findingsByDevice.get(id) ?? null));
    }
  } catch { /* keep the per-device defaults computed above */ }
  return map;
}
