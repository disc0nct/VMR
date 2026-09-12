import { Router } from 'express';
import { z } from 'zod';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeRiskScore, computeSlaDue } from '../../lib/risk.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, isSqliteUrl } from '../../lib/db.js';
import { matchesVuln, buildAliasIndex, candidateVulns, compareVersions } from '../../lib/version.js';
import { epssToExploitScore } from '../intel/epss.js';
// EPSS -> exploitMaturity (0-10 scale): null/unknown stays undefined so
// scoring falls back to the KEV/hasExploit defaults (no regression).
const epssMaturity = (v: any): number | undefined =>
  (v && typeof v.epss === 'number' ? epssToExploitScore(v.epss) : undefined);
import { storeEvidence } from '../report/evidence.js';
import { signCommand, serverPublicKeyB64, revokeDeviceCert } from '../../lib/pki.js';
import { getLanUrls, backendPort } from '../../lib/net.js';
import { capArray } from '../../lib/cap.js';
import { evaluateProvisionStreak, parseProvisionBlock, provisionHealthOf } from '../../lib/provision-health.js';

// Advertised server addresses for agent failover (same source as /agent/server-urls).
function lanServerUrls(): string[] {
  try {
    return getLanUrls(backendPort()).urls.map(u => u.url);
  } catch {
    return [];
  }
}
import { waitForCommands, pushCommands } from '../../lib/realtime.js';
// Real-time liveness registry (instant online/offline) — see lib/liveness.ts.
import { markAlive, markOfflineNow, isLive, startLivenessSweeper, OFFLINE_AFTER_MS } from '../../lib/liveness.js';

// Liveness sweeper: flips Agent.status active<->offline every 15s based on
// the real-time registry (and starts once at import — routes load in prod
// before the first request). Skipped under vitest via NODE_ENV=test.
if (process.env.NODE_ENV !== 'test') startLivenessSweeper();
// Canonical activation predicate (shared lib) — lifecycle/routes.ts re-exports it.
import { exceptionActiveState } from '../lifecycle/routes.js';

// Finding states a fresh ingest may REOPEN onto the same row when the
// vulnerability is seen again. Dismissed stays dismissed (operator decision);
// open-ish states are already tracked and skipped. Shared by the trivy
// discovery block and the alias-correlation block below.
export const FINDING_REOPENABLE_STATUSES: ReadonlySet<string> = new Set(['verified_fixed', 'failed']);

// Reopen a previously resolved correlation finding whose package STILL
// version-matches the vulnerability (regression after a verify). Reuses the
// same row (the @@unique(deviceId, vulnerabilityId) guarantee), refreshes
// risk/SLA/evidence, and stamps reopenedAt. Returns true when it reopened.
export async function reopenCorrelationFinding(existing: any, vuln: any, software: any, device: any): Promise<boolean> {
  if (!existing || !FINDING_REOPENABLE_STATUSES.has(String(existing.status))) return false;
  try {
    const risk = computeRiskScore({ cvss: vuln.cvss, isKev: vuln.kev, criticality: device.criticality || 3, exploitMaturity: epssMaturity(vuln) });
    const slaDue = computeSlaDue(risk, vuln.kev, vuln.cvss);
    const evidence: any = {
      software,
      matchedAlias: true,
      cpe: (software as any)?.cpe || `${(software as any)?.name} ${(software as any)?.version}`,
      fixedVersion: vuln.fixedVersion,
      reopenedAt: new Date().toISOString(),
    };
    await prisma.finding.update({
      where: { id: existing.id },
      data: {
        status: 'open',
        riskScore: risk,
        slaDue,
        lastSeen: new Date(),
        evidenceJson: (isSqliteUrl() ? JSON.stringify(evidence) : evidence) as any,
      } as any,
    });
    return true;
  } catch { return false; }
}

export const inventoryRouter = Router();

const DAY_MS = 86400000;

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

// One-shot reconciliation for existing duplicate rows: case-insensitive
// grouping per device+ecosystem (vendor lower + name lower) for pip/npm rows;
// keep the row with the highest version (compareVersions), delete the rest.
// Returns { groups, removed }. Safe to run repeatedly (idempotent).
export async function reconcileDuplicateSoftware(): Promise<{ groups: number; removed: number }> {
  const out = { groups: 0, removed: 0 };
  if (!(await isDbAvailable())) return out;
  try {
    const rows: any[] = await prisma.software.findMany({ select: { id: true, deviceId: true, name: true, version: true, vendor: true } });
    const byKey = new Map<string, any[]>();
    for (const r of rows) {
      if (!isEcosystemRow((r as any).vendor)) continue;
      const key = `${r.deviceId}\u0000${String((r as any).vendor || '').toLowerCase()}\u0000${String(r.name || '').toLowerCase()}`;
      const arr = byKey.get(key);
      if (arr) arr.push(r);
      else byKey.set(key, [r]);
    }
    for (const [, group] of byKey) {
      if (group.length < 2) continue;
      // Keep the highest version; ties keep the first row.
      let keep = group[0];
      for (const cand of group.slice(1)) {
        try {
          if (compareVersions(String(cand.version || '0'), String(keep.version || '0')) > 0) keep = cand;
        } catch { /* keep current on compare failure */ }
      }
      const dropIds = group.filter((r: any) => r.id !== keep.id).map((r: any) => r.id);
      if (!dropIds.length) continue;
      // Normalize the keeper's name to lowercase so future ingests match exactly.
      try {
        const lowerName = String(keep.name || '').toLowerCase();
        if (keep.name !== lowerName) {
          await prisma.software.update({ where: { id: keep.id }, data: { name: lowerName } }).catch(() => {});
        }
      } catch {}
      await prisma.software.deleteMany({ where: { id: { in: dropIds } } }).catch(() => {});
      out.groups++;
      out.removed += dropIds.length;
    }
  } catch { /* reconciliation must never throw */ }
  return out;
}

// Boot-time sweep (skipped under vitest): existing fleets may already carry
// `Django` + `django` rows from before normalization. One fire-and-forget pass
// at import heals them; the exported function above remains the one-shot path
// for ops/scripts.
if (process.env.NODE_ENV !== 'test') {
  void (async () => {
    try { await reconcileDuplicateSoftware(); } catch {}
  })();
}

// SOAR-ready lifecycle shape on every device payload: {state, daysSinceEol,
// osBuild, exception}. exception is the ACTIVE exception (unexpired + quorum)
// or null — expired/pending rows stay history, never surfaced as active.
function deviceLifecyclePayload(d: any, excRow: any | null): any {
  const now = Date.now();
  let exception: any = null;
  if (excRow && exceptionActiveState(excRow, now).active) {
    exception = {
      state: excRow.state,
      expiresAt: new Date(excRow.expiresAt).toISOString(),
      daysLeft: Math.max(0, Math.ceil((new Date(excRow.expiresAt).getTime() - now) / DAY_MS)),
    };
  }
  return {
    state: d.lifecycleState ?? 'unknown',
    daysSinceEol: d.daysSinceEol ?? null,
    osBuild: d.osBuild ?? null,
    exception,
  };
}

// Fallback (DB-down) shape: no lifecycle/exception data exists in memory, but
// the object contract is unconditional — `unknown` is the truthful member of
// the 6-state vocabulary for "no lifecycle data", so consumers never null-guard.
function fallbackLifecyclePayload(d: any): any {
  return { state: 'unknown', daysSinceEol: null, osBuild: d?.osBuild ?? null, exception: null };
}

// Pending-reboot derivation: the LATEST task result for the device decides.
// A latest result with exitCode 3010 / rebootRequired=true means the agent
// installed something that still needs a restart; any newer non-reboot
// result (or no result at all) clears it — absent reboot evidence the flag
// is false. Shape: { flag, since, source }.
function emptyPendingReboot(): { flag: boolean; since: string | null; source: any } {
  return { flag: false, since: null, source: null };
}

// Merge task-derived 3010 reboot evidence with the agent-collector signal
// (Device.pendingRebootJson). Either source being positive sets the flag;
// `since` = earliest positive timestamp; both sources ride along in `source`
// so the UI can show WHY. `reason` is a flat human string (UI convenience).
// Pure + exported for unit tests.
export function mergeReboot(taskDerived: { flag: boolean; since: string | null; source: any } | undefined, agentJson: any): { flag: boolean; since: string | null; source: any; reason: string | null } {
  let agent: any = null;
  try {
    agent = typeof agentJson === 'string' ? JSON.parse(agentJson) : agentJson;
  } catch { agent = null; }
  const agentFlag = !!(agent && agent.flag === true);
  const taskFlag = !!(taskDerived && taskDerived.flag === true);
  if (!agentFlag && !taskFlag) return { flag: false, since: null, source: null, reason: null };
  const sincandidates = [taskDerived?.since, agent?.since].filter((s: any): s is string => typeof s === 'string' && !Number.isNaN(new Date(s).getTime()));
  const since = sincandidates.length ? sincandidates.sort((a: string, b: string) => new Date(a).getTime() - new Date(b).getTime())[0] : null;
  const agentReasons: string[] = agentFlag ? (Array.isArray(agent?.reasons) ? agent.reasons.map(String) : []) : [];
  const reason = taskFlag
    ? 'a remediation result reported exit code 3010 / reboot required'
    : agentReasons.join('; ') || 'the agent reported OS reboot-pending signals';
  return {
    flag: true,
    since,
    source: {
      taskDerived: taskFlag ? (taskDerived!.source ?? true) : null,
      agentCollector: agentFlag ? { reasons: agentReasons, since: agent?.since || null } : null,
    },
    reason,
  };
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

// Parse a stored snapshot back to an array (sqlite keeps a JSON string,
// postgres a Json value). Never throws — unparseable/missing → [].
export function parseSnapshotJson(raw: unknown): any[] {
  try {
    if (raw === null || raw === undefined) return [];
    const v = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return Array.isArray(v) ? v : [];
  } catch { return []; }
}

function pendingRebootFromTasks(newestFirst: any[]): { flag: boolean; since: string | null; source: any } {
  const withResult = (newestFirst || [])
    .map((t: any) => {
      let rj: any = {};
      try { rj = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson) : (t.resultJson || {}); } catch { rj = {}; }
      return { t, rj };
    })
    .filter((x: any) => x.rj && (x.rj.exitCode !== undefined || x.rj.rebootRequired !== undefined));
  if (!withResult.length) return emptyPendingReboot();
  const latest = withResult[0];
  const exit = Number(latest.rj.exitCode);
  if (!(exit === 3010 || latest.rj.rebootRequired === true)) return emptyPendingReboot();
  const updatedAt = latest.t.updatedAt instanceof Date ? latest.t.updatedAt.toISOString() : latest.t.updatedAt;
  return {
    flag: true,
    since: updatedAt || null,
    source: { taskId: latest.t.id, action: latest.t.action, exitCode: Number.isFinite(exit) ? exit : null },
  };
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
        { evidenceJson: { contains: '"cpe":' } as any },
        { evidenceJson: { contains: '"os":' } as any },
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

async function pendingRebootForDevices(deviceIds: string[]): Promise<Map<string, { flag: boolean; since: string | null; source: any }>> {
  const map = new Map<string, { flag: boolean; since: string | null; source: any }>();
  for (const id of deviceIds) map.set(id, emptyPendingReboot());
  if (!deviceIds.length) return map;
  if (await isDbAvailable()) {
    try {
      const rows: any[] = await prisma.remediationTask.findMany({
        where: { deviceId: { in: deviceIds } },
        select: { id: true, deviceId: true, action: true, updatedAt: true, resultJson: true },
        orderBy: { updatedAt: 'desc' },
      });
      const byDevice = new Map<string, any[]>();
      for (const r of rows) {
        if (!byDevice.has(r.deviceId)) byDevice.set(r.deviceId, []);
        byDevice.get(r.deviceId)!.push(r);
      }
      for (const [id, tasks] of byDevice) map.set(id, pendingRebootFromTasks(tasks));
      return map;
    } catch { /* fall through to the memory store */ }
  }
  try {
    const remMod: any = await import('../remediation/routes.js');
    const mem: any[] = (remMod.remediationRouter as any)?.memoryTasks || [];
    const byDevice = new Map<string, any[]>();
    for (const t of mem) {
      if (!deviceIds.includes(t.deviceId)) continue;
      if (!byDevice.has(t.deviceId)) byDevice.set(t.deviceId, []);
      byDevice.get(t.deviceId)!.push(t);
    }
    for (const [id, tasks] of byDevice) {
      tasks.sort((a: any, b: any) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
      map.set(id, pendingRebootFromTasks(tasks));
    }
  } catch {}
  return map;
}

// Remove a device from the in-memory fallback store (used when the DB is down
// and by the remediation result hook after a confirmed agent uninstall).
export async function deleteFallbackDevice(deviceId: string): Promise<{ deleted: boolean; softwareRemoved: number }> {
  const idx = devices.findIndex(d => d.id === deviceId);
  if (idx < 0) return { deleted: false, softwareRemoved: 0 };
  devices.splice(idx, 1);
  const swBefore = softwareDb.length;
  for (let i = softwareDb.length - 1; i >= 0; i--) {
    if (softwareDb[i].deviceId === deviceId) softwareDb.splice(i, 1);
  }
  try {
    const remMod: any = await import('../remediation/routes.js');
    const tasks: any[] = (remMod.remediationRouter as any)?.memoryTasks || [];
    for (let i = tasks.length - 1; i >= 0; i--) {
      if (tasks[i].deviceId === deviceId) tasks.splice(i, 1);
    }
  } catch {}
  return { deleted: true, softwareRemoved: swBefore - softwareDb.length };
}

// Fallback in-memory stores ONLY when DB is not available (Windows without `prisma migrate`)
// Real data is in Prisma (sqlite file:./dev.db or postgres). This fallback is empty after startup and populated only if DB unreachable.
const devices: any[] = [];
const softwareDb: any[] = [];
let fallbackSeeded = false;
async function ensureFallbackSeeded() {
  if (fallbackSeeded || await isDbAvailable()) return;
  if (devices.length) return;
  fallbackSeeded = true;
  // Minimal fallback for demo without DB (should not happen after `npm run seed` with sqlite)
  devices.push(
    { id: 'dev_001', tenantId: 't_default', hostname: 'WKS-012', os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'workstations', ip: '10.0.1.12' },
    { id: 'dev_002', tenantId: 't_default', hostname: 'SRV-DB01', os: 'Windows', osVersion: 'Server 2019', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.20' },
    { id: 'dev_003', tenantId: 't_default', hostname: 'ubuntu-web01', os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64', criticality: 3, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.31' },
  );
  softwareDb.push(
    { deviceId: 'dev_001', name: 'Chrome', version: '120.0.0.0', vendor: 'Google', cpe: 'cpe:2.3:a:google:chrome:120.0.0.0:*:*:*:*:*:*:*' },
    { deviceId: 'dev_003', name: 'openssl', version: '3.0.2', vendor: 'OpenSSL', cpe: 'cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*' },
  );
}

inventoryRouter.get('/', async (req, res) => {
  const group = req.query.group as string | undefined;
  const data = await withDb(async () => {
    const where: any = {};
    const qRaw = String(req.query.q ?? '').trim();
    // Devices list search (live E2E: only findings had `q` — operators type
    // a hostname into the one search box they can see). Matches hostname,
    // group, or os (case-insensitive on sqlite LIKE).
    if (qRaw) where.OR = [{ hostname: { contains: qRaw } }, { group: { contains: qRaw } }, { os: { contains: qRaw } }];
    // Get default tenant
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (tenant) where.tenantId = tenant.id;
    if (group) where.group = group;
    const devs = await prisma.device.findMany({ where, orderBy: { lastSeen: 'desc' }, include: { agent: true } });
    // Lifecycle payloads: one batched query for all active exceptions (no N+1).
    const tenantIdForLifecycle = tenant?.id;
    const excRows: any[] = await prisma.eolException.findMany({ where: tenantIdForLifecycle ? { tenantId: tenantIdForLifecycle } : {} });
    const excByDevice = new Map(excRows.map((e: any) => [e.deviceId, e]));
    // Pending-reboot flags: one batched task query for all listed devices.
    const rebootByDevice = await pendingRebootForDevices(devs.map((d: any) => d.id));
    // Hotfix-coverage plausibility (Windows hosts): batched KB-row + finding counts.
    const hotfixByDevice = await hotfixCoverageForDevices(devs.map((d: any) => d.id), new Map(devs.map((d: any) => [d.id, d.os])));
    // Compute online/offline: real-time liveness registry (fresh beat within
    // 90s = online), falling back to the DB lastHeartbeat when the registry
    // is cold (backend restart). Sweeper keeps Agent.status in sync.
    const now = Date.now();
    const devicesWithStatus = devs.map((d: any) => {
      const hb = d.agent?.lastHeartbeat ? new Date(d.agent.lastHeartbeat).getTime() : 0;
      const ageMs = hb ? now - hb : Infinity;
      const isOnline = isLive(d.id, d.agent?.lastHeartbeat, now);
      return {
        ...d,
        ip: d.agent?.ipAddress,
        online: isOnline,
        lastHeartbeat: d.agent?.lastHeartbeat?.toISOString() || null,
        heartbeatAgeSeconds: hb ? Math.round(ageMs / 1000) : null,
        lifecycle: deviceLifecyclePayload(d, excByDevice.get(d.id) || null),
        pendingReboot: mergeReboot(rebootByDevice.get(d.id), d.pendingRebootJson),
        hotfixCoverage: hotfixByDevice.get(d.id) || null,
        provisionHealth: provisionHealthOf(d.agent),
      };
    });
    const onlineCount = devicesWithStatus.filter((d: any) => d.online).length;
    return { devices: devicesWithStatus, total: devs.length, online: onlineCount, offline: devs.length - onlineCount, source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const filtered = group ? devices.filter(d => d.group === group) : devices;
    const withLifecycle = filtered.map((d: any) => ({ ...d, lifecycle: fallbackLifecyclePayload(d) }));
    return { devices: withLifecycle, total: filtered.length, source: 'fallback' };
  });
  res.json(data);
});

inventoryRouter.get('/:id', async (req, res) => {
  const data = await withDb(async () => {
    const d: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: true, software: true } });
    if (!d) return null;
    const sw = await prisma.software.findMany({ where: { deviceId: d.id } });
    const exc: any = await prisma.eolException.findUnique({ where: { deviceId: d.id } });
    // Same online rule as the list endpoint (real-time liveness: fresh beat
    // within 90s; DB lastHeartbeat fallback). The detail payload previously
    // omitted `online` entirely, so the device page derived status from the
    // (hourly) inventory lastSeen and disagreed with the devices list
    // (green dot vs "Offline" label).
    const hb = d.agent?.lastHeartbeat ? new Date(d.agent.lastHeartbeat).getTime() : 0;
    const hbAgeMs = hb ? Date.now() - hb : Infinity;
    const isOnline = isLive(d.id, d.agent?.lastHeartbeat);
    const rebootTaskDerived = await pendingRebootForDevices([d.id]);
    const hotfix = await hotfixCoverageForDevices([d.id], new Map([[d.id, d.os]]));
    // Scanner-says-patched context (live E2E lesson): a package can be
    // installed with NO open findings because the host's trivy run reported
    // it clean (Ubuntu backports) — without that context an analyst may
    // re-flag it manually. Count resolved-finding evidence per package name.
    const resolvedRows = await prisma.finding.findMany({
      where: { deviceId: d.id, status: { in: ['verified_fixed', 'dismissed'] } },
      select: { evidenceJson: true },
      take: 2000,
    }).catch(() => [] as any[]);
    const patchedNames = new Set<string>();
    for (const row of resolvedRows) {
      let ev: any = row.evidenceJson;
      try { ev = typeof ev === 'string' ? JSON.parse(ev) : ev; } catch { continue; }
      const n = String(ev?.software?.name || ev?.pkg || ev?.package || '').toLowerCase();
      if (n) patchedNames.add(n);
    }
    return { device: { ...d, ip: d.agent?.ipAddress, online: isOnline, lastHeartbeat: d.agent?.lastHeartbeat?.toISOString() || null, heartbeatAgeSeconds: hb ? Math.round(hbAgeMs / 1000) : null, lifecycle: deviceLifecyclePayload(d, exc), pendingReboot: mergeReboot(rebootTaskDerived.get(d.id), d.pendingRebootJson), hotfixCoverage: hotfix.get(d.id) || null, ports: parseSnapshotJson((d as any).portsJson), services: parseSnapshotJson((d as any).servicesJson), provisionHealth: provisionHealthOf(d.agent) }, software: sw, scannerPatchedNames: [...patchedNames], source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find(x => x.id === req.params.id);
    if (!d) return null;
    const sw = softwareDb.filter(s => s.deviceId === d.id);
    return { device: { ...d, lifecycle: fallbackLifecyclePayload(d), ports: [], services: [] }, software: sw, scannerPatchedNames: [], source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Device not found', code: 'NOT_FOUND' });
  res.json(data);
});

const inventorySchema = z.object({
  hostname: z.string().optional(),
  os: z.string(),
  osVersion: z.string(),
  osBuild: z.string().max(128).optional(),
  arch: z.string().optional(),
  criticality: z.number().min(1).max(4).optional(),
  ipAddress: z.string().nullable().optional(),
  // Build-stamped agent version (ldflags) — persisted to Agent.version so the
  // fleet view tracks self-updates. Optional: old agents omit it.
  agentVersion: z.string().max(32).optional(),
  collectors: z.object({
    software: z.array(z.object({ name: z.string(), version: z.string(), vendor: z.string().optional(), cpe: z.string().optional(), arch: z.string().max(32).optional() })).optional(),
    ports: z.array(z.record(z.any())).optional(),
    services: z.array(z.record(z.any())).optional(),
    // Optional enrichment collectors (gracefully skipped when absent)
    // kev is nullable: some agents/replays emit kev:null (no KEV info) — that
    // is a valid "unknown", not a schema violation (400s killed a real ingest).
    trivy: z.array(z.object({
      cve: z.string(), pkg: z.string().optional(), installed: z.string().optional(), fixed: z.string().optional(),
      cvss: z.number().nullable().optional(), severity: z.string().optional(), title: z.string().optional(), target: z.string().optional(),
      kev: z.boolean().nullable().optional(), // agent-side CISA KEV cache flag (offline catalog)
      description: z.string().optional(), // full trivy Description (NVD text); title is the one-line summary
    })).optional(),
    // Package-manager capability facts (agent-reported install tooling):
    // { winget: true, choco: false, dism: true, apt: true, ... }. Stored on
    // the Agent row; pkg_update create/schedule consults it so a Windows
    // host with no winget/choco gets a KB-gate-style refusal instead of a
    // doomed task that "succeeds" with CommandNotFound stdout (live E2E).
    // Partial maps merge with stored facts (agents report incrementally).
    managers: z.record(z.boolean()).optional(),
    osquery: z.object({
      software: z.array(z.record(z.any())).optional(),
      ports: z.array(z.record(z.any())).optional(),
      services: z.array(z.record(z.any())).optional(),
    }).passthrough().optional(),
    // Agent OS-level pending-reboot signal (Windows CBS/WUAU keys, Linux
    // /var/run/reboot-required). Shape from agent pendingRebootResult():
    // { pending: boolean, reasons: string[], details: object }.
    pendingReboot: z.object({
      pending: z.boolean(),
      reasons: z.array(z.string()).optional(),
      details: z.record(z.any()).optional(),
    }).passthrough().optional(),
  }).optional(),
});

// Extracted ingest core: the full inventory pipeline (software upsert,
// alias-correlation, trivy ingest, resolvers, audits, auto-rem triggers) for
// one device. Returns exactly what POST /:id/inventory returned inline
// (null = unknown device, mapped to 404 by the route). Shared by the sync
// request path below and the async ingest worker (worker/ingest-queue.js).
// Pure extraction: no ingest semantics changed.
export async function processInventoryJob(deviceId: string, body: any): Promise<any> {
  // Local aliases keep the extracted body verbatim: it historically read
  // req.params.id / parsed.data from the route closure.
  const req = { params: { id: deviceId } } as any;
  const parsed = { data: body } as any;
  const result = await withDb(async () => {
    const dev: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: { select: { lastHeartbeat: true } } } });
    if (!dev) return null;
    const updated = await prisma.device.update({
      where: { id: req.params.id },
      data: {
        lastSeen: new Date(),
        ...(parsed.data.hostname ? { hostname: parsed.data.hostname } : {}),
        ...(parsed.data.os ? { os: parsed.data.os } : {}),
        ...(parsed.data.osVersion ? { osVersion: parsed.data.osVersion } : {}),
        ...(parsed.data.osBuild ? { osBuild: parsed.data.osBuild } : {}),
        ...(parsed.data.arch ? { arch: parsed.data.arch } : {}),
        ...(parsed.data.criticality ? { criticality: parsed.data.criticality } : {}),
      },
    });
    // Vulns still version-matched by current software (correlation truth) —
    // filled by the correlation block, read by the version-compare resolver
    // that runs after the trivy block.
    const matchedVulnIds = new Set<string>();
    // Multi-feed validation: CVEs the scanner reported THIS payload. The
    // correlation block consults this before creating alias-only findings —
    // a scanner-confirmed CVE cannot be a version-parse false positive, and a
    // CVE trivy (with its Ubuntu-aware data) explicitly does NOT report is
    // suppressed as a likely FP unless no fixedVersion is known.
    const trivyReportedCves = new Set<string>(
      ((parsed.data.collectors as any)?.trivy || [])
        .filter((t: any) => t?.cve && /^CVE-/i.test(String(t.cve)))
        .map((t: any) => String(t.cve).toUpperCase())
    );
    // Package-manager capability facts: merged into the Agent row so the
    // pkg_update gate can refuse doomed Windows tasks (no winget/choco) the
    // way the KB gate refuses uncached MSUs. Partial maps merge with stored
    // facts (agents report incrementally); explicit false clears a stale true.
    try {
      const incoming = (parsed.data.collectors as any)?.managers;
      if (incoming && typeof incoming === 'object' && !Array.isArray(incoming)) {
        const stored: Record<string, boolean> = {};
        try {
          const dev = await prisma.device.findUnique({ where: { id: updated.id }, include: { agent: true } });
          const prev = (dev as any)?.agent?.managersJson;
          Object.assign(stored, typeof prev === 'string' ? JSON.parse(prev) : (prev || {}));
        } catch {}
        for (const [k, v] of Object.entries(incoming)) {
          if (typeof v === 'boolean' && /^[A-Za-z0-9._-]{1,32}$/.test(k)) stored[k] = v;
        }
        await prisma.agent.upsert({
          where: { deviceId: updated.id },
          update: { managersJson: JSON.stringify(stored) },
          create: { deviceId: updated.id, version: '0.1.0', status: 'active', managersJson: JSON.stringify(stored) },
        });
      }
    } catch (e) {
      console.warn('[inventory] managers merge failed', String(e).slice(0, 150));
    }
    // Agent-collector pending-reboot signal: persisted on the Device so the
    // UI can distinguish OS-level "reboot pending" (collector keys) from
    // task-derived 3010 evidence. Absent collector -> null (no signal this
    // cycle; the task-derived path still applies).
    const agentReboot = (parsed.data.collectors as any)?.pendingReboot;
    const rebootPersist = (() => {
      if (!agentReboot || typeof agentReboot !== 'object') return {};
      const flag = agentReboot.pending === true;
      const reasons = Array.isArray(agentReboot.reasons) ? agentReboot.reasons.map(String).slice(0, 10) : [];
      const since = typeof agentReboot.since === 'string' ? agentReboot.since : new Date().toISOString();
      const value = isSqliteUrl() ? JSON.stringify({ flag, since, source: 'agent-collector', reasons }) : { flag, since, source: 'agent-collector', reasons };
      return { pendingRebootJson: value as any };
    })();
    await prisma.device.update({ where: { id: updated.id }, data: rebootPersist }).catch(() => {});
    // Ports/services latest-snapshot persistence (see helpers above). Only
    // cycles that actually carry the collectors overwrite the snapshot.
    try {
      const collectorsBag = (parsed.data.collectors as any) || {};
      const portsSnap = pickPortsSnapshot(collectorsBag);
      const servicesSnap = pickServicesSnapshot(collectorsBag);
      const netPersist: any = {};
      if (portsSnap) netPersist.portsJson = isSqliteUrl() ? JSON.stringify(portsSnap) : portsSnap;
      if (servicesSnap) netPersist.servicesJson = isSqliteUrl() ? JSON.stringify(servicesSnap) : servicesSnap;
      if (Object.keys(netPersist).length) {
        await prisma.device.update({ where: { id: updated.id }, data: netPersist }).catch(() => {});
      }
    } catch (e) {
      console.warn('[inventory] ports/services snapshot failed', String(e).slice(0, 150));
    }
    if (parsed.data.collectors?.software) {
      for (const s of parsed.data.collectors.software) {
        const arch = typeof (s as any).arch === 'string' && (s as any).arch.trim() ? String((s as any).arch).slice(0, 32) : undefined;
        // Pip/npm normalization: lowercase the name so `Django` and `django`
        // reconcile to one row. Non-ecosystem software keeps original case.
        const normName = normalizeEcosystemName(String((s as any).name || ''), (s as any).vendor);
        const eco = isEcosystemRow((s as any).vendor);
        let existing: any = null;
        if (eco) {
          // Case-insensitive lookup for ecosystem rows (heals historic mixed-case rows).
          const candidates: any[] = await prisma.software.findMany({ where: { deviceId: updated.id } });
          const want = normName.toLowerCase();
          const matches = candidates.filter((c: any) => String(c.name || '').toLowerCase() === want);
          if (matches.length) {
            // Multiple historic duplicates in one device: keep newest, drop rest now.
            let keep = matches[0];
            for (const cand of matches.slice(1)) {
              try {
                if (compareVersions(String(cand.version || '0'), String(keep.version || '0')) > 0) keep = cand;
              } catch {}
            }
            const drop = matches.filter((m: any) => m.id !== keep.id);
            if (drop.length) await prisma.software.deleteMany({ where: { id: { in: drop.map((d: any) => d.id) } } }).catch(() => {});
            existing = keep;
            // Heal the keeper's casing when it predates normalization.
            if (String(existing.name) !== normName) {
              await prisma.software.update({ where: { id: existing.id }, data: { name: normName } }).catch(() => {});
              existing = { ...existing, name: normName };
            }
          } else {
            existing = await prisma.software.findFirst({ where: { deviceId: updated.id, name: normName } });
          }
        } else {
          existing = await prisma.software.findFirst({ where: { deviceId: updated.id, name: (s as any).name } });
        }
        if (existing) {
          // Newest-version wins: never downgrade an ecosystem row with a stale
          // report from another interpreter in the same payload.
          let nextVersion = (s as any).version;
          if (eco) {
            try {
              if (compareVersions(String((s as any).version || '0'), String(existing.version || '0')) < 0) {
                nextVersion = existing.version;
              }
            } catch {}
          }
          await prisma.software.update({ where: { id: existing.id }, data: { ...(eco ? { name: normName } : {}), version: nextVersion, vendor: (s as any).vendor, cpe: (s as any).cpe, ...(arch !== undefined ? { arch } : {}) } });
        } else {
          await prisma.software.create({ data: { deviceId: updated.id, name: eco ? normName : (s as any).name, version: (s as any).version, vendor: (s as any).vendor, cpe: (s as any).cpe, ...(arch !== undefined ? { arch } : {}) } });
        }
      }
      // Absence reconciliation (R8): a package present in storage but absent
      // from this cycle's list is uninstalled — prune it so stale rows can't
      // survive full rescans forever. Scoped per vendor: additive/partial
      // reporters (pip/npm enrichment is fail-soft) only reconcile their own
      // scope and can never wipe another scope's rows. An empty/absent list
      // carries no information and never prunes.
      try {
        const incoming = parsed.data.collectors.software;
        if (Array.isArray(incoming) && incoming.length > 0) {
          const scopeOf = (vendor: any) => String(vendor ?? '').toLowerCase();
          const keyOf = (name: any, vendor: any) => {
            const n = String(name || '');
            return isEcosystemRow(vendor) ? n.toLowerCase() : n;
          };
          const presentScopes = new Set<string>();
          const presentKeys = new Set<string>();
          for (const s of incoming) {
            const scope = scopeOf((s as any).vendor);
            const key = keyOf((s as any).name, (s as any).vendor);
            if (!key) continue;
            presentScopes.add(scope);
            presentKeys.add(`${scope} ${key}`);
          }
          if (presentScopes.size > 0) {
            const stored: any[] = await prisma.software.findMany({ where: { deviceId: updated.id }, select: { id: true, name: true, vendor: true } });
            const staleIds = stored
              .filter((row: any) => presentScopes.has(scopeOf(row.vendor)) && !presentKeys.has(`${scopeOf(row.vendor)} ${keyOf(row.name, row.vendor)}`))
              .map((row: any) => row.id);
            if (staleIds.length > 0) {
              await prisma.software.deleteMany({ where: { id: { in: staleIds } } });
              await appendAuditSafe({ action: 'inventory.software_pruned', targetType: 'device', targetId: updated.id, afterJson: { pruned: staleIds.length, scopes: [...presentScopes] } });
            }
          }
        }
      } catch (e) {
        console.warn('[inventory] software prune failed', String(e).slice(0, 150));
      }
      // Auto-correlation: data-driven (aliases + semantic version compare) — no hardcoded rules
      try {
        const vulns: any[] = await prisma.vulnerability.findMany();
        // O(1)-per-package candidate lookup — scanning all 4k+ vulns per package
        // re-tokenized millions of strings and timed out agent inventory POSTs.
        const aliasIndex = buildAliasIndex(vulns);
        const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
        const tenantId = tenant?.id || updated.tenantId;
        const isSqlite = isSqliteUrl();
        for (const s of parsed.data.collectors.software) {
          for (const v of candidateVulns(aliasIndex, String(s.name || ''))) {
            if (!matchesVuln(v, s)) continue;
            matchedVulnIds.add(v.id);
            // ── Multi-feed validation (vendor-specific patch check) ──
            // When the host itself ran trivy this cycle, its distro-aware
            // verdict (Ubuntu OVAL / Debian DSA fixed-in data) wins over the
            // upstream fixedVersion stored on the vuln row: a CVE trivy does
            // NOT report for this host is a backported fix or not-affected
            // verdict — creating an alias-only finding there produced the
            // proven FP class (python3-urllib3 1.25.8-2ubuntu0.4 vs upstream
            // 1.26.17). Correlation-only recall is preserved on hosts where
            // trivy is absent.
            if (trivyReportedCves.size > 0 && !trivyReportedCves.has(v.cveId) && v.fixedVersion) continue;
            const existingFinding = await prisma.finding.findFirst({ where: { deviceId: updated.id, vulnerabilityId: v.id } });
            if (existingFinding) {
              // Regression after a verify: the package still version-matches,
              // so the resolved row reopens to open (same row, no duplicate).
              // Dismissed stays dismissed — see FINDING_REOPENABLE_STATUSES.
              await reopenCorrelationFinding(existingFinding, v, s, updated);
            }
            if (!existingFinding) {
              const risk = computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: updated.criticality || 3, exploitMaturity: epssMaturity(v) });
              const slaDue = computeSlaDue(risk, v.kev, v.cvss);
              const evidence: any = { software: s, matchedAlias: true, cpe: s.cpe || `${s.name} ${s.version}`, fixedVersion: v.fixedVersion };
              // Unique index race guard: a parallel inventory POST may insert
              // the same (device, vulnerability) between our findFirst and
              // create. P2002 = duplicate → treat as already-known, skip.
              const createdFinding: any = await prisma.finding.create({
                data: {
                  tenantId,
                  deviceId: updated.id,
                  vulnerabilityId: v.id,
                  status: 'open',
                  riskScore: risk,
                  evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence,
                  slaDue,
                } as any,
              }).catch((createErr: any) => {
                if (createErr?.code === 'P2002') return null; // lost the race — the other POST created it
                throw createErr;
              });
              if (!createdFinding) continue; // lost the insert race — nothing new to audit or auto-remediate
              try {
                const { appendAudit } = await import('../audit/routes.js');
                await appendAudit({ action: 'finding.discovered', targetType: 'finding', targetId: createdFinding.id, afterJson: { cve: v.cveId, host: updated.hostname, software: `${s.name} ${s.version}`, risk } });
              } catch {}
              // Auto-remediation check (global toggle + breaker + device health + policy + risk >= threshold + open-task dedup)
              try {
                const { isAutoRemediationEnabled } = await import('../settings/routes.js');
                const { getRemediationBreaker } = await import('../remediation/breaker-instance.js');
                const { openTaskStatuses } = await import('../remediation/breaker.js');
                const globalEnabled = await isAutoRemediationEnabled();
                if (!globalEnabled) {
                  // Auto-remediation is globally disabled — skip
                } else {
                // Circuit breaker: stop creating tasks when tasks are failing abnormally
                const breaker = getRemediationBreaker();
                const bk = breaker.canAutoCreate();
                if (!bk.allowed) {
                  try {
                    const { appendAudit } = await import('../audit/routes.js');
                    await appendAudit({ action: 'remediation.breaker_blocked', targetType: 'device', targetId: updated.id, afterJson: { reason: bk.state.reason, detail: bk.state.detail } });
                  } catch {}
                } else
                // Device-health gate: only create auto tasks for devices with a
                // fresh agent heartbeat (agents poll ~30s; 15 min = visibly stale)
                if (!isAgentOnline(dev.agent?.lastHeartbeat) && !(await isAgentOnlineById(updated.id))) {
                  try {
                    const { appendAudit } = await import('../audit/routes.js');
                    await appendAudit({ action: 'remediation.auto_skipped_offline', targetType: 'device', targetId: updated.id, afterJson: { cve: v.cveId, risk } });
                  } catch {}
                } else {
                const pol: any = await prisma.policy.findFirst({ where: { type: 'auto_remediate', enabled: true }, orderBy: { updatedAt: 'desc' } });
                if (pol) {
                  const cfg: any = typeof pol.configJson === 'string' ? JSON.parse(pol.configJson) : pol.configJson;
                  const threshold = cfg.riskThreshold ?? 90;
                  const allowActions: string[] = cfg.allowActions || ['pkg_update'];
                  if (risk >= threshold && allowActions.includes('pkg_update')) {
                    const requireApproval = cfg.requireApproval !== false;
                    // Dedup: skip if an open task already exists for this
                    // device+CVE+action (pending/scheduled/dispatched/executing).
                    // Without this, every 6h scan re-creates the same task
                    // while the first one waits in the queue.
                    const dup = await prisma.remediationTask.findFirst({
                      where: {
                        deviceId: updated.id,
                        action: 'pkg_update',
                        status: { in: openTaskStatuses() },
                        OR: [
                          { paramsJson: { contains: v.cveId } as any },
                          { findingId: createdFinding.id },
                        ],
                      },
                    });
                    if (dup) {
                      // already queued — keep the audit trail but do not duplicate
                    } else
                    // Verify-loop guard: if the same device+CVE+action reached a
                    // terminal state within the last 24h, don't auto-recreate —
                    // the fix didn't stick or was rolled back; an operator must
                    // look at it (manual creation is never suppressed).
                    if (await prisma.remediationTask.findFirst({
                      where: {
                        deviceId: updated.id,
                        action: 'pkg_update',
                        status: { in: ['failed', 'verified', 'success', 'rolled_back', 'rejected'] },
                        paramsJson: { contains: v.cveId } as any,
                        updatedAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) },
                      },
                    })) {
                      try {
                        const { appendAudit } = await import('../audit/routes.js');
                        await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: v.cveId, pkg: s.name, risk, window: '24h' } });
                      } catch {}
                    } else
                    // Change freeze: auto tasks are not created while a freeze
                    // policy covers this device group (Tier 3).
                    if ((await (async () => {
                      const { isFrozen } = await import('../policy/freeze.js');
                      const freezePols = await prisma.policy.findMany({ where: { type: 'freeze', enabled: true } });
                      return isFrozen(new Date(), freezePols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: typeof p.configJson === 'string' ? JSON.parse(p.configJson) : p.configJson })), String(updated.group || 'default')).frozen;
                    })()) === true) {
                      try {
                        const { appendAudit } = await import('../audit/routes.js');
                        await appendAudit({ action: 'remediation.auto_frozen', targetType: 'device', targetId: updated.id, afterJson: { cve: v.cveId, pkg: s.name, risk, note: 'change freeze active — finding stays open, task will be created after the freeze lifts' } });
                      } catch {}
                    } else
                    // Canary rings: auto tasks for ring N wait until ring N-1
                    // already has a success/verified task for the same CVE.
                    if ((await (async () => {
                      const { rolloutGate } = await import('../policy/rings.js');
                      const rolloutGroups: string[] = Array.isArray(cfg.rolloutGroups) ? cfg.rolloutGroups : [];
                      if (!rolloutGroups.length) return false; // no rings -> no gate
                      const gate = await rolloutGate(String(updated.group || 'default'), rolloutGroups, async (prevGroup) => {
                        const ok = await prisma.remediationTask.findFirst({
                          where: {
                            status: { in: ['success', 'verified'] },
                            paramsJson: { contains: v.cveId } as any,
                            device: { group: prevGroup },
                          },
                          select: { id: true },
                        });
                        return !!ok;
                      });
                      if (!gate.allowed) {
                        try {
                          const { appendAudit } = await import('../audit/routes.js');
                          await appendAudit({ action: 'remediation.auto_ring_waiting', targetType: 'device', targetId: updated.id, afterJson: { cve: v.cveId, pkg: s.name, risk, stage: gate.stage, reason: gate.reason } });
                        } catch {}
                      }
                      return !gate.allowed;
                    })()) === true) {
                      // ring gate blocked — audit already written
                    } else {
                    // Empty-pkg guard (mirrors POST /remediations/preview):
                    // package-less findings (EOL detectors, whitespace-only
                    // names) must never auto-create a pkg_update — they would
                    // be unverifiable nonsense tasks. Skip with an audit.
                    const autoPkg = String((s as any)?.name || '').trim();
                    if (!autoPkg) {
                      try {
                        const { appendAudit } = await import('../audit/routes.js');
                        await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: v.cveId, pkg: '', risk, window: 'no-package-evidence', reason: 'no package evidence — needs operator review' } });
                      } catch {}
                    } else {
                    const params: any = { pkg: autoPkg, targetVersion: v.fixedVersion || 'latest', cve: v.cveId };
                    const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
                    await prisma.remediationTask.create({
                      data: {
                        tenantId,
                        deviceId: updated.id,
                        findingId: createdFinding.id,
                        action: 'pkg_update',
                        paramsJson: isSqlite ? JSON.stringify(params) : params,
                        payloadHash,
                        signature: signCommand(payloadHash),
                        status: requireApproval ? 'pending_approval' : 'scheduled',
                        dryRun: false,
                      } as any,
                    });
                    try {
                      const { appendAudit } = await import('../audit/routes.js');
                      await appendAudit({ action: 'remediation.auto_created', targetType: 'device', targetId: updated.id, afterJson: { cve: v.cveId, pkg: s.name, risk, policyId: pol.id, requireApproval } });
                    } catch {}
                    }
                    }
                  }
                }
                }
                }
              } catch (autoRemErr) {
                // Never swallow silently again: log + audit. The task pipeline
                // (create/sign/dispatch) must stay observable when it breaks.
                console.warn('[auto-rem] trigger failed:', String(autoRemErr).slice(0, 200));
                try {
                  const { appendAudit } = await import('../audit/routes.js');
                  await appendAudit({ action: 'remediation.auto_error', targetType: 'device', targetId: updated.id, afterJson: { error: String(autoRemErr).slice(0, 300) } });
                } catch {}
              }
            }
          }
        }
      } catch (e) {
        console.warn('[inventory] correlation failed', String(e).slice(0, 150));
      }
    }
    // Trivy scanner results: batch-ingest ALL CVEs (auto-upsert Vulnerability) + findings
    const trivy = (parsed.data.collectors as any)?.trivy;
    // Hoisted for the correlation resolver below (runs after the trivy block):
    // trivySeen = unique CVEs this scan reported; openTrivyCount = the device's
    // open trivy-sourced finding count before resolution (small-scan guard).
    const trivySeen: Map<string, any> = new Map();
    let openTrivyCount = 0;
    if (Array.isArray(trivy) && trivy.length) {
      try {
        const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
        const tenantId = tenant?.id || updated.tenantId;
        const isSqlite = isSqliteUrl();

        // 1. Normalize: dedupe by CVE, validate
        const trivyMap = trivySeen;
        for (const tv of trivy) {
          if (!tv?.cve || !/^CVE-/i.test(String(tv.cve))) continue;
          const cveId = String(tv.cve).toUpperCase();
          // Keep the entry with the highest CVSS per CVE
          const existing = trivyMap.get(cveId);
          if (!existing || (typeof tv.cvss === 'number' && tv.cvss > (existing.cvss || 0))) {
            trivyMap.set(cveId, tv);
          }
        }
        const trivyList = [...trivyMap.values()];
        if (process.env.LOG_LEVEL === 'debug') console.log(`[trivy] ${trivyList.length} unique CVEs from agent (raw: ${trivy.length})`);

        // 2. Batch-upsert Vulnerabilities (get existing ones first)
        const cveIds = trivyList.map((tv: any) => String(tv.cve).toUpperCase());
        const existingVulns = await prisma.vulnerability.findMany({ where: { cveId: { in: cveIds } } });
        const existingVulnMap = new Map(existingVulns.map((v: any) => [v.cveId, v]));

        // Upsert in chunks of 500 (Prisma has no bulk upsert, but this is much faster than per-item)
        const CHUNK = 500;
        const vulnIdMap = new Map<string, string>(); // cveId -> vuln.id
        for (let i = 0; i < trivyList.length; i += CHUNK) {
          const chunk = trivyList.slice(i, i + CHUNK);
          // Separate into creates and updates
          const toCreate: any[] = [];
          const toUpdate: any[] = [];
          for (const tv of chunk) {
            const cveId = String(tv.cve).toUpperCase();
            const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
            const existingVuln = existingVulnMap.get(cveId);
            if (existingVuln) {
              // Preserve aliases + existing KEV intel, add pkg
              const aliasSet = new Set(String(existingVuln.aliases || '').split(',').map((s: string) => s.trim()).filter(Boolean));
              if (tv.pkg) aliasSet.add(String(tv.pkg).toLowerCase());
              aliasSet.add('trivy');
              const aliases = [...aliasSet].join(',');
              // KEV is upgrade-only: intel DB or agent-side KEV cache can flag it, never unflag
              const kevUpgraded = existingVuln.kev === true || tv.kev === true;
              // Description is upgrade-only too: the full trivy Description (NVD text,
              // up to 2000 chars like the intel importer) wins over the one-line title.
              // Never downgrade a fuller text with a shorter one.
              const incomingFull = tv.description ? String(tv.description).slice(0, 2000) : '';
              const incomingTitle = tv.title ? String(tv.title).slice(0, 500) : '';
              const stored = String((existingVuln as any).description || '');
              const description = incomingFull && incomingFull.length > stored.length ? incomingFull
                : (!stored && incomingTitle ? incomingTitle : undefined);
              toUpdate.push(prisma.vulnerability.update({
                where: { cveId },
                data: { cvss: cvss ?? undefined, kev: kevUpgraded, description, fixedVersion: tv.fixed ? String(tv.fixed) : undefined, aliases },
              }));
              vulnIdMap.set(cveId, existingVuln.id);
            } else {
              // New CVE: honor agent-side KEV cache flag (agent merges CISA KEV offline bundle)
              const fullDesc = tv.description ? String(tv.description).slice(0, 2000) : '';
              toCreate.push(prisma.vulnerability.create({
                data: { cveId, cvss, kev: tv.kev === true, description: fullDesc || (tv.title ? String(tv.title).slice(0, 500) : `Trivy: ${tv.pkg}`), fixedVersion: tv.fixed ? String(tv.fixed) : undefined, aliases: tv.pkg ? `${String(tv.pkg).toLowerCase()},trivy` : 'trivy' },
              }).then((v: any) => { vulnIdMap.set(cveId, v.id); return v; }).catch(() => null));
            }
          }
          await Promise.all([...toUpdate, ...toCreate]);
        }
        // KEV just flipped false->true on some rows (agent CISA cache): recompute
        // risk/SLA on their OPEN findings cluster-wide, like the intel importer
        // does — otherwise old findings keep pre-KEV scores forever.
        try {
          const flippedIds = [...vulnIdMap.entries()]
            .filter(([cve]) => { const ex = existingVulnMap.get(cve); return ex && ex.kev !== true && trivyMap.get(cve)?.kev === true; })
            .map(([, id]) => id);
          if (flippedIds.length) {
            const openF = await prisma.finding.findMany({ where: { vulnerabilityId: { in: flippedIds }, status: 'open' }, include: { vulnerability: true, device: true } as any });
            for (const f of openF as any[]) {
              const risk = computeRiskScore({ cvss: f.vulnerability.cvss, isKev: true, criticality: f.device?.criticality || 3, exploitMaturity: epssMaturity(f.vulnerability) });
              const slaDue = computeSlaDue(risk, true, f.vulnerability.cvss);
              await prisma.finding.update({ where: { id: f.id }, data: { riskScore: risk, slaDue } }).catch(() => {});
            }
            if (process.env.LOG_LEVEL === 'debug') console.log(`[trivy] KEV flip recomputed ${openF.length} open findings`);
          }
        } catch (e) {
          console.warn('[inventory] KEV flip recompute failed', String(e).slice(0, 150));
        }

        // 3. Batch-create findings: get existing finding keys for this device, skip already-known
        const existingFindings = await prisma.finding.findMany({
          where: { deviceId: updated.id },
          select: { id: true, vulnerabilityId: true, status: true },
        });
        const existingFindingSet = new Set(existingFindings.map((f: any) => f.vulnerabilityId));
        // Rediscovered CVEs on rows previously resolved (verified_fixed /
        // failed) REOPEN the same row — the vulnerability is back. Open-ish
        // statuses (open/triaged/approved/in_progress) are already tracked and
        // skipped; dismissed stays dismissed (operator decision).
        // (Set lives in FINDING_REOPENABLE_STATUSES — shared with the
        // alias-correlation reopen above.)
        const vulnIdToFinding = new Map(existingFindings.map((f: any) => [f.vulnerabilityId, f]));

        const newFindings: any[] = [];
        for (const tv of trivyList) {
          const cveId = String(tv.cve).toUpperCase();
          const vulnId = vulnIdMap.get(cveId);
          if (!vulnId) continue;
          if (existingFindingSet.has(vulnId)) {
            // Reopen resolved rows when the scanner sees the vuln again
            const prior = vulnIdToFinding.get(vulnId);
            if (prior && FINDING_REOPENABLE_STATUSES.has(prior.status)) {
              const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
              const vulnRow = existingVulnMap.get(cveId);
              const isKev = vulnRow?.kev === true || tv.kev === true;
              const risk = computeRiskScore({ cvss, isKev, criticality: updated.criticality || 3, exploitMaturity: epssMaturity(vulnRow) });
              const evidence: any = { scanner: 'trivy', pkg: tv.pkg, installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target, reopenedAt: new Date().toISOString() };
              await prisma.finding.update({
                where: { id: prior.id },
                data: { status: 'open', riskScore: risk, slaDue: computeSlaDue(risk, isKev, cvss), evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence },
              }).catch(() => null);
            }
            continue;
          }
          const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
          // KEV status: intel DB (seeded/imported) wins, else agent-side flag from its offline KEV cache
          const vulnRow = existingVulnMap.get(cveId);
          const isKev = vulnRow?.kev === true || tv.kev === true;
          const risk = computeRiskScore({ cvss, isKev, criticality: updated.criticality || 3, exploitMaturity: epssMaturity(vulnRow) });
          const slaDue = computeSlaDue(risk, isKev, cvss);
          const evidence: any = { scanner: 'trivy', pkg: tv.pkg, installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target };
          newFindings.push({
            tenantId, deviceId: updated.id, vulnerabilityId: vulnId, status: 'open', riskScore: risk,
            evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, slaDue,
          });
        }

        // createMany is atomic and much faster than individual creates.
        // Unique-index race guard: a parallel inventory POST (failover retry,
        // drain + live overlap) may insert overlapping findings between our
        // existingFindings read and this createMany — the whole batch would
        // fail on P2002. On P2002, fall back to per-row creates that skip
        // duplicates individually so the rest of the batch still lands.
        if (newFindings.length) {
          try {
            await (prisma.finding as any).createMany({ data: newFindings });
          } catch (batchErr: any) {
            if (batchErr?.code !== 'P2002') throw batchErr;
            for (const nf of newFindings) {
              await (prisma.finding as any).create({ data: nf }).catch((rowErr: any) => {
                if (rowErr?.code !== 'P2002') throw rowErr; // skip only dup rows
              });
            }
          }
          if (process.env.LOG_LEVEL === 'debug') console.log(`[trivy] created ${newFindings.length} new findings for ${updated.hostname} (${existingFindingSet.size} already known, ${trivyList.length} total CVEs)`);

          // Single audit entry for the batch (not per-finding — 16K audit entries is wasteful)
          try {
            const a: any = await import('../audit/routes.js');
            await a.appendAudit({ action: 'finding.batch_discovered', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'trivy', host: updated.hostname, newFindings: newFindings.length, totalCves: trivyList.length } });
          } catch {}
        }

        // ── Scanner-absence resolution ─────────────────────────────────────
        // A trivy scan that no longer reports a CVE IS the verification that
        // the vulnerability is gone (package upgraded/removed — semantic
        // version compare already gates discovery, so absence = fixed).
        // Resolve this device's OPEN trivy-sourced findings whose CVE did not
        // appear in this scan. State transitions reuse the row: verified_fixed
        // is terminal-unless-rescan sees it again (discovery reopens).
        // Never auto-resolve dismissed findings (operator decision stands).
        // Safety: skip on an anomalously small scan (partial trivy output).
        // "Small" is relative: fewer seen CVEs than 10% of the device's open
        // trivy findings, UNLESS the device's whole trivy finding population
        // is small anyway (< 50) — then even a tiny scan is authoritative.
        // Pool discipline: JS-side filtering + chunked writes (P2024 guard).
        try {
          const seenCveIds = [...trivyMap.keys()];
          const seenSet = new Set(seenCveIds);
          openTrivyCount = await prisma.finding.count({
            where: { deviceId: updated.id, status: { in: ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'] }, evidenceJson: { contains: '"scanner":"trivy"' } as any },
          }).catch(() => 0);
          const smallScan = seenCveIds.length < Math.max(10, openTrivyCount * 0.1) && openTrivyCount >= 50;
          if (seenCveIds.length > 0 && !smallScan) {
            const openTrivyFindings: any[] = await prisma.finding.findMany({
              where: {
                deviceId: updated.id,
                status: { in: ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'] },
                evidenceJson: { contains: '"scanner":"trivy"' } as any,
              },
              select: { id: true, evidenceJson: true, vulnerability: { select: { cveId: true } } },
              take: 6000,
            });
            // Only rows whose CVE did NOT appear in this scan
            const toResolve = openTrivyFindings.filter((f: any) => !seenSet.has(f.vulnerability.cveId));
            if (toResolve.length) {
              const now = new Date();
              for (let i = 0; i < toResolve.length; i += 10) {
                await Promise.all(toResolve.slice(i, i + 10).map(async (f: any) => {
                  const prior = typeof f.evidenceJson === 'string' ? (() => { try { return JSON.parse(f.evidenceJson); } catch { return f.evidenceJson; } })() : f.evidenceJson;
                  const res = { scanner: 'trivy', verified: true, method: 'scanner-absent', verifiedAt: now.toISOString(), priorEvidence: prior };
                  const out = await prisma.finding.update({
                    where: { id: f.id },
                    data: { status: 'verified_fixed', lastSeen: now, evidenceJson: (isSqlite ? JSON.stringify(res) : res) as any },
                  }).catch(() => null);
                  // Attestation evidence for the Evidence modal: pre = the scan
                  // that flagged the CVE, post = this scan that no longer sees it.
                  storeEvidence({
                    deviceId: updated.id, findingId: f.id,
                    preJson: prior || { cve: f.vulnerability?.cveId }, postJson: { verified: true, method: 'scanner-absent', scanCves: seenSet.size },
                    preHash: 'sha256:flagged', postHash: 'sha256:absent-' + String(f.id).slice(-8),
                    createdAt: now.toISOString(),
                  }).catch(() => null);
                  return out;
                }));
              }
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'finding.batch_verified', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'trivy', host: updated.hostname, method: 'scanner-absent', resolved: toResolve.length, sample: toResolve.slice(0, 10).map((f: any) => f.vulnerability.cveId) } });
              } catch {}
            }
          }
        } catch (e) {
          console.warn('[inventory] scanner-absence resolution failed', String(e).slice(0, 200));
        }

        // ── Version-compare resolution (alias-correlation findings) ────────
        // Open correlation findings resolve when EITHER:
        //  (a) no installed software version-matches the vulnerability anymore
        //      (upgraded past fixed / package removed), OR
        //  (b) trivy ran this cycle and did NOT report the CVE at all — on a
        //      distro host trivy's Ubuntu-aware data is authoritative, so an
        //      absent CVE means backported fixes the upstream version-compare
        //      can't see (e.g. python3-urllib3 1.25.8-2ubuntu0.4 vs upstream
        //      fixed 1.26.17 — apt backport, actually patched).
        // Runs AFTER the trivy block so trivyMap is in scope. Same pool
        // discipline (JS filter + chunked writes) and inventory-collapse guard
        // as the trivy-side resolver.
        try {
          const swRows = parsed.data.collectors?.software || [];
          const storedSw = await prisma.software.count({ where: { deviceId: updated.id } });
          const isSqlite2 = isSqliteUrl();
          const trivyRan = trivyMap.size > 0 && (trivyMap.size >= Math.max(10, openTrivyCount * 0.1) || openTrivyCount < 50);
          if (swRows.length > 0 && (storedSw === 0 || swRows.length >= storedSw * 0.5)) {
            const openCorr: any[] = await prisma.finding.findMany({
              where: {
                deviceId: updated.id,
                status: { in: ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'] },
                evidenceJson: { contains: '"matchedAlias"' } as any,
              },
              select: { id: true, evidenceJson: true, vulnerabilityId: true, vulnerability: { select: { cveId: true } } },
              take: 6000,
            });
            const toResolve = openCorr.filter((f: any) => {
              if (trivyRan && !trivyMap.has(f.vulnerability.cveId)) return true; // trivy: not vulnerable
              return !matchedVulnIds.has(f.vulnerabilityId); // upstream compare: no longer matches
            });
            if (toResolve.length) {
              const now = new Date();
            for (let i = 0; i < toResolve.length; i += 10) {
              await Promise.all(toResolve.slice(i, i + 10).map(async (f: any) => {
                const prior = typeof f.evidenceJson === 'string' ? (() => { try { return JSON.parse(f.evidenceJson); } catch { return null; } })() : f.evidenceJson;
                const method = trivyRan && !trivyMap.has(f.vulnerability.cveId) ? 'scanner-absent' : (prior?.software ? 'version-gone' : 'scanner-absent');
                const res = { matchedAlias: true, verified: true, method, verifiedAt: now.toISOString(), priorEvidence: prior };
                const out = await prisma.finding.update({
                  where: { id: f.id },
                  data: { status: 'verified_fixed', lastSeen: now, evidenceJson: (isSqlite2 ? JSON.stringify(res) : res) as any },
                }).catch(() => null);
                // Attestation evidence for the Evidence modal: pre = the flagged
                // software snapshot, post = this cycle's verdict.
                storeEvidence({
                  deviceId: updated.id, findingId: f.id,
                  preJson: prior?.software || { cve: f.vulnerability?.cveId }, postJson: { verified: true, method, reportedByTrivy: trivyMap.has(f.vulnerability.cveId) },
                  preHash: 'sha256:flagged', postHash: 'sha256:resolved-' + String(f.id).slice(-8),
                  createdAt: now.toISOString(),
                }).catch(() => null);
                return out;
              }));
            }
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'finding.batch_verified', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'alias-correlation', host: updated.hostname, method: 'version-compare', resolved: toResolve.length } });
              } catch {}
            }
          }
        } catch (e) {
          console.warn('[inventory] correlation resolution failed', String(e).slice(0, 200));
        }
      } catch (e) {
        console.warn('[inventory] trivy ingest failed', String(e).slice(0, 300));
      }
    }
    // osquery enrichment: batch-merge software into inventory
    const oq = (parsed.data.collectors as any)?.osquery;
    if (oq && Array.isArray(oq.software)) {
      try {
        // Get existing software names for this device in one query
        const existingSw = await prisma.software.findMany({
          where: { deviceId: updated.id },
          select: { id: true, name: true, version: true },
        });
        const existingSwMap = new Map(existingSw.map((s: any) => [s.name.toLowerCase(), s]));

        const toCreate: any[] = [];
        const toUpdate: any[] = [];
        for (const s of oq.software) {
          if (!s?.name) continue;
          // Normalize pip/npm names to lowercase here too (same contract as
          // the primary collectors.software path above).
          const oqNorm = normalizeEcosystemName(String(s.name), (s as any).vendor);
          const key = oqNorm.toLowerCase();
          const existing = existingSwMap.get(key) || existingSwMap.get(String(s.name).toLowerCase());
          if (existing) {
            if (s.version && existing.version !== String(s.version)) {
              // Newest-version wins so a stale reporter never downgrades the row.
              let next = String(s.version);
              try {
                if (compareVersions(String(s.version || '0'), String(existing.version || '0')) < 0) next = String(existing.version);
              } catch {}
              toUpdate.push(prisma.software.update({ where: { id: existing.id }, data: { ...(isEcosystemRow((s as any).vendor) ? { name: oqNorm.slice(0, 200) } : {}), version: next } }));
            } else if (isEcosystemRow((s as any).vendor) && String(existing.name) !== oqNorm) {
              toUpdate.push(prisma.software.update({ where: { id: existing.id }, data: { name: oqNorm.slice(0, 200) } }));
            }
          } else {
            const createName = isEcosystemRow((s as any).vendor) ? oqNorm.slice(0, 200) : String(s.name).slice(0, 200);
            toCreate.push({ deviceId: updated.id, name: createName, version: String(s.version || '0'), vendor: s.vendor ? String(s.vendor).slice(0, 100) : 'osquery' });
          }
        }
        // Batch
        await Promise.all(toUpdate);
        if (toCreate.length) await (prisma.software as any).createMany({ data: toCreate });
      } catch (e) {
        console.warn('[inventory] osquery merge failed', String(e).slice(0, 150));
      }
    }
    // Agent version: persist whatever the agent reports so the fleet view
    // tracks self-updates (heartbeat carries it too; inventory is the
    // authoritative write because it accompanies the binary swap).
    const agentVersion: string | null = (() => {
      const v = (parsed.data as any)?.agentVersion;
      return typeof v === 'string' && v.trim() ? v.trim().slice(0, 32) : null;
    })();
    // Reported IP: persist only a non-empty value. Agents that report
    // nothing (or "") must never blank a good stored IP back to unknown -
    // that wiped every fleet IP to NULL in the field.
    const reportedIp: string | null = (() => {
      const v = (parsed.data as any)?.ipAddress;
      return typeof v === 'string' && v.trim() ? v.trim().slice(0, 64) : null;
    })();
    await prisma.agent.upsert({
      where: { deviceId: updated.id },
      update: { ...(reportedIp ? { ipAddress: reportedIp } : {}), lastHeartbeat: new Date(), status: 'active', ...(agentVersion ? { version: agentVersion } : {}) },
      create: { deviceId: updated.id, version: agentVersion || '0.1.0', status: 'active', ...(reportedIp ? { ipAddress: reportedIp } : {}) },
    });
    // Mark any requested/running scans for this device as completed (real scan cycle)
    try {
      const openScans = await prisma.scan.findMany({ where: { deviceId: updated.id, status: { in: ['requested', 'running'] } } });
      for (const sc of openScans) {
        await prisma.scan.update({ where: { id: sc.id }, data: { status: 'completed', finishedAt: new Date(), reportHash: 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(parsed.data.collectors?.software || [])).digest('hex').slice(0, 16) } });
      }
    } catch {}
    // Record the ingest itself as a completed scan row: the agent inventory
    // cycle IS how most hosts are scanned, but nothing wrote Scan rows for
    // it — GET /scans?deviceId= showed zero scans for fully-ingested hosts
    // (live E2E: "first scan complete" was unobservable via /scans). One row
    // per ingest, capped by retention below.
    try {
      await prisma.scan.create({
        data: { deviceId: updated.id, status: 'completed', startedAt: new Date(), finishedAt: new Date(), reportHash: 'sha256:' + crypto.createHash('sha256').update(JSON.stringify({ sw: (parsed.data.collectors?.software || []).length, pkg: (parsed.data.collectors as any)?.pendingReboot ? 1 : 0 })).digest('hex').slice(0, 16) },
      });
      // Retention: keep the last 20 scan rows per device so daily ingests don't
      // grow the table unboundedly.
      const stale: any[] = await prisma.scan.findMany({ where: { deviceId: updated.id }, select: { id: true }, orderBy: { startedAt: 'desc' }, skip: 20 });
      if (stale.length) await prisma.scan.deleteMany({ where: { id: { in: stale.map((s: any) => s.id) } } });
    } catch {}
    // Lifecycle sync: osBuild is persisted above, this ingest's findings exist —
    // now classify the OS (Device.lifecycleState) and let an EOL verdict create
    // its detector finding + uplift/compress this device's open findings.
    // Wrapped so a lifecycle failure can never fail the inventory ingest.
    try {
      const { refreshDeviceLifecycle } = await import('../../lib/lifecycle-sync.js');
      await refreshDeviceLifecycle(updated.id);
    } catch (e) {
      console.warn('[inventory] lifecycle sync failed', String(e).slice(0, 150));
    }
    try {
      const { evaluateWindowsOs } = await import('../../lib/lifecycle-sync.js');
      await evaluateWindowsOs(updated.id);
    } catch (e) {
      console.warn('[inventory] windows-os evaluate failed:', String(e).slice(0, 200));
    }
    // Auto-verify: fresh inventory is exactly what verification needs. Any task
    // sitting in `success` for this device is re-checked with manual-Verify
    // semantics (honored by the auto_verify_remediation toggle, default ON).
    try {
      const { autoVerifySuccessTasks } = await import('../../lib/auto-verify.js');
      await autoVerifySuccessTasks(updated.id);
    } catch (e) {
      console.warn('[inventory] auto-verify failed', String(e).slice(0, 150));
    }
    // Hotfix-coverage plausibility: warn (audit + device payload flag) when a
    // Windows host with many OS findings reports suspiciously few KB rows —
    // the collector is likely missing cumulative updates (live E2E finding).
    try {
      const cov = await hotfixCoverageForDevices([updated.id], new Map([[updated.id, updated.os]]));
      const c = cov.get(updated.id);
      if (c?.implausible) {
        await auditDevice('device.hotfix_coverage_warning', updated.id, {
          hostname: updated.hostname, kbCount: c.kbCount, openOsFindingCount: c.openOsFindingCount, reason: c.reason,
        });
      }
    } catch {}
    return { accepted: true, device: updated, source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    Object.assign(dev, { lastSeen: new Date().toISOString(), ...parsed.data });
    if (parsed.data.collectors?.software) {
      for (const s of parsed.data.collectors.software) {
        const existing = softwareDb.findIndex(x => x.deviceId === dev.id && x.name === s.name);
        if (existing >= 0) softwareDb[existing] = { deviceId: dev.id, ...s };
        else softwareDb.push({ deviceId: dev.id, ...s });
      }
    }
    return { accepted: true, device: dev, source: 'fallback' };
  });
  return result;
}

inventoryRouter.post('/:id/inventory', async (req, res) => {
  markAlive(req.params.id); // any authenticated agent contact = liveness proof
  const parsed = inventorySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  // Sync path (tests + opt-in VMR_SYNC_INGEST=1): run the full ingest inline.
  const syncIngest = process.env.VMR_SYNC_INGEST === '1' || process.env.NODE_ENV === 'test';
  if (syncIngest) {
    const result = await processInventoryJob(req.params.id, parsed.data);
    if (!result) return res.status(404).json({ error: 'Device not found' });
    return res.json(result);
  }
  // Async path: one cheap indexed existence check (404 preserved), then
  // enqueue and ack fast. No ingest work happens in the request path.
  const exists = await withDb(async () => {
    const dev = await prisma.device.findUnique({ where: { id: req.params.id }, select: { id: true } });
    return !!dev;
  }, async () => {
    await ensureFallbackSeeded();
    return devices.some((d: any) => d.id === req.params.id);
  });
  if (!exists) return res.status(404).json({ error: 'Device not found' });
  // Dynamic import: ingest-queue.js dynamically imports this module back to
  // run jobs, so a static import here would be a module cycle.
  const { enqueueIngestJob } = await import('../../worker/ingest-queue.js');
  const jobId = await enqueueIngestJob(req.params.id, parsed.data);
  return res.status(202).json({ accepted: true, jobId });
});

// --- Posture audit ingestion (Lynis on Linux/macOS, Apotrope on Windows) ---
// The agent provisions the auditor from the server mirror, runs it READ-ONLY
// and pushes the machine-readable report here. We ingest scores + findings;
// the tools' own remediation commands are never executed.
const postureSchema = z.object({
  tool: z.enum(['lynis', 'apotrope']),
  toolVersion: z.string().max(64),
  score: z.number().int().min(0).max(100),
  grade: z.string().max(2).optional(),
  passed: z.number().int().min(0).default(0),
  failed: z.number().int().min(0).default(0),
  warned: z.number().int().min(0).default(0),
  hostname: z.string().max(128).optional(),
  osName: z.string().max(128).optional(),
  findings: z.array(z.object({
    checkId: z.string().min(1).max(128),
    title: z.string().max(512).default(''),
    severity: z.enum(['high', 'medium', 'low', 'info']).default('medium'),
    status: z.enum(['fail', 'warn']).default('warn'),
    cisId: z.string().max(64).optional(),
    detail: z.string().max(2000).optional(),
    suggestion: z.string().max(2000).optional(),
  })).max(500),
});

/** Posture ingestion gate: platformSetting posture_auto_audit (default ON). */
export async function postureAutoAuditEnabled(): Promise<boolean> {
  if (!(await isDbAvailable())) return true; // memory fallback: nothing to gate with
  try {
    const s = await prisma.platformSetting.findUnique({ where: { key: 'posture_auto_audit' } });
    return s ? s.value !== 'false' : true;
  } catch { return true; }
}

inventoryRouter.post('/:id/posture', async (req, res) => {
  markAlive(req.params.id); // authenticated agent contact = liveness proof
  const parsed = postureSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  if (!(await postureAutoAuditEnabled())) {
    return res.status(409).json({ error: 'Posture auditing is disabled on the platform (posture_auto_audit=false) - report dropped', code: 'POSTURE_DISABLED' });
  }
  const data = parsed.data;
  const result = await withDb<{ stored: number; auditId: string | null } | null>(async () => {
    const dev = await prisma.device.findUnique({ where: { id: req.params.id }, select: { id: true } });
    if (!dev) return null;
    const audit = await prisma.postureAudit.create({
      data: {
        deviceId: req.params.id,
        tool: data.tool,
        toolVersion: data.toolVersion,
        score: data.score,
        grade: data.grade ?? null,
        passedCount: data.passed,
        failedCount: data.failed,
        warnedCount: data.warned,
        osName: data.osName ?? null,
      },
    });
    if (data.findings.length) {
      await prisma.postureFinding.createMany({
        data: data.findings.map((f) => ({
          auditId: audit.id,
          deviceId: req.params.id,
          tool: data.tool,
          checkId: f.checkId,
          title: f.title,
          severity: f.severity,
          status: f.status,
          cisId: f.cisId ?? null,
          detail: f.detail ?? null,
          suggestion: f.suggestion ?? null,
        })),
      });
    }
    // Denormalized snapshot for devices list/detail views.
    await prisma.device.update({
      where: { id: req.params.id },
      data: { postureScore: data.score, postureGrade: data.grade ?? null, postureAt: new Date() },
    });
    // Posture workflow hooks: a fresh report (a) completes any running
    // on-demand audit request for this device, (b) re-evaluates verify_pending
    // posture remediations - a checkId absent from the new findings is
    // VERIFIED (evidence = this audit id).
    try {
      const pm = await import('../posture/routes.js');
      await pm.completeRunningRequests(req.params.id, audit.id);
      await pm.verifyPostureRemediations(req.params.id, audit.id, new Set(data.findings.map((f: any) => String(f.checkId || '').toUpperCase())));
    } catch {}
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({ action: 'posture.audit_ingested', targetType: 'device', targetId: req.params.id, afterJson: { tool: data.tool, version: data.toolVersion, score: data.score, grade: data.grade, findings: data.findings.length } });
    } catch {}
    return { stored: data.findings.length, auditId: audit.id };
  }, async () => {
    // Memory fallback: snapshot on the in-memory device row.
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d) return null;
    d.postureScore = data.score;
    d.postureGrade = data.grade ?? null;
    d.postureAt = new Date().toISOString();
    return { stored: data.findings.length, auditId: null as string | null };
  });
  if (result === null) return res.status(404).json({ error: 'Device not found' });
  return res.json({ ok: true, ...result });
});

// GET latest posture audit for a device (device-detail Posture card).
// Mounted at both /devices/:id/posture (UI, JWT-authenticated) and
// /agents/:id/posture (agent-scope). Latest audit only - findings belong to
// their audit and full history is retained per audit.
inventoryRouter.get('/:id/posture', async (req, res) => {
  const result = await withDb<any | null>(async () => {
    const audits = await prisma.postureAudit.findMany({
      where: { deviceId: req.params.id },
      orderBy: { createdAt: 'desc' },
      take: 1,
      include: { findings: { orderBy: [{ status: 'asc' }, { checkId: 'asc' }] } },
    });
    return audits[0] || null;
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d || d.postureScore === undefined || d.postureScore === null) return null;
    return { tool: 'unknown', score: d.postureScore, grade: d.postureGrade, createdAt: d.postureAt, findings: [] };
  });
  if (!result) return res.status(404).json({ error: 'No posture audit for this device' });
  return res.json(result);
});

// Build agent commands: dispatched remediations + requested scans
// + agent self-update when the reporting binary hash differs from the dist
// artifact the server would serve. The self_update command carries an
// absolute download URL + the dist artifact sha256 (the agent fail-closes
// without a hash). Cooldown per device prevents an update-restart loop from
// hammering a device that fails to update (4h).
const SELF_UPDATE_COOLDOWN_MS = 4 * 3600 * 1000;
const lastSelfUpdateAt = new Map<string, number>();
const distShaCache = new Map<string, { sha: string | null; at: number }>();
function distBinarySha(binaryFile: string): string | null {
  const hit = distShaCache.get(binaryFile);
  if (hit && Date.now() - hit.at < 60_000) return hit.sha;
  let sha: string | null = null;
  try {
    // Same resolution order as /agent/download/:file (dist first, then the
    // local supervisor exe fallback).
    const distDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../agent/dist');
    const p = path.join(distDir, binaryFile);
    if (fs.existsSync(p)) sha = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  } catch {}
  distShaCache.set(binaryFile, { sha, at: Date.now() });
  return sha;
}
function agentBinaryFile(device: any): string | null {
  const os = String(device?.os || '').toLowerCase();
  if (os.includes('windows')) {
    // Win7-family hosts run the Go 1.20-built legacy binary.
    const ver = String(device?.osVersion || '');
    if (/windows (7|server 2008)/i.test(ver) || String(device?.osBuild || '') === '7601') {
      return 'vmr-agent-windows-amd64-win7.exe';
    }
    return 'vmr-agent-windows-amd64.exe';
  }
  if (os.includes('linux')) {
    const arch = String(device?.arch || '').toLowerCase();
    if (arch.includes('arm') || arch.includes('aarch64')) return 'vmr-agent-linux-arm64';
    return 'vmr-agent-linux-amd64';
  }
  return null;
}
async function maybeSelfUpdateCommand(device: any, reportedSha: string | null): Promise<any | null> {
  if (!reportedSha) return null; // old agent: no hash reported -> nothing to do
  const binaryFile = agentBinaryFile(device);
  if (!binaryFile) return null;
  const distSha = distBinarySha(binaryFile);
  if (!distSha) return null; // artifact not built -> never push updates
  if (reportedSha.toLowerCase() === distSha) return null; // up to date
  const last = lastSelfUpdateAt.get(device.id) || 0;
  if (Date.now() - last < SELF_UPDATE_COOLDOWN_MS) return null;
  lastSelfUpdateAt.set(device.id, Date.now());
  const params = {
    binaryUrl: `/api/v1/agent/download/${binaryFile}`,
    binarySha256: distSha,
  };
  const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
  const cmd: any = { id: `selfupdate-${device.id}-${Date.now()}`, action: 'self_update', params, payloadHash, signature: signCommand(payloadHash) };
  await appendAuditSafe({
    action: 'agent.self_update_pushed',
    targetType: 'device',
    targetId: device.id,
    afterJson: { binaryFile, wantSha: distSha.slice(0, 12), reportedSha: String(reportedSha).slice(0, 12) },
  });
  return cmd;
}

// appendAuditSafe: audit writes must never break the heartbeat path.
async function appendAuditSafe(entry: any) {
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit(entry);
  } catch {}
}

async function collectCommands(deviceId: string): Promise<{ commands: any[]; scanMarked: boolean }> {
  const pending = await prisma.remediationTask.findMany({ where: { deviceId, status: 'dispatched' }, take: 5 });
  const commands = pending.map((t: any) => ({ id: t.id, action: t.action, params: (() => { try { return typeof t.paramsJson === 'string' ? JSON.parse(t.paramsJson) : t.paramsJson; } catch { return t.paramsJson; } })(), payloadHash: t.payloadHash, signature: t.signature }));
  let scanMarked = false;
  // Only 'requested' scans are delivered; 'running' means the agent is already
  // scanning (a full trivy pass takes minutes — re-delivering every 30s was a
  // duplicate-command storm). 'running' older than 30min = agent died mid-scan,
  // re-arm it once.
  const staleBefore = new Date(Date.now() - 30 * 60 * 1000);
  const scanReqs = await prisma.scan.findMany({
    where: { deviceId, OR: [{ status: 'requested' }, { status: 'running', startedAt: { lt: staleBefore } }] },
    take: 3,
  });
    for (const sc of scanReqs) {
      // REAL Ed25519 signature over the payload hash — the old hardcoded
      // 'ed25519:scan' placeholder was rejected by any agent holding the server
      // pubkey (agents verify every command fail-closed).
      const params = { full: true };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
      commands.push({ id: sc.id, action: 'run_scan', params, payloadHash, signature: signCommand(payloadHash) });
      await prisma.scan.update({ where: { id: sc.id }, data: { status: 'running', startedAt: new Date() } });
      scanMarked = true;
    }
    // Posture workflow commands (Scan pattern): on-demand audit requests +
    // approved posture remediations. Deliberately NOT RemediationTasks -
    // posture is its own lifecycle (posture module owns it).
    try {
      const pm = await import('../posture/routes.js');
      const auditReqs = await pm.collectPostureCommands(deviceId);
      commands.push(...auditReqs.commands);
      const remCmds = await pm.collectPostureRemediationCommands(deviceId);
      commands.push(...remCmds.commands);
    } catch {}
    return { commands, scanMarked };
}

inventoryRouter.post('/:id/heartbeat', async (req, res) => {
  // Real-time liveness: the agent just contacted us — it is ONLINE now
  // (registry refreshed; the sweeper flips Agent.status to active).
  markAlive(req.params.id);
  // Socket-drop hook: the long-poll heartbeat keeps a TCP connection open up
  // to 25s. If it closes BEFORE the server responds, the agent crashed or
  // lost connectivity — flip to offline instantly (sub-second), no waiting
  // for the 90s silence window. `closed` is only set on abnormal termination.
  let closed = false;
  const onClose = () => { closed = true; markOfflineNow(req.params.id); };
  req.on('close', onClose);
  try {
    const result = await withDb(async () => {
    const dev: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: true } });
    if (!dev) return null;
    await prisma.device.update({ where: { id: req.params.id }, data: { lastSeen: new Date() } });
    // Agent version tracking: the agent stamps its build version (ldflags or
    // sha-derived) into the heartbeat; the DB keeps it current so the fleet
    // list reflects self-updates instead of the enroll-time default forever.
    const reportedVersion = String(req.body?.agentVersion || req.headers['x-vmr-agent-version'] || '').trim().slice(0, 32);
    if (dev.agent) {
      await prisma.agent.update({
        where: { id: dev.agent.id },
        // Sweep racing the response can have flipped status to offline while
        // the request ran; always restore active — the beat IS liveness proof.
        data: { lastHeartbeat: new Date(), status: 'active', ...(reportedVersion && reportedVersion !== dev.agent.version ? { version: reportedVersion } : {}) },
      });
    } else {
      // Heartbeat from a device with no Agent row (e.g. created via dashboard) — upsert one
      // so online/offline (computed from Agent.lastHeartbeat) reflects reality.
      await prisma.agent.create({ data: { deviceId: dev.id, version: reportedVersion || '0.1.0', status: 'active', ipAddress: req.ip || null } });
    }
    // Provision-failure alerting (v1): the agent reports each manager-provision
    // outcome in `provision: {kind, ok, error?}`. Keep a per-device+kind
    // consecutive-failure streak on Agent; fire manager.provision_failed once
    // at the threshold, manager.provision_recovered on the next success.
    // Malformed blocks are ignored (heartbeat stays 200). DB path only.
    try {
      const prov = parseProvisionBlock((req.body as any)?.provision);
      if (prov) {
        // dev.agent is current for streak fields (the beat update above only
        // touches lastHeartbeat/status/version); re-fetch only for dashboard-
        // created devices whose Agent row was just upserted.
        const fresh: any = dev.agent ?? await prisma.agent.findUnique({ where: { deviceId: req.params.id } });
        if (fresh) {
          const prev = { count: fresh.provisionFailCount || 0, kind: fresh.lastProvisionFailKind || null };
          const next = evaluateProvisionStreak(prev, prov);
          if (next.count !== prev.count || (next.kind || null) !== (prev.kind || null)) {
            await prisma.agent.update({ where: { id: fresh.id }, data: {
              provisionFailCount: next.count,
              lastProvisionFailKind: next.count > 0 ? next.kind : null,
              lastProvisionFailureAt: next.count > 0 ? new Date() : null,
            } });
          }
          const base = { deviceId: dev.id, hostname: dev.hostname, kind: next.kind || prov.kind, consecutiveFailures: next.count, at: new Date().toISOString() };
          if (next.fireFailed) {
            const payload = { ...base, lastError: prov.error };
            try { const m: any = await import('../audit/routes.js'); if (m.appendAudit) await m.appendAudit({ action: 'manager.provision_failed', targetType: 'device', targetId: dev.id, afterJson: payload }); } catch {}
            try { const d: any = await import('../integration/dispatcher.js'); if (d.dispatch) await d.dispatch('manager.provision_failed', payload); } catch {}
          } else if (next.fireRecovered) {
            try { const m: any = await import('../audit/routes.js'); if (m.appendAudit) await m.appendAudit({ action: 'manager.provision_recovered', targetType: 'device', targetId: dev.id, afterJson: base }); } catch {}
            try { const d: any = await import('../integration/dispatcher.js'); if (d.dispatch) await d.dispatch('manager.provision_recovered', base); } catch {}
          }
        }
      }
    } catch (e) { console.warn('[inventory] provision streak update failed', String((e as any)?.message || e).slice(0, 150)); }
    let { commands } = await collectCommands(req.params.id);
    // Agent self-update: if the agent reports a binary sha256 that differs
    // from the dist artifact for its OS/arch, push a signed self_update
    // command (cooldown-guarded). Runs inside the DB path only.
    const reportedSha = String(req.body?.agentSha256 || '').trim() || null;
    const suCmd = await maybeSelfUpdateCommand(dev, reportedSha);
    if (suCmd) {
      commands = [...commands, suCmd];
    }
    // Long-poll: agent passes ?wait=<ms> — hold until a command is pushed (sub-second dispatch) or timeout
    const waitMs = parseInt(req.query.wait as string, 10) || 0;
    if (waitMs > 0 && commands.length === 0) {
      const pushed = await waitForCommands(req.params.id, Math.min(waitMs, 25000));
      if (pushed) commands = pushed;
      else ({ commands } = await collectCommands(req.params.id)); // re-check once after timeout
    }
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'db', longPoll: waitMs > 0, serverUrls: lanServerUrls(), serverPublicKey: serverPublicKeyB64() };
  }, async () => {
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    dev.lastSeen = new Date().toISOString();
    const commands: any[] = [];
    // Fallback: check in-memory tasks
    try {
      const remMod: any = await import('../remediation/routes.js');
      const tasks: any[] = (remMod as any).memoryTasks || [];
      const pending = tasks.filter((t: any) => t.deviceId === req.params.id && t.status === 'dispatched').slice(0,5);
      commands.push(...pending.map((t: any) => ({ id: t.id, action: t.action, params: t.paramsJson, payloadHash: t.payloadHash, signature: t.signature })));
    } catch {}
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'fallback', serverUrls: lanServerUrls(), serverPublicKey: serverPublicKeyB64() };
  });
  req.removeListener('close', onClose);
  if (!result) return res.status(404).json({ error: 'Device not found' });
  // Normal completion: if the socket dropped mid-handler the offline hook
  // already fired; do not let the final write resurrect a dead connection.
  if (closed) return;
  res.json(result);
  } catch (e: any) {
    req.removeListener('close', onClose);
    throw e;
  }
});

const createDeviceSchema = z.object({
  hostname: z.string().optional(),
  os: z.string().optional(),
  osVersion: z.string().optional(),
  arch: z.string().optional(),
  criticality: z.number().min(1).max(4).optional(),
  group: z.string().optional(),
  ipAddress: z.string().optional(),
});

inventoryRouter.post('/', async (req, res) => {
  const parsed = createDeviceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tenantId = tenant?.id || 't_default';
    const dev = await prisma.device.create({
      data: {
        tenantId,
        hostname: parsed.data.hostname || `host-${Math.random().toString(36).slice(2,6)}`,
        os: parsed.data.os || 'Windows',
        osVersion: parsed.data.osVersion || '10.0',
        arch: parsed.data.arch || 'x64',
        criticality: parsed.data.criticality || 2,
        group: parsed.data.group || 'default',
        // certFingerprint stays null until real X.509 enrollment (POST /auth/enroll).
        // A fabricated fingerprint would make the mTLS middleware permanently reject
        // agent heartbeats for this device (fail-closed check requires a matching header).
      },
    });
    if (parsed.data.ipAddress) {
      await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', ipAddress: parsed.data.ipAddress } });
    }
    return { device: dev, source: 'db' };
  }, async () => {
    const id = 'dev_' + Math.random().toString(36).slice(2, 8);
    // Fallback store picks only known fields — never ...req.body
    const dev: any = {
      id,
      tenantId: 't_default',
      lastSeen: new Date().toISOString(),
      hostname: parsed.data.hostname || `host-${id.slice(4, 8)}`,
      os: parsed.data.os || 'Windows',
      osVersion: parsed.data.osVersion || '10.0',
      arch: parsed.data.arch || 'x64',
      criticality: parsed.data.criticality || 2,
      group: parsed.data.group || 'default',
    };
    if (parsed.data.ipAddress) dev.ipAddress = parsed.data.ipAddress;
    devices.push(dev);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray(devices);
    return { device: dev, source: 'fallback' };
  });
  res.status(201).json(data);
});

// PUT /devices/:id — rename/group/criticality update (zod-validated, audited via device.updated).
const updateDeviceSchema = z.object({
  hostname: z.string().min(1).max(256).optional(),
  os: z.string().min(1).max(128).optional(),
  osVersion: z.string().min(1).max(128).optional(),
  arch: z.string().min(1).max(32).optional(),
  group: z.string().min(1).max(128).optional(),
  criticality: z.number().int().min(1).max(4).optional(),
}).strict();

inventoryRouter.put('/:id', async (req, res) => {
  const parsed = updateDeviceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  if (Object.keys(parsed.data).length === 0) return res.status(400).json({ error: 'no updatable fields provided (hostname, os, osVersion, arch, group, criticality)' });
  const result = await withDb(async () => {
    const dev: any = await prisma.device.findUnique({ where: { id: req.params.id } });
    if (!dev) return null;
    const before = { hostname: dev.hostname, os: dev.os, osVersion: dev.osVersion, arch: dev.arch, group: dev.group, criticality: dev.criticality };
    const updated = await prisma.device.update({ where: { id: req.params.id }, data: { ...parsed.data, lastSeen: new Date() } });
    try {
      const a: any = await import('../audit/routes.js');
      await a.appendAudit({ action: 'device.updated', targetType: 'device', targetId: updated.id, beforeJson: before, afterJson: parsed.data });
    } catch {}
    return { device: updated, source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const dev = devices.find((d: any) => d.id === req.params.id);
    if (!dev) return null;
    const before = { hostname: dev.hostname, os: dev.os, osVersion: dev.osVersion, arch: dev.arch, group: dev.group, criticality: dev.criticality };
    Object.assign(dev, parsed.data, { lastSeen: new Date().toISOString() });
    await auditDevice('device.updated', dev.id, { before, after: parsed.data });
    return { device: dev, source: 'fallback' };
  });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  res.json(result);
});

// Online = real-time liveness (fresh beat within 90s; DB lastHeartbeat
// fallback when the registry is cold). Same threshold as GET /devices.
function isAgentOnline(lastHeartbeat: any): boolean {
  const t = lastHeartbeat ? new Date(lastHeartbeat).getTime() : NaN;
  return Number.isFinite(t) && Date.now() - t < OFFLINE_AFTER_MS;
}

// Heartbeat check by id — used by the auto-remediation trigger when the
// surrounding query did not include the agent relation.
async function isAgentOnlineById(deviceId: string): Promise<boolean> {
  try {
    const a = await prisma.agent.findUnique({ where: { deviceId }, select: { lastHeartbeat: true } });
    return isAgentOnline(a?.lastHeartbeat);
  } catch {
    return false; // if we cannot see the agent, treat as not online (fail-closed)
  }
}

async function auditDevice(action: string, targetId: string, afterJson?: any) {
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action, targetType: 'device', targetId, afterJson });
  } catch {}
}

// DELETE /devices/:id — remove a device.
// - Agent ONLINE (heartbeat < 5 min): dispatches a signed `uninstall_agent` command
//   (instant via long-poll push + persisted as a dispatched task). The device row is
//   removed when the agent reports uninstall success (see POST /remediations/:id/result).
//   Returns 202 { status: 'uninstall_pending' }.
// - Agent OFFLINE or never enrolled: deletes the device immediately — Prisma cascade
//   removes agent/software/findings/scans/tasks. Returns 200 { status: 'deleted' }.
// - ?force=true: delete immediately even when the agent looks online (dead agent that
//   never confirms; a returning agent re-enrolls as a new device).
// Auth: main.ts write-chain (JWT + SuperAdmin/Analyst/Operator).
inventoryRouter.delete('/:id', async (req, res) => {
  const deviceId = req.params.id;
  const force = req.query.force === 'true';
  const actor = (req as any).user?.email || (req as any).user?.sub || 'operator';
  const data = await withDb(async (): Promise<{ http: number; body: any } | null> => {
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, include: { agent: true } });
    if (!dev) return null;
    const findingsRemoved = await prisma.finding.count({ where: { deviceId } });
    const online = isAgentOnline(dev.agent?.lastHeartbeat);
    if (!force && online) {
      const params = { reason: `device ${dev.hostname} deleted by ${actor}` };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
      const signature = signCommand(payloadHash); // real Ed25519 — agent verifies before uninstalling
      const task: any = await prisma.remediationTask.create({
        data: {
          tenantId: dev.tenantId,
          deviceId,
          action: 'uninstall_agent',
          paramsJson: (isSqliteUrl() ? JSON.stringify(params) : params) as any,
          payloadHash,
          signature,
          status: 'dispatched',
        } as any,
      });
      pushCommands(deviceId, [{ id: task.id, action: 'uninstall_agent', params, payloadHash, signature }]);
      await auditDevice('device.uninstall_dispatched', deviceId, { hostname: dev.hostname, taskId: task.id, actor, findingsPending: findingsRemoved });
      return { http: 202, body: { status: 'uninstall_pending', deviceId, hostname: dev.hostname, taskId: task.id, findingsPending: findingsRemoved, source: 'db' } };
    }
    await prisma.device.delete({ where: { id: deviceId } }); // cascades agent/software/findings/scans/tasks
    // Revoke the device certificate so a returning agent with the old identity
    // cannot re-authenticate (fingerprint + serial land on the CRL).
    if (dev.certFingerprint) { try { revokeDeviceCert(dev.certFingerprint); } catch {} }
    if (dev.agent?.certSerial) { try { revokeDeviceCert(dev.agent.certSerial); } catch {} }
    await auditDevice('device.deleted', deviceId, { hostname: dev.hostname, actor, forced: force, wasOnline: online, findingsRemoved });
    return { http: 200, body: { status: 'deleted', deviceId, hostname: dev.hostname, forced: force, findingsRemoved, source: 'db' } };
  }, async (): Promise<{ http: number; body: any } | null> => {
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === deviceId);
    if (!dev) return null;
    const online = isAgentOnline(dev.lastHeartbeat);
    if (!force && online) {
      try {
        const remMod: any = await import('../remediation/routes.js');
        (remMod.remediationRouter as any).memoryTasks = (remMod.remediationRouter as any).memoryTasks || [];
        const params = { reason: `device ${dev.hostname} deleted by ${actor}` };
        const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
        const task = { id: 't_' + Math.random().toString(36).slice(2, 8), tenantId: 't_default', deviceId, action: 'uninstall_agent', paramsJson: params, payloadHash, signature: signCommand(payloadHash), status: 'dispatched', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
        (remMod.remediationRouter as any).memoryTasks.push(task);
        // Cap the shared fallback store (oldest dropped) — bounded memory during DB outage
        capArray((remMod.remediationRouter as any).memoryTasks);
        pushCommands(deviceId, [{ id: task.id, action: 'uninstall_agent', params, payloadHash, signature: task.signature }]);
        await auditDevice('device.uninstall_dispatched', deviceId, { hostname: dev.hostname, taskId: task.id, actor });
        return { http: 202, body: { status: 'uninstall_pending', deviceId, hostname: dev.hostname, taskId: task.id, source: 'fallback' } };
      } catch {}
    }
    const r = await deleteFallbackDevice(deviceId);
    if (!r.deleted) return null;
    await auditDevice('device.deleted', deviceId, { hostname: dev.hostname, actor, forced: force });
    return { http: 200, body: { status: 'deleted', deviceId, hostname: dev.hostname, forced: force, source: 'fallback' } };
  });
  if (!data) return res.status(404).json({ error: 'Device not found' });
  res.status(data.http).json(data.body);
});
