import { Router } from 'express';
import { z } from 'zod';
import { deriveHostId } from '../../lib/host-id.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDbWrite, withDurableWrite, hasConfiguredDatabase } from '../../lib/db.js';
import { runRecorded, runInTransaction } from '../../lib/operation-run.js';
import { compareVersions, dialectForVendor } from '../../lib/version.js';
import { epssToExploitScore } from '../intel/epss.js';
import { derivePostureCounts, effectivePostureTime, normalizePostureFindings } from '../../lib/posture-report.js';
// EPSS -> exploitMaturity (0-10 scale): null/unknown stays undefined so
// scoring falls back to the KEV/hasExploit defaults (no regression).
const epssMaturity = (v: any): number | undefined =>
  (v && typeof v.epss === 'number' ? epssToExploitScore(v.epss) : undefined);
import { warn, VmrError } from '../../lib/errors.js';
import { provisionHealthOf } from '../../lib/provision-health.js';
// Real-time liveness registry (instant online/offline) — see lib/liveness.ts.
import { markAlive, isLive, startLivenessSweeper } from '../../lib/liveness.js';

// Liveness sweeper: flips Agent.status active<->offline every 15s based on
// the real-time registry (and starts once at import — routes load in prod
// before the first request). Skipped under vitest via NODE_ENV=test.
if (process.env.NODE_ENV !== 'test') startLivenessSweeper();
// Canonical activation predicate (shared lib) — lifecycle/routes.ts re-exports it.
import { exceptionActiveState } from '../lifecycle/routes.js';
import { postureGradeFor } from '../../lib/posture-grade.js';
import { deviceRiskContextPayload } from '../../lib/device-context.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import {
  processInventoryJob,
  isEcosystemRow,
  hotfixCoverageForDevices,
  DAY_MS,
} from './ingest.js';
import { devices, softwareDb, ensureFallbackSeeded } from './fallback-store.js';
export {
  processInventoryJob,
  FINDING_REOPENABLE_STATUSES,
  FINDING_REOPENABLE_CAS,
  reopenCorrelationFinding,
  isEcosystemRow,
  normalizeEcosystemName,
  MAX_PORTS_SNAPSHOT,
  MAX_SERVICES_SNAPSHOT,
  pickPortsSnapshot,
  pickServicesSnapshot,
  evaluateHotfixCoverage,
  hotfixCoverageForDevices,
  inventoryIngestRunId,
  appendAuditSafe,
  auditDevice,
  DAY_MS,
} from './ingest.js';
export {
  maybeAutoRemediate,
  autoRemediateRunId,
  autoRemediateClaimStats,
  resetAutoRemediateClaimStats,
  setAutoRemediateBarrierForTests,
  isAgentOnline,
  firstFixed,
} from './auto-remediate.js';
export type { AutoRemediateContext } from './auto-remediate.js';
export type { HotfixCoverage } from './ingest.js';
export { devices, softwareDb, ensureFallbackSeeded } from './fallback-store.js';
import {
  deviceManagementRouter,
  selfUpdateStatusFor,
} from './device-management.js';
export {
  deviceManagementRouter,
  deleteFallbackDevice,
  agentBinaryFile,
  buildSelfUpdateCommand,
  selfUpdateState,
  selfUpdateExpectedSha,
  selfUpdateStatusFor,
  SELF_UPDATE_RESTART_SILENCE_MS,
} from './device-management.js';
export type { SelfUpdateState, SelfUpdateStatus } from './device-management.js';


export const inventoryRouter = Router();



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
      // Keep the highest version; ties keep the first row. Dialect-routed:
      // the group shares one vendor, and pip/npm rows misorder under dpkg.
      let keep = group[0];
      for (const cand of group.slice(1)) {
        try {
          if (compareVersions(String(cand.version || '0'), String(keep.version || '0'), dialectForVendor((keep as any).vendor)) > 0) keep = cand;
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



inventoryRouter.get('/', asyncHandler(async (req, res) => {
  const group = req.query.group as string | undefined;
  const data = await withDb(async () => {
    const where: any = {};
    const qRaw = String(req.query.q ?? '').trim();
    // Devices list search (live E2E: only findings had `q` — operators type
    // a hostname into the one search box they can see). Matches hostname,
    // group, or os (case-insensitive on sqlite LIKE).
    if (qRaw) where.OR = [{ hostname: { contains: qRaw } }, { group: { contains: qRaw } }, { os: { contains: qRaw } }];
    // Request-tenant scoping (was: hardcoded {name:'default'} — tenant-B read
    // tenant-A hosts). Unresolvable tenant sees nothing (fail closed).
    const { currentTenantId: ctid } = await import('../../lib/tenant.js');
    const listTid = await ctid(req);
    if (listTid) where.tenantId = listTid;
    else where.tenantId = { in: [] };
    if (group) where.group = group;
    const devs = await prisma.device.findMany({ where, orderBy: { lastSeen: 'desc' }, include: { agent: true } });
    // Lifecycle payloads: one batched query for all active exceptions (no N+1).
    const tenantIdForLifecycle = listTid;
    const excRows: any[] = await prisma.eolException.findMany({ where: tenantIdForLifecycle ? { tenantId: tenantIdForLifecycle } : { tenantId: { in: [] } } });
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
        ...deviceRiskContextPayload(d, new Date(now)),
        hostId: d.hostId || deriveHostId(d.hostname, d.id),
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
    const withLifecycle = filtered.map((d: any) => ({ ...d, ...deviceRiskContextPayload(d), hostId: d.hostId || deriveHostId(d.hostname, d.id), lifecycle: fallbackLifecyclePayload(d) }));
    return { devices: withLifecycle, total: filtered.length, source: 'fallback' };
  });
  res.json(data);
}));

inventoryRouter.get('/:id', asyncHandler(async (req, res) => {
  // Tenant guard (round-3 TN2): console device reads are tenant-scoped;
  // foreign-tenant ids answer 404 like unknown ones. Memory mode skips it.
  {
    const { deviceInTenant } = await import('../../lib/tenant.js');
    const scoped = await deviceInTenant(req.params.id, req);
    if (scoped === null && (await isDbAvailable())) return res.status(404).json({ error: 'Device not found', code: 'NOT_FOUND' });
  }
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
    //
    // BE-067. The `.catch(() => [])` this carried is the SAME defect BE-065
    // closed at five sites, and it survived that row for a reason worth naming:
    // BE-065's census walked `TryStatement` -> `catchClause`, and a promise
    // `.catch()` is not a try statement. The instrument could not see the shape,
    // so the shape was left. Re-running a census widened to
    // `CallExpression(.catch)` over production `modules/**` finds exactly three
    // of them, all in this file, and this is the one whose substitute is a
    // published answer.
    //
    // It mattered because it sits INSIDE the `withDb` primary arm (BE-063)
    // established two waves ago: the boundary would have answered a retryable
    // 503 `DB_UNAVAILABLE` and never consulted the demo arm, but this catch
    // consumed the error first, so the boundary never saw it. What the device
    // page then rendered was `scannerPatchedNames: []` — "this host has no
    // scanner-patched packages" — for a store that could not be asked, which is
    // the context an analyst reads BEFORE re-flagging a backported package by
    // hand. The silent answer does not merely omit context; it asserts that
    // there is none.
    //
    // Deleting the clause is the whole fix, and it adds NO round-trip: the read
    // was already being issued on this path and `withDb` already ran its
    // `isDbAvailable()` probe. A device with genuinely ZERO resolved findings
    // still answers 200 with `scannerPatchedNames: []` — that arm is the query
    // RESOLVING with no rows, not the query failing, and it is pinned.
    const resolvedRows = await prisma.finding.findMany({
      where: { deviceId: d.id, status: { in: ['verified_fixed', 'verified', 'dismissed', 'false_positive'] } },
      select: { evidenceJson: true },
      take: 2000,
    });
    const patchedNames = new Set<string>();
    for (const row of resolvedRows) {
      let ev: any = row.evidenceJson;
      try { ev = typeof ev === 'string' ? JSON.parse(ev) : ev; } catch { continue; }
      const n = String(ev?.software?.name || ev?.pkg || ev?.package || '').toLowerCase();
      if (n) patchedNames.add(n);
    }
    return { device: { ...d, ...deviceRiskContextPayload(d), hostId: d.hostId || deriveHostId(d.hostname, d.id), ip: d.agent?.ipAddress, online: isOnline, lastHeartbeat: d.agent?.lastHeartbeat?.toISOString() || null, heartbeatAgeSeconds: hb ? Math.round(hbAgeMs / 1000) : null, lifecycle: deviceLifecyclePayload(d, exc), pendingReboot: mergeReboot(rebootTaskDerived.get(d.id), d.pendingRebootJson), hotfixCoverage: hotfix.get(d.id) || null, ports: parseSnapshotJson((d as any).portsJson), services: parseSnapshotJson((d as any).servicesJson), provisionHealth: provisionHealthOf(d.agent), selfUpdate: selfUpdateStatusFor(d) }, software: sw, scannerPatchedNames: [...patchedNames], source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find(x => x.id === req.params.id);
    if (!d) return null;
    const sw = softwareDb.filter(s => s.deviceId === d.id);
    return { device: { ...d, ...deviceRiskContextPayload(d), hostId: d.hostId || deriveHostId(d.hostname, d.id), lifecycle: fallbackLifecyclePayload(d), ports: [], services: [] }, software: sw, scannerPatchedNames: [], source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Device not found', code: 'NOT_FOUND' });
  res.json(data);
}));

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


inventoryRouter.post('/:id/inventory', asyncHandler(async (req, res) => {
  const parsed = inventorySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  // Sync path (tests + opt-in VMR_SYNC_INGEST=1): run the full ingest inline.
  const syncIngest = process.env.VMR_SYNC_INGEST === '1' || process.env.NODE_ENV === 'test';
  if (syncIngest) {
    const result = await processInventoryJob(req.params.id, parsed.data);
    if (!result) return res.status(404).json({ error: 'Device not found' });
    // P2: liveness only for KNOWN devices — the old top-of-handler markAlive
    // grew the registry on every unknown id (unauthenticated memory growth).
    markAlive(req.params.id);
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
  markAlive(req.params.id); // existence-confirmed contact = liveness proof
  // Dynamic import: ingest-queue.js dynamically imports this module back to
  // run jobs, so a static import here would be a module cycle.
  const { enqueueIngestJob } = await import('../../worker/ingest-queue.js');
  const jobId = await enqueueIngestJob(req.params.id, parsed.data);
  return res.status(202).json({ accepted: true, jobId });
}));

// Ingest job status (E2E + console visibility into the async queue): the
// 202 ack carries jobId, but nothing exposed whether it drained. Returns
// status/attempts/lastError — NEVER the payload body (up to ~23MB).
// Completed jobs have their payload file removed, so terminal states answer
// from the journal (which the file-based lookup alone would 404).
// Tenant-scoped via the job's device (foreign devices read as 404).
inventoryRouter.get('/ingest/:jobId', asyncHandler(async (req, res) => {
  const { getIngestJob, readJournalEntries } = await import('../../worker/ingest-queue.js');
  const id = String(req.params.jobId || '');
  const job: any = getIngestJob(id);
  if (!job) {
    try {
      const entries: any[] = readJournalEntries(id);
      const last = entries.length ? entries[entries.length - 1] : null;
      if (last && (last.event === 'done' || last.event === 'dead')) {
        const first = entries[0] || {};
        const jDeviceId = last.deviceId || first.deviceId || null;
        // Same tenant scope as the live path (job ids are unguessable, but
        // a foreign tenant must not probe another tenant's job history).
        if (jDeviceId && (await isDbAvailable())) {
          const { deviceInTenant } = await import('../../lib/tenant.js');
          const dev = await deviceInTenant(jDeviceId, req).catch(() => null);
          if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
        }
        return res.json({ job: {
          jobId: id,
          deviceId: jDeviceId,
          status: last.event,
          attempts: typeof last.attempts === 'number' ? last.attempts : undefined,
          lastError: last.error || null,
        } });
      }
    } catch {}
    return res.status(404).json({ error: 'Unknown ingest job', code: 'NOT_FOUND' });
  }
  if (await isDbAvailable()) {
    const { deviceInTenant } = await import('../../lib/tenant.js');
    const dev = await deviceInTenant(job.deviceId, req).catch(() => null);
    if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  }
  const { body, ...meta } = job;
  return res.json({ job: meta });
}));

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
  auditedAt: z.string().max(64).optional(),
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

/**
 * Posture ingestion gate: platformSetting posture_auto_audit (default ON).
 *
 * BE-067. THIS CONTROL FAILED OPEN, WHICH IS WORSE THAN EVERY OTHER SITE IN THE
 * CLASS, AND THE REASON IS STRUCTURAL RATHER THAN INCIDENTAL.
 *
 * WHAT IT WAS:
 *
 *     if (!(await isDbAvailable())) return true;   // memory fallback
 *     try {
 *       const s = await prisma.platformSetting.findUnique({ key: 'posture_auto_audit' });
 *       return s ? s.value !== 'false' : true;
 *     } catch { return true; }
 *
 * Both unreachable arms answered `true` — "posture auditing is ENABLED" — and
 * the caller at `POST /:id/posture` uses that answer to DECIDE WHETHER TO STORE
 * THE REPORT. Every other defect this campaign has closed fails closed or fails
 * silently; this one fails OPEN, so a control the operator switched off keeps
 * being enforced-on-the-operator's-behalf... inverted: it keeps being enforced
 * when the operator has DISABLED it.
 *
 * WHAT THE CONTROL ACTUALLY GATES, and why that is not a hint field. With the
 * gate open, the route goes on to write a `PostureAudit` row, its findings, a
 * denormalised device `postureScore`/`postureGrade`/`postureAt` snapshot, and a
 * `posture.audit_ingested` audit event — and then it runs
 * `verifyPostureRemediations`, whose rule is that a `checkId` ABSENT from the
 * new findings is VERIFIED. So the gated action is not "a row is stored": it is
 * "an operator's pending posture remediation is marked REMEDIATED". A control
 * that fails open lets THAT proceed, and the evidence it was derived from is a
 * report the operator asked the platform not to accept.
 *
 * WHY `isDbAvailable()` WAS ITSELF PART OF THE DEFECT. It answers false for
 * both "no DATABASE_URL" (explicit demo mode — nothing to gate with, so `true`
 * is right) and "`SELECT 1` failed" (a CONFIGURED primary that cannot be asked
 * — where `true` asserts an operator decision nobody made). That is the same
 * conflation BE-063 removed from `withDb`, reached here through a guard instead
 * of a boundary.
 *
 * THE FIX, and why it is `withDb` rather than a narrower change. The gate needs
 * THREE answers and the old code had two:
 *
 *   - the setting is `false`            -> refuse the report (409 POSTURE_DISABLED)
 *   - no setting row / value is not
 *     `false` / NO DATABASE_URL         -> accept it (the genuinely-absent case,
 *                                          which must NOT change: demo mode has
 *                                          no platformSetting table at all)
 *   - a CONFIGURED store cannot be asked -> a THIRD answer, which is neither
 *                                          `true` nor `false`
 *
 * The third is `withDb`'s own contract: no DATABASE_URL runs the fallback (the
 * demo arm, `true`); a configured primary that is unreachable, or whose query
 * throws, raises `VmrError('DB_UNAVAILABLE')` and the fallback is NEVER
 * consulted. That throw reaches the caller inside `asyncHandler`, so the flat
 * funnel answers `503 { error, code: 'DB_UNAVAILABLE' }` and the report is
 * REFUSED rather than stored — retryable, and it never claims an operator
 * decision was made. `isDbAvailable()` is still called, exactly once, inside
 * `withDb`, where the old code called it once itself: ZERO added round-trips on
 * this path (measured and pinned by a case in be067.test.ts).
 *
 * WHAT IS DELIBERATELY UNCHANGED. A platform with no `posture_auto_audit` row
 * still accepts reports (default ON, unchanged). A platform that set the value
 * to `'false'` still answers 409 `POSTURE_DISABLED` (unchanged). Demo mode still
 * accepts reports (unchanged). Only "the setting could not be read on a
 * configured deployment" changes shape.
 */
export async function postureAutoAuditEnabled(): Promise<boolean> {
  return withDb(async () => {
    const s = await prisma.platformSetting.findUnique({ where: { key: 'posture_auto_audit' } });
    return s ? s.value !== 'false' : true;
  }, () => true); // demo arm ONLY (no DATABASE_URL): nothing to gate with
}

inventoryRouter.post('/:id/posture', asyncHandler(async (req, res) => {
  const parsed = postureSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  // Tenant guard runs BEFORE markAlive (mirrors GET /:id/posture):
  // cross-tenant callers get 404 without disclosing existence and must not
  // refresh liveness for a device outside their tenant. A guard failure is
  // a 500, a foreign device a 404.
  {
    let scoped: any = null;
    try {
      const { deviceInTenant } = await import('../../lib/tenant.js');
      scoped = await deviceInTenant(req.params.id, req);
    } catch {
      return res.status(500).json({ error: 'Tenant check failed' });
    }
    if (scoped === null && (await isDbAvailable())) return res.status(404).json({ error: 'Device not found' });
  }
  markAlive(req.params.id); // scoped agent contact = liveness proof
  if (!(await postureAutoAuditEnabled())) {
    return res.status(409).json({ error: 'Posture auditing is disabled on the platform (posture_auto_audit=false) - report dropped', code: 'POSTURE_DISABLED' });
  }
  const data = parsed.data;
  // The agent's counts are CLAIMS. The one canonical finding set is the merged
  // per-check set, and every stored/used count is derived from it. `auditedAt`
  // is the audit instant (createdAt is only the delivery time).
  const normalizedFindings = normalizePostureFindings(data.findings);
  const postureCounts = derivePostureCounts(normalizedFindings);
  const auditedAt = data.auditedAt ? new Date(data.auditedAt) : null;
  const effectiveAt = auditedAt ?? new Date();
  // Stale-report gate: an auditedAt older than 48h is dropped with NO writes.
  // Fresh/parseable continues; absent continues (older agents omit the field —
  // the push itself is liveness). Unparseable-when-present and future-dated
  // reports (>5min clock skew, mirroring the heartbeat future bound) are
  // dropped: neither is an honest fresh audit.
  if (data.auditedAt !== undefined) {
    const at = Date.parse(data.auditedAt);
    if (!Number.isFinite(at)) {
      return res.status(409).json({ error: 'Posture report auditedAt is not a parseable timestamp - report dropped', code: 'INVALID_REPORT' });
    }
    if (at - Date.now() > 5 * 60 * 1000) {
      return res.status(409).json({ error: 'Posture report auditedAt is in the future - report dropped', code: 'FUTURE_REPORT' });
    }
    if (Date.now() - at > 48 * 3600 * 1000) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'posture.audit_stale_dropped', targetType: 'device', targetId: req.params.id, afterJson: { auditedAt: data.auditedAt } });
      } catch {}
      return res.status(409).json({ error: 'Posture report is stale (auditedAt older than 48h) - report dropped', code: 'STALE_REPORT' });
    }
  }
  // Server-side grade: the client grade is untrusted input, always re-derived
  // from the numeric score; the server value feeds the audit row, the device
  // snapshot, and the audit log.
  const grade = postureGradeFor(data.score);
  // P1 Task 8: a posture report is a write, so it uses the fail-closed
  // boundary. The old memory fallback answered `{ok:true, stored:N,
  // auditId:null}` — a 200 claiming a stored audit for a report that was kept
  // only in this process, so a later sweep and a stale-rejection gate both
  // reasoned about a row the platform does not have.
  // BE-021: the posture ingest is ONE commit, and this is the smallest honest
  // boundary for it.
  //
  // WHY IT MATTERS HERE SPECIFICALLY, and it is an ABSENCE rather than a
  // partial row. The workflow hook below treats a `checkId` that is ABSENT from
  // the new findings as VERIFIED — "the check is no longer failing". A truncated
  // finding set is indistinguishable from a clean one to that rule. So if the
  // `postureFinding.createMany` were to fail after the `postureAudit` row was
  // already committed, the platform would hold a posture audit with no
  // findings, and the next thing that read it would conclude that every check
  // the agent had been failing has been remediated. The three writes — the audit
  // row, its findings, and the denormalised device snapshot — now commit or roll
  // back together, and the `posture.audit_ingested` event rides in the SAME
  // transaction instead of a `try {} catch {}` that could be dropped while the
  // rows stood.
  //
  // WHAT IS DELIBERATELY OUTSIDE, and why. `completeRunningRequests` and
  // `verifyPostureRemediations` issue their own writes through the module-level
  // client. On SQLite the transaction below holds the single write connection, so
  // a hook that wrote inside it would queue behind the transaction that is
  // waiting for it — a deadlock, not a slow path. They are therefore run AFTER
  // the commit, and only ever against a committed audit id, which is also the
  // only order in which "a checkId absent from the new findings" is a statement
  // about a complete report. (Same constraint, measured and documented, as
  // `runRecorded` in lib/operation-run.ts.)
  if (hasConfiguredDatabase()) {
    // One contract for a store failure, and it is the repository's, not this
    // route's: 503 `DB_UNAVAILABLE` with a message that says retrying is the
    // right next action. `runInTransaction` raises `OPERATION_RUN_FAILED` for a
    // rolled-back run, which is a true statement but a DIFFERENT client contract,
    // and this product has one answer for "the configured primary failed" — see
    // `lib/db.ts` `withDurableWrite`, which every other write boundary uses. So
    // the refusal is translated here. The run row is NOT lost by the
    // translation: it is written outside the rolled-back transaction precisely so
    // the failed attempt stays lookable, which is the difference between this
    // and a store outage that leaves no trace.
    let run: Awaited<ReturnType<typeof runInTransaction<{ stored: number; auditId: string } | null>>>;
    try {
      run = await runInTransaction(
      {
        // Keyed on the device and the report's own instant, so a genuine
        // re-report is a new run and a retried delivery of the SAME report
        // continues it instead of writing a second audit row.
        runId: `posture_ingest:${req.params.id}:${String(data.auditedAt ?? 'unknown')}`,
        kind: 'posture_ingest',
        targetId: req.params.id,
      },
      async (ctx) => {
        const dev = await ctx.tx.device.findUnique({ where: { id: req.params.id }, select: { id: true, tenantId: true } });
        if (!dev) return null;
        const audit = await ctx.tx.postureAudit.create({
          data: {
            deviceId: req.params.id,
            tool: data.tool,
            toolVersion: data.toolVersion,
            score: data.score,
            grade,
            passedCount: data.passed,
            failedCount: postureCounts.failed,
            warnedCount: postureCounts.warned,
            osName: data.osName ?? null,
            auditedAt,
          },
        });
        if (normalizedFindings.length) {
          await ctx.tx.postureFinding.createMany({
            data: normalizedFindings.map((f) => ({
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
        // Denormalized snapshot for devices list/detail views. Inside the
        // transaction on purpose, and MONOTONIC on the audit instant via a
        // CONDITIONAL update: a concurrent report with an older audit instant
        // must not overwrite a fresher snapshot on PostgreSQL READ COMMITTED.
        await ctx.tx.device.updateMany({
          where: {
            id: req.params.id,
            OR: [{ postureAt: null }, { postureAt: { lte: effectiveAt } }],
          },
          data: { postureScore: data.score, postureGrade: grade, postureAt: effectiveAt },
        });
        await ctx.checkpoint('posture-report-written', { auditId: audit.id, findings: normalizedFindings.length });
        const { appendAuditDurable } = await import('../audit/routes.js');
        await appendAuditDurable(ctx.tx, {
          action: 'posture.audit_ingested',
          targetType: 'device',
          targetId: req.params.id,
          tenantId: dev.tenantId ?? null,
          afterJson: {
            tool: data.tool,
            version: data.toolVersion,
            score: data.score,
            grade,
            findings: normalizedFindings.length,
            auditId: audit.id,
            auditedAt: auditedAt?.toISOString() ?? null,
            reported: { failed: data.failed, warned: data.warned },
            derived: postureCounts,
          },
        });
        return { stored: normalizedFindings.length, auditId: audit.id as string };
      },
      { timeoutMs: 30000, op: 'posture-ingest' },
      );
    } catch (runErr: any) {
      const code = String(runErr?.code || '');
      if (code === 'OPERATION_RUN_FAILED' || code === 'OPERATION_RUN_REQUIRES_DATABASE') {
        throw new VmrError('DB_UNAVAILABLE', 'The posture report could not be stored: the database is temporarily unavailable. Nothing was written and retrying is safe.');
      }
      if (code === 'OPERATION_RUN_BUSY') {
        throw new VmrError('CONFLICT', 'This exact posture report is already being processed; wait for it to finish before retrying.');
      }
      throw runErr;
    }
    if (run!.value === null) return res.status(404).json({ error: 'Device not found' });
    const auditId = run.value.auditId;
    // After the commit, against a committed audit id. Failures here are logged,
    // never silently swallowed: the report IS stored, so a hook that could not
    // run is an operational gap an operator has to be able to see.
    try {
      const pm = await import('../posture/routes.js');
      await pm.completeRunningRequests(req.params.id, auditId);
      await pm.verifyPostureRemediations(
        req.params.id,
        auditId,
        new Set(normalizedFindings.map((f) => f.checkId)),
        {
          tool: data.tool,
          failed: postureCounts.failed,
          warned: postureCounts.warned,
          findingCount: normalizedFindings.length,
          passed: data.passed,
          auditedAt: auditedAt?.toISOString() ?? null,
        },
      );
    } catch (hookErr) {
      warn('posture ingest workflow hooks', hookErr, 200);
    }
    // The run identity is on the response, so "the report landed" is a fact a
    // caller can look up rather than a claim.
    return res.json({ ok: true, stored: run!.value.stored, auditId, run: { runId: run!.runId, state: run!.state, attempt: run!.attempt, resumed: run!.resumed, transactional: run!.transactional, durable: run!.durable } });
  }
  // Demo mode ONLY (no DATABASE_URL) — there is no transaction to share a fate
  // with, and `runInTransaction` deliberately refuses rather than pretending.
  const result = await withDbWrite<{ stored: number; auditId: string | null } | null>(async () => {
    const dev = await prisma.device.findUnique({ where: { id: req.params.id }, select: { id: true, postureAt: true } });
    if (!dev) return null;
    const audit = await prisma.postureAudit.create({
      data: {
        deviceId: req.params.id,
        tool: data.tool,
        toolVersion: data.toolVersion,
        score: data.score,
        grade,
        passedCount: data.passed,
        failedCount: postureCounts.failed,
        warnedCount: postureCounts.warned,
        osName: data.osName ?? null,
        auditedAt,
      },
    });
    if (normalizedFindings.length) {
      await prisma.postureFinding.createMany({
        data: normalizedFindings.map((f) => ({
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
    // Denormalized snapshot for devices list/detail views, monotonic on the
    // audit instant (a delayed older report must not regress the host).
    if (!dev.postureAt || effectiveAt.getTime() >= dev.postureAt.getTime()) {
      await prisma.device.update({
        where: { id: req.params.id },
        data: { postureScore: data.score, postureGrade: grade, postureAt: effectiveAt },
      });
    }
    // Posture workflow hooks: a fresh report (a) completes any running
    // on-demand audit request for this device, (b) re-evaluates verify_pending
    // posture remediations - a checkId absent from the new findings is
    // VERIFIED (evidence = this audit id).
    try {
      const pm = await import('../posture/routes.js');
      await pm.completeRunningRequests(req.params.id, audit.id);
      await pm.verifyPostureRemediations(
        req.params.id,
        audit.id,
        new Set(normalizedFindings.map((f) => f.checkId)),
        {
          tool: data.tool,
          failed: postureCounts.failed,
          warned: postureCounts.warned,
          findingCount: normalizedFindings.length,
          passed: data.passed,
          auditedAt: auditedAt?.toISOString() ?? null,
        },
      );
    } catch {}
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({
        action: 'posture.audit_ingested',
        targetType: 'device',
        targetId: req.params.id,
        afterJson: {
          tool: data.tool,
          version: data.toolVersion,
          score: data.score,
          grade,
          findings: normalizedFindings.length,
          auditedAt: auditedAt?.toISOString() ?? null,
          reported: { failed: data.failed, warned: data.warned },
          derived: postureCounts,
        },
      });
    } catch {}
    return { stored: normalizedFindings.length, auditId: audit.id };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d) return null;
    const current = d.postureAt ? Date.parse(d.postureAt) : NaN;
    if (!Number.isFinite(current) || effectiveAt.getTime() >= current) {
      d.postureScore = data.score;
      d.postureGrade = grade;
      d.postureAt = effectiveAt.toISOString();
    }
    return { stored: normalizedFindings.length, auditId: null as string | null };
  });
  if (result === null) return res.status(404).json({ error: 'Device not found' });
  return res.json({ ok: true, ...result });
}));

// GET latest posture audit for a device (device-detail Posture card).
// Mounted at both /devices/:id/posture (UI, JWT-authenticated) and
// /agents/:id/posture (agent-scope). Latest audit only - findings belong to
// their audit and full history is retained per audit.
inventoryRouter.get('/:id/posture', asyncHandler(async (req, res) => {
  {
    let scoped: any = null;
    try {
      const { deviceInTenant } = await import('../../lib/tenant.js');
      scoped = await deviceInTenant(req.params.id, req);
    } catch {
      return res.status(500).json({ error: 'Tenant check failed' });
    }
    if (scoped === null && (await isDbAvailable())) return res.status(404).json({ error: 'No posture audit for this device' });
  }
  const result = await withDb<any | null>(async () => {
    // Heartbeat-reported auditor facts ride along with the latest audit so
    // the device card can show which tool build last ran on the host.
    let pTool: string | null = null;
    let pToolVer: string | null = null;
    try {
      const d: any = await prisma.device.findUnique({ where: { id: req.params.id }, select: { postureTool: true, postureToolVersion: true } });
      if (d && typeof d.postureTool === 'string' && d.postureTool) pTool = d.postureTool;
      if (d && typeof d.postureToolVersion === 'string' && d.postureToolVersion) pToolVer = d.postureToolVersion;
    } catch {}
    // Latest by the AUDIT instant, not the delivery instant. A queued report
    // can be ingested after a fresher one; legacy rows have no auditedAt and
    // fall back to createdAt. Two indexed lookups avoid a cross-dialect NULL
    // ordering (PostgreSQL and SQLite disagree about NULLS FIRST/LAST).
    const [latestByAudit, latestLegacy] = await Promise.all([
      prisma.postureAudit.findFirst({
        where: { deviceId: req.params.id, auditedAt: { not: null } },
        orderBy: [{ auditedAt: 'desc' }, { createdAt: 'desc' }],
        select: { id: true, auditedAt: true, createdAt: true },
      }),
      prisma.postureAudit.findFirst({
        where: { deviceId: req.params.id, auditedAt: null },
        orderBy: { createdAt: 'desc' },
        select: { id: true, auditedAt: true, createdAt: true },
      }),
    ]);
    const newest = !latestByAudit
      ? latestLegacy
      : !latestLegacy
        ? latestByAudit
        : (effectivePostureTime(latestByAudit) >= effectivePostureTime(latestLegacy) ? latestByAudit : latestLegacy);
    if (newest) {
      const a: any = await prisma.postureAudit.findUnique({
        where: { id: newest.id },
        include: { findings: { orderBy: [{ status: 'asc' }, { checkId: 'asc' }] } },
      });
      if (a) return { ...a, postureTool: pTool ?? a.tool ?? null, postureToolVersion: pToolVer ?? a.toolVersion ?? null };
    }
    // No audit row: surface the honest SKIP reason from the latest completed
    // request (out-of-scope OS build etc.) so the UI never dead-ends on
    // "no audit - run one now" for a host that can never produce one.
    const skip = await prisma.postureAuditRequest.findFirst({
      where: { deviceId: req.params.id, status: 'completed', reason: { not: null } },
      orderBy: { updatedAt: 'desc' },
    });
    if (skip) return { skipped: true, reason: skip.reason, requestedAt: skip.createdAt, updatedAt: skip.updatedAt, postureTool: pTool, postureToolVersion: pToolVer };
    return null;
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d || d.postureScore === undefined || d.postureScore === null) return null;
    return { tool: 'unknown', score: d.postureScore, grade: d.postureGrade, createdAt: d.postureAt, findings: [], postureTool: (d as any).postureTool ?? null, postureToolVersion: (d as any).postureToolVersion ?? null };
  });
  if (!result) return res.status(404).json({ error: 'No posture audit for this device' });
  return res.json(result);
}));

// F-18 stage 7: device create/update/delete, heartbeat and self-update. Mounted
// after the read/posture routes, preserving the original registration order.
inventoryRouter.use('/', deviceManagementRouter);

