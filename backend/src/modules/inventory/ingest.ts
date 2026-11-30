// F-18 stage 6: the inventory ingest pipeline and its run/reopen helpers,
// extracted from inventory/routes.ts. The 25 MB body path, run lease,
// correlation and auto-remediation hand-off are unchanged.
import crypto from 'node:crypto';
import { isSqliteUrl, withDbWrite, withDurableWrite } from '../../lib/db.js';
import { warn } from '../../lib/errors.js';
import { findingIndexFields } from '../../lib/finding-index.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { findingRiskFor } from '../../lib/finding-risk.js';
import { FINDING_AUTOMATION_MUTABLE } from '../../lib/statuses.js';
import { runRecorded, type RunContext } from '../../lib/operation-run.js';
import { isDbAvailable, prisma } from '../../lib/prisma.js';
import { buildAliasIndex, candidateVulns, compareVersions, dialectForVendor, matchesVuln } from '../../lib/version.js';
import { storeEvidence } from '../report/evidence.js';
import { maybeAutoRemediate } from './auto-remediate.js';
import { devices, softwareDb, ensureFallbackSeeded } from './fallback-store.js';
// Finding states a fresh ingest may REOPEN onto the same row when the
// vulnerability is seen again. Dismissed stays dismissed (operator decision);
// open-ish states are already tracked and skipped. Shared by the trivy
// discovery block and the alias-correlation block below.
export const FINDING_REOPENABLE_STATUSES: ReadonlySet<string> = new Set(['verified_fixed', 'failed']);

/**
 * BE-017: the CAS predicate for a scanner-driven reopen.
 *
 * The SELECTION rule above and the WRITE rule below used to be the same list
 * applied at two different moments: the caller read a row, decided it was
 * reopenable, and `reopenCorrelationFinding` then wrote `status:'open'` by id
 * alone. An operator who dismissed / false-positived / risk-accepted the finding
 * inside that window had the decision erased by the next inventory, with no
 * audit and no refusal - the finding reappeared in the open queue and became
 * eligible for remediation and SLA work again.
 *
 * This is the ONE list the write is allowed to fire on, and it is deliberately
 * NOT a superset: an operator-closed status is not "a row we no longer want to
 * reopen", it is a row this function must never touch. A future caller that
 * widens `FINDING_REOPENABLE_STATUSES` therefore has to widen THIS list in the
 * same commit, in the same file, where the write is.
 */
export const FINDING_REOPENABLE_CAS: readonly string[] = [...FINDING_REOPENABLE_STATUSES];

// Statuses an automatic scanner/correlation resolution may close. Kept in one
// place because the read pool, count and compare-and-set must agree.
const FINDING_AUTO_RESOLVE_STATUSES: readonly string[] = ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed', 'mitigated'];

async function reopenFindingInTx(
  tx: any,
  finding: any,
  data: Record<string, any>,
  audit: { action: string; targetType: string; targetId: string; afterJson: any },
): Promise<boolean> {
  const current: any = await tx.finding.findUnique({
    where: { id: finding.id },
    select: { status: true, tenantId: true, deviceId: true },
  });
  if (!current || !FINDING_REOPENABLE_STATUSES.has(String(current.status))) return false;
  const tenantId = String(current.tenantId || finding.tenantId || '');
  const deviceId = String(current.deviceId || finding.deviceId || '');
  const updated = await tx.finding.updateMany({
    where: {
      id: finding.id,
      ...(deviceId ? { deviceId } : {}),
      ...(tenantId ? { tenantId } : {}),
      status: { in: [...FINDING_REOPENABLE_CAS] },
    },
    data,
  });
  if (Number(updated?.count || 0) !== 1) return false;
  const auditMod: any = await import('../audit/routes.js');
  await auditMod.appendAuditDurable(tx, {
    ...audit,
    actorId: null,
    tenantId,
    beforeJson: { status: String(current.status) },
  });
  return true;
}

/** A scanner-driven reopen and its required audit are one commit or neither is. */
async function reopenFindingDurable(
  finding: any,
  data: Record<string, any>,
  audit: { action: string; targetType: string; targetId: string; afterJson: any },
): Promise<boolean> {
  return withDurableWrite(
    (tx: any) => reopenFindingInTx(tx, finding, data, audit),
    () => null,
    () => false,
    { op: 'inventory automatic reopen' },
  );
}

type AutomaticResolution = {
  finding: any;
  data: Record<string, any>;
  audit: { action: string; targetType: string; targetId: string; actorId: null; tenantId: string; beforeJson: any; afterJson: any };
  evidence: any;
};

/**
 * Resolve one chunk and append every winner's required audit in the SAME
 * transaction. A failed audit insert rolls back the whole chunk; earlier
 * chunks remain committed, which bounds the blast radius without reverting to
 * one transaction per finding on large scans.
 */
async function resolveFindingChunkDurable(items: AutomaticResolution[]): Promise<AutomaticResolution[]> {
  if (!items.length) return [];
  const auditMod: any = await import('../audit/routes.js');
  const winners: AutomaticResolution[] = await prisma.$transaction(async (tx: any) => {
    const won: AutomaticResolution[] = [];
    const audits: any[] = [];
    for (const item of items) {
      const result = await tx.finding.updateMany({
        where: { id: item.finding.id, status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] } },
        data: item.data,
      });
      if (Number(result?.count || 0) !== 1) continue;
      won.push(item);
      audits.push(item.audit);
    }
    await auditMod.appendAuditBatchDurable(tx, audits);
    return won;
  }, { timeout: 30000 });
  // Evidence files are derivative artifacts, not the audit ledger. They remain
  // best-effort and are written only after the state+audit commit succeeds.
  for (const item of winners) storeEvidence(item.evidence).catch(() => null);
  return winners;
}

// Reopen a previously resolved correlation finding whose package STILL
// version-matches the vulnerability (regression after a verify). Reuses the
// same row (the @@unique(deviceId, vulnerabilityId) guarantee), refreshes
// risk/SLA/evidence, and stamps reopenedAt. Returns true when it reopened.
export async function reopenCorrelationFinding(existing: any, vuln: any, software: any, device: any): Promise<boolean> {
  if (!existing || !FINDING_REOPENABLE_STATUSES.has(String(existing.status))) return false;
  try {
    const { riskScore: risk, slaDue } = findingRiskFor(vuln, device);
    const evidence: any = {
      software,
      matchedAlias: true,
      cpe: (software as any)?.cpe || `${(software as any)?.name} ${(software as any)?.version}`,
      fixedVersion: vuln.fixedVersion,
      reopenedAt: new Date().toISOString(),
    };
    const reopened = await reopenFindingDurable(
      existing,
      {
        status: 'open',
        riskScore: risk,
        slaDue,
        lastSeen: new Date(),
        evidenceJson: (isSqliteUrl() ? JSON.stringify(evidence) : evidence) as any,
        ...findingIndexFields(evidence),
      } as any,
      {
        action: 'finding.reopened',
        targetType: 'finding',
        targetId: String(existing.id),
        afterJson: { status: 'open', reason: 'regression: package still matches the vulnerable range', method: 'version-compare', cve: vuln?.cveId ?? null, deviceId: device?.id ?? existing.deviceId ?? null, pkg: (software as any)?.name ?? null, installed: (software as any)?.version ?? null, riskScore: risk, slaDue },
      },
    );
    if (!reopened) {
      // Lost the race, and the reason is observable rather than silent: the row
      // moved out from under the reopen, which in practice means an operator
      // closed it. Silently returning false would make "an operator decision
      // was respected" indistinguishable from "there was nothing to reopen".
      warn('inventory reopen declined', `finding ${existing.id} is no longer reopenable (status moved after the read); operator decision preserved`, 200);
    }
    return reopened;
  } catch (e) {
    // The state+audit transaction rolled back. Report it: a silent false would
    // make "the audit could not be written, so nothing changed" indistinguishable
    // from "the finding was already closed".
    console.warn('[inventory] reopen rolled back', String(e).slice(0, 200));
    return false;
  }
}

// True when a trivy-reported CVE belongs to a REAL package on this device
// (not a bare lockfile target): the candidate list feeding the auto trigger.
const trivyRealPkg = (tv: any): string => String(tv?.pkg ?? '').trim();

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

/**
 * P1 Task 13: the idempotent run id for one inventory ingest.
 *
 * Keyed on the device AND a digest of the payload, so:
 *   - a retry of the SAME payload (the case an agent's exponential backoff
 *     produces, and the case a crashed worker's replay produces) continues the
 *     same run instead of starting a second one;
 *   - a genuinely NEW inventory cycle is a new run, because it is new work.
 *
 * The digest is over the body, not over the collector counts, because two cycles
 * with the same package list are still two cycles and the second must not be
 * refused as "already in flight".
 */
export function inventoryIngestRunId(deviceId: string, body: unknown): string {
  let digest: string;
  try {
    digest = crypto.createHash('sha256').update(JSON.stringify(body ?? null)).digest('hex').slice(0, 16);
  } catch {
    digest = 'unhashable';
  }
  return `inventory_ingest:${deviceId}:${digest}`;
}

// Extracted ingest core: the full inventory pipeline (software upsert,
// alias-correlation, trivy ingest, resolvers, audits, auto-rem triggers) for
// one device. Returns exactly what POST /:id/inventory returned inline
// (null = unknown device, mapped to 404 by the route). Shared by the sync
// request path below and the async ingest worker (worker/ingest-queue.js).
// Pure extraction: no ingest semantics changed.
//
// P1 Task 13: the whole pipeline is now the body of a RESUMABLE RUN. What that
// buys, precisely, given that the pipeline deliberately is NOT one interactive
// transaction (its own header says so: it fans out to Trivy ingest, auto-verify
// and auto-remediation, and a real agent scan is 80-330s, so holding one
// transaction open for that long on SQLite is not an option):
//
//   - DETECTABLE. The measured defect was that an interrupted ingest left the
//     device with `lastSeen` already advanced to the crash instant - so the
//     fleet view showed a healthy, just-checked-in host whose findings were never
//     written - and NO database record that an ingest had started. Now there is
//     one row, keyed by device+payload, and a reader can see `running`,
//     `failed` or `succeeded`.
//   - RESUMABLE. The retry of the same payload takes the same row and increments
//     `attempt`, so the population that needs a resume is a visible number
//     instead of an inference from a filesystem journal that exists only for
//     the async path.
//   - NOT INDISTINGUISHABLE FROM DONE. A crash leaves `running` with a lease,
//     which `abandonExpiredRuns` turns into `abandoned`; neither state is
//     `succeeded`, and `runIsComplete` says so.
//
// It is NOT made atomic, and claiming otherwise would be the same lie in a new
// costume: the individual steps were already idempotent upserts before this
// change, and a retry converges because of that, not because of the run.
export async function processInventoryJob(deviceId: string, body: any): Promise<any> {
  // `allowMemoryRun` because the in-memory demo arm below is a documented,
  // separately-tested feature: `GET /devices` in demo mode answers
  // `source: 'fallback'` and `modules/lifecycle/summary.test.ts` drives it. The
  // run module's answer for that arm carries `durable: false` and writes no run
  // row, so nothing about it can be read as a recorded, resumable operation.
  // `onConcurrentDuplicate: 'allow'` because a duplicate ingest of the SAME
  // payload for the SAME device is not a conflict - it is the same operation,
  // and its steps are idempotent upserts. Refusing it would break the case
  // src/modules/inventory/dedup.test.ts exists to protect: five IDENTICAL
  // inventory POSTs fired concurrently, every one of which must be accepted,
  // because that is the race that duplicated findings before the unique index.
  // See `RunSpec.onConcurrentDuplicate` for the two rules that make it safe.
  const outcome = await runRecorded(
    {
      runId: inventoryIngestRunId(deviceId, body),
      kind: 'inventory_ingest',
      targetId: deviceId,
      allowMemoryRun: true,
      onConcurrentDuplicate: 'allow',
      leaseMs: 15 * 60_000,
    },
    (ctx) => ingestPipeline(ctx, deviceId, body),
    { timeoutMs: 600_000, op: 'inventory-ingest' },
  );
  return outcome.value;
}

/** The pipeline body, unchanged except that its outcome is a run's outcome. */
async function ingestPipeline(ctx: RunContext, deviceId: string, body: any): Promise<any> {
  // Local aliases keep the extracted body verbatim: it historically read
  // req.params.id / parsed.data from the route closure.
  const req = { params: { id: deviceId } } as any;
  const parsed = { data: body } as any;
  // P1 Task 8: the ingest pipeline is a mutation, so it goes through the
  // fail-closed write boundary. It answered 200 `accepted` from the in-memory
  // device store on a primary outage, so an agent's inventory was silently
  // dropped while the console showed a successful post - the device then kept a
  // stale package list and no finding ever appeared. (The whole pipeline is also
  // too long to be one interactive transaction: it fans out to Trivy ingest,
  // auto-verify and auto-remediation, which are their own units of work. P1
  // Task 11/19 own the durable ingest receipt; what is fixed HERE is that a
  // failed ingest is never reported as a successful one.)
  const result = await withDbWrite(async () => {
    // One policy-memo per inventory POST: every auto-remediate trigger below
    // shares it (thousands of findings, one policy read per tenant).
    const autoPolicyCache = new Map<string, any | null>();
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
          update: { managersJson: (isSqliteUrl() ? JSON.stringify(stored) : stored) as any },
          create: { deviceId: updated.id, version: '0.1.0', status: 'active', managersJson: (isSqliteUrl() ? JSON.stringify(stored) : stored) as any },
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
    // Packages whose installed version changed this cycle — fed to the
    // single-pass batch verifier before autoVerifySuccessTasks below.
    const changedPkgs: Array<{ name: string; version: string; vendor?: string }> = [];
    // Ingest ordering (wave 2): discovery and this POST's resolution passes used
    // to race. A finding created moments ago was queued for remediation BEFORE
    // the version-compare / scanner-absence pass could close it as already
    // fixed, so a host that was already patched still got a task. Contexts are
    // collected here (handler scope: the resolution passes below live outside
    // the software block) and flushed once, after both passes.
    const deferredAutoRemediate: any[] = [];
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
                if (compareVersions(String(cand.version || '0'), String(keep.version || '0'), dialectForVendor((s as any).vendor)) > 0) keep = cand;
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
              if (compareVersions(String((s as any).version || '0'), String(existing.version || '0'), dialectForVendor((s as any).vendor)) < 0) {
                nextVersion = existing.version;
              }
            } catch {}
          }
          // Batch-verify feed: a real version change re-evaluates every
          // active finding for this package in one pass (see the hook before
          // autoVerifySuccessTasks below).
          if (String(nextVersion ?? '') !== String((existing as any).version ?? '')) {
            changedPkgs.push({ name: String((existing as any).name || (s as any).name || ''), version: String(nextVersion ?? ''), vendor: (s as any).vendor });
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
            presentKeys.add(JSON.stringify([scope, key]));
          }
          if (presentScopes.size > 0) {
            const stored: any[] = await prisma.software.findMany({ where: { deviceId: updated.id }, select: { id: true, name: true, vendor: true } });
            const staleIds = stored
              .filter((row: any) => presentScopes.has(scopeOf(row.vendor)) && !presentKeys.has(JSON.stringify([scopeOf(row.vendor), keyOf(row.name, row.vendor)])))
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
        // W1: findings belong to the DEVICE's tenant (lifecycle-sync.ts:81
        // already fixed this exact bug class). The old findFirst default
        // stamped tenant-B findings as default-tenant rows.
        const tenantId = updated.tenantId;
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
              const { riskScore: risk, slaDue } = findingRiskFor(v, updated);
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
                  ...findingIndexFields(evidence),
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
              // Auto-remediation (shared trigger - GAP2 extraction): all gates
              // moved verbatim into maybeAutoRemediate above. DEFERRED so the
              // resolution passes below can close an already-fixed finding
              // before it is queued (see deferredAutoRemediate).
              deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: createdFinding.id, cveId: v.cveId, pkgRaw: s.name, targetVersionRaw: v.fixedVersion, risk, vendorRaw: (s as any).vendor, source: 'correlation', policyCache: autoPolicyCache });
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
        // W1: same device-tenant stamp as the correlation branch above.
        const tenantId = updated.tenantId;
        const isSqlite = isSqliteUrl();

        // 1. Normalize: dedupe by CVE, validate
        const trivyMap = trivySeen;
        for (const tv of trivy) {
          if (!tv?.cve || !/^CVE-/i.test(String(tv.cve))) continue;
          const cveId = String(tv.cve).toUpperCase();
          // Keep the entry with the highest CVSS per CVE. The finding row is
          // unique per (device, CVE), so a second package hit by the SAME CVE
          // would silently lose its name — accumulate the extra package names
          // (alsoPkgs) onto the kept entry instead of dropping them.
          const existing = trivyMap.get(cveId);
          if (!existing) {
            trivyMap.set(cveId, tv);
          } else if (typeof tv.cvss === 'number' && tv.cvss > (existing.cvss || 0)) {
            const extra = [String(existing.pkg ?? '').trim(), ...((existing as any).alsoPkgs || [])].filter(Boolean);
            (tv as any).alsoPkgs = Array.from(new Set([...extra, ...(String(tv.pkg ?? '').trim() ? [] : [])]));
            trivyMap.set(cveId, tv);
          } else {
            const nm = String(tv.pkg ?? '').trim();
            if (nm && nm !== String(existing.pkg ?? '').trim()) {
              (existing as any).alsoPkgs = Array.from(new Set([...((existing as any).alsoPkgs || []), nm]));
            }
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
              for (const ap of (tv as any).alsoPkgs || []) if (ap) aliasSet.add(String(ap).toLowerCase());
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
              const aliasNames = Array.from(new Set([tv.pkg, ...((tv as any).alsoPkgs || [])].filter(Boolean).map((p: string) => String(p).toLowerCase())));
              toCreate.push(prisma.vulnerability.create({
                data: { cveId, cvss, kev: tv.kev === true, description: fullDesc || (tv.title ? String(tv.title).slice(0, 500) : `Trivy: ${tv.pkg}`), fixedVersion: tv.fixed ? String(tv.fixed) : undefined, aliases: aliasNames.length ? `${aliasNames.join(',')},trivy` : 'trivy' },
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
              const { riskScore: risk, slaDue } = findingRiskFor({ ...(f.vulnerability || {}), kev: true }, f.device);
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
          select: { id: true, vulnerabilityId: true, status: true, evidenceKind: true, evidenceJson: true },
        });
        const existingFindingSet = new Set(existingFindings.map((f: any) => f.vulnerabilityId));
        // Rediscovered CVEs on rows previously resolved (verified_fixed /
        // failed) REOPEN the same row — the vulnerability is back. Open-ish
        // statuses (open/triaged/approved/in_progress) are already tracked and
        // skipped; dismissed stays dismissed (operator decision).
        // (Set lives in FINDING_REOPENABLE_STATUSES — shared with the
        // alias-correlation reopen above.)
        const vulnIdToFinding = new Map(existingFindings.map((f: any) => [f.vulnerabilityId, f]));

        // Package identity for trivy rows (production readiness 2026-09-15):
        // fs-mode lockfile records can arrive with a BLANK PkgName; the row must
        // not render package-less. Fallback ladder: reported pkg -> prior
        // evidence identity of the same finding (reopen merge, no clobber) ->
        // scan target file (lockfiles carry real identity) -> ''.
        const targetLabel = (t: any) => { const s = String(t ?? '').trim(); return s && !['/', '.', '\\'].includes(s) ? s : ''; };
        const trivyPkgFor = (tv: any, priorIdentity: string) => String(tv.pkg ?? '').trim() || priorIdentity || targetLabel(tv.target);

        const newFindings: any[] = [];
        const autoCandidates: Array<{ vulnerabilityId: string; cveId: string; pkg: string; targetVersion: string | null; risk: number }> = [];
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
              const { riskScore: risk, slaDue } = findingRiskFor({ ...(vulnRow || {}), cvss, kev: isKev }, updated);
              let priorIdentity = '';
              try { priorIdentity = deriveFindingPackage(prior.evidenceJson); } catch { /* malformed prior evidence: no identity to carry */ }
              const mergedPkg = trivyPkgFor(tv, priorIdentity);
              const evidence: any = { scanner: 'trivy', pkg: mergedPkg, installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target, ...(((tv as any).alsoPkgs || []).length ? { alsoPkgs: (tv as any).alsoPkgs } : {}), reopenedAt: new Date().toISOString() };
              if (priorIdentity && mergedPkg && mergedPkg !== String(tv.pkg ?? '').trim()) evidence.priorPackage = priorIdentity;
              const reopened = await reopenFindingDurable(
                prior,
                { status: 'open', riskScore: risk, slaDue, lastSeen: new Date(), evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, ...findingIndexFields(evidence) } as any,
                {
                  action: 'finding.reopened',
                  targetType: 'finding',
                  targetId: String(prior.id),
                  afterJson: {
                    status: 'open', reason: 'regression: scanner reported the vulnerability again', method: 'scanner-rediscovered',
                    cve: cveId, deviceId: updated.id, pkg: mergedPkg || null, installed: tv.installed ?? null,
                    riskScore: risk, slaDue,
                  },
                },
              );
              // Regression after a fix: the same trigger stack may re-queue the
              // patch (its own dup/24h guards decide). GAP2 coverage for reopen.
              // A failed audit rolled the reopen back, so a settled row must not
              // enter the auto-remediation candidate list.
              if (reopened) autoCandidates.push({ vulnerabilityId: vulnId, cveId, pkg: trivyRealPkg(tv), targetVersion: tv.fixed ? String(tv.fixed) : null, risk });
            }
            // Scanner corroboration upgrades an open correlation hypothesis to
            // trivy evidence. CAS on the source + mutable status so an operator
            // decision or a concurrent promotion is never overwritten.
            if (prior && prior.evidenceKind === 'correlation' && FINDING_AUTOMATION_MUTABLE.includes(String(prior.status))) {
              const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
              const vulnRow = existingVulnMap.get(cveId);
              const isKev = vulnRow?.kev === true || tv.kev === true;
              const { riskScore: risk, slaDue } = findingRiskFor({ ...(vulnRow || {}), cvss, kev: isKev }, updated);
              let priorIdentity = '';
              try { priorIdentity = deriveFindingPackage(prior.evidenceJson); } catch { /* malformed prior evidence: no identity to carry */ }
              const mergedPkg = trivyPkgFor(tv, priorIdentity);
              const evidence: any = { scanner: 'trivy', pkg: mergedPkg, installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target, ...(((tv as any).alsoPkgs || []).length ? { alsoPkgs: (tv as any).alsoPkgs } : {}), corroboratedAt: new Date().toISOString() };
              if (priorIdentity && mergedPkg && mergedPkg !== String(tv.pkg ?? '').trim()) evidence.priorPackage = priorIdentity;
              const promoted = await prisma.finding.updateMany({
                where: { id: prior.id, status: { in: [...FINDING_AUTOMATION_MUTABLE] }, evidenceKind: 'correlation' },
                data: { riskScore: risk, slaDue, lastSeen: new Date(), evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, ...findingIndexFields(evidence) } as any,
              });
              if (promoted.count === 1) {
                try {
                  const { appendAudit } = await import('../audit/routes.js');
                  await appendAudit({ action: 'finding.scanner_corroborated', targetType: 'finding', targetId: String(prior.id), afterJson: { cve: cveId, deviceId: updated.id, from: 'correlation', to: 'trivy', pkg: mergedPkg || null } });
                } catch {}
                autoCandidates.push({ vulnerabilityId: vulnId, cveId, pkg: trivyRealPkg(tv), targetVersion: tv.fixed ? String(tv.fixed) : null, risk });
              }
            }
            continue;
          }
          const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
          // KEV status: intel DB (seeded/imported) wins, else agent-side flag from its offline KEV cache
          const vulnRow = existingVulnMap.get(cveId);
          const isKev = vulnRow?.kev === true || tv.kev === true;
          const { riskScore: risk, slaDue } = findingRiskFor({ ...(vulnRow || {}), cvss, kev: isKev }, updated);
          const evidence: any = { scanner: 'trivy', pkg: trivyPkgFor(tv, ''), installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target, ...(((tv as any).alsoPkgs || []).length ? { alsoPkgs: (tv as any).alsoPkgs } : {}) };
          newFindings.push({
            tenantId, deviceId: updated.id, vulnerabilityId: vulnId, status: 'open', riskScore: risk,
            evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, slaDue, ...findingIndexFields(evidence),
          });
          autoCandidates.push({ vulnerabilityId: vulnId, cveId, pkg: trivyRealPkg(tv), targetVersion: tv.fixed ? String(tv.fixed) : null, risk });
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

        // GAP2 (production readiness 2026-09-15): trivy discovery/reopen feeds
        // the SAME auto-remediation trigger as alias-correlation. Cheap when
        // the feature is off (one settings read), real package names only
        // (lockfile-target identities cannot be patched by pkg_update).
        if (autoCandidates.length) {
          try {
            const sm: any = await import('../settings/routes.js');
            if (await sm.isAutoRemediationEnabled()) {
              for (const cand of autoCandidates) {
                const frow: any = await prisma.finding.findFirst({ where: { deviceId: updated.id, vulnerabilityId: cand.vulnerabilityId }, select: { id: true } });
                if (!frow) continue;
                if (!cand.pkg) {
                  // Empty identity: let the trigger itself file the
                  // no-package-evidence suppression audit (operator visibility).
                  deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: frow.id, cveId: cand.cveId, pkgRaw: '', targetVersionRaw: cand.targetVersion, risk: cand.risk, source: 'trivy', policyCache: autoPolicyCache });
                  continue;
                }
                // E3 (round-5): trivy lockfile/ecosystem hits (node_modules,
                // Go module deps) are NOT host packages - only queue when the
                // package exists in this device's real inventory.
                let swRow: any = null;
                try {
                  swRow = await prisma.software.findFirst({ where: { OR: [{ deviceId: updated.id, name: cand.pkg }, { deviceId: updated.id, name: cand.pkg.toLowerCase() }] }, select: { vendor: true, name: true } });
                } catch {}
                if (!swRow) {
                  try {
                    const { appendAudit } = await import('../audit/routes.js');
                    await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cand.cveId, pkg: cand.pkg, risk: cand.risk, window: 'not-a-host-package', reason: 'lockfile/ecosystem finding - no matching installed Software row; host manager cannot patch it' } });
                  } catch {}
                  continue;
                }
                deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: frow.id, cveId: cand.cveId, pkgRaw: cand.pkg, targetVersionRaw: cand.targetVersion, risk: cand.risk, vendorRaw: swRow.vendor, source: 'trivy', policyCache: autoPolicyCache });
              }
            }
          } catch (e) {
            console.warn('[auto-rem] trivy-path trigger failed', String(e).slice(0, 160));
          }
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
            where: { deviceId: updated.id, status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] }, evidenceKind: 'trivy' },
          }).catch(() => 0);
          const smallScan = seenCveIds.length < Math.max(10, openTrivyCount * 0.1) && openTrivyCount >= 50;
          if (seenCveIds.length > 0 && !smallScan) {
            // Paged (no 6000-row truncation): walk all open trivy findings.
            const openTrivyFindings: any[] = [];
            {
              let skip = 0;
              for (;;) {
                const page: any[] = await prisma.finding.findMany({
                  where: {
                    deviceId: updated.id,
                    status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] },
                    evidenceKind: 'trivy',
                  },
                  select: { id: true, status: true, evidenceJson: true, vulnerability: { select: { cveId: true } } },
                  take: 1000,
                  skip,
                  orderBy: { id: 'asc' },
                });
                openTrivyFindings.push(...page);
                if (page.length < 1000) break;
                skip += page.length;
              }
            }
            // Only rows whose CVE did NOT appear in this scan
            const toResolve = openTrivyFindings.filter((f: any) => !seenSet.has(f.vulnerability.cveId));
            if (toResolve.length) {
              const now = new Date();
              // Per-finding closure audits commit with their CAS winner. Chunks
              // keep the high-N path batched while bounding a failed audit to at
              // most ten finding transitions.
              let resolvedCount = 0;
              for (let i = 0; i < toResolve.length; i += 10) {
                const chunk: AutomaticResolution[] = toResolve.slice(i, i + 10).map((f: any) => {
                  const prior = typeof f.evidenceJson === 'string' ? (() => { try { return JSON.parse(f.evidenceJson); } catch { return f.evidenceJson; } })() : f.evidenceJson;
                  const res = { scanner: 'trivy', verified: true, method: 'scanner-absent', verifiedAt: now.toISOString(), priorEvidence: prior };
                  return {
                    finding: f,
                    data: { status: 'verified_fixed', lastSeen: now, evidenceJson: (isSqlite ? JSON.stringify(res) : res) as any, ...findingIndexFields(res) },
                    audit: {
                      action: 'finding.auto_resolved', targetType: 'finding', targetId: f.id, actorId: null, tenantId: updated.tenantId,
                      beforeJson: { status: String(f.status ?? 'open') },
                      afterJson: { status: 'verified_fixed', reason: 'scanner-absent', scanner: 'trivy', cve: f.vulnerability?.cveId ?? null, deviceId: updated.id },
                    },
                    evidence: {
                      deviceId: updated.id, findingId: f.id,
                      preJson: prior || { cve: f.vulnerability?.cveId }, postJson: { verified: true, method: 'scanner-absent', scanCves: seenSet.size },
                      preHash: 'sha256:flagged', postHash: 'sha256:absent-' + String(f.id).slice(-8),
                      verified: true, // requests verification; only a device proof can grant it
                      createdAt: now.toISOString(),
                    },
                  };
                });
                const winners = await resolveFindingChunkDurable(chunk);
                resolvedCount += winners.length;
              }
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'finding.batch_verified', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'trivy', host: updated.hostname, method: 'scanner-absent', resolved: resolvedCount, sample: toResolve.slice(0, 10).map((f: any) => f.vulnerability.cveId) } });
              } catch {}
            }
          }
        } catch (e) {
          console.warn('[inventory] scanner-absence resolution failed', String(e).slice(0, 200));
        }
      } catch (e) {
        console.warn('[inventory] trivy ingest failed', String(e).slice(0, 300));
      }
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
    // Lives OUTSIDE the if(trivy) wrapper (live purge E2E 2026-09-15: nested
    // inside it, a post-remediation inventory WITHOUT a trivy section skipped
    // this resolver entirely and 4,073 purged-package findings stayed open
    // forever). trivySeen/openTrivyCount were already hoisted for exactly
    // this. Same pool discipline (JS filter + chunked writes) and
    // inventory-collapse guard as the trivy-side resolver.
    try {
          const swRows = parsed.data.collectors?.software || [];
          const storedSw = await prisma.software.count({ where: { deviceId: updated.id } });
          const isSqlite2 = isSqliteUrl();
          const trivyRan = trivySeen.size > 0 && (trivySeen.size >= Math.max(10, openTrivyCount * 0.1) || openTrivyCount < 50);
          if (swRows.length > 0 && (storedSw === 0 || swRows.length >= storedSw * 0.5)) {
            // Paged (no 6000-row truncation): walk all open correlation findings.
            const openCorr: any[] = [];
            {
              let skip = 0;
              for (;;) {
                const page: any[] = await prisma.finding.findMany({
                  where: {
                    deviceId: updated.id,
                    status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] },
                    evidenceKind: 'correlation',
                  },
                  select: { id: true, status: true, evidenceJson: true, vulnerabilityId: true, vulnerability: { select: { cveId: true } } },
                  take: 1000,
                  skip,
                  orderBy: { id: 'asc' },
                });
                openCorr.push(...page);
                if (page.length < 1000) break;
                skip += page.length;
              }
            }
            const toResolve = openCorr.filter((f: any) => {
              if (trivyRan && !trivySeen.has(f.vulnerability.cveId)) return true; // trivy: not vulnerable
              return !matchedVulnIds.has(f.vulnerabilityId); // upstream compare: no longer matches
            });
            if (toResolve.length) {
              const now = new Date();
            // Same per-chunk transaction boundary as scanner-absence: each
            // winning compare-and-set and its audit commit together.
            let resolvedCount = 0;
            for (let i = 0; i < toResolve.length; i += 10) {
              const chunk: AutomaticResolution[] = toResolve.slice(i, i + 10).map((f: any) => {
                const prior = typeof f.evidenceJson === 'string' ? (() => { try { return JSON.parse(f.evidenceJson); } catch { return null; } })() : f.evidenceJson;
                const method = trivyRan && !trivySeen.has(f.vulnerability.cveId) ? 'scanner-absent' : (prior?.software ? 'version-gone' : 'scanner-absent');
                const res = { matchedAlias: true, verified: true, method, verifiedAt: now.toISOString(), priorEvidence: prior };
                return {
                  finding: f,
                  data: { status: 'verified_fixed', lastSeen: now, evidenceJson: (isSqlite2 ? JSON.stringify(res) : res) as any, ...findingIndexFields(res) },
                  audit: {
                    action: 'finding.auto_resolved', targetType: 'finding', targetId: f.id, actorId: null, tenantId: updated.tenantId,
                    beforeJson: { status: String(f.status ?? 'open') },
                    afterJson: { status: 'verified_fixed', reason: method, scanner: 'alias-correlation', cve: f.vulnerability?.cveId ?? null, deviceId: updated.id },
                  },
                  evidence: {
                    deviceId: updated.id, findingId: f.id,
                    preJson: prior?.software || { cve: f.vulnerability?.cveId }, postJson: { verified: true, method, reportedByTrivy: trivySeen.has(f.vulnerability.cveId) },
                    preHash: 'sha256:flagged', postHash: 'sha256:resolved-' + String(f.id).slice(-8),
                    verified: true, // requests verification; only a device proof can grant it
                    createdAt: now.toISOString(),
                  },
                };
              });
              const winners = await resolveFindingChunkDurable(chunk);
              resolvedCount += winners.length;
            }
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'finding.batch_verified', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'alias-correlation', host: updated.hostname, method: 'version-compare', resolved: resolvedCount } });
              } catch {}
            }
          }
      } catch (e) {
        console.warn('[inventory] correlation resolution failed', String(e).slice(0, 200));
      }
    // ── Deferred auto-remediation flush ────────────────────────────────
    // Runs LAST, after both resolution passes above. A finding this POST
    // created can already be closed by the time we get here (the host is
    // patched; trivy's distro data no longer reports the CVE). Queueing it
    // before that verdict existed created a remediation task for a
    // vulnerability the same request had just marked verified_fixed - the
    // live campaign saw an auto pkg_update queued for a finding that was
    // already closed. maybeAutoRemediate re-reads the finding status (see its
    // open-status guard), so a resolved row is skipped rather than queued.
    // Each context is independent: one failure must not drop the rest.
    for (const ctx of deferredAutoRemediate) {
      try {
        await maybeAutoRemediate(ctx);
      } catch (e) {
        console.warn('[auto-rem] deferred trigger failed', String(e).slice(0, 160));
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
        // Version changes are only fed to the batch verifier AFTER the batch
        // below commits — verifying against a write that later fails would
        // flip findings on stale rows.
        const pendingOqChanges: Array<{ name: string; version: string; vendor?: string }> = [];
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
                if (compareVersions(String(s.version || '0'), String(existing.version || '0'), dialectForVendor((s as any).vendor)) < 0) next = String(existing.version);
              } catch {}
              if (next !== String(existing.version ?? '')) {
                pendingOqChanges.push({ name: String((existing as any).name || s.name || ''), version: next, vendor: (s as any).vendor });
              }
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
        changedPkgs.push(...pendingOqChanges);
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
    // Lifecycle sync FIRST (round-5 G1): osBuild is persisted above; classify
    // the OS and let an EOL verdict + windows-os catalog create their findings
    // BEFORE the Scan rows are stamped completed - so no finding's lastSeen is
    // newer than the scan that produced it (forensic ordering invariant).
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
    // Mark any requested/running scans for this device as completed (real scan cycle)
    //
    // WK-011. This completion is a CONDITIONAL state transition, never a write by
    // primary key. The read above and the write below are two statements, and
    // `worker/scan-watchdog.ts` owns the SAME column: it fails any requested/
    // running scan older than SCAN_BUDGET_MS with its own
    // `updateMany({ where: { id, status: { in: ['requested','running'] } } })`.
    // The old `prisma.scan.update({ where: { id } })` named no status, so it
    // would happily take a row the watchdog had just failed and stamp it
    // `completed` - and then write a `scan.completed` audit event saying so. The
    // audit trail held BOTH `scan.failed` and `scan.completed` for one scan, and
    // the terminal state depended on which of two writers ran last.
    //
    // The claim is the WHERE clause, the write is `updateMany`, and BOTH the
    // completion audit and the count move ONLY when the claim was won
    // (`count === 1`). A lost race is not an error - the watchdog's `failed` is
    // the truth and it already audited that - so it is counted and LOGGED, which
    // is what makes "this ingest arrived after the budget expired" something an
    // operator can see instead of something the audit chain has to be
    // cross-referenced to discover.
    try {
      const openScans = await prisma.scan.findMany({ where: { deviceId: updated.id, status: { in: ['requested', 'running'] } } });
      let scanRaced = 0;
      for (const sc of openScans) {
        const reportHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(parsed.data.collectors?.software || [])).digest('hex').slice(0, 16);
        // Conditional claim: no status predicate, no count check, and a
        // `scan.completed` audit for a row someone else already failed.
        const claimed = await prisma.scan.updateMany({
          where: { id: sc.id, status: { in: ['requested', 'running'] } },
          data: { status: 'completed', finishedAt: new Date(), reportHash },
        }).catch(() => ({ count: 0 }));
        if (claimed.count !== 1) { scanRaced++; continue; }
        // Scan lifecycle auditability (field-test round 3: scans had ZERO audit
        // events and startedAt was rewritten at delivery, so scan timing was
        // not forensically reconstructable).
        await appendAuditSafe({ action: 'scan.completed', targetType: 'scan', targetId: sc.id, afterJson: { deviceId: updated.id, requestedAt: sc.startedAt, reportHash } });
      }
      if (scanRaced > 0) {
        console.warn(`[inventory] scan watchdog won ${scanRaced} completion claim(s) for device ${updated.id} - a late ingest did not overwrite scan.failed`);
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
    // Batch package verification (single-pass per changed package): evaluate
    // the fresh installed version against EVERY active finding for that
    // package and flip satisfied rows atomically — before the per-task
    // auto-verify below, so proven rows never burn worker verification
    // attempts and higher-threshold CVEs stay open without extra tasks.
    try {
      const { verifyPackageFindings } = await import('../../lib/auto-verify.js');
      const seenPkgs = new Set<string>();
      for (const c of changedPkgs) {
        const key = String(c.name || '').toLowerCase();
        if (!key || seenPkgs.has(key)) continue;
        seenPkgs.add(key);
        await verifyPackageFindings(updated.id, String(c.name), String(c.version), (c as any).vendor);
      }
    } catch (e) {
      console.warn('[inventory] batch package-verify failed', String(e).slice(0, 150));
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
    // Demo mode ONLY (no DATABASE_URL). With a configured primary this arm is
    // unreachable: withDbWrite turns the outage into a 503 the agent retries.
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
    return { accepted: true, device: dev, source: 'memory' };
  });
  // P1 Task 13: the run's checkpoint. A null outcome is an UNKNOWN DEVICE, not a
  // completed ingest, so it is published as such rather than left to look like a
  // pipeline that ran and found nothing to do - the ingest queue treats null as
  // a failure for exactly this reason (see worker/ingest-queue.ts).
  if (result == null) {
    await ctx.checkpoint('device-unknown');
    return null;
  }
  await ctx.checkpoint('ingest-applied', {
    software: (parsed.data.collectors?.software || []).length,
    trivy: ((parsed.data.collectors as any)?.trivy || []).length,
  });
  return result;
}

// appendAuditSafe: audit writes must never break the heartbeat path.
export async function appendAuditSafe(entry: any) {
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit(entry);
  } catch {}
}

export async function auditDevice(action: string, targetId: string, afterJson?: any) {
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action, targetType: 'device', targetId, afterJson });
  } catch {}
}
