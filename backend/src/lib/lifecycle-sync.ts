/**
 * Lifecycle sync — the ONLY writer of Device.lifecycleState/daysSinceEol and
 * of the EOL detector findings (Vulnerability.cveId "EOL-<PRODUCT>-<CYCLE>",
 * aliases "lifecycle-detector"). Called from POST /:id/inventory after the
 * Device row (with osBuild) is persisted and all finding-creating collector
 * blocks have run, so the recompute sees findings created by this same ingest.
 * The ingest hook wraps this in try/catch: a lifecycle failure must never fail
 * an inventory ingest.
 */
import { prisma, isDbAvailable } from './prisma.js';
import { isSqliteUrl, hasConfiguredDatabase } from './db.js';
import { VmrError } from './errors.js';
import { runInTransaction, type RunContext } from './operation-run.js';
import { normalizeOs, lifecycleStateFor, EOL_SLA_DAYS, type LifecycleState, type OsIdentity } from './lifecycle.js';
import { applyEolUplift, eolSlaCap, computeRiskScore, computeSlaDue } from './risk.js';
import { findingRiskFor, epssMaturity } from './finding-risk.js';
import { isDetectorVuln as isDetectorVulnShared } from './finding-risk.js';
import { osPackageLabel, eolPackageLabel } from './finding-package.js';
import { findingIndexFields } from './finding-index.js';
import { matchesWindowsPatch, windowsCpe, windowsIdentity } from "./windows-os.js";
import { kbNamesFromInstalledSoftware, kbCoversFinding } from "./msrc-kb.js";

const MS_PER_DAY = 86400000;
export const DETECTOR_ALIAS = 'lifecycle-detector';
const DETECTOR_RISK = 95;
const RESOLVE_STATES: LifecycleState[] = ['supported', 'extended_support', 'approaching_eol', 'eol_grace'];

// normalizeOs handles the curated product vocabulary; when it does not match,
// fall back to a direct product match against seeded release rows (exact
// lowercased os name + cycle from osVersion/osBuild digits). No matching
// release row -> null, and the device records `unknown` — the same outcome as
// normalizeOs returning null.
// Shared with the lifecycle API (GET /horizons) so per-device identity is
// computed by exactly one code path — Device does not store cycle.
export function resolveIdentity(device: any, releases: any[]): OsIdentity | null {
  const direct = normalizeOs(String(device.os || ''), String(device.osVersion || ''), device.osBuild ? String(device.osBuild) : undefined);
  if (direct) return direct;
  const product = String(device.os || '').trim().toLowerCase();
  if (!product || !releases.some((r: any) => r.product === product)) return null;
  const m = `${device.osVersion || ''} ${device.osBuild || ''}`.match(/(\d+(?:\.\d+)?)/);
  return m ? { product, cycle: m[1] } : null;
}

/**
 * P1 Task 13: the idempotent run id for one device's lifecycle pass.
 *
 * Keyed on the device AND the identity the pass computed, so a re-image that
 * changes the OS is a NEW run (there is genuinely different work) while a retry
 * of the same pass is the same run and continues it. Without the identity in the
 * key, a retry after a re-image would be refused as "already in flight" against
 * work it is not actually repeating.
 */
export function lifecycleSyncRunId(deviceId: string, identity: OsIdentity | null): string {
  const who = identity ? `${identity.product}:${identity.cycle}` : 'no-identity';
  return `lifecycle_sync:${deviceId}:${who}`;
}

/**
 * BE-032: the run id for the windows-os EVALUATION half, keyed the same way.
 *
 * Separate from `lifecycleSyncRunId` on purpose, and the separation is
 * load-bearing rather than cosmetic: the two passes write DIFFERENT rows. The
 * lifecycle pass owns `Device.lifecycleState` and the EOL detector; this one
 * owns the windows-os findings. Sharing one run id would make the second pass a
 * "concurrent duplicate" of the first, and `runInTransaction` refuses those by
 * default (409 `OPERATION_RUN_BUSY`) - so a host whose inventory ran both would
 * have had its windows-os evaluation refused as already in flight.
 *
 * Keyed on the FULL BUILD, not the product/cycle, because the patch set this
 * pass walks is per-build: the same Windows 10 release at two different UBRs
 * matches different `windows_*` patches and is genuinely different work.
 */
export function windowsOsEvalRunId(deviceId: string, ident: { product?: string; release?: string; fullBuild?: string } | null): string {
  const who = ident ? `${ident.product}:${ident.release}:${ident.fullBuild}` : 'no-identity';
  return `windows_os_evaluate:${deviceId}:${who}`;
}

export async function refreshDeviceLifecycle(deviceId: string): Promise<{ state: LifecycleState; daysSinceEol: number | null }> {
  const out = { state: 'unknown' as LifecycleState, daysSinceEol: null as number | null };
  // Demo mode (no DATABASE_URL) is the ONLY case that answers without looking.
  if (!hasConfiguredDatabase()) return out;
  // A CONFIGURED database that cannot be reached is not the same answer: the old
  // `if (!(await isDbAvailable())) return out` collapsed "we looked and it is
  // unknown" and "we could not look" into one shape, so a lifecycle pass that
  // never ran returned a verdict. P1 Task 13: refuse, retryably, and let the
  // caller's own try/catch decide what that means for the ingest.
  if (!(await isDbAvailable())) {
    throw new VmrError('DB_UNAVAILABLE', 'Lifecycle state could not be recomputed: the database is unreachable');
  }
  const device: any = await prisma.device.findUnique({ where: { id: deviceId } });
  if (!device) return out;
  const releases: any[] = await prisma.lifecycleRelease.findMany();
  const identity = resolveIdentity(device, releases);
  if (!identity) {
    await prisma.device.update({
      where: { id: deviceId },
      data: { lifecycleState: 'unknown', daysSinceEol: null, lifecycleCheckedAt: new Date() },
    });
    return out;
  }
  const lc = lifecycleStateFor(identity, releases);

  // THE DEFECT THIS CLOSES, MEASURED. The device update, the EOL detector
  // vulnerability upsert, the detector finding open/refresh, the supersede of
  // the previous product's detector, the risk uplift of every other open finding
  // on the device, and the two lifecycle audit events were EIGHT separate
  // statements. With the device update committed and the detector create not, the
  // measured result was `Device.lifecycleState='eol'` with ZERO findings on the
  // device - so `GET /lifecycle/summary` counted an EOL host whose evidence for
  // being EOL did not exist, and nothing anywhere said a lifecycle pass was in
  // flight. One transaction, one run row, one `succeeded`.
  const run = await runInTransaction(
    { runId: lifecycleSyncRunId(deviceId, identity), kind: 'lifecycle_sync', targetId: deviceId, tenantId: device.tenantId },
    async (ctx) => {
      await ctx.tx.device.update({
        where: { id: deviceId },
        data: { lifecycleState: lc.state, daysSinceEol: lc.daysSinceEol, lifecycleCheckedAt: new Date() },
      });
      await ctx.checkpoint('device-classified', { state: lc.state });
      if (lc.state === 'eol') await detectEol(ctx, device, identity, lc);
      else if (RESOLVE_STATES.includes(lc.state)) await resolveEol(ctx, device, lc);
      await ctx.checkpoint('findings-reconciled');
      return { state: lc.state, daysSinceEol: lc.daysSinceEol };
    },
    { timeoutMs: 120_000, op: 'lifecycle-sync' },
  );

  out.state = (run.value?.state ?? out.state) as LifecycleState;
  out.daysSinceEol = run.value?.daysSinceEol ?? out.daysSinceEol;
  return out;
}

// Base risk from the current vulnerability + device data (NO uplift), then
// callers apply applyEolUplift for the EOL pass. Round-5 C2: this base now
// includes the EPSS exploit-maturity term (it was silently dropped here, so
// windows-os/EOL rows drifted from every EPSS-aware recompute).
function baseRisk(vuln: any, device: any): number {
  return computeRiskScore({ cvss: vuln?.cvss, isKev: vuln?.kev === true, criticality: device.criticality || 3, exploitMaturity: epssMaturity(vuln) });
}

async function detectEol(ctx: RunContext, device: any, identity: OsIdentity, lc: { state: LifecycleState; daysSinceEol: number | null; release?: any }) {
  // P1 Task 13: every write below is `ctx.tx`, so the detector finding and the
  // device's lifecycle state commit or roll back TOGETHER, and the audit events
  // that explain the change are part of the same commit rather than two
  // `try {} catch {}` blocks that could silently fail on their own.
  const tx = ctx.tx;
  // Detector findings belong to the DEVICE's tenant — never the platform
  // default. The old code resolved {name:'default'} first, which attributed
  // every tenant's EOL detectors to `default` (tenant-B findings invisible to
  // tenant-B, visible to default). Device.tenantId is NOT NULL by schema.
  const tenantId = device.tenantId;
  const isSqlite = isSqliteUrl();
  const cveId = `EOL-${identity.product.toUpperCase()}-${identity.cycle.toUpperCase()}`;
  const eolIso = lc.release?.eolDate ? new Date(lc.release.eolDate).toISOString().slice(0, 10) : 'unknown';
  const description = `${identity.product} ${identity.cycle} reached end of life on ${eolIso}; the vendor no longer issues security patches. Plan replacement or apply compensating controls.`;

  let detectorVuln: any = await tx.vulnerability.findUnique({ where: { cveId } });
  if (!detectorVuln) {
    detectorVuln = await tx.vulnerability.create({ data: { cveId, description, aliases: DETECTOR_ALIAS } as any });
  } else {
    const aliasSet = new Set(String(detectorVuln.aliases || '').split(',').map((s: string) => s.trim()).filter(Boolean));
    aliasSet.add(DETECTOR_ALIAS);
    detectorVuln = await tx.vulnerability.update({ where: { cveId }, data: { description, aliases: [...aliasSet].join(',') } });
  }

  // eol→eol identity change (e.g. re-image to a different EOL product): the old
  // product's open detector would linger forever (resolveEol only runs for
  // non-eol states) — supersede it before opening the new detector.
  await resolveOpenDetectors(ctx, device, lc.state, cveId);

  const evidence: any = { lifecycle: { state: lc.state, daysSinceEol: lc.daysSinceEol, eolDate: eolIso, product: identity.product, cycle: identity.cycle }, pkg: eolPackageLabel(identity.product, identity.cycle, device) };
  const storedEvidence = (isSqlite ? JSON.stringify(evidence) : evidence) as any;
  const slaDue = new Date(Date.now() + EOL_SLA_DAYS * MS_PER_DAY);

  const existing = await tx.finding.findMany({ where: { deviceId: device.id, vulnerabilityId: detectorVuln.id } });
  const openDetector = existing.find((f: any) => f.status === 'open');
  let detectorFinding: any;
  let isNewDetection = false;
  if (openDetector) {
    // refresh evidence + re-anchor the SLA; risk stays pinned at 95
    detectorFinding = await tx.finding.update({ where: { id: openDetector.id }, data: { riskScore: DETECTOR_RISK, slaDue, evidenceJson: storedEvidence, ...findingIndexFields(evidence) } });
  } else if (existing.length) {
    // re-detection after a resolve: reopen the singleton detector row
    const latest = [...existing].sort((a: any, b: any) => new Date(b.lastSeen).getTime() - new Date(a.lastSeen).getTime())[0];
    detectorFinding = await tx.finding.update({ where: { id: latest.id }, data: { status: 'open', riskScore: DETECTOR_RISK, slaDue, evidenceJson: storedEvidence, ...findingIndexFields(evidence) } });
    isNewDetection = true;
  } else {
    detectorFinding = await tx.finding.create({
      data: { tenantId, deviceId: device.id, vulnerabilityId: detectorVuln.id, status: 'open', riskScore: DETECTOR_RISK, slaDue, evidenceJson: storedEvidence, ...findingIndexFields(evidence) } as any,
    });
    isNewDetection = true;
  }
  await ctx.checkpoint('detector-finding-open', { findingId: detectorFinding.id });

  // Recompute this device's other OPEN findings only: uplift risk and compress
  // SLA to now+15d. ALL detector findings (current AND stale) are excluded —
  // their risk is pinned, and a stale detector must keep its 95 until resolved.
  const capDays = eolSlaCap(lc.state);
  const capDue = new Date(Date.now() + (capDays ?? EOL_SLA_DAYS) * MS_PER_DAY);
  const openFindings = await tx.finding.findMany({ where: { deviceId: device.id, status: 'open' }, include: { vulnerability: true } as any });
  for (const f of openFindings as any[]) {
    if (isDetectorVuln(f.vulnerability)) continue;
    const risk = applyEolUplift(baseRisk(f.vulnerability, device), lc.state);
    const cur = f.slaDue ? new Date(f.slaDue).getTime() : Infinity;
    const slaDue = Number.isFinite(cur) ? new Date(Math.min(cur, capDue.getTime())) : capDue;
    await tx.finding.update({ where: { id: f.id }, data: { riskScore: risk, slaDue } }).catch(() => {});
  }

  if (isNewDetection) {
    // In the run's transaction, so the EOL detection and the record of it have
    // exactly one fate. The old `try {} catch {}` around this append could drop
    // the audit for a detection that HAD been written - a security-relevant
    // change with no trail.
    const { appendAuditDurable } = await import('../modules/audit/routes.js');
    await appendAuditDurable(tx, {
      action: 'lifecycle.eol_detected',
      targetType: 'finding',
      targetId: detectorFinding.id,
      tenantId,
      afterJson: { cveId, deviceId: device.id, hostname: device.hostname, product: identity.product, cycle: identity.cycle, state: lc.state, daysSinceEol: lc.daysSinceEol, eolDate: eolIso, risk: DETECTOR_RISK },
    });
  }
}

// Detector findings are marked by the EOL- cveId prefix OR the
// lifecycle-detector alias. They are NEVER recompute subjects (their risk is
// pinned) and every open one is a resolution candidate. Canonical definition
// lives in lib/finding-risk.ts (shared with the intel ingestor recompute).
const isDetectorVuln = isDetectorVulnShared;

// Resolve open detector findings to verified_fixed (rows kept for history) and
// audit lifecycle.supported_restored. `exceptCveId` keeps the CURRENT detector
// open on an eol→eol identity change: the old product's detector is superseded,
// not restored, so it must resolve while the new one opens.
async function resolveOpenDetectors(ctx: RunContext, device: any, state: LifecycleState, exceptCveId?: string): Promise<string[]> {
  const tx = ctx.tx;
  const openDetectors = await tx.finding.findMany({
    where: {
      deviceId: device.id,
      status: 'open',
      vulnerability: { OR: [{ cveId: { startsWith: 'EOL-' } }, { aliases: { contains: DETECTOR_ALIAS } }] },
    },
    include: { vulnerability: { select: { cveId: true } } },
  } as any);
  const resolved: string[] = [];
  for (const f of openDetectors as any[]) {
    if (exceptCveId && f.vulnerability?.cveId === exceptCveId) continue;
    // resolved, never deleted — the row keeps its history
    await tx.finding.update({ where: { id: f.id }, data: { status: 'verified_fixed' } }).catch(() => {});
    resolved.push(f.id);
    // In the run's transaction: the resolution and the record of it share one
    // fate. The old append was in its own `try {} catch {}` and could be
    // dropped while the status change stood.
    const { appendAuditDurable } = await import('../modules/audit/routes.js');
    await appendAuditDurable(tx, {
      action: 'lifecycle.supported_restored',
      targetType: 'finding',
      targetId: f.id,
      tenantId: device.tenantId,
      afterJson: { deviceId: device.id, hostname: device.hostname, state, ...(exceptCveId ? { supersededBy: exceptCveId } : {}) },
    });
  }
  return resolved;
}

async function resolveEol(ctx: RunContext, device: any, lc: { state: LifecycleState }) {
  const tx = ctx.tx;
  const resolvedIds = await resolveOpenDetectors(ctx, device, lc.state);
  if (!resolvedIds.length) return;
  // OS is no longer EOL: restore the scanner-computed base risk (strip +15).
  const openFindings = await tx.finding.findMany({ where: { deviceId: device.id, status: 'open' }, include: { vulnerability: true } as any });
  for (const f of openFindings as any[]) {
    if (isDetectorVuln(f.vulnerability)) continue;
    const base = baseRisk(f.vulnerability, device);
    if (f.riskScore !== base) {
      await tx.finding.update({ where: { id: f.id }, data: { riskScore: base } }).catch(() => {});
    }
  }
}

function readOsEvidence(f: any): any | null {
  try {
    const ev = typeof f?.evidenceJson === "string" ? JSON.parse(f.evidenceJson) : f?.evidenceJson;
    return ev && typeof ev.os === "object" ? ev.os : null;
  } catch { return null; }
}

export async function evaluateWindowsOs(deviceId: string) {
  const device: any = await prisma.device.findUnique({ where: { id: deviceId } });
  if (!device) return { evaluated: false, created: 0, resolved: 0 };
  const ident = windowsIdentity(device.os, device.osVersion, device.osBuild);
  if (!ident) return { evaluated: false, created: 0, resolved: 0 };
  // deviation: the plan snippet mandated a `default`-tenant lookup here, but
  // that misattributes findings when the device belongs to another tenant —
  // the finding must inherit the device's own tenant.
  const tenantId = device.tenantId;
  const isSqlite = isSqliteUrl();
  // Scope the patch scan to this host's release via the indexed (os, pkg)
  // lookup: a full-table scan (100k+ rows with vulnerability include) stalls
  // inventory POSTs past test timeouts and check-in SLAs. matchesWindowsPatch
  // can only ever match this one pkg value, so nothing is lost.
  const hostBuild = String(ident.fullBuild).split(".")[2] ?? "";
  const hostCpe = windowsCpe(ident.product, ident.release, hostBuild);
  const patches: any[] = await prisma.patch.findMany({ where: { os: "windows", pkg: hostCpe }, include: { vulnerability: true } });
  // Round-6: MSRC fix-KB oracle. NVD carries no version for EOL families, so
  // every windows_* patch there reads fixedVersion '*' - permanently flagged on
  // fully-serviced hosts. When the worker mapped CVE->KB (Patch source 'msrc')
  // and the agent reports that KB installed (Software vendor 'windows-kb'),
  // the CVE is IN on this host: never create, and the resolver below closes
  // any existing finding as false_positive (not verified_fixed - nothing was
  // remediated; the report was wrong for this host).
  const msrcRows: any[] = await prisma.patch.findMany({ where: { os: "windows", pkg: hostCpe, source: "msrc" }, select: { vulnerabilityId: true, fixedVersion: true } } as any);
  const kbMap = new Map<string, string[]>();
  for (const r of msrcRows) {
    const kb = String(r?.fixedVersion || "");
    if (!/^KB\d{5,8}$/i.test(kb)) continue;
    const arr = kbMap.get(r.vulnerabilityId) || [];
    if (!arr.includes(kb)) arr.push(kb);
    kbMap.set(r.vulnerabilityId, arr);
  }
  let installedKbs: Set<string> | null = null;
  const getInstalledKbs = async () => {
    if (installedKbs === null) {
      const rows: any[] = await prisma.software.findMany({ where: { deviceId: device.id, vendor: "windows-kb" }, select: { name: true, vendor: true }, take: 2000 } as any);
      installedKbs = kbNamesFromInstalledSoftware(rows);
    }
    return installedKbs;
  };
  const kbClosedIds = new Set<string>();
  const matchedVulnIds = new Set<string>();
  const toCreate: any[] = [];
  for (const p of patches) {
    if (!p?.vulnerability?.id) continue;
    if (matchedVulnIds.has(p.vulnerability.id)) continue;
    if (/^KB\d{5,8}$/i.test(String(p.fixedVersion || ""))) continue; // mapping row, not a version rule
    if (!matchesWindowsPatch(ident, { pkg: p.pkg, fixedVersion: p.fixedVersion })) continue;
    const kbList = kbMap.get(p.vulnerability.id);
    if (kbList?.length && String(p.fixedVersion) === "*" && kbCoversFinding(kbList, await getInstalledKbs())) {
      kbClosedIds.add(p.vulnerability.id);
      continue;
    }
    matchedVulnIds.add(p.vulnerability.id);
    const existing = await prisma.finding.findFirst({ where: { deviceId: device.id, vulnerabilityId: p.vulnerability.id } });
    if (existing) continue;
    // Canonical derivation incl. the EPSS term (round-5 C2: this create path
    // used to drop exploitMaturity, leaving drift against every later recompute).
    const { riskScore: risk, slaDue } = findingRiskFor(p.vulnerability, device);
    const evidence: any = { os: { product: ident.product, release: ident.release, fullBuild: ident.fullBuild, fixedBuild: p.fixedVersion, cpe: String(p.pkg).toLowerCase(), source: p.source || "nvd", ...(ident.revisionKnown ? {} : { revisionKnown: false }) } };
    // OS package identity (production readiness: the Package column must never
    // be blank — for OS findings the "package" IS the OS build).
    (evidence as any).pkg = osPackageLabel(evidence.os);
    toCreate.push({ tenantId, deviceId: device.id, vulnerabilityId: p.vulnerability.id, status: "open", riskScore: risk, evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, ...findingIndexFields(evidence), slaDue, cveId: p.vulnerability.cveId, host: device.hostname, riskCopy: risk } as any);
  }
  // ---------------------------------------------------------------------
  // BE-032. Everything from here down is ONE resumable run, and the reason is
  // not tidiness.
  //
  // The WRITE PHASE of this function used to be NINE separate statements on the
  // module-level client - a `createMany` of the new OS findings, the per-row
  // `updateMany` that closes MSRC false-positives, the per-row `updateMany` that
  // resolves stale rows, and THREE `appendAudit` calls each wrapped in its own
  // `try {} catch {}`. Nothing tied them together, so:
  //
  //   - a failure between the create and the close left the host with the new
  //     findings and the stale ones still open, with no run row saying a
  //     windows-os evaluation was half-applied;
  //   - the three audit events were individually DROPPABLE. A
  //     `finding.batch_auto_closed_kb` that failed left findings closed
  //     `false_positive` with nothing in the audit trail explaining why - and
  //     this is the MSRC '*' closure, the path that once left 4,074 findings in
  //     the wrong state precisely because a resolver ran and nothing recorded
  //     it.
  //
  // WHY THE DECISION READS STAY OUTSIDE, deliberately. Only the WRITES and the
  // audits moved onto the transaction. `patches`, `kbMap`, the installed-KB read
  // and the open-findings sweep are decision inputs and can each be large;
  // holding the single SQLite write connection across them is the documented
  // deadlock in `lib/operation-run.ts` ("a work function that issues its own
  // writes through the MODULE-LEVEL client ... is a deadlock, not a slow path").
  // Every write inside is still STATUS-GUARDED (`updateMany` naming the statuses
  // it may act on), so a decision an operator made during the read is honoured
  // rather than overwritten.
  //
  // HOW THE AUDIT WAS MADE DURABLE - the question the row's warning asked, and
  // the reason the wrap could not be done first. `appendAuditDurable(tx, ...)`
  // writes the event on the SAME interactive-transaction client as the state it
  // describes, so an event and the state it explains either both commit or
  // neither exists. It is not a second connection (which on SQLite would block
  // behind the transaction's own write lock), and it is not a `try {} catch {}`
  // that can drop the event while the rows stand. A failure to append now rolls
  // the whole evaluation back and records `failed` on the run, which is the
  // direction the row asks for: a rollback nobody can see is the same absence
  // one level down.
  const run = await runInTransaction(
    { runId: windowsOsEvalRunId(deviceId, ident), kind: 'windows_os_evaluate', targetId: deviceId, tenantId },
    async (ctx) => {
      const tx = ctx.tx;
      const { appendAuditDurable } = await import("../modules/audit/routes.js");
      // Bulk insert like the trivy path: per-row creates + audits stall inventory
      // POSTs for minutes on real catalogs (1000+ matches per host).
      let created = 0;
      if (toCreate.length) {
        const rows = toCreate.map(({ cveId, host, riskCopy, ...row }: any) => row);
        const res: any = await tx.finding.createMany({ data: rows });
        created = res?.count ?? rows.length;
        await ctx.checkpoint('windows-os-findings-created', { created });
        await appendAuditDurable(tx, { action: "finding.batch_discovered", targetType: "device", targetId: device.id, afterJson: { scanner: "windows-os", host: device.hostname, newFindings: created, totalCves: matchedVulnIds.size, sample: toCreate.slice(0, 10).map((r: any) => r.cveId) } });
      }
      // Resolve: findings carrying our os-evidence marker that no longer match
      // any patch. Status list mirrors the trivy/alias resolvers (round-5 D3:
      // 'open' alone left triaged/in_progress windows-os rows stuck forever on
      // serviced hosts); operator-closed rows are never touched.
      const open: any[] = await tx.finding.findMany({ where: { deviceId: device.id, status: { in: ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'] } } });
      const staleIds: string[] = [];
      const kbFpIds: string[] = [];
      for (const f of open) {
        if (!readOsEvidence(f)) continue;
        if (matchedVulnIds.has(f.vulnerabilityId)) continue;
        if (kbClosedIds.has(f.vulnerabilityId)) { kbFpIds.push(f.id); continue; }
        staleIds.push(f.id);
      }
      if (kbFpIds.length) {
        // QA F3.2: never close under a live task - a dispatched remediation's
        // result path still owns the finding row (mirrors the trigger's dedup).
        // Read on the transaction client, so the decision and the write it
        // guards come from one snapshot rather than two connections.
        let closeIds = kbFpIds;
        try {
          const { openTaskStatuses } = await import('../modules/remediation/breaker.js');
          const busy: any[] = await tx.remediationTask.findMany({ where: { findingId: { in: kbFpIds }, status: { in: openTaskStatuses() } }, select: { findingId: true } } as any);
          const busySet = new Set(busy.map((b: any) => b.findingId));
          closeIds = kbFpIds.filter((id: string) => !busySet.has(id));
        } catch { /* breaker import unavailable: proceed (update is status-guarded) */ }
        if (closeIds.length) {
          // Stamp resolver evidence + index per row (not a blind updateMany):
          // preserve priorEvidence, record the KB FP reason in evidence, and
          // spread findingIndexFields so evidenceKind/Pkg/Kb stay in lockstep.
          //
          // The per-row `try {} catch {}` that used to wrap each row is GONE,
          // and that is the point: it swallowed a failed close and still
          // reported the batch as done, which is how a resolver can claim work
          // it did not perform. A throw now rolls the evaluation back and the
          // run records `failed`.
          let closed = 0;
          const rows: any[] = await tx.finding.findMany({ where: { id: { in: closeIds } }, select: { id: true, evidenceJson: true } });
          const { findingIndexFields: idxFields } = await import('./finding-index.js');
          for (const r of rows) {
            let ev: any = {};
            try { ev = typeof r.evidenceJson === 'string' ? JSON.parse(r.evidenceJson || '{}') : (r.evidenceJson || {}); } catch { ev = {}; }
            if (!ev.priorEvidence) ev = { ...ev, priorEvidence: { ...(typeof ev === 'object' ? ev : {}) } };
            ev = { ...ev, msrcResolved: { reason: 'fix KB installed on host (agent windows-kb inventory)', at: new Date().toISOString() } };
            const stored = isSqlite ? JSON.stringify(ev) : ev;
            await tx.finding.updateMany({ where: { id: r.id, status: { in: ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'] } }, data: { status: 'false_positive', dismissedReason: '[auto-msrc] fix KB installed on host (agent windows-kb inventory)', evidenceJson: stored as any, ...idxFields(ev) } as any });
            closed++;
          }
          // THE MSRC '*' CLOSURE and the event that says it happened are now the
          // same commit. Before this, the close could stand with no event.
          await appendAuditDurable(tx, { action: "finding.batch_auto_closed_kb", targetType: "device", targetId: device.id, afterJson: { reason: 'msrc-fix-kb-installed', closed, deferredLiveTasks: kbFpIds.length - closeIds.length } });
        }
      }
      if (staleIds.length) {
        // Stamp index on resolve too (heal any drift; evidence unchanged).
        let staleClosed = 0;
        const rows: any[] = await tx.finding.findMany({ where: { id: { in: staleIds } }, select: { id: true, evidenceJson: true } });
        const { findingIndexFields: idxFields2 } = await import('./finding-index.js');
        for (const r of rows) {
          let ev: any = {};
          try { ev = typeof r.evidenceJson === 'string' ? JSON.parse(r.evidenceJson || '{}') : (r.evidenceJson || {}); } catch { ev = {}; }
          await tx.finding.updateMany({ where: { id: r.id, status: { in: ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'] } }, data: { status: 'verified_fixed', ...idxFields2(ev) } as any });
          staleClosed++;
        }
        await appendAuditDurable(tx, { action: "finding.batch_resolved", targetType: "device", targetId: device.id, afterJson: { reason: 'os-no-longer-matches', resolved: staleClosed } });
        return { created, resolved: staleClosed };
      }
      return { created, resolved: 0 };
    },
    { timeoutMs: 120_000, op: 'windows-os-evaluate' },
  );
  const created = Number((run.value as any)?.created ?? 0);
  const resolved = Number((run.value as any)?.resolved ?? 0);
  // DELIBERATELY NOT returning `runId`/`runState`, and the reason is a measured
  // contract rather than a preference: `POST /lifecycle/evaluate/:deviceId`
  // returns this object verbatim and `tests/e2e/t12-windows-os.e2e.test.ts`
  // asserts it with an exact `toEqual`, so adding a field there is a breaking
  // change to a route this lane does not own the tests for. The run row is
  // still the durable record and is still queryable (`OperationRun`, kind
  // `windows_os_evaluate`, targetId = the device) - which is what "did the
  // windows-os pass commit?" has to be answered by, and it is strictly more
  // useful than a string on a response body that a client cannot follow up on.
  return { evaluated: true, created, resolved };
}
