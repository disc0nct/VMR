import { FINDING_SETTLED, FINDING_VERIFIED } from '../../lib/statuses.js';
import { overdueWhere, findingOverdue, effectiveDue } from '../../lib/finding-due.js';
import { hasConfiguredDatabase } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { projectSummary, windowPredicate, type PeriodWindow } from './period-contract.js';
import type { TenantScope } from '../../lib/tenant.js';

// F-18 stage 2: the report summary computation, extracted from routes.ts.
// Behaviour, tenant predicate, cap and period contract are unchanged.

function computeMttrHours(findings: any[]): number {
  const verified = findings.filter((f: any) => [...FINDING_VERIFIED].includes(f.status));
  if (!verified.length) return 0;
  const total = verified.reduce((acc: number, f: any) => {
    const start = new Date(f.firstSeen).getTime();
    const end = new Date(f.lastSeen).getTime();
    if (!isFinite(start) || !isFinite(end)) return acc;
    const diff = (end - start) / 3600000;
    return acc + (diff >= 0 && diff < 365*24 ? diff : 0);
  }, 0);
  return Math.round((total / verified.length) * 10) / 10;
}

function computeBurndown(findings: any[]): { week: string; open: number; closed: number; riskAvg: number }[] {
  const now = new Date();
  const buckets: { week: string; open: number; closed: number; riskAvg: number }[] = [];
  for (let i = 3; i >= 0; i--) {
    const start = new Date(now.getTime() - (i + 1) * 7 * 86400000);
    const end = new Date(now.getTime() - i * 7 * 86400000);
    const label = `S${4 - i}`;
    const slice = findings.filter((f: any) => {
      const d = new Date(f.firstSeen);
      return d >= start && d < end;
    });
    const open = slice.filter((f: any) => !FINDING_SETTLED.includes(f.status)).length;
    const closed = slice.filter((f: any) => [...FINDING_VERIFIED].includes(f.status)).length;
    const riskAvg = slice.length ? Math.round(slice.reduce((a: number, b: any) => a + (b.riskScore || 0), 0) / slice.length) : 0;
    buckets.push({ week: label, open, closed, riskAvg });
  }
  return buckets;
}

function computeDistribution(findings: any[], devices: any[]) {
  // OS distribution from devices
  const os = { Windows: 0, Linux: 0, other: 0 };
  for (const d of devices) {
    const s = String(d.os || '').toLowerCase();
    if (s.includes('windows')) os.Windows++;
    else if (s.includes('linux') || s.includes('ubuntu') || s.includes('debian')) os.Linux++;
    else os.other++;
  }
  // If no devices but findings have device.os fallback via findings.device?.os
  if (devices.length === 0 && findings.length) {
    // try infer from findings.device
    for (const f of findings) {
      const s = String(f.device?.os || f.os || '').toLowerCase();
      if (s.includes('windows')) os.Windows++;
      else if (s.includes('linux')) os.Linux++;
    }
  }
  const criticality: Record<string, number> = { '1': 0, '2': 0, '3': 0, '4': 0 };
  for (const d of devices) {
    const c = String(d.criticality || '2');
    if (criticality[c] !== undefined) criticality[c]++;
  }
  // If no devices, fallback to findings risk buckets
  if (devices.length === 0) {
    // Map risk to criticité tier approximation
    for (const f of findings) {
      // Use device criticality if present in finding? fallback to risk buckets
      const r = f.riskScore || 0;
      if (r >= 90) criticality['4']++;
      else if (r >= 70) criticality['3']++;
      else if (r >= 40) criticality['2']++;
      else criticality['1']++;
    }
  }
  return { os, criticality };
}

export type OsSeverityRow = { os: string; critical: number; high: number; medium: number; low: number };

// OS bucketing mirrors computeDistribution: windows -> Windows,
// linux/ubuntu/debian -> Linux, everything else -> Other. Derived from
// finding.device.os (fallback to finding.os for memory fixtures).
export function bucketOsForMatrix(f: any): string {
  const s = String(f?.device?.os || (f as any)?.os || '').toLowerCase();
  if (s.includes('windows')) return 'Windows';
  if (s.includes('linux') || s.includes('ubuntu') || s.includes('debian')) return 'Linux';
  return 'Other';
}

// OS x severity matrix over the same finding slice the summary uses.
// Severity bands match the fleet/PDF thresholds: critical>=90,
// high 70-89, medium 40-69, low<40 by riskScore.
export function computeOsSeverityMatrix(findings: any[]): OsSeverityRow[] {
  const rows: OsSeverityRow[] = [
    { os: 'Windows', critical: 0, high: 0, medium: 0, low: 0 },
    { os: 'Linux', critical: 0, high: 0, medium: 0, low: 0 },
    { os: 'Other', critical: 0, high: 0, medium: 0, low: 0 },
  ];
  const byOs: Record<string, OsSeverityRow> = { Windows: rows[0], Linux: rows[1], Other: rows[2] };
  for (const f of findings) {
    const os = bucketOsForMatrix(f);
    const r = Number(f?.riskScore ?? 0);
    let band: 'critical' | 'high' | 'medium' | 'low';
    if (r >= 90) band = 'critical';
    else if (r >= 70) band = 'high';
    else if (r >= 40) band = 'medium';
    else band = 'low';
    byOs[os][band]++;
  }
  return rows;
}

// Audit fix 2c (mitigation, not a full fix): cap the in-memory load so a large
// fleet cannot OOM the report endpoints. Default 1000, ?limit up to 5000.
// The capped slice feeds the heavy distribution metrics (burndown, MTTR,
// OS/criticality, avg risk). Fleet-wide COUNTS live in `fleet` below and are
// exact: cheap count() queries load no rows, so the OOM cap is unaffected.
// ?limit threading and the capped `total` semantics are unchanged (locked by
// cap.test.ts) — `fleet` is purely additive.
const REPORT_CAP_DEFAULT = 1000;
const REPORT_CAP_MAX = 5000;

/**
 * P1 Task 5: takes the TYPED scope, not a nullable id.
 *
 * A `string | null` argument here is the exact defect: `tWhere` was
 * `tenantId ? { tenantId } : {}`, so `null` silently meant "no predicate" and
 * every caller that passed an unresolvable request tenant served the platform's
 * findings, devices, tasks and audit sample. `unresolved` is now a distinct
 * argument value that produces NO data at all — the route has already answered
 * 503 by the time this runs, and this is the belt-and-braces leg.
 *
 * P1 Task 14: the argument is REQUIRED. It used to default to a
 * `platform`-kinded `SNAPSHOTTER_SCOPE`, so a caller that forgot to pass a
 * scope got a fleet-wide rollup and no compiler error — and the one caller that
 * actually did rely on that default (the compliance snapshotter) is now the
 * thing being fixed. Every call site is an explicit decision.
 */
/**
 * P2 Task 14: the WINDOW is an argument, not a guess made inside. This used to
 * recompute `days` from the raw period string here and never use the result,
 * which is why every period returned the same all-time numbers under a
 * different label. Callers resolve the window once (`resolveReportPeriod`) and
 * hand the same object to the metrics, the response and any persisted row.
 */
export async function computeSummaryData(window: PeriodWindow, limitRaw: unknown, scope: TenantScope) {
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  const scopedOut = scope.kind === 'unresolved';
  // ONE tenant predicate for every read below (it was spelled out four times,
  // and a fourth spelling is a fourth chance to serve the platform's data to a
  // tenant). `platform` is the only scope with no predicate — an explicit
  // SuperAdmin decision, not the residue of a failed lookup.
  const tenantWhere: any = tenantId ? { tenantId } : {};
  const parsedCap = parseInt(String(limitRaw ?? ''), 10);
  const cap = Number.isFinite(parsedCap) ? Math.min(Math.max(parsedCap, 1), REPORT_CAP_MAX) : REPORT_CAP_DEFAULT;
  const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
  const { parseJsonField } = await import('../../lib/db.js');
  const dbOk = await isDbAvailable();
  // A CONFIGURED database that cannot answer is an OUTAGE, not an empty fleet
  // and not a demo (wave 15). `isDbAvailable()` is false both when there is no
  // `DATABASE_URL` at all and when `SELECT 1` itself fails, so without this
  // check a total outage dropped straight through to the memory leg below and
  // the route answered 200 with the demo array's numbers under the operator's
  // own tenant. This is the read side of the rule `withDbWrite` already
  // enforces for writes, and the throw carries that boundary's own code, so
  // every caller of this helper (the three report routes and the compliance
  // snapshotter) answers retryable 503 instead of a plausible rollup.
  if (!dbOk && hasConfiguredDatabase()) {
    throw new VmrError(
      'DB_UNAVAILABLE',
      'Database temporarily unavailable - retry the request',
      'report summary: the configured database did not answer a liveness probe',
    );
  }
  let findings: any[] = [];
  let devices: any[] = [];
  let tasks: any[] = [];
  let auditEvents: any[] = [];
  let source = 'empty';
  // Uncapped population sizes for the `totalCapped`/`totalUncapped` clarity
  // fields below. The capped slice above feeds the heavy distribution metrics;
  // these stay exact (cheap count() queries / full store lengths, no row load).
  let findingsUncapped: number | null = null;
  let devicesUncapped: number | null = null;
  let tasksUncapped: number | null = null;
  if (dbOk && !scopedOut) {
    try {
      // Tenant scoping: every query below is filtered to the caller's tenant.
      // Previously tenantId was accepted but ignored (only policyScoped used
      // it), so tenant-B operators received fleet-wide findings/devices/tasks
      // and cross-tenant counts. `platform` is the only scope with no predicate
      // — and it is a stated decision, not the residue of a failed lookup.
      const tWhere: any = tenantWhere;
      // Audit rows are stamped literal 't_default' by appendAudit (see
      // auditScope in modules/audit/routes.ts): map legacy platform rows into
      // the default tenant's scope or auditEvents would be empty for everyone.
      let auditWhere: any = { tenantId: { in: [] } };
      if (tenantId) {
        try {
          const { defaultTenantId } = await import('../../lib/policy.js');
          const dflt = await defaultTenantId().catch(() => null);
          auditWhere = (dflt && String(dflt) === String(tenantId)) ? { tenantId: { in: [tenantId, 't_default'] } } : { tenantId };
        } catch { auditWhere = { tenantId }; }
      }
      findings = await prisma.finding.findMany({ where: tWhere, include: { vulnerability: true, device: true }, orderBy: { riskScore: 'desc' }, take: cap });
      findings = findings.map((f: any) => ({
        ...f,
        firstSeen: f.firstSeen instanceof Date ? f.firstSeen.toISOString() : f.firstSeen,
        lastSeen: f.lastSeen instanceof Date ? f.lastSeen.toISOString() : f.lastSeen,
        slaDue: f.slaDue instanceof Date ? f.slaDue.toISOString() : f.slaDue,
        evidenceJson: parseJsonField(f.evidenceJson),
        vulnerability: f.vulnerability,
        device: f.device,
      }));
      devices = await prisma.device.findMany({ where: tWhere, include: { agent: true }, take: cap });
      devices = devices.map((d: any) => ({ ...d, lastSeen: d.lastSeen instanceof Date ? d.lastSeen.toISOString() : d.lastSeen }));
      tasks = await prisma.remediationTask.findMany({ where: tWhere, orderBy: { createdAt: 'desc' }, take: cap });
      // Normalize tasks Json
      tasks = tasks.map((t: any) => ({
        ...t,
        paramsJson: parseJsonField(t.paramsJson),
        resultJson: parseJsonField(t.resultJson),
        rollbackJson: parseJsonField(t.rollbackJson),
      }));
      // The audit sample is part of the payload (`auditEvents` is returned and
      // `reappeared` is derived from it), so a failed read here is the same
      // defect as a failed findings read and is NOT given a private empty
      // answer. It used to be `try { ... } catch {}`, which left `auditEvents`
      // at `[]` and `reappeared` at 0 — indistinguishable from a tenant with
      // no audit history. The outer `try` now governs it, which rethrows.
      auditEvents = await prisma.auditEvent.findMany({ where: auditWhere, orderBy: { createdAt: 'desc' }, take: 200 });
      auditEvents = auditEvents.map((a: any) => ({
        ...a,
        beforeJson: parseJsonField(a.beforeJson),
        afterJson: parseJsonField(a.afterJson),
        createdAt: a.createdAt instanceof Date ? a.createdAt.toISOString() : a.createdAt,
      }));
      source = 'db';
    } catch (e) {
      // A CONFIGURED primary that threw is an outage, and the ONLY honest
      // continuation is none: the memory leg below is demo mode, and in demo
      // mode `dbOk` was already false so this arm is unreachable there. Before
      // this, the fall-through set `source` to 'empty' and the route answered
      // 200 from `vulnMod.findings` / `inventory.devices` / `memoryTasks` -
      // the write boundary's forbidden failover, inverted onto a read, so an
      // operator got a plausible summary that was never computed from their
      // data. Rethrowing reaches the route's own 503 handler
      // (`REPORT_COMPUTATION_UNAVAILABLE`), and the snapshotter records the
      // failure and writes no row rather than persisting the demo numbers.
      console.warn('[report/summary] DB query failed', String(e).slice(0, 120));
      throw e;
    }
  }
  // The memory stores are process-global and carry no tenant attribution, so an
  // unresolved scope must not reach them either (P1 Task 5): the route already
  // answered 503, and this leg guarantees the fallback cannot answer instead.
  // `source === 'empty'` is no longer a reason to fall back: with a configured
  // database it can only be reached by a failed read, and the arm above now
  // rethrows, so this condition is demo mode only. The explicit
  // `!hasConfiguredDatabase()` is kept as the statement of that rule rather
  // than relying on the rethrow above to preserve it.
  if (!scopedOut && !hasConfiguredDatabase() && !dbOk) {
    // Fallback memory (same cap applies)
    try {
      const vulnMod: any = await import('../vuln/routes.js');
      const memAll: any[] = vulnMod.findings || [];
      findingsUncapped = memAll.length;
      findings = memAll.slice(0, cap);
      // Filter by period? For summary we show total but burndown already per week; keep all for summary totals
      source = 'memory';
    } catch {}
    try {
      // Devices not exported from inventory, try to infer
      const inv: any = await import('../inventory/routes.js');
      devices = (inv as any).devices || (inv as any).memoryDevices || [];
    } catch { devices = []; }
    try {
      const remMod: any = await import('../remediation/routes.js');
      const memTasks: any[] = (remMod as any).remediationRouter?.memoryTasks || (remMod as any).tasks || [];
      tasks = memTasks;
    } catch { tasks = []; }
    try {
      const auditMod: any = await import('../audit/routes.js');
      const chain = await auditMod.getAuditChain?.() || [];
      auditEvents = Array.isArray(chain) ? chain : [];
    } catch { auditEvents = []; }
  }

  // Period filtered for some metrics? Compliance period filtering is separate, summary is total
  // KPIs §10
  // Exact fleet-wide finding counts for the dashboard FINDINGS card + severity
  // mix (which previously counted whatever capped slice happened to load).
  // Same thresholds as the client buckets (r>=90/70/40) and the summary
  // critical/overdue definitions; memory fallback counts its own store.
  const FLEET_CLOSED: string[] = [...FINDING_SETTLED];

  // P2 Task 14 — the FLOWS. This is the whole point of the period contract:
  // the four numbers below are the only ones a period is allowed to move, and
  // they are counted with `count()` + the contract's own half-open predicate so
  // they stay exact however hard `?limit` caps the loaded slice. A count that
  // could not be read is `null` (UNKNOWN), never 0 — a failure that reads as a
  // quiet window is the same lie as a failure that reads as a zero fleet.
  const range = windowPredicate(window);
  const inWindow = range.gte ? { gte: range.gte, lt: range.lt } : { lt: range.lt };
  let introduced: number | null = null;
  let active: number | null = null;
  let fixedInWindow: number | null = null;
  let createdInWindow: number | null = null;
  if (dbOk && !scopedOut) {
    try {
      [introduced, active, fixedInWindow, createdInWindow] = await Promise.all([
        prisma.finding.count({ where: { ...tenantWhere, firstSeen: inWindow } }),
        prisma.finding.count({ where: { ...tenantWhere, lastSeen: inWindow } }),
        prisma.finding.count({ where: { ...tenantWhere, lastSeen: inWindow, status: { in: [...FINDING_VERIFIED] } } }),
        prisma.remediationTask.count({ where: { ...tenantWhere, createdAt: inWindow } }),
      ]);
    } catch (e) {
      console.warn('[report/summary] window counts failed', String(e).slice(0, 120));
    }
  } else if (!scopedOut) {
    // The in-memory population is whole, so the pure seam answers it directly
    // with the same window object — no second implementation of the rule.
    const projected = projectSummary(window.period, findings, { tasks, nowMs: Date.parse(window.to) });
    introduced = projected.findings.introduced;
    active = projected.findings.active;
    fixedInWindow = projected.findings.fixedInWindow;
    createdInWindow = projected.remediation.createdInWindow;
  }

  let fleet: any = null;
  if (dbOk && !scopedOut) {
    try {
      const now = new Date();
      const tWhere: any = tenantWhere;
      // F-01: the next KEV is the one whose EARLIER deadline is closest. Two
      // bounded reads (one per clock) instead of loading every open KEV; the
      // union is resolved here with the same helper the rows and the SLA
      // worker use.
      const kevOpenBase = { ...tWhere, vulnerability: { kev: true }, status: { notIn: FLEET_CLOSED } };
      const [fTotal, fKev, fCrit, fHigh, fMed, fLow, fOverdue, nextKevSla, nextKevCisa] = await Promise.all([
        prisma.finding.count({ where: tWhere }),
        prisma.finding.count({ where: { ...tWhere, vulnerability: { kev: true } } }),
        prisma.finding.count({ where: { ...tWhere, riskScore: { gte: 90 } } }),
        prisma.finding.count({ where: { ...tWhere, riskScore: { gte: 70, lt: 90 } } }),
        prisma.finding.count({ where: { ...tWhere, riskScore: { gte: 40, lt: 70 } } }),
        prisma.finding.count({ where: { ...tWhere, riskScore: { lt: 40 } } }),
        // Both clocks, settled rows excluded (lib/finding-due).
        prisma.finding.count({ where: { AND: [tWhere, overdueWhere(now)] } }),
        prisma.finding.findFirst({
          where: { ...kevOpenBase, slaDue: { not: null } },
          orderBy: { slaDue: 'asc' },
          include: { vulnerability: true, device: true },
        }),
        prisma.finding.findFirst({
          where: { ...kevOpenBase, vulnerability: { kev: true, kevDueDate: { not: null } } },
          orderBy: { vulnerability: { kevDueDate: 'asc' } },
          include: { vulnerability: true, device: true },
        }),
      ]);
      const nextKev = [nextKevSla, nextKevCisa]
        .filter(Boolean)
        .sort((a: any, b: any) => (effectiveDue(a)?.getTime() ?? Infinity) - (effectiveDue(b)?.getTime() ?? Infinity))[0] || null;
      fleet = {
        total: fTotal, kev: fKev, critical: fCrit, overdue: fOverdue,
        severity: { critical: fCrit, high: fHigh, medium: fMed, low: fLow },
        nextKev: nextKev ? {
          id: (nextKev as any).id,
          cveId: (nextKev as any).vulnerability?.cveId || null,
          description: (nextKev as any).vulnerability?.description || null,
          deviceId: (nextKev as any).deviceId,
          hostname: (nextKev as any).device?.hostname || null,
          slaDue: nextKev.slaDue instanceof Date ? nextKev.slaDue.toISOString() : nextKev.slaDue,
          kevDueDate: (nextKev as any).vulnerability?.kevDueDate instanceof Date
            ? (nextKev as any).vulnerability.kevDueDate.toISOString()
            : ((nextKev as any).vulnerability?.kevDueDate ?? null),
          effectiveDue: effectiveDue(nextKev)?.toISOString() ?? null,
          overdue: findingOverdue(nextKev, now.getTime()),
          riskScore: (nextKev as any).riskScore ?? null,
        } : null,
      };
    } catch (e) { console.warn('[report/summary] fleet counts failed', String(e).slice(0, 120)); }
  } else {
    const nowTs = Date.now();
    const sev = { critical: 0, high: 0, medium: 0, low: 0 };
    let fKev = 0, fCrit = 0, fOver = 0;
    for (const f of findings) {
      const r = Number(f?.riskScore ?? 0);
      if (r >= 90) { sev.critical++; fCrit++; } else if (r >= 70) sev.high++; else if (r >= 40) sev.medium++; else sev.low++;
      if (f?.vulnerability?.kev) fKev++;
      if (findingOverdue(f, nowTs)) fOver++;
    }
    const openKev = findings
      .filter((f: any) => f?.vulnerability?.kev && effectiveDue(f) !== null && !FLEET_CLOSED.includes(f.status))
      .sort((a: any, b: any) => (effectiveDue(a)?.getTime() ?? Infinity) - (effectiveDue(b)?.getTime() ?? Infinity))[0];
    fleet = {
      total: findings.length, kev: fKev, critical: fCrit, overdue: fOver,
      severity: sev,
      nextKev: openKev ? {
        id: openKev.id, cveId: openKev.vulnerability?.cveId || null, description: openKev.vulnerability?.description || null,
        deviceId: openKev.deviceId, hostname: openKev.hostname || openKev.device?.hostname || null,
        slaDue: openKev.slaDue,
        kevDueDate: openKev.vulnerability?.kevDueDate ?? null,
        effectiveDue: effectiveDue(openKev)?.toISOString() ?? null,
        overdue: findingOverdue(openKev, nowTs),
        riskScore: openKev.riskScore ?? null,
      } : null,
    };
  }
  const totalFindings = findings.length;
  // Backward-compatible clarity fix: `findings.total` (and the devices /
  // remediation totals) describe the CAPPED slice while `fleet` is uncapped —
  // consumers misread the capped number as the fleet size. Keep every existing
  // field untouched and add an explicit `totalCapped` flag plus the uncapped
  // population (`totalUncapped`) wherever the cap applies.
  if (findingsUncapped === null) findingsUncapped = fleet?.total ?? totalFindings;
  const uncappedWhere: any = tenantWhere;
  if (devicesUncapped === null) {
    if (dbOk) {
      // UNKNOWN is not "the capped length" (wave 15). The fallback was
      // `devicesUncapped = devices.length`, which then made `totalCapped`
      // false - i.e. it asserted the loaded slice WAS the whole fleet, on a
      // read that never ran. A `count()` that throws is rethrown so the route
      // answers 503; a fleet that genuinely has N devices still returns N and
      // still answers 200.
      devicesUncapped = await prisma.device.count({ where: uncappedWhere });
    } else {
      devicesUncapped = devices.length;
    }
  }
  if (tasksUncapped === null) {
    if (dbOk) {
      // Same contract as the device count above: no count, no answer.
      tasksUncapped = await prisma.remediationTask.count({ where: uncappedWhere });
    } else {
      tasksUncapped = tasks.length;
    }
  }
  const kevCount = findings.filter((f: any) => f.vulnerability?.kev).length;
  const critical = findings.filter((f: any) => f.riskScore >= 90).length;
  const criticalOpen = findings.filter((f: any) => f.riskScore >= 90 && !FINDING_SETTLED.includes(f.status)).length;
  const criticalFixed = findings.filter((f: any) => f.riskScore >= 90 && [...FINDING_VERIFIED].includes(f.status)).length;
  const overdue = findings.filter((f: any) => findingOverdue(f));
  const overdueCount = overdue.length;
  const fixedCount = findings.filter((f: any) => [...FINDING_VERIFIED].includes(f.status)).length;
  const fixed7d = findings.filter((f: any) => [...FINDING_VERIFIED].includes(f.status) && new Date(f.lastSeen).getTime() > Date.now() - 7*86400000).length;

  const slaCompliance = totalFindings ? Math.round(((totalFindings - overdueCount) / totalFindings) * 100) : 100;
  const nonConformes = overdueCount;
  const cisScore = totalFindings ? Math.max(60, Math.min(100, 100 - totalFindings * 1.5 + fixedCount)) : 0;
  const conformite = Math.round((cisScore * 0.5 + slaCompliance * 0.5));

  // Remediation KPIs
  const pendingApproval = tasks.filter((t: any) => t.status === 'pending_approval').length;
  const scheduled = tasks.filter((t: any) => t.status === 'scheduled').length;
  const dispatched = tasks.filter((t: any) => t.status === 'dispatched').length;
  const success = tasks.filter((t: any) => t.status === 'success' || t.status === 'verified').length;
  const failed = tasks.filter((t: any) => t.status === 'failed').length;
  const totalTasks = tasks.length;
  const mttrHours = computeMttrHours(findings);
  const detectionToCorrectionHours = mttrHours; // same as MTTR §10 temps détection→correction

  // playbookSuccessRate = success / total (or success / (success+failed) if total >0)
  const playbookSuccessRate = totalTasks ? Math.round((success / totalTasks) * 100) : 0;
  // autoRate: proportion of findings that were auto-remediated vs total findings with tasks
  // Heuristic: tasks where finding risk >= threshold or auto-flag; fallback to success rate vs manual
  let autoRate = 0;
  try {
    // Try to read auto threshold from policy
    let threshold = 90;
    if (dbOk) {
      try {
        // R6-4: most-recently-touched enabled policy FOR THIS TENANT wins (null
        // tenant falls back to the 'default' tenant = single-tenant behavior).
        const { policyScoped: polScoped } = await import('../../lib/policy.js');
        const pol: any = await polScoped('auto_remediate', tenantId ?? null);
        if (pol) {
          const cfg: any = parseJsonField(pol.configJson);
          threshold = cfg.riskThreshold ?? cfg.risk_threshold ?? 90;
        }
      } catch {}
    }
    const autoCandidates = findings.filter((f: any) => f.riskScore >= threshold && tasks.some((t:any)=> t.findingId===f.id));
    autoRate = totalFindings ? Math.round((autoCandidates.length / totalFindings) * 100) : 0;
    if (totalTasks && autoCandidates.length===0) {
      // Fallback: if no candidate but tasks exist, use tasks with findingId / total
      const withFinding = tasks.filter((t:any)=> !!t.findingId).length;
      autoRate = Math.round((withFinding / totalTasks)*100);
      // Cap to realistic: if no auto policy, autoRate 0
      if (threshold===90 && withFinding===totalTasks) {
        // Could be manual; don't overstate
      }
    }
  } catch { autoRate = totalTasks ? Math.round((success/totalTasks)*100) : 0; }

  // reappeared: findings where status went verified→open (via audit)
  let reappeared = 0;
  try {
    for (const ev of auditEvents) {
      const before = ev.beforeJson;
      const after = ev.afterJson;
      const bStatus = before?.status;
      const aStatus = after?.status;
      if ([...FINDING_VERIFIED].includes(bStatus) && aStatus === 'open') {
        reappeared++;
      }
    }
    // Also count findings currently open that were previously verified (if no audit, fallback 0)
    if (reappeared===0) {
      // Check findings that are open but have lastSeen > firstSeen + 2d and high risk (heuristic for reappearance after rescan)
      // Not to inflate, keep 0 if no audit evidence
      reappeared = 0;
    }
  } catch { reappeared = 0; }

  // Taux de validation post-remédiation. TASK over TASK: of the tasks that
  // reached a terminal success, how many were VALIDATED (`verified`).
  //
  // The shipped wire mapping published `validationRateAlt` here, which divided
  // a FINDING count (every verified_fixed finding - 729 in the live campaign)
  // by a TASK count (6), and printed 12150%. A rate whose numerator and
  // denominator are different populations is not a rate, and a percentage over
  // 100 is the visible symptom of that, not a rounding bug. Findings-level
  // coverage stays available as `validationRateRaw`, where the units match.
  const verifiedTasks = tasks.filter((t: any) => t.status === 'verified').length;
  const validationRate = success ? Math.round((verifiedTasks / success) * 100) : 0;
  // Share of this tenant's findings the fleet has closed. Same units on both
  // sides (findings / findings), so it can be read as coverage.
  const validationRateRaw = totalFindings ? Math.round((fixedCount / Math.max(1, totalFindings)) * 100) : 0;

  const avgRisk = totalFindings ? Math.round(findings.reduce((a: number, b: any) => a + (b.riskScore || 0), 0) / totalFindings) : 0;
  const burndown = computeBurndown(findings);
  const trend = burndown.map(b => b.riskAvg); // For backwards compat

  const distribution = computeDistribution(findings, devices);
  const osSeverityMatrix = computeOsSeverityMatrix(findings);
  // Add OS distribution by findings device os as well
  const deviceCount = devices.length;
  const online = devices.filter((d:any)=> d.online || d.agent?.status==='active' || (d.lastSeen && new Date(d.lastSeen).getTime() > Date.now()-5*60*1000)).length;
  const offline = Math.max(0, deviceCount - online);
  const coverage = deviceCount ? 100 : 0;

  return {
    findings,
    devices,
    tasks,
    auditEvents,
    source,
    // The window the numbers below were projected onto, echoed so the console
    // can label the response with what the SERVER decided rather than with
    // what it asked for.
    window,
    metrics: {
      riskScore: avgRisk,
      trend,
      burndown,
      devices: { total: deviceCount, online, offline, coverage, totalCapped: (devicesUncapped as number) > deviceCount, totalUncapped: devicesUncapped },
      findings: { total: totalFindings, critical, kev: kevCount, overdue: overdueCount, fixed7d, criticalOpen, criticalFixed, reappeared, nonConformes, fleet, totalCapped: (findingsUncapped as number) > totalFindings, totalUncapped: findingsUncapped, introduced, active, fixedInWindow },
      remediation: {
        pendingApproval,
        scheduled,
        dispatched,
        success,
        failed,
        total: totalTasks,
        totalCapped: (tasksUncapped as number) > totalTasks,
        totalUncapped: tasksUncapped,
        mttrHours,
        detectionToCorrectionHours,
        playbookSuccessRate,
        autoRate,
        validationRate,
        validationRateRaw,
        createdInWindow,
      },
      compliance: {
        cisScore,
        slaCompliance,
        conformite,
        nonConformes,
      },
      distribution,
      osSeverityMatrix,
      slaCompliance,
      cisScore,
      mttrHours,
    }
  };
}
