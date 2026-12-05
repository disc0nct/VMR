// Posture read handlers: catalog, fleet findings feed, device history and
// uncatalogued top. Route registrations stay in routes.ts.
import { prisma } from '../../lib/prisma.js';
import { withDb } from '../../lib/db.js';
import { POSTURE_CATALOG, postureCatalogFor } from '../../lib/posture-catalog.js';
import { effectivePostureTime } from '../../lib/posture-report.js';
import { scopedTenantId } from './shared.js';

// Catalog listing for the UI (which findings offer a Remediate button).
export function postureCatalog(_req: any, res: any): void {
  res.json({
    catalog: POSTURE_CATALOG.map((e) => ({ checkId: e.checkId, title: e.title, os: e.os, action: e.action, verifyHint: e.verifyHint, rationale: e.rationale })),
  });
}

// Fleet-wide posture page feed: the LATEST audit per device, its findings
// flattened with device context + the current remediation state per
// (deviceId, checkId). Dedicated to the /posture page (Findings-page-style).
export async function listPostureFindings(req: any, res: any): Promise<void> {
  const page = Math.max(1, parseInt(String(req.query.page || '1'), 10) || 1);
  const pageSize = Math.min(500, Math.max(1, parseInt(String(req.query.pageSize || '100'), 10) || 100));
  const result = await withDb(async () => {
    // Tenant prefilter (TN2): only this tenant's devices feed the fleet
    // page. Fail-closed: an unresolvable tenant yields an empty device set,
    // never the whole fleet (previous null-tid branch enumerated every
    // device row for SuperAdmin-without-tenant/no-user callers).
    //
    // BE-065: `catch { tenantIds = []; }` here made an UNREADABLE device store
    // answer `audits: []` - a fleet page with zero hosts, which is what a
    // perfectly-audited fleet looks like. It defeated the `withDb` boundary
    // this read already sits behind. The `if (tid)` guard (an unresolvable
    // tenant -> empty set) is NOT a catch and is unchanged.
    let tenantIds: string[] = [];
    const tid = await scopedTenantId(req);
    if (tid) {
      const tdevs = await prisma.device.findMany({ where: { tenantId: tid }, select: { id: true } });
      tenantIds = tdevs.map((d: any) => d.id);
    }
    // Device-anchored latest-per-device: groupBy lists every device holding
    // audits (no take:300 pre-truncate, so fleets past 300 devices keep all
    // hosts); a lightweight id scan resolves each device's latest audit id
    // and only those audits (+findings) are fetched, capped at 5000.
    const groups: any[] = await (prisma.postureAudit.groupBy as any)({
      by: ['deviceId'],
      where: { deviceId: { in: tenantIds } },
      _max: { createdAt: true },
    });
    const auditedIds = groups.map((g: any) => String(g.deviceId));
    let audits: any[] = [];
    // Hoisted for the truncation flag below (hosts past the 5000-audit cap
    // must be signalled, not silently dropped).
    let latestIds: string[] = [];
    let capped: string[] = [];
    if (auditedIds.length) {
      const idScan: any[] = await prisma.postureAudit.findMany({
        where: { deviceId: { in: auditedIds } },
        select: { id: true, deviceId: true, auditedAt: true, createdAt: true },
        orderBy: { createdAt: 'desc' },
      });
      // Latest by the AUDIT instant. A delayed queued report has a later
      // createdAt but an older auditedAt; it must not displace a fresher audit.
      const best = new Map<string, { id: string; t: number }>();
      for (const row of idScan) {
        const did = String(row.deviceId);
        const t = effectivePostureTime(row);
        const current = best.get(did);
        if (!current || t > current.t) best.set(did, { id: String(row.id), t });
      }
      latestIds = [...best.values()].sort((a, b) => b.t - a.t).map((v) => v.id);
      capped = latestIds.slice(0, 5000);
      if (capped.length) {
        audits = await prisma.postureAudit.findMany({
          where: { id: { in: capped } },
          include: { findings: true, device: { select: { hostname: true, postureScore: true, postureGrade: true, postureTool: true, postureToolVersion: true } } },
        });
      }
    }
    const latestByDevice = new Map<string, any>();
    for (const a of audits) latestByDevice.set(String(a.deviceId), a);
    const deviceIds = [...latestByDevice.keys()];
    // Feeds are honestly capped: past 5000 audits / 2000 remediations the
    // page sets truncated flags instead of silently dropping hosts (a dropped
    // host reads as "healthy", and a dropped remediation reads as "none").
    const auditsTruncated = latestIds.length > capped.length;
    const rems = deviceIds.length
      ? await prisma.postureRemediation.findMany({ where: { deviceId: { in: deviceIds } }, orderBy: { updatedAt: 'desc' }, take: 2001 })
      : [];
    const remsTruncated = rems.length > 2000;
    if (remsTruncated) rems.length = 2000;
    const remState = new Map<string, any>();
    for (const r of rems) {
      const key = `${r.deviceId}:${r.checkId}`;
      if (!remState.has(key)) remState.set(key, r); // first = most recent
    }
    // Evidence excerpt for UI display: why a remediation failed (command
    // output / reject reason) - verified rows carry the evidence audit id.
    const evidenceExcerpt = (r: any): string | null => {
      try {
        const rj = typeof r.resultJson === 'string' ? JSON.parse(r.resultJson) : r.resultJson;
        if (!rj) return null;
        return String(rj.rejectReason || rj.stdout || '').slice(0, 160) || null;
      } catch { return null; }
    };
    const devices = [...latestByDevice.values()].map((a: any) => ({
      deviceId: a.deviceId,
      hostname: a.device?.hostname || a.deviceId,
      tool: a.tool,
      toolVersion: a.toolVersion,
      postureTool: a.device?.postureTool ?? a.tool ?? null,
      postureToolVersion: a.device?.postureToolVersion ?? a.toolVersion ?? null,
      score: a.score,
      grade: a.grade,
      failedCount: a.failedCount,
      warnedCount: a.warnedCount,
      passedCount: a.passedCount,
      lastAuditAt: a.auditedAt ?? a.createdAt,
      auditedAt: a.auditedAt ?? null,
    }));
    // Skipped hosts (field-test round 3): devices with NO audit ever but a
    // completed request carrying an honest skip reason (out-of-scope OS build,
    // e.g. Apotrope floor Win10 21H2). The fleet page lists them explicitly so
    // "no card" is never mistaken for "nothing to see".
    let skippedHosts: any[] = [];
    try {
      const auditedSet = new Set(devices.map((d: any) => String(d.deviceId)));
      const allDevs: any[] = await prisma.device.findMany({ where: { id: { in: tenantIds } }, select: { id: true, hostname: true } });
      const missing = allDevs.filter((d: any) => !auditedSet.has(String(d.id)));
      if (missing.length) {
        const skipReqs = await prisma.postureAuditRequest.findMany({
          where: { deviceId: { in: missing.map((d: any) => d.id) }, status: 'completed', reason: { not: null } },
          orderBy: { updatedAt: 'desc' },
        });
        const byDevice = new Map<string, any>();
        for (const r of skipReqs) if (!byDevice.has(r.deviceId)) byDevice.set(r.deviceId, r);
        skippedHosts = missing
          .filter((d: any) => byDevice.has(d.id))
          .map((d: any) => {
            const r = byDevice.get(d.id);
            return { deviceId: d.id, hostname: d.hostname, reason: String(r.reason).slice(0, 300), at: r.updatedAt };
          });
      }
    } catch { /* skipped-list is additive; never break the findings payload */ }
    const findings: any[] = [];
    for (const a of latestByDevice.values()) {
      for (const f of a.findings) {
        const rem = remState.get(`${a.deviceId}:${f.checkId}`);
        findings.push({
          findingId: f.id,
          deviceId: a.deviceId,
          hostname: a.device?.hostname || a.deviceId,
          checkId: f.checkId,
          title: f.title,
          severity: f.severity,
          status: f.status,
          cisId: f.cisId,
          suggestion: f.suggestion,
          auditedAt: a.auditedAt ?? a.createdAt,
          remediation: rem ? { id: rem.id, status: rem.status, action: rem.action, verifiedAuditId: rem.verifiedAuditId, updatedAt: rem.updatedAt, evidence: evidenceExcerpt(rem) } : null,
          catalogued: !!postureCatalogFor(f.checkId),
        });
      }
    }
    // Severity then checkId for a stable, risk-first table.
    const sevRank: Record<string, number> = { high: 0, medium: 1, low: 2, info: 3 };
    findings.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) || a.checkId.localeCompare(b.checkId));
    const total = findings.length;
    const paged = findings.slice((page - 1) * pageSize, page * pageSize);
    return { devices, findings: paged, total, page, pageSize, skippedHosts, truncated: { audits: auditsTruncated, remediations: remsTruncated }, catalog: POSTURE_CATALOG.map((e) => ({ checkId: e.checkId, title: e.title, os: e.os, verifyHint: e.verifyHint, rationale: e.rationale })) };
  }, async () => ({ devices: [], findings: [], total: 0, page, pageSize, skippedHosts: [], truncated: { audits: false, remediations: false }, catalog: [] }));
  return res.json(result);
}

// Per-device audit history (latest 100, newest first). Tenant-guarded: a
// foreign device answers 404, never an empty list (no existence oracle).
export async function listDevicePostureHistory(req: any, res: any): Promise<void> {
  const { deviceInTenant } = await import('../../lib/tenant.js');
  let allowed: any = null;
  try { allowed = await deviceInTenant(req.params.id, req); } catch { return res.status(500).json({ error: 'Tenant check failed' }); }
  if (!allowed) return res.status(404).json({ error: 'Not found' });
  const result = await withDb(async () => {
    const rows = await prisma.postureAudit.findMany({
      where: { deviceId: req.params.id },
      orderBy: { createdAt: 'desc' },
      take: 100,
      select: { id: true, tool: true, toolVersion: true, score: true, grade: true, passedCount: true, failedCount: true, warnedCount: true, auditedAt: true, createdAt: true },
    });
    // The history is ordered by the audit instant, not the delivery instant.
    return rows.sort((a: any, b: any) => effectivePostureTime(b) - effectivePostureTime(a));
  }, async () => []);
  return res.json({ audits: result || [] });
}

// Top uncatalogued checks fleet-wide: latest-per-device findings whose
// checkId has no platform-reviewed remediation, grouped by checkId.
// Same tenant scoping as GET /findings.
export async function listUncataloguedChecks(req: any, res: any): Promise<void> {
  const result = await withDb(async () => {
    let tenantIds: string[] = [];
    const tid = await scopedTenantId(req);
    if (tid) {
      const tdevs = await prisma.device.findMany({ where: { tenantId: tid }, select: { id: true } });
      tenantIds = tdevs.map((d: any) => d.id);
    }
    // Device-anchored like GET /findings: every device's latest audit feeds
    // the grouping (no take:300 pre-truncate on large fleets).
    const groups2: any[] = await (prisma.postureAudit.groupBy as any)({
      by: ['deviceId'],
      where: { deviceId: { in: tenantIds } },
      _max: { createdAt: true },
    });
    const auditedIds = groups2.map((g: any) => String(g.deviceId));
    let audits: any[] = [];
    if (auditedIds.length) {
      const idScan: any[] = await prisma.postureAudit.findMany({
        where: { deviceId: { in: auditedIds } },
        select: { id: true, deviceId: true },
        orderBy: { createdAt: 'desc' },
      });
      const seen = new Set<string>();
      const latestIds: string[] = [];
      for (const row of idScan) {
        const did = String(row.deviceId);
        if (!seen.has(did)) { seen.add(did); latestIds.push(String(row.id)); }
      }
      const capped = latestIds.slice(0, 5000);
      if (capped.length) {
        audits = await prisma.postureAudit.findMany({
          where: { id: { in: capped } },
          include: { findings: true },
        });
      }
    }
    const latestByDevice = new Map<string, any>();
    for (const a of audits) latestByDevice.set(String(a.deviceId), a);
    const groups = new Map<string, any>();
    for (const a of latestByDevice.values()) {
      for (const f of (a.findings || [])) {
        if (postureCatalogFor(f.checkId)) continue;
        const g = groups.get(f.checkId) || { checkId: f.checkId, title: f.title, count: 0, severity: f.severity };
        g.count += 1;
        groups.set(f.checkId, g);
      }
    }
    const top = [...groups.values()].sort((x, y) => y.count - x.count).slice(0, 50);
    return { uncatalogued: top };
  }, async () => ({ uncatalogued: [] }));
  return res.json(result);
}
