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
import { isSqliteUrl } from './db.js';
import { normalizeOs, lifecycleStateFor, EOL_SLA_DAYS, type LifecycleState, type OsIdentity } from './lifecycle.js';
import { applyEolUplift, eolSlaCap, computeRiskScore, computeSlaDue } from './risk.js';
import { matchesWindowsPatch, windowsCpe, windowsIdentity } from "./windows-os.js";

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

export async function refreshDeviceLifecycle(deviceId: string): Promise<{ state: LifecycleState; daysSinceEol: number | null }> {
  const out = { state: 'unknown' as LifecycleState, daysSinceEol: null as number | null };
  if (!(await isDbAvailable())) return out;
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
  await prisma.device.update({
    where: { id: deviceId },
    data: { lifecycleState: lc.state, daysSinceEol: lc.daysSinceEol, lifecycleCheckedAt: new Date() },
  });
  out.state = lc.state;
  out.daysSinceEol = lc.daysSinceEol;
  if (lc.state === 'eol') await detectEol(device, identity, lc);
  else if (RESOLVE_STATES.includes(lc.state)) await resolveEol(device, lc);
  return out;
}

// Base risk from the current vulnerability + device data, then uplift —
// recomputing from base (the KEV-flip recompute pattern) keeps repeated EOL
// ingests idempotent instead of stacking +15 on every check-in.
function baseRisk(vuln: any, device: any): number {
  return computeRiskScore({ cvss: vuln?.cvss, isKev: vuln?.kev === true, criticality: device.criticality || 3 });
}

async function detectEol(device: any, identity: OsIdentity, lc: { state: LifecycleState; daysSinceEol: number | null; release?: any }) {
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  const tenantId = tenant?.id || device.tenantId;
  const isSqlite = isSqliteUrl();
  const cveId = `EOL-${identity.product.toUpperCase()}-${identity.cycle.toUpperCase()}`;
  const eolIso = lc.release?.eolDate ? new Date(lc.release.eolDate).toISOString().slice(0, 10) : 'unknown';
  const description = `${identity.product} ${identity.cycle} reached end of life on ${eolIso}; the vendor no longer issues security patches. Plan replacement or apply compensating controls.`;

  let detectorVuln: any = await prisma.vulnerability.findUnique({ where: { cveId } });
  if (!detectorVuln) {
    detectorVuln = await prisma.vulnerability.create({ data: { cveId, description, aliases: DETECTOR_ALIAS } as any });
  } else {
    const aliasSet = new Set(String(detectorVuln.aliases || '').split(',').map((s: string) => s.trim()).filter(Boolean));
    aliasSet.add(DETECTOR_ALIAS);
    detectorVuln = await prisma.vulnerability.update({ where: { cveId }, data: { description, aliases: [...aliasSet].join(',') } });
  }

  // eol→eol identity change (e.g. re-image to a different EOL product): the old
  // product's open detector would linger forever (resolveEol only runs for
  // non-eol states) — supersede it before opening the new detector.
  await resolveOpenDetectors(device, lc.state, cveId);

  const evidence: any = { lifecycle: { state: lc.state, daysSinceEol: lc.daysSinceEol, eolDate: eolIso } };
  const storedEvidence = (isSqlite ? JSON.stringify(evidence) : evidence) as any;
  const slaDue = new Date(Date.now() + EOL_SLA_DAYS * MS_PER_DAY);

  const existing = await prisma.finding.findMany({ where: { deviceId: device.id, vulnerabilityId: detectorVuln.id } });
  const openDetector = existing.find((f: any) => f.status === 'open');
  let detectorFinding: any;
  let isNewDetection = false;
  if (openDetector) {
    // refresh evidence + re-anchor the SLA; risk stays pinned at 95
    detectorFinding = await prisma.finding.update({ where: { id: openDetector.id }, data: { riskScore: DETECTOR_RISK, slaDue, evidenceJson: storedEvidence } });
  } else if (existing.length) {
    // re-detection after a resolve: reopen the singleton detector row
    const latest = [...existing].sort((a: any, b: any) => new Date(b.lastSeen).getTime() - new Date(a.lastSeen).getTime())[0];
    detectorFinding = await prisma.finding.update({ where: { id: latest.id }, data: { status: 'open', riskScore: DETECTOR_RISK, slaDue, evidenceJson: storedEvidence } });
    isNewDetection = true;
  } else {
    detectorFinding = await prisma.finding.create({
      data: { tenantId, deviceId: device.id, vulnerabilityId: detectorVuln.id, status: 'open', riskScore: DETECTOR_RISK, slaDue, evidenceJson: storedEvidence } as any,
    });
    isNewDetection = true;
  }

  // Recompute this device's other OPEN findings only: uplift risk and compress
  // SLA to now+15d. ALL detector findings (current AND stale) are excluded —
  // their risk is pinned, and a stale detector must keep its 95 until resolved.
  const capDays = eolSlaCap(lc.state);
  const capDue = new Date(Date.now() + (capDays ?? EOL_SLA_DAYS) * MS_PER_DAY);
  const openFindings = await prisma.finding.findMany({ where: { deviceId: device.id, status: 'open' }, include: { vulnerability: true } as any });
  for (const f of openFindings as any[]) {
    if (isDetectorVuln(f.vulnerability)) continue;
    const risk = applyEolUplift(baseRisk(f.vulnerability, device), lc.state);
    const cur = f.slaDue ? new Date(f.slaDue).getTime() : Infinity;
    const slaDue = Number.isFinite(cur) ? new Date(Math.min(cur, capDue.getTime())) : capDue;
    await prisma.finding.update({ where: { id: f.id }, data: { riskScore: risk, slaDue } }).catch(() => {});
  }

  if (isNewDetection) {
    try {
      const { appendAudit } = await import('../modules/audit/routes.js');
      await appendAudit({
        action: 'lifecycle.eol_detected',
        targetType: 'finding',
        targetId: detectorFinding.id,
        afterJson: { cveId, deviceId: device.id, hostname: device.hostname, product: identity.product, cycle: identity.cycle, state: lc.state, daysSinceEol: lc.daysSinceEol, eolDate: eolIso, risk: DETECTOR_RISK },
      });
    } catch {}
  }
}

// Detector findings are marked by the EOL- cveId prefix OR the
// lifecycle-detector alias. They are NEVER recompute subjects (their risk is
// pinned) and every open one is a resolution candidate.
function isDetectorVuln(vuln: any): boolean {
  return String(vuln?.cveId || '').startsWith('EOL-') || String(vuln?.aliases || '').includes(DETECTOR_ALIAS);
}

// Resolve open detector findings to verified_fixed (rows kept for history) and
// audit lifecycle.supported_restored. `exceptCveId` keeps the CURRENT detector
// open on an eol→eol identity change: the old product's detector is superseded,
// not restored, so it must resolve while the new one opens.
async function resolveOpenDetectors(device: any, state: LifecycleState, exceptCveId?: string): Promise<string[]> {
  const openDetectors = await prisma.finding.findMany({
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
    await prisma.finding.update({ where: { id: f.id }, data: { status: 'verified_fixed' } }).catch(() => {});
    resolved.push(f.id);
    try {
      const { appendAudit } = await import('../modules/audit/routes.js');
      await appendAudit({
        action: 'lifecycle.supported_restored',
        targetType: 'finding',
        targetId: f.id,
        afterJson: { deviceId: device.id, hostname: device.hostname, state, ...(exceptCveId ? { supersededBy: exceptCveId } : {}) },
      });
    } catch {}
  }
  return resolved;
}

async function resolveEol(device: any, lc: { state: LifecycleState }) {
  const resolvedIds = await resolveOpenDetectors(device, lc.state);
  if (!resolvedIds.length) return;
  // OS is no longer EOL: restore the scanner-computed base risk (strip +15).
  const openFindings = await prisma.finding.findMany({ where: { deviceId: device.id, status: 'open' }, include: { vulnerability: true } as any });
  for (const f of openFindings as any[]) {
    if (isDetectorVuln(f.vulnerability)) continue;
    const base = baseRisk(f.vulnerability, device);
    if (f.riskScore !== base) {
      await prisma.finding.update({ where: { id: f.id }, data: { riskScore: base } }).catch(() => {});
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
  const matchedVulnIds = new Set<string>();
  const toCreate: any[] = [];
  for (const p of patches) {
    if (!p?.vulnerability?.id) continue;
    if (matchedVulnIds.has(p.vulnerability.id)) continue;
    if (!matchesWindowsPatch(ident, { pkg: p.pkg, fixedVersion: p.fixedVersion })) continue;
    matchedVulnIds.add(p.vulnerability.id);
    const existing = await prisma.finding.findFirst({ where: { deviceId: device.id, vulnerabilityId: p.vulnerability.id } });
    if (existing) continue;
    const risk = computeRiskScore({ cvss: p.vulnerability.cvss, isKev: !!p.vulnerability.kev, criticality: device.criticality || 3 });
    const slaDue = computeSlaDue(risk, !!p.vulnerability.kev, p.vulnerability.cvss);
    const evidence: any = { os: { product: ident.product, release: ident.release, fullBuild: ident.fullBuild, fixedBuild: p.fixedVersion, cpe: String(p.pkg).toLowerCase(), source: p.source || "nvd" } };
    toCreate.push({ tenantId, deviceId: device.id, vulnerabilityId: p.vulnerability.id, status: "open", riskScore: risk, evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, slaDue, cveId: p.vulnerability.cveId, host: device.hostname, riskCopy: risk } as any);
  }
  // Bulk insert like the trivy path: per-row creates + audits stall inventory
  // POSTs for minutes on real catalogs (1000+ matches per host).
  let created = 0;
  if (toCreate.length) {
    const rows = toCreate.map(({ cveId, host, riskCopy, ...row }: any) => row);
    const res: any = await prisma.finding.createMany({ data: rows });
    created = res?.count ?? rows.length;
    try {
      const { appendAudit } = await import("../modules/audit/routes.js");
      await appendAudit({ action: "finding.batch_discovered", targetType: "device", targetId: device.id, afterJson: { scanner: "windows-os", host: device.hostname, newFindings: created, totalCves: matchedVulnIds.size, sample: toCreate.slice(0, 10).map((r: any) => r.cveId) } });
    } catch {}
  }
  // Resolve: open findings carrying our os-evidence marker that no longer match any patch.
  let resolved = 0;
  const open: any[] = await prisma.finding.findMany({ where: { deviceId: device.id, status: "open" } });
  const staleIds: string[] = [];
  for (const f of open) {
    if (!readOsEvidence(f)) continue;
    if (matchedVulnIds.has(f.vulnerabilityId)) continue;
    staleIds.push(f.id);
  }
  if (staleIds.length) {
    const res: any = await prisma.finding.updateMany({ where: { id: { in: staleIds }, status: "open" }, data: { status: "verified_fixed" } as any });
    resolved = res?.count ?? staleIds.length;
    try {
      const { appendAudit } = await import("../modules/audit/routes.js");
      await appendAudit({ action: "finding.batch_resolved", targetType: "device", targetId: device.id, afterJson: { reason: "os-no-longer-matches", resolved } });
    } catch {}
  }
  return { evaluated: true, created, resolved };
}
