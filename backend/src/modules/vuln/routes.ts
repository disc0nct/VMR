import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { toErrorBody } from '../../lib/errors.js';
import { findingRiskFor } from '../../lib/finding-risk.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { FINDING_OPERATOR_CLOSED, FINDING_STATUSES } from '../../lib/statuses.js';
import { currentTenantId, resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDurableWrite, parseJsonField, isSqliteUrl } from '../../lib/db.js';
import { matchesVuln, buildAliasIndex, candidateVulns } from '../../lib/version.js';
import { getJwtSecret } from '../../lib/vault.js';
import { asyncHandler } from '../../middleware/async-handler.js';

export const vulnRouter = Router();

// NOTE: JWT secret is read LAZILY via getJwtSecret() (lib/vault.ts) — never
// captured at import time. An import-time capture goes stale after secret
// rotation and bypasses the length/prefix fail-closed checks.

// Fallback in-memory when DB not available (Windows without `prisma migrate`)
// Real data is in Prisma (sqlite file:./dev.db or postgres) seeded via `seed.ts` + `intel` ingestor
export const vulns: any[] = [
  { id: 'v_001', cveId: 'CVE-2024-38193', cvss: 9.8, kev: true, description: 'Windows Win32k Elevation of Privilege', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-38193', aliases: 'windows,win32k' },
  { id: 'v_002', cveId: 'CVE-2023-44487', cvss: 7.5, kev: true, description: 'HTTP/2 Rapid Reset', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487', aliases: 'nginx', fixedVersion: '1.25.3' },
  { id: 'v_003', cveId: 'CVE-2024-21412', cvss: 8.1, kev: false, description: 'Microsoft Defender Smartscreen Bypass', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-21412', aliases: 'defender,smartscreen' },
  { id: 'v_004', cveId: 'CVE-2024-3094', cvss: 10.0, kev: true, description: 'XZ Utils backdoor', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', aliases: 'xz,xz-utils', fixedVersion: '5.4.5' },
];

// Real findings are in DB after seed + scans; this is fallback only
export let findings: any[] = [
  { id: 'f_001', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_001', vulnerability: vulns[0], status: 'open', riskScore: 96, firstSeen: new Date(Date.now()-86400000*2).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { osVersion: '10.0.19045', missingKb: 'KB5040442' } },
  { id: 'f_002', tenantId: 't_default', deviceId: 'dev_002', vulnerabilityId: 'v_002', vulnerability: vulns[1], status: 'triaged', riskScore: 82, firstSeen: new Date(Date.now()-86400000*5).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*3).toISOString(), evidenceJson: { service: 'nginx 1.18.0', cpe: 'cpe:2.3:a:nginx:nginx:1.18.0:*' } },
  { id: 'f_003', tenantId: 't_default', deviceId: 'dev_003', vulnerabilityId: 'v_004', vulnerability: vulns[3], status: 'open', riskScore: 99, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { pkg: 'xz-utils 5.4.1', fixedVersion: '5.4.5' } },
  { id: 'f_004', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_003', vulnerability: vulns[2], status: 'open', riskScore: 58, firstSeen: new Date(Date.now()-86400000*10).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*14).toISOString(), evidenceJson: { config: 'SmartScreen disabled' } },
];

/**
 * Pull CVEs out of an exclusion policy's config, in every spelling this schema has
 * accumulated: a `cves` array, a single `cve`, a `cveId`, or the config itself
 * stored as a bare array.
 *
 * ONE derivation, because this was written out twice - once per arm - and a
 * security-relevant extractor that exists in two copies is one that will
 * eventually disagree about what an exclusion is. That is the same rule the
 * repository already applies to package identity (`lib/finding-package.ts`),
 * risk (`lib/finding-risk.ts`) and policy reads (`lib/policy.ts`).
 */
function addExclusionsTo(set: Set<string>, cfg: any): void {
  if (!cfg) return;
  if (Array.isArray(cfg)) {
    for (const c of cfg) set.add(String(c).toUpperCase());
    return;
  }
  if (Array.isArray(cfg.cves)) for (const c of cfg.cves) set.add(String(c).toUpperCase());
  if (cfg.cve) set.add(String(cfg.cve).toUpperCase());
  if (cfg.cveId) set.add(String(cfg.cveId).toUpperCase());
}

/**
 * The exclusion set for a tenant: which CVEs the platform must NOT report.
 *
 * THIS USED TO HAND-ROLL `withDb`, and got the decision wrong in the one way that
 * matters. It asked `isDbAvailable()` - which answers false for BOTH "no
 * DATABASE_URL" and "`SELECT 1` failed" - and then ran a bare `catch {}` that fell
 * through to the module-level memory array. So on a CONFIGURED deployment whose
 * policy read failed, it answered an exclusion set built from memory, with no
 * error and nothing logged.
 *
 * The consequence is the INVERSE of the fabricated-zeros BE-063 just closed, and
 * it is arguably the worse of the two. An empty or partial exclusion set does not
 * under-report; it OVER-reports: every CVE an operator deliberately suppressed
 * comes back as an open finding, and the console shows a fleet with fresh
 * vulnerabilities that policy says do not exist. A fabricated zero hides a
 * problem; a fabricated empty exclusion set INVENTS one.
 *
 * The memory arm is now the demo arm, which is the only thing it ever was, and the
 * decision lives in the one place that owns it (`lib/db.ts` `withDb`) instead of
 * being restated here.
 */
async function getExcludedCves(tenantId?: string | null): Promise<Set<string>> {
  return withDb(
    async () => {
      const set = new Set<string>();
      // R6-4: exclusions are restrictive - own tenant + default platform rows.
      const { policiesScoped } = await import('../../lib/policy.js');
      const pols: any[] = await policiesScoped('exclusion', tenantId ?? null, 'union');
      for (const p of pols) addExclusionsTo(set, parseJsonField(p.configJson));
      return set;
    },
    async () => {
      // DEMO MODE ONLY - no DATABASE_URL. On a configured deployment this arm is
      // never reached, because `withDb` refuses rather than falling back.
      const set = new Set<string>();
      const mod: any = await import('../policy/routes.js');
      const pols: any[] = mod.policies || [];
      for (const p of pols) {
        if (p.type !== 'exclusion' || !p.enabled) continue;
        addExclusionsTo(set, p.configJson);
      }
      return set;
    },
  );
}

function getRoleFromReq(req: any): { role: string | null; actorId: string | null } {
  // P3: prefer the gate-verified req.user (revocation-checked by authRequired
  // before any route runs). The old header-only read denied valid cookie-only
  // sessions with spurious 403s while GET detail on the same session worked.
  // Header re-verify retained as fallback for un-gated callers (none today).
  const u = (req as any)?.user;
  if (u && (u.role || u.id || u.sub)) return { role: u.role || null, actorId: u.id || u.sub || null };
  const h = req.headers.authorization as string | undefined;
  if (!h?.startsWith('Bearer ')) return { role: null, actorId: null };
  try {
    const payload: any = jwt.verify(h.slice(7), getJwtSecret(), { algorithms: ['HS256'] });
    return { role: payload.role || null, actorId: payload.sub || null };
  } catch {
    return { role: null, actorId: null };
  }
}

// Canonical severity bands (same cutoffs the UI dropdown uses). Keys are
// lowercase; normalizeSeverityBand lowercases + trims the raw query value so
// `?severity=high`, `?severity=High`, `?severity=HIGH` (and surrounding
// whitespace) all resolve identically. `all`/empty/unknown → null (no filter).
export const SEVERITY_BANDS: Record<string, { gte: number; lte?: number }> = {
  critical: { gte: 90 },
  high: { gte: 70, lte: 89 },
  medium: { gte: 40, lte: 69 },
  low: { gte: 0, lte: 39 },
};

export function normalizeSeverityBand(raw: unknown): { gte: number; lte?: number } | null {
  const key = String(raw ?? '').trim().toLowerCase();
  if (!key || key === 'all') return null;
  return SEVERITY_BANDS[key] ?? null;
}

vulnRouter.get('/', asyncHandler(async (req, res) => {
  const kev = req.query.kev === 'true' ? true : req.query.kev === 'false' ? false : undefined;
  const status = req.query.status as string | undefined;
  const riskMin = req.query.risk_min ? parseInt(req.query.risk_min as string, 10) : req.query.riskMin ? parseInt(req.query.riskMin as string, 10) : undefined;
  const riskMax = req.query.risk_max ? parseInt(req.query.risk_max as string, 10) : req.query.riskMax ? parseInt(req.query.riskMax as string, 10) : undefined;
  // First-class severity bands (same cutoffs the UI dropdown uses): live E2E
  // found `?severity=critical` silently ignored — the backend only honored
  // risk_min/max, so a scoped query returned the unfiltered set with no
  // error. Bands compose with every other filter (deviceId, kev, group…).
  // Matching is case-insensitive (`high`, `High`, `HIGH` all map to the same
  // band) in both the DB and fallback paths via normalizeSeverityBand below.
  const severityBand = normalizeSeverityBand(req.query.severity);
  // firstSeen window (YYYY-MM-DD or full ISO) — severity bands and the
  // First-Seen date pair filter SERVER-side so the findings UI can page the
  // whole queue (10k+ rows) instead of narrowing a capped 500-row slice.
  const firstFrom = req.query.firstSeen_from as string | undefined;
  const firstTo = req.query.firstSeen_to as string | undefined;
  const deviceId = req.query.deviceId as string | undefined;
  const group = req.query.group as string | undefined;
  const q = (req.query.q as string | undefined) || (req.query.cve as string | undefined) || (req.query.search as string | undefined);
  const statusSel = String((req.query.status as string) || '').toLowerCase();
  // Explicitly selecting an operator-closed status implies includeDismissed
  // (round-5 A4: the False Positive / Risk accepted tabs were self-
  // contradicting empty traps otherwise - the filter hid what it asked for).
  const includeDismissed = req.query.includeDismissed === 'true' || FINDING_OPERATOR_CLOSED.includes(statusSel);
  let searchNotice: string | null = null;
  // `pkg:<name>` qualifier: package-exact search. Without it, short package
  // names substring-match CVE descriptions ("tree" hit device-tree kernel
  // text — live E2E). With it, only rows whose evidence package name or
  // vulnerability alias equals the name (case-insensitive) match.
  let pkgExact: string | null = null;
  let qText: string | null = q ? String(q) : null;
  if (qText) {
    const m = qText.match(/^\s*pkg:\s*(\S+)\s*$/i);
    if (m) { pkgExact = m[1].toLowerCase(); qText = null; }
  }
  // '%' is the dangerous LIKE wildcard (q=% matched the entire table -
  // round-5 A2); a '%' needle can never be a real CVE/package substring, so
  // force an empty result and explain. '_' also wildcards a single char in
  // LIKE, but it IS legal in real package names (importlib_metadata), so it
  // stays - the over-match is a harmless superset, never a lost row.
  // (The sentinel must be NUL-free: SQLite text bindings terminate at \u0000,
  // which truncated the param to '' and matched EVERYTHING - live-caught.)
  const IMPOSSIBLE = '\u2400vmr-no-wildcard-search\u2400';
  if (qText && qText.includes('%')) {
    searchNotice = 'Search is literal: % is not a supported wildcard; the query cannot match any CVE/package and returned nothing.';
    qText = IMPOSSIBLE;
  }
  if (pkgExact && pkgExact.includes('%')) {
    searchNotice = 'Search is literal: % is not a supported wildcard; no package is named that.';
    pkgExact = IMPOSSIBLE;
  }
  // KB reverse search: `q=KBnnnnn` (or bare digits) resolves KB→CVE(s) via
  // fixedVersion/evidence/catalog data and returns linked findings plus a
  // backward-compatible `kbHint: { kb, cves }` object. Previously returned 0.
  let kbDigits: string | null = null;
  let kbCanonical: string | null = null;
  if (qText && !pkgExact) {
    const km = String(qText).trim().match(/^(?:kb)?(\d{6,8})$/i);
    if (km) {
      kbDigits = km[1];
      kbCanonical = 'KB' + kbDigits;
      // KB queries use the dedicated path below; clear the generic substring
      // search so it does not also run.
      qText = null;
    }
  }

  // Resolve KB→CVE(s) from existing data: vulnerabilities whose fixedVersion
  // names the KB or whose description cites it, plus findings whose evidence
  // carries the KB (missingKb / os evidence). Pure lookup, exported for tests.
  async function resolveKbCves(kbNum: string, kbKb: string): Promise<string[]> {
    const set = new Set<string>();
    try {
      const vulns: any[] = await prisma.vulnerability.findMany({
        where: { OR: [{ fixedVersion: { contains: kbNum } }, { description: { contains: kbKb } }] },
        select: { cveId: true },
        take: 200,
      });
      for (const v of vulns) if (v?.cveId) set.add(String(v.cveId).toUpperCase());
    } catch {}
    try {
      const evRows: any[] = await prisma.finding.findMany({
        where: { evidenceKb: { contains: kbNum } },
        select: { vulnerability: { select: { cveId: true } } },
        take: 500,
      });
      for (const r of evRows) {
        const c = (r as any)?.vulnerability?.cveId;
        if (c) set.add(String(c).toUpperCase());
      }
    } catch {}
    return [...set].sort();
  }
  // --- Pagination (audit fix 2a: this list was unbounded) ---
  // ?limit (default 500, max 1000) + ?offset. The default is generous because
  // the dashboard/findings/eol UIs fetch WITHOUT limit and do client-side
  // filtering over the set at current fleet size (<200 hosts); a 1000-host
  // fleet passes explicit ?limit/&offset to page. `total` is the count of the
  // filtered set BEFORE pagination. All filters are pushed into the SQL where
  // clause so take/skip paginate the final filtered set exactly (the old code
  // filtered exclusion/dismissed/q/group in JS AFTER an unbounded findMany,
  // which cannot be paginated). Known delta: postgres `contains` is
  // case-sensitive where the old JS filter was lowercase-compared (sqlite LIKE
  // is ASCII case-insensitive, matching the old behavior).
  const DEFAULT_LIMIT = 500;
  const MAX_LIMIT = 1000;
  const limitRaw = parseInt(String(req.query.limit ?? ''), 10);
  const offsetRaw = parseInt(String(req.query.offset ?? ''), 10);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), MAX_LIMIT) : DEFAULT_LIMIT;
  const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
  // --- Sorting (?sort=risk|sla|cve|status|firstSeen&dir=asc|desc) ---
  // Whitelisted keys only; unknown values fall back to the default KEV-first
  // order. Each key has a sane default direction; explicit dir wins.
  const SORT_KEYS: Record<string, { order: any; defaultDir: 'asc' | 'desc' }> = {
    risk: { order: 'riskScore', defaultDir: 'desc' },
    sla: { order: 'slaDue', defaultDir: 'asc' },
    cve: { order: { vulnerability: { cveId: null } }, defaultDir: 'asc' },
    status: { order: 'status', defaultDir: 'asc' },
    firstSeen: { order: 'firstSeen', defaultDir: 'desc' },
  };
  const sortRaw = String(req.query.sort ?? '').trim();
  const dirRaw = String(req.query.dir ?? '').trim().toLowerCase();
  const sortDef = SORT_KEYS[sortRaw] || null;
  const sortDir: 'asc' | 'desc' = dirRaw === 'asc' || dirRaw === 'desc' ? dirRaw : (sortDef ? sortDef.defaultDir : 'desc');
  const buildOrderBy = (): any => {
    if (!sortDef) return [{ vulnerability: { kev: 'desc' } }, { riskScore: 'desc' }, { slaDue: 'asc' }];
    const o = sortDef.order;
    if (typeof o === 'string') return [{ [o]: sortDir }];
    // relation sort: { vulnerability: { cveId: null } } -> inject direction
    return [{ vulnerability: { cveId: sortDir } }];
  };
  // P1 Task 5: the tenant scope is resolved ONCE, as a typed result, BEFORE
  // any query. `currentTenantId` returned `string | null` and the old
  // `if (tenantId) where.tenantId = tenantId` therefore read an unidentifiable
  // caller as "no predicate" — a garbage or absent claim silently returned the
  // platform's findings. `platform` is the ONLY shape allowed to omit the
  // predicate, and it requires an explicit SuperAdmin decision.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const result = await withDb(async () => {
    // Request-tenant scoping (was: hardcoded {name:'default'} — tenant-B read
    // tenant-A findings). getExcludedCves below reads the same scope.
    const where: any = {};
    if (scope.kind === 'tenant') where.tenantId = scope.tenantId;
    // status filter: 'All' means no filter; operator-closed findings
    // (dismissed / false_positive / risk_accepted) are hidden unless
    // includeDismissed=true (wrap string filters in {in:[...]} so the two
    // conditions compose into one status predicate).
    let statusCond: any;
    if (status && status.toLowerCase() !== 'all') {
      statusCond = (status === 'verified' || status === 'verified_fixed') ? { in: ['verified', 'verified_fixed'] } : status;
    }
    if (!includeDismissed) {
      if (statusCond === undefined) statusCond = { notIn: [...FINDING_OPERATOR_CLOSED] };
      else if (typeof statusCond === 'string') statusCond = { in: [statusCond] };
      if (statusCond.in) statusCond = { in: statusCond.in.filter((s: string) => !FINDING_OPERATOR_CLOSED.includes(s)) };
    }
    if (statusCond) where.status = statusCond;
    if (deviceId) where.deviceId = deviceId;
    const riskCond: any = {};
    if (riskMin !== undefined && !isNaN(riskMin)) riskCond.gte = riskMin;
    if (riskMax !== undefined && !isNaN(riskMax)) riskCond.lte = riskMax;
    // Explicit risk_min/max win over the severity band when both are sent.
    if (severityBand && riskMin === undefined && riskMax === undefined) {
      riskCond.gte = severityBand.gte;
      if (severityBand.lte !== undefined) riskCond.lte = severityBand.lte;
    }
    if (Object.keys(riskCond).length) where.riskScore = riskCond;
    const firstCond: any = {};
    if (firstFrom && !isNaN(Date.parse(firstFrom))) firstCond.gte = new Date(firstFrom);
    if (firstTo && !isNaN(Date.parse(firstTo))) {
      const d = new Date(firstTo);
      // date-only upper bound is inclusive to end-of-day (matches the old
      // client-side `T23:59:59.999` compare)
      if (/^\d{4}-\d{2}-\d{2}$/.test(firstTo)) d.setUTCHours(23, 59, 59, 999);
      firstCond.lte = d;
    }
    if (Object.keys(firstCond).length) where.firstSeen = firstCond;
    if (group) where.device = { group };
    const vulnCond: any = {};
    if (kev !== undefined) vulnCond.kev = kev;
    if (!includeDismissed) {
      const excluded = await getExcludedCves(scope.kind === 'tenant' ? scope.tenantId : null);
      if (excluded.size) vulnCond.cveId = { notIn: [...excluded] };
    }
    if (Object.keys(vulnCond).length) where.vulnerability = vulnCond;
    let kbHint: { kb: string; cves: string[] } | null = null;
    if (kbDigits && kbCanonical) {
      // KB reverse search: resolve KB→CVE(s) first (for the hint), then match
      // linked findings: vuln fixedVersion/description cites the KB, evidence
      // carries the KB (missingKb / os evidence), or the vuln is in the
      // resolved CVE set. Composes with deviceId/severity/kev/group filters
      // above (AND), like every other qualifier.
      const kbCves = await resolveKbCves(kbDigits, kbCanonical);
      kbHint = { kb: kbCanonical, cves: kbCves };
      const kbOr: any[] = [
        { evidenceKb: { contains: kbDigits } },
        { vulnerability: { fixedVersion: { contains: kbDigits } } },
        { vulnerability: { description: { contains: kbCanonical } } },
      ];
      if (kbCves.length) kbOr.push({ vulnerability: { cveId: { in: kbCves } } });
      where.OR = kbOr;
    } else if (pkgExact) {
      where.OR = [
        { vulnerability: { aliases: { contains: pkgExact } } },
        { evidencePkg: { contains: pkgExact } },
      ];
    } else if (qText) {
      // Search matches CVE id + description + package aliases. Aliases carry
      // the trivy/intel package names ("django", "curl", "libxml2"…), so a
      // package-name search finds its findings even when the CVE text never
      // mentions the package (proven live: "django" returned 0 rows before
      // this — the CVE descriptions don't contain the word).
      // Package/software name ALSO lives in evidenceJson (a string column on
      // sqlite — a contains match is the supported operator there, mirroring
      // the inventory scanner-absence resolver), and the device hostname via
      // the device relation (live: searching a hostname returned 0 rows).
      where.OR = [
        { vulnerability: { cveId: { contains: qText } } },
        { vulnerability: { description: { contains: qText } } },
        { vulnerability: { aliases: { contains: qText } } },
        { evidencePkg: { contains: qText } },
        // Deep raw-evidence grep is sqlite-only (String vs Json duality); on
        // pg the structured arms above cover package identity searches.
        ...(isSqliteUrl() ? [{ evidenceJson: { contains: qText } } as any] : []),
        { device: { hostname: { contains: qText } } },
      ];
    }
    const [total, dbPage] = await Promise.all([
      prisma.finding.count({ where }),
      prisma.finding.findMany({
        where,
        include: { vulnerability: true, device: true },
        // Default KEV-first sort pushed into SQL so consecutive pages stitch
        // into the same stable order the client previously saw over the full
        // set; explicit ?sort= overrides it (see buildOrderBy above).
        orderBy: buildOrderBy(),
        take: limit,
        skip: offset,
      }),
    ]);
    // flat fields for dashboard convenience: hostname + description on every row
    const page = dbPage.map((f: any) => ({
      ...f,
      hostname: f.device?.hostname || f.deviceId,
      description: f.vulnerability?.description || '',
      firstSeen: f.firstSeen.toISOString(),
      lastSeen: f.lastSeen.toISOString(),
      slaDue: f.slaDue?.toISOString(),
      evidenceJson: parseJsonField(f.evidenceJson),
      vulnerability: f.vulnerability,
      device: f.device,
    }));
    // Exact-package ranking: when the query names a package (aliases or
    // evidence package equality, case-insensitive), those rows sort first so
    // substring description hits (the "tree" E2E case) don't bury them.
    if (qText && !sortDef) {
      const needle = qText.toLowerCase();
      const evPkg = (ev: any): string => {
        try {
          // P3: bare canonical derivation — the old software/pkg/package
          // prefix restated deriveFindingPackage's own precedence head.
          const e = typeof ev === 'string' ? JSON.parse(ev) : ev;
          return String(deriveFindingPackage(e)).toLowerCase();
        } catch { return ''; }
      };
      const evAliases = (v: any): string[] => String(v?.aliases || '').toLowerCase().split(/[,\s]+/).filter(Boolean);
      page.sort((a: any, b: any) => {
        const aExact = evPkg(a.evidenceJson) === needle || evAliases(a.vulnerability).includes(needle) ? 0 : 1;
        const bExact = evPkg(b.evidenceJson) === needle || evAliases(b.vulnerability).includes(needle) ? 0 : 1;
        return aExact - bExact;
      });
    }
    // stats stay GLOBAL (previously computed over the whole table, ignoring
    // tenant/filters) — now via counts instead of a second unbounded findMany
    const [statsTotal, kevCount, criticalCount, overdueCount] = await Promise.all([
      prisma.finding.count(),
      prisma.finding.count({ where: { vulnerability: { kev: true } } }),
      prisma.finding.count({ where: { riskScore: { gte: 90 } } }),
      prisma.finding.count({ where: { slaDue: { lt: new Date() } } }),
    ]);
    const stats = { total: statsTotal, kevCount, critical: criticalCount, overdue: overdueCount };
    // scopedStats: same shape as stats but computed over the ACTIVE FILTERS
    // (the `where` above: deviceId, kev, status, risk/severity band,
    // firstSeen, group, q/pkgExact/kb text search). scopedStats.total is the
    // already-computed filtered `total`; the sub-counts intersect `where`
    // with each facet so a deviceId-scoped query stays per-device.
    const now = new Date();
    const baseVuln: any = (where as any).vulnerability || {};
    const scopedKevWhere: any | null = baseVuln.kev === false
      ? null
      : { ...where, vulnerability: { ...baseVuln, kev: true } };
    const baseRisk: any = (where as any).riskScore || null;
    let scopedCritWhere: any | null;
    if (baseRisk) {
      const gte = Math.max(90, baseRisk.gte ?? 90);
      const lte = baseRisk.lte;
      scopedCritWhere = (lte !== undefined && gte > lte) ? null : { ...where, riskScore: { ...baseRisk, gte } };
    } else {
      scopedCritWhere = { ...where, riskScore: { gte: 90 } };
    }
    const baseSla: any = (where as any).slaDue || null;
    let scopedOverdueWhere: any;
    if (baseSla) {
      const lt = baseSla.lt ? new Date(Math.min(new Date(baseSla.lt).getTime(), now.getTime())) : now;
      scopedOverdueWhere = { ...where, slaDue: { ...baseSla, lt } };
    } else {
      scopedOverdueWhere = { ...where, slaDue: { lt: now } };
    }
    const [scopedKev, scopedCrit, scopedOver] = await Promise.all([
      scopedKevWhere ? prisma.finding.count({ where: scopedKevWhere }) : Promise.resolve(0),
      scopedCritWhere ? prisma.finding.count({ where: scopedCritWhere }) : Promise.resolve(0),
      prisma.finding.count({ where: scopedOverdueWhere }),
    ]);
    const scopedStats = { total, kevCount: scopedKev, critical: scopedCrit, overdue: scopedOver };
    const notice = searchNotice ? { searchNotice } : {};
    return kbHint ? { findings: page, total, limit, offset, stats, scopedStats, source: 'db', kbHint, ...notice } : { findings: page, total, limit, offset, stats, scopedStats, source: 'db', ...notice };
  }, async () => {
    let filtered = [...findings].map((f: any) => ({ ...f, hostname: f.device?.hostname || f.deviceId, description: f.vulnerability?.description || '' }));
    if (deviceId) filtered = filtered.filter(f => f.deviceId === deviceId);
    if (kev !== undefined) filtered = filtered.filter(f => f.vulnerability.kev === kev);
    if (status && status.toLowerCase() !== 'all') {
      if (status === 'verified' || status === 'verified_fixed') {
        filtered = filtered.filter(f => f.status === 'verified' || f.status === 'verified_fixed');
      } else {
        filtered = filtered.filter(f => f.status === status);
      }
    }
    if (riskMin !== undefined && !isNaN(riskMin)) filtered = filtered.filter(f => f.riskScore >= riskMin);
    if (riskMax !== undefined && !isNaN(riskMax)) filtered = filtered.filter(f => f.riskScore <= riskMax);
    if (severityBand && riskMin === undefined && riskMax === undefined) {
      filtered = filtered.filter(f => Number(f.riskScore ?? 0) >= severityBand.gte && (severityBand.lte === undefined || Number(f.riskScore ?? 0) <= severityBand.lte));
    }
    // `pkg:<name>` qualifier mirrors the SQL path: evidence package-name or
    // vulnerability-alias equality only (case-insensitive).
    if (pkgExact) {
      filtered = filtered.filter((f: any) => {
        let evName = '';
        try {
          const ev = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson) : f.evidenceJson;
          evName = String(deriveFindingPackage(ev)).toLowerCase();
        } catch {}
        const aliases = String(f.vulnerability?.aliases || '').toLowerCase().split(/[,\s]+/).filter(Boolean);
        return evName === pkgExact || aliases.includes(pkgExact);
      });
    }
    if (firstFrom && !isNaN(Date.parse(firstFrom))) filtered = filtered.filter(f => f.firstSeen && new Date(f.firstSeen) >= new Date(firstFrom));
    if (firstTo && !isNaN(Date.parse(firstTo))) {
      const dTo = new Date(firstTo);
      if (/^\d{4}-\d{2}-\d{2}$/.test(firstTo)) dTo.setUTCHours(23, 59, 59, 999);
      filtered = filtered.filter(f => f.firstSeen && new Date(f.firstSeen) <= dTo);
    }
    if (!includeDismissed) {
      const excluded = await getExcludedCves(scope.kind === 'tenant' ? scope.tenantId : null);
      if (excluded.size) {
        filtered = filtered.filter(f => !excluded.has(String(f.vulnerability.cveId).toUpperCase()));
      }
      filtered = filtered.filter(f => !FINDING_OPERATOR_CLOSED.includes(String(f.status)));
    }
    let kbHintMem: { kb: string; cves: string[] } | null = null;
    if (kbDigits && kbCanonical) {
      // Memory fallback mirror of the SQL KB path: fixedVersion/description
      // cites plus evidence carries, resolved to a CVE set for the hint.
      const cveSet = new Set<string>();
      for (const f of filtered) {
        const cve = String((f as any).vulnerability?.cveId || '').toUpperCase();
        const fixed = String((f as any).vulnerability?.fixedVersion || '');
        const desc = String((f as any).vulnerability?.description || '');
        const evStr = JSON.stringify((f as any).evidenceJson || '');
        if (fixed.includes(kbDigits) || desc.toLowerCase().includes(kbCanonical.toLowerCase()) || evStr.includes(kbDigits) || evStr.toLowerCase().includes(kbCanonical.toLowerCase())) {
          if (cve) cveSet.add(cve);
        }
      }
      const cves = [...cveSet].sort();
      kbHintMem = { kb: kbCanonical, cves };
      const dl = kbDigits.toLowerCase();
      const kl = kbCanonical.toLowerCase();
      filtered = filtered.filter((f: any) => {
        if (cves.length && cves.includes(String(f.vulnerability?.cveId || '').toUpperCase())) return true;
        if (String(f.vulnerability?.fixedVersion || '').includes(kbDigits!)) return true;
        if (String(f.vulnerability?.description || '').toLowerCase().includes(kl)) return true;
        const evStr = JSON.stringify(f.evidenceJson || '').toLowerCase();
        return evStr.includes(dl) || evStr.includes(kl);
      });
    }
    if (qText) {
      const qq = String(qText).toLowerCase();
      filtered = filtered.filter(f => String(f.vulnerability.cveId).toLowerCase().includes(qq) || String(f.vulnerability.description || '').toLowerCase().includes(qq) || String(f.vulnerability.aliases || '').toLowerCase().includes(qq)
        || JSON.stringify((f as any).evidenceJson || '').toLowerCase().includes(qq)
        || String((f as any).hostname || (f as any).device?.hostname || '').toLowerCase().includes(qq)
        || String((f as any).deviceId || '').toLowerCase().includes(qq));
    }
    if (group) {
      filtered = filtered.filter(f => (f.device?.group === group) || (f.group === group));
    }
    if (sortDef) {
      const val = (f: any) => {
        if (sortRaw === 'risk') return Number(f.riskScore ?? 0);
        if (sortRaw === 'sla') return new Date(f.slaDue).getTime() || 0;
        if (sortRaw === 'cve') return String(f.vulnerability?.cveId || '');
        if (sortRaw === 'status') return String(f.status || '');
        return new Date(f.firstSeen).getTime() || 0; // firstSeen
      };
      const mul = sortDir === 'desc' ? -1 : 1;
      filtered.sort((a, b) => {
        const va = val(a), vb = val(b);
        if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * mul;
        return String(va).localeCompare(String(vb)) * mul;
      });
    } else {
      filtered.sort((a, b) => (Number(b.vulnerability.kev) - Number(a.vulnerability.kev)) || (b.riskScore - a.riskScore) || (new Date(a.slaDue).getTime() - new Date(b.slaDue).getTime()));
    }
    const total = filtered.length;
    const page = filtered.slice(offset, offset + limit);
    const stats = {
      total: findings.length,
      kevCount: findings.filter(f => f.vulnerability.kev).length,
      critical: findings.filter(f => f.riskScore >= 90).length,
      overdue: findings.filter(f => new Date(f.slaDue) < new Date()).length,
    };
    // scopedStats mirrors the db path: same shape as stats but over the
    // ACTIVE FILTERS (`filtered` pre-pagination). stats stays global.
    const scopedStats = {
      total,
      kevCount: filtered.filter(f => f.vulnerability.kev).length,
      critical: filtered.filter(f => f.riskScore >= 90).length,
      overdue: filtered.filter(f => new Date(f.slaDue) < new Date()).length,
    };
    const noticeMem = searchNotice ? { searchNotice } : {};
    return kbHintMem ? { findings: page, total, limit, offset, stats, scopedStats, source: 'fallback', kbHint: kbHintMem, ...noticeMem } : { findings: page, total, limit, offset, stats, scopedStats, source: 'fallback', ...noticeMem };
  });
  res.json(result);
}));

vulnRouter.get('/:id', asyncHandler(async (req, res) => {
  const data = await withDb(async () => {
    const f: any = await prisma.finding.findUnique({ where: { id: req.params.id }, include: { vulnerability: true, device: true } });
    if (!f) return null;
    // Linked remediation tasks for this finding (newest first). Empty array
    // when none — the finding page renders its remediation history from this.
    //
    // BE-065: this read sat inside a `catch { linkedTasks = []; }`, so a store
    // that could not be asked rendered the finding page's remediation history
    // as EMPTY — "nothing has ever been attempted on this finding" — for a
    // finding an operator is usually looking at precisely because something was
    // attempted. It also defeated the `withDb` boundary the route already sits
    // behind. An empty array is still the answer when there genuinely are no
    // tasks (the query RESOLVES with []), and the per-row `diagnoseTaskFailure`
    // hook below stays: that one is a pure local call, not a store read.
    const rows: any[] = await prisma.remediationTask.findMany({
      where: { findingId: req.params.id },
      select: { id: true, status: true, action: true, updatedAt: true, resultJson: true },
      orderBy: { updatedAt: 'desc' },
    });
    const { diagnoseTaskFailure } = await import('../../lib/failure-diagnosis.js');
    const linkedTasks = rows.map((t: any) => {
      const lt: any = { id: t.id, status: t.status, action: t.action, updatedAt: t.updatedAt instanceof Date ? t.updatedAt.toISOString() : t.updatedAt };
      try {
        const d = diagnoseTaskFailure({ ...t, resultJson: t.resultJson });
        if (d) lt.diagnosis = d;
      } catch {}
      return lt;
    });
    return { finding: { ...f, hostname: f.device?.hostname || f.deviceId, description: f.vulnerability?.description || '', firstSeen: f.firstSeen.toISOString(), lastSeen: f.lastSeen.toISOString(), slaDue: f.slaDue?.toISOString(), evidenceJson: parseJsonField(f.evidenceJson), linkedTasks }, source: 'db' };
  }, async () => {
    const f = findings.find(x => x.id === req.params.id);
    if (!f) return null;
    // Memory fallback: same shape from the in-memory task store, else [].
    let linkedTasks: any[] = [];
    try {
      const remMod: any = await import('../remediation/routes.js');
      const mem: any[] = (remMod.remediationRouter as any)?.memoryTasks || [];
      linkedTasks = mem
        .filter((t: any) => t.findingId === req.params.id)
        .map((t: any) => ({ id: t.id, status: t.status, action: t.action, updatedAt: t.updatedAt instanceof Date ? t.updatedAt.toISOString() : t.updatedAt }))
        .sort((a: any, b: any) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
    } catch { linkedTasks = []; }
    return { finding: { ...f, linkedTasks }, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  // S1 tenant scope: direct-id finding reads are scoped exactly like the
  // list route (SuperAdmin bypasses; unknown/unresolvable tenant reads nothing).
  {
    const role = (req as any)?.user?.role;
    if (role !== 'SuperAdmin') {
      const tenantId = await currentTenantId(req);
      const fTenant = (data as any)?.finding?.tenantId ?? (data as any)?.finding?.device?.tenantId;
      if (!tenantId || String(fTenant ?? '') !== String(tenantId)) {
        return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
      }
    }
  }
  res.json(data);
}));

const TRIAGE_ROLE_ORDER: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };

export async function triageFindingById(id: string, opts: { role: string | null; actorId: string | null; status?: string; dismissedReason?: string; tenantId?: string | null }) {
  const { role, actorId, status, dismissedReason, tenantId } = opts;
  const order = role ? (TRIAGE_ROLE_ORDER[role] ?? -1) : -1;
  const targetStatus = status || 'triaged';
  // RoleGate: Analyst+ can triage and mark false positives; Operator+ can dismiss or
  // accept risk (both demand a written justification); false_positive requires an
  // optional reason (the auditor wants a note, the analyst gets speed).
  if (!role || order < 2) {
    throw { status: 403, error: 'Forbidden: Analyst+ required for triage' };
  }
  if (targetStatus === 'risk_accepted' && order < 3) {
    throw { status: 403, error: 'Forbidden: Operator+ required to accept risk' };
  }
  if (targetStatus === 'dismissed' && order < 3) {
    throw { status: 403, error: 'Forbidden: Operator+ required to dismiss' };
  }
  if ((targetStatus === 'dismissed' || targetStatus === 'risk_accepted') && (!dismissedReason || String(dismissedReason).trim().length < 5)) {
    throw { status: 400, error: `dismissedReason required (min 5 chars) when ${targetStatus === 'dismissed' ? 'dismissing' : 'accepting risk'}` };
  }
  // Canonical finding vocabulary (lib/statuses.ts) — never restate literals here.
  const allowedStatuses = [...FINDING_STATUSES];
  if (!allowedStatuses.includes(targetStatus)) {
    throw { status: 400, error: 'Invalid status' };
  }
  // Tenant guard (round-8 finding 1): triage/dismiss writes are tenant-scoped
  // like every other finding write — a non-SuperAdmin caller moves ONLY rows
  // in their own tenant (404, never 403: no cross-tenant existence
  // disclosure). Checked BEFORE withDb. It used to say "withDb swallows arm
  // throws into the memory fallback, so an in-arm throw would not reliably 404"
  // — that is no longer true and the guard is now the better of the two: a
  // store that cannot be read raises DB_UNAVAILABLE (both triage doors
  // re-throw it, so the request answers a retryable 503), while an UNREADABLE
  // owner still fails closed at 404 exactly as before. Errors fail closed
  // (unknown owner or unresolvable caller tenant → 404).
  if (role !== 'SuperAdmin') {
    const owner: string | null = await withDb(async () => {
      const f: any = await prisma.finding.findUnique({ where: { id }, select: { tenantId: true } });
      return f ? String((f as any).tenantId || '') : null;
    }, async () => {
      const f = findings.find(x => x.id === id);
      return f ? String((f as any)?.tenantId || '') : null;
    });
    if (!tenantId || owner === null || owner !== String(tenantId)) {
      throw { status: 404, error: 'Not found' };
    }
  }
  // P1 Task 8: the triage write and its `finding.triage` audit event are ONE
  // transaction. Before, the audit was a best-effort `try {} catch {}` AFTER a
  // committed update, so a failing append left a dismissal / false positive /
  // risk acceptance with no record of who made it — an unbacked claim on a
  // security decision. The append now happens on the same transaction client, so
  // a failed audit rolls the status change back with it.
  let prevStatus = '';
  const result = await withDurableWrite<any>(async (tx: any) => {
    const f: any = await tx.finding.findUnique({ where: { id: id } });
    if (!f) return null;
    prevStatus = f.status;
    const isSqlite = isSqliteUrl();
    const updated: any = await tx.finding.update({
      where: { id: id },
      data: {
        status: targetStatus,
        dismissedReason: [...FINDING_OPERATOR_CLOSED].includes(targetStatus) ? (dismissedReason || null) : null,
        lastSeen: new Date(),
        // Evidence unchanged here — do not rewrite evidenceJson verbatim
        // (a verbatim rewrite without ...findingIndexFields risks index drift
        // on sqlite/postgres duality; triage only moves status).
      } as any,
      include: { vulnerability: true, device: true },
    });
    // Operator-closed decisions usually apply to the PACKAGE, not one CVE
    // (round-5 B1: a proven Ubuntu backport FP re-surfaced for every sibling
    // CVE of the same package). Surface the siblings so the UI can offer
    // "apply to all N" (which posts back through /findings/bulk).
    let siblings: any[] = [];
    if ([...FINDING_OPERATOR_CLOSED].includes(targetStatus)) {
      try {
        const { deriveFindingPackage } = await import('../../lib/finding-package.js');
        const myPkg = deriveFindingPackage(updated.evidenceJson);
        if (myPkg) {
          // Structured evidence package equality on the indexed column
          // (dialect-safe; the JS pass below still demands exact derived-name
          // identity, the LIKE arm only narrows).
          const samePkg: any[] = await tx.finding.findMany({
            where: {
              deviceId: updated.deviceId,
              status: { in: ['open', 'triaged'] },
              id: { not: updated.id },
              evidencePkg: myPkg,
            },
            include: { vulnerability: { select: { cveId: true } } },
            take: 200,
          });
          siblings = samePkg
            .filter((x: any) => deriveFindingPackage(x.evidenceJson) === myPkg)
            .slice(0, 50)
            .map((x: any) => ({ id: x.id, cve: x.vulnerability?.cveId, riskScore: x.riskScore }));
        }
      } catch { /* sibling surfacing is advisory */ }
    }
    return { finding: { ...updated, firstSeen: updated.firstSeen.toISOString(), lastSeen: updated.lastSeen.toISOString(), slaDue: updated.slaDue?.toISOString(), evidenceJson: parseJsonField(updated.evidenceJson) }, siblings, source: 'db' };
  }, (_tx: any, value: any) => {
    if (!value?.finding) return null;
    return {
      action: 'finding.triage',
      targetType: 'finding',
      targetId: value.finding.id,
      actorId: actorId || undefined,
      beforeJson: { status: prevStatus },
      afterJson: { status: targetStatus, dismissedReason: dismissedReason || null },
    };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL): the memory store is the whole platform
    // there, and its chain is a memory chain.
    const f = findings.find(x => x.id === id);
    if (!f) return null;
    const prev = f.status;
    f.status = targetStatus;
    if ([...FINDING_OPERATOR_CLOSED].includes(targetStatus)) {
      (f as any).dismissedReason = dismissedReason;
    } else {
      delete (f as any).dismissedReason;
    }
    f.lastSeen = new Date().toISOString();
    try {
      const auditMod: any = await import('../audit/routes.js');
      await auditMod.appendAudit({ action: 'finding.triage', targetType: 'finding', targetId: f.id, actorId: actorId || undefined, beforeJson: { status: prev }, afterJson: { status: targetStatus, dismissedReason: dismissedReason || null } });
    } catch {}
    return { finding: f, source: 'memory' };
  }, { op: 'vuln:finding-triage' });
  if (!result) throw { status: 404, error: 'Not found' };
  return result;
}

vulnRouter.post('/bulk', asyncHandler(async (req, res) => {
  // Optimized batch triage: ONE request for up to 100 findings (single HTTP
  // round-trip; per-row indexed updates; serial hash-chained audits).
  const { role, actorId } = getRoleFromReq(req);
  // P1 Task 5: refuse BEFORE touching any row. A bulk dismiss is a write, and
  // "I could not tell which tenant this is" must not be resolved into "any
  // tenant" by the per-row guard below.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  const b: any = req.body ?? {};
  const ids = b.ids;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100 || !ids.every((x: any) => typeof x === 'string')) {
    return res.status(400).json({ error: 'ids must be a non-empty array of at most 100 finding ids' });
  }
  // Bulk action vocabulary maps onto the canonical finding statuses
  // (lib/statuses.ts) — the membership check below keeps the two from
  // drifting apart (round-8 finding 6).
  const byAction: Record<string, (typeof FINDING_STATUSES)[number]> = { dismiss: 'dismissed', dismissed: 'dismissed', reopen: 'open', triage: 'triaged', false_positive: 'false_positive', risk_accepted: 'risk_accepted' };
  const targetStatus = byAction[b.action];
  if (!targetStatus || !(FINDING_STATUSES as readonly string[]).includes(targetStatus)) {
    return res.status(400).json({ error: 'action must be one of: dismiss, reopen, triage, false_positive, risk_accepted', code: 'VALIDATION' });
  }
  const results: any[] = [];
  for (const id of ids) {
    try {
      const r = await triageFindingById(id, { role, actorId, tenantId, status: targetStatus, dismissedReason: [...FINDING_OPERATOR_CLOSED].includes(targetStatus) ? b.reason : undefined });
      results.push({ id, ok: true, status: (r as any).finding.status });
    } catch (e: any) {
      // P1 Task 8: a durable-store failure is NOT a per-row verdict. Reporting
      // it as `{ ok: false }` inside a 200 said "these findings were refused",
      // which is a decision nobody made, and left the operator believing the
      // batch was adjudicated. A DB_UNAVAILABLE fails the whole request so the
      // answer is a retryable failure and the console can say so.
      if (e?.code === 'DB_UNAVAILABLE') throw e;
      results.push({ id, ok: false, error: e?.error || 'Internal error' });
    }
  }
  const ok = results.filter((r: any) => r.ok).length;
  res.json({ results, ok, failed: results.length - ok });
}));

vulnRouter.post('/:id/triage', asyncHandler(async (req, res) => {
  const { role, actorId } = getRoleFromReq(req);
  // P1 Task 5: same typed gate as the bulk door — a triage write with an
  // unidentifiable tenant is refused, never attempted against every tenant.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  try {
    res.json(await triageFindingById(req.params.id, { role, actorId, tenantId, status: req.body?.status, dismissedReason: req.body?.dismissedReason }));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
}));

/* ------------------------------------------------------------------ *
 * GET /vulns/kev-by-device — the EXACT per-host KEV aggregate
 *
 * WHY THIS EXISTS. The EOL page's CSV export tallied KEV findings by calling
 * `GET /findings` with no arguments and counting the rows it got back. That
 * route is paginated — `DEFAULT_LIMIT = 500`, `MAX_LIMIT = 1000` (GET / below)
 * — so on any host carrying more than a page of findings the exported
 * `kevCount` was the count of the PAGE. It is the one column on the row that
 * says "fix this host first", and it under-reported precisely the hosts an
 * operator most needs to look at. The client also read `j.findings || []`, so a
 * body with no `findings` key became an exact-looking "0 KEV findings
 * everywhere" out of a read that never happened.
 *
 * This route counts in SQL with a `groupBy`, so it never pages. It also
 * refuses to answer 0 when it could not read, and it states whether its own
 * answer is the whole picture.
 *
 * IT IS A STOCK, SO IT TAKES NO PERIOD. Per
 * docs/decisions/2026-09-25-report-period-contract.md, `findings.kev` is
 * classified `stock` in PERIOD_METRIC_KINDS: it describes the population as of
 * the read, and scoping it to a shorter window would UNDERSTATE the risk an
 * operator is accountable for (the FE-022 defect, in its stock form). So there
 * is no `?period=` here, `window` is a named `null` rather than an absent
 * field, and a caller who sends one anyway gets the same bytes — the tests ask
 * for 7d/30d/90d/all/garbage and require the answers to be identical.
 *
 * WHAT COUNTS AS A KEV FINDING HERE. `vulnerability.kev === true` and a status
 * that is not operator-closed, which is the same live-work set `GET /findings`
 * returns by default — a dismissed / false-positive / risk-accepted row is a
 * decision somebody made, not live exposure. (The one visible difference from
 * `GET /findings` is the exclusion-policy filter, which is applied in JS on
 * that route from a policy walk; this aggregate is the raw fleet truth and
 * does not silently drop a CVE because a policy says so. The EOL export's own
 * column is captioned accordingly.)
 * ------------------------------------------------------------------ */

/** Device rows returned before the answer is marked a truncation. */
const KEV_DEVICE_CAP = 5000;

vulnRouter.get('/vulns/kev-by-device', asyncHandler(async (req, res) => {
  // P1 Task 5: the typed gate, before the first query. An unidentifiable
  // caller is refused (503 TENANT_SCOPE_UNRESOLVED) rather than resolved into
  // "any tenant", which is what a raw `if (tenantId) where.tenantId = …`
  // could not distinguish.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);

  const where: any = {
    status: { notIn: [...FINDING_OPERATOR_CLOSED] },
    vulnerability: { kev: true },
  };
  if (scope.kind === 'tenant') where.tenantId = scope.tenantId;

  const asOf = new Date().toISOString();
  try {
    // Two independent reads, deliberately. `groupBy` produces the per-device
    // picture; `count()` is the fleet-wide total. A silently-capped or
    // silently-filtered group list shows up as a disagreement between them,
    // which is reported as a truncation rather than shipped as a count.
    const groups: any[] = await (prisma.finding.groupBy as any)({
      by: ['deviceId'],
      where,
      _count: { _all: true },
      orderBy: { _count: { deviceId: 'desc' } },
      take: KEV_DEVICE_CAP + 1,
    });
    const exactTotal = await prisma.finding.count({ where });

    // More device groups than the cap: the list below is NOT the whole fleet.
    const capped = groups.length > KEV_DEVICE_CAP;
    const rows = groups.slice(0, KEV_DEVICE_CAP);
    const devices = rows
      .map((g: any) => ({ deviceId: String(g.deviceId), kevCount: Number(g._count?._all ?? 0) }))
      .filter((d: { deviceId: string; kevCount: number }) => d.deviceId !== '' && Number.isFinite(d.kevCount));
    const groupedTotal = devices.reduce((n: number, d: { kevCount: number }) => n + d.kevCount, 0);

    const truncation: { cap: number; reason: string } | null = capped
      ? { cap: KEV_DEVICE_CAP, reason: `more than ${KEV_DEVICE_CAP} devices carry known-exploited findings; this list is the ${KEV_DEVICE_CAP} with the most, and the fleet total of ${exactTotal} is exact` }
      : groupedTotal !== exactTotal
        ? { cap: KEV_DEVICE_CAP, reason: `the per-device counts sum to ${groupedTotal} but the fleet holds ${exactTotal} matching findings, so this list is not the whole picture` }
        : null;

    return res.json({
      metric: 'kev-by-device',
      kind: 'stock',
      // A NAMED absence of a window, not an unset field: this metric is not
      // scoped to one, and a client must not caption it with a period.
      window: null,
      asOf,
      devices,
      deviceCount: devices.length,
      totalKev: exactTotal,
      // One fact stated twice, so a caller reading only one of them still
      // cannot be misled into calling a truncation exact.
      exact: truncation === null,
      truncation,
      source: 'db',
    });
  } catch (e: any) {
    // A read that failed is UNKNOWN. Answering 200 with `devices: []` here is
    // the worst available outcome: a fabricated "no known-exploited findings
    // on this fleet", indistinguishable from a clean one. The contract for this
    // is the same one the report routes use — an honest 503 with a code, which
    // the console renders as unavailable rather than zero.
    console.warn('[vuln/kev-by-device] failed', String(e).slice(0, 120));
    // BE-025: the exception is logged, not returned. `groupBy`/`count` failures
    // are Prisma errors carrying the model and its column names, and 200
    // characters of that is a schema disclosure with no diagnostic value to the
    // operator — the code and this message already say what happened. The
    // `asOf` stays because it is the field that makes "this was unknown at
    // time T" checkable against a later successful read.
    return res.status(503).json({
      error: 'The per-host known-exploited aggregate could not be computed',
      code: 'KEV_AGGREGATE_UNAVAILABLE',
      asOf,
    });
  }
}));

vulnRouter.get('/vulns/list', asyncHandler(async (_req, res) => {
  // Design note (round-8 finding 9, reviewer-confirmed CORRECT): the
  // vulnerability CATALOG is tenant-global by design — CVE rows carry no
  // tenant column (one CVE is the same CVE for every tenant). FINDINGS are
  // tenant-scoped (Finding.tenantId, guarded on every read/write). Do not
  // "fix" this endpoint by adding tenant filtering to the catalog.
  const data = await withDb(async () => {
    const dbVulns = await prisma.vulnerability.findMany({ orderBy: { cvss: 'desc' } });
    return { vulnerabilities: dbVulns, source: 'db' };
  }, async () => {
    return { vulnerabilities: vulns, source: 'fallback' };
  });
  res.json(data);
}));

// Correlation endpoint: data-driven matcher (lib/version.js) over ALL vulns —
// alias token match + semantic version < fixedVersion. No hardcoded CVE rules.
const MAX_CORRELATE_ENTRIES = 2000;
const MAX_CORRELATE_STR = 512;
vulnRouter.post('/correlate', asyncHandler(async (req, res) => {
  const { software } = req.body as { software: Array<{ name: string; version: string; cpe?: string }> };
  if (!Array.isArray(software)) return res.status(400).json({ error: 'software array required' });
  if (software.length > MAX_CORRELATE_ENTRIES) return res.status(413).json({ error: `software array too large (max ${MAX_CORRELATE_ENTRIES})` });
  // Per-entry guard: name/version must be strings within size bounds. Entries missing them are skipped;
  // 400 only when the whole array is unusable (no valid entries to correlate).
  const valid = (software as any[]).filter((s) => s && typeof s === 'object'
    && typeof s.name === 'string' && s.name.length > 0 && s.name.length <= MAX_CORRELATE_STR
    && typeof s.version === 'string' && s.version.length <= MAX_CORRELATE_STR
    && (s.cpe === undefined || (typeof s.cpe === 'string' && s.cpe.length <= MAX_CORRELATE_STR * 2)));
  if (software.length > 0 && valid.length === 0) return res.status(400).json({ error: 'no usable software entries (name and version strings required)' });
  const correlate = (vulnList: any[]) => {
    const index = buildAliasIndex(vulnList);
    const matches: any[] = [];
    for (const s of valid) {
      for (const v of candidateVulns(index, s.name)) {
        if (!matchesVuln(v, s)) continue;
        // Canonical risk (includes EPSS exploit-maturity term) with a neutral
        // preview device (criticality 3, no EOL uplift) — never the raw
        // computeRiskScore which drops EPSS and drifts from stored rows.
        const { riskScore } = findingRiskFor(v, { criticality: 3 });
        matches.push({ software: s, vulnerability: v, riskScore });
      }
    }
    return matches;
  };
  const result = await withDb(async () => {
    const dbVulns: any[] = await prisma.vulnerability.findMany();
    return { matches: correlate(dbVulns), source: 'db' };
  }, async () => {
    return { matches: correlate(vulns), source: 'fallback' };
  });
  res.json(result);
}));
