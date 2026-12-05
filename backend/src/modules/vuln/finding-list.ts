// GET /findings handler body. Extracted from routes.ts; the route
// registration stays in routes.ts so the frontend/backend contract does not move.
import { FINDING_OPERATOR_CLOSED } from '../../lib/statuses.js';
import { effectiveDue, findingOverdue, overdueSource, overdueWhere } from '../../lib/finding-due.js';
import { resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { prisma } from '../../lib/prisma.js';
import { withDb, parseJsonField, isSqliteUrl } from '../../lib/db.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { findings } from './stores.js';
import { getExcludedCves } from './exclusions.js';
import { normalizeSeverityBand } from './severity.js';

export async function listFindings(req: any, res: any): Promise<void> {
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
  // F-06: owner filter. `unassigned`/`none`/`null` select rows with no owner;
  // anything else is a user id.
  const assigneeFilter = String(req.query.assigneeId ?? '').trim();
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
    if (assigneeFilter) {
      const v = assigneeFilter.toLowerCase();
      where.assigneeId = (v === 'none' || v === 'unassigned' || v === 'null') ? null : assigneeFilter;
    }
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
    const rowNow = Date.now();
    const page = dbPage.map((f: any) => ({
      ...f,
      hostname: f.device?.hostname || f.deviceId,
      description: f.vulnerability?.description || '',
      firstSeen: f.firstSeen.toISOString(),
      lastSeen: f.lastSeen.toISOString(),
      slaDue: f.slaDue?.toISOString(),
      // F-01: the earlier of the SLA and CISA KEV clocks, computed once on the
      // server so the console never re-derives "overdue" from one date again.
      effectiveDue: effectiveDue(f)?.toISOString() ?? null,
      overdue: findingOverdue(f, rowNow),
      overdueSource: overdueSource(f, rowNow),
      mitigation: parseJsonField(f.mitigationJson),
      mitigationExpiresAt: f.mitigationExpiresAt ? new Date(f.mitigationExpiresAt).toISOString() : null,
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
    // tenant/filters) — now via counts instead of a second unbounded findMany.
    // F-01: "overdue" is BOTH clocks (slaDue OR a past CISA KEV deadline), and
    // settled findings are excluded — `overdueWhere` is the one SQL form of
    // the rule `lib/finding-due.ts` applies in JS.
    const statsNow = new Date();
    const [statsTotal, kevCount, criticalCount, overdueCount] = await Promise.all([
      prisma.finding.count(),
      prisma.finding.count({ where: { vulnerability: { kev: true } } }),
      prisma.finding.count({ where: { riskScore: { gte: 90 } } }),
      prisma.finding.count({ where: overdueWhere(statsNow) }),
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
    // F-01: scoped "overdue" = the ACTIVE FILTERS intersected with both clocks
    // (see lib/finding-due). AND-composed, never spread: `where` may already
    // carry its own OR (text search) and spreading would replace it.
    const scopedOverdueWhere: any = { AND: [where, overdueWhere(now)] };
    const [scopedKev, scopedCrit, scopedOver] = await Promise.all([
      scopedKevWhere ? prisma.finding.count({ where: scopedKevWhere }) : Promise.resolve(0),
      scopedCritWhere ? prisma.finding.count({ where: scopedCritWhere }) : Promise.resolve(0),
      prisma.finding.count({ where: scopedOverdueWhere }),
    ]);
    const scopedStats = { total, kevCount: scopedKev, critical: scopedCrit, overdue: scopedOver };
    const notice = searchNotice ? { searchNotice } : {};
    return kbHint ? { findings: page, total, limit, offset, stats, scopedStats, source: 'db', kbHint, ...notice } : { findings: page, total, limit, offset, stats, scopedStats, source: 'db', ...notice };
  }, async () => {
    let filtered = [...findings].map((f: any) => ({
      ...f,
      hostname: f.device?.hostname || f.deviceId,
      description: f.vulnerability?.description || '',
      mitigation: f.mitigationJson ?? f.mitigation ?? null,
      mitigationExpiresAt: f.mitigationExpiresAt ?? null,
      effectiveDue: effectiveDue(f)?.toISOString() ?? null,
      overdue: findingOverdue(f),
      overdueSource: overdueSource(f),
    }));
    if (deviceId) filtered = filtered.filter(f => f.deviceId === deviceId);
    if (assigneeFilter) {
      const v = assigneeFilter.toLowerCase();
      filtered = filtered.filter((f: any) => (v === 'none' || v === 'unassigned' || v === 'null')
        ? !f.assigneeId
        : String(f.assigneeId || '') === assigneeFilter);
    }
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
      // F-01: both clocks, settled rows excluded — the same rule as the SQL arm.
      overdue: findings.filter(f => findingOverdue(f)).length,
    };
    // scopedStats mirrors the db path: same shape as stats but over the
    // ACTIVE FILTERS (`filtered` pre-pagination). stats stays global.
    const scopedStats = {
      total,
      kevCount: filtered.filter(f => f.vulnerability.kev).length,
      critical: filtered.filter(f => f.riskScore >= 90).length,
      overdue: filtered.filter(f => findingOverdue(f)).length,
    };
    const noticeMem = searchNotice ? { searchNotice } : {};
    return kbHintMem ? { findings: page, total, limit, offset, stats, scopedStats, source: 'fallback', kbHint: kbHintMem, ...noticeMem } : { findings: page, total, limit, offset, stats, scopedStats, source: 'fallback', ...noticeMem };
  });
  res.json(result);
}
