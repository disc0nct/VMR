/**
 * Semantic version comparison + alias-based vulnerability matching.
 * Replaces the 3 hardcoded rules (isX3/isNginx/isWin) with a data-driven matcher
 * that works against ALL vulnerabilities in the DB via their `aliases` field.
 *
 * Round-5 rewrite (2026-09-15): the platform now matches REAL tool semantics.
 * - 'debian' (default): dpkg verrevcmp behavior verified pair-by-pair against
 *   `dpkg --compare-versions` on the Ubuntu host (epoch ':'; digit-run vs
 *   letter-run at clash -> digit is GREATER; case-sensitive ASCII for letters;
 *   '~' sorts before everything incl. end-of-string; leading zeros stripped so
 *   '1.2.3' == '1.2.3-0'; trailing digit runs compared numerically '11x' > '2x').
 * - 'pip': PEP440 (epoch '!', pre-releases a/b/rc < release, post > release,
 *   dev < pre, local '+...' ignored, 'v' prefix tolerated).
 * - 'npm': semver-lite ('^'/'~'/'v'/range junk stripped, '-pre' < release,
 *   '+build' ignored, dot-separated prerelease identifiers).
 * Dialect is chosen from the SOFTWARE row's vendor, so a pip package is never
 * dpkg-compared again (this class produced a live FP: urllib3 1.26.19 vs
 * multi-fix '1.26.19, 2.2.2' string-compared whole).
 */

export type VersionDialect = 'debian' | 'pip' | 'npm' | 'windows';

export function dialectForVendor(vendor: unknown): VersionDialect {
  const v = String(vendor || '').trim().toLowerCase();
  if (v === 'pip') return 'pip';
  if (v === 'npm') return 'npm';
  // Windows KB / OS builds are plain numeric dotted versions (10.0.19045,
  // KB5040442 digits) — never dpkg-compared (debian '~'/epoch semantics
  // misorder them). Explicit numeric dialect.
  if (v === 'windows' || v === 'windows-kb' || v.startsWith('windows')) return 'windows';
  return 'debian';
}

/** Strip range/operator/qualifier junk from a single version token. */
export function normalizeVersionForDialect(raw: unknown, dialect: VersionDialect = 'debian'): string {
  let s = String(raw ?? '').trim();
  s = s.replace(/^[<>=!~^]+/, '');           // '>0.7.0', '>= 0.8.4', '^1.2.3'
  s = s.replace(/^(==|===|~=)\s*/, '');       // pip '==1.26.19'
  s = s.trim();
  if (/^[vV]\d/.test(s)) s = s.slice(1);       // Go/npm 'v0.55.0'
  s = s.replace(/\s+/g, '');
  if (dialect === 'npm' || dialect === 'pip') {
    s = s.replace(/^[<>]=?\s*/, '');
  }
  return s;
}

/** Comma-separated multi-branch fixedVersion ("5.2.16, 6.0.7") -> clean fixes. */
export function splitFixes(raw: unknown): string[] {
  return String(raw ?? '')
    .split(',')
    .map((p) => normalizeVersionForDialect(p))
    .filter((p) => p && !/^none$/i.test(p));
}

// ── dpkg core (verrevcmp semantics, oracle-verified) ───────────────────────

function splitDebian(v: string): { epoch: number; upstream: string; revision: string } {
  let rest = v;
  let epoch = 0;
  const m = /^(\d+):/.exec(rest);
  if (m) { epoch = parseInt(m[1], 10); rest = rest.slice(m[0].length); }
  const dash = rest.lastIndexOf('-');
  if (dash < 0) return { epoch, upstream: rest, revision: '' };
  return { epoch, upstream: rest.slice(0, dash), revision: rest.slice(dash + 1) };
}

/** Compare one dpkg segment (upstream or revision) run-by-run (verrevcmp). */
function verrevcmp(aIn: string, bIn: string): number {
  const a = aIn || '';
  const b = bIn || '';
  let i = 0;
  let j = 0;
  const isDigit = (s: string, k: number) => k < s.length && s[k] >= '0' && s[k] <= '9';
  const ord = (ch: string | null) => (ch === null ? 0 : ch === '~' ? -1 : ch.charCodeAt(0)); // '~' < end(0) < every other char
  while (i < a.length || j < b.length) {
    while (isDigit(a, i) && a[i] === '0') i++;   // leading zeros: '01' == '1', '-0' == ''
    while (isDigit(b, j) && b[j] === '0') j++;
    const da = isDigit(a, i);
    const db = isDigit(b, j);
    if (da && db) {
      let ei = i; while (isDigit(a, ei)) ei++;
      let ej = j; while (isDigit(b, ej)) ej++;
      const na = a.slice(i, ei);
      const nb = b.slice(j, ej);
      if (na.length !== nb.length) return na.length < nb.length ? -1 : 1;
      if (na !== nb) return na < nb ? -1 : 1;
      i = ei; j = ej;
      continue;
    }
    if (da !== db) {
      // digit run vs (end | '~' | letter): the digit run is the greater part,
      // EXCEPT '~' sorts below everything. dpkg oracle: "1.0a" < "1.01" ✓.
      const otherCh = da ? b[j] ?? null : a[i] ?? null;
      if (otherCh === '~') return da ? 1 : -1;   // '~' is the smaller side
      return da ? 1 : -1;
    }
    // both sides at non-digit (letters, '+', '-', '.', or end-of-string)
    const ca = i < a.length ? a[i] : null;
    const cb = j < b.length ? b[j] : null;
    if (ca === null && cb === null) break;
    if (ord(ca) !== ord(cb)) return ord(ca) < ord(cb) ? -1 : 1;
    i++; j++;
  }
  return 0;
}

function cmpDebianRaw(a: string, b: string): number {
  const va = splitDebian(a);
  const vb = splitDebian(b);
  if (va.epoch !== vb.epoch) return va.epoch < vb.epoch ? -1 : 1;
  const up = verrevcmp(va.upstream, vb.upstream);
  if (up !== 0) return up;
  return verrevcmp(va.revision, vb.revision);
}

// ── PEP440 ─────────────────────────────────────────────────────────────────

const PRE_KIND_RANK: Record<string, number> = { a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 };

function pep440Key(vRaw: string): { epoch: number; release: number[]; preKind: number | null; preNum: number; post: number | null; dev: number | null } {
  let v = normalizeVersionForDialect(vRaw, 'pip');
  let epoch = 0;
  const em = /^(\d+)!/.exec(v);
  if (em) { epoch = parseInt(em[1], 10); v = v.slice(em[0].length); }
  v = v.split('+')[0]; // local segments are ignored for ordering
  let dev: number | null = null;
  const dm = /[-._]?dev(\d*)/i.exec(v);
  if (dm) { dev = dm[1] ? parseInt(dm[1], 10) : 0; v = v.replace(dm[0], ''); }
  let post: number | null = null;
  const pm = /[-.]?(post|rev|r)[-._]?(\d*)/i.exec(v);
  if (pm) { post = pm[2] ? parseInt(pm[2], 10) : 0; v = v.replace(pm[0], ''); }
  let preKind: number | null = null;
  let preNum = 0;
  const xm = /[-._]?(a|alpha|b|beta|c|rc|pre|preview)[-._]?(\d*)/i.exec(v);
  if (xm) {
    preKind = PRE_KIND_RANK[xm[1].toLowerCase()] ?? 2;
    preNum = xm[2] ? parseInt(xm[2], 10) : 0;
    v = v.replace(xm[0], '');
  }
  // The numeric core after suffix-stripping is digit groups joined by '.'/'_'
  // (NOT split on '.' - '0.5.5' is release [0,5,5], not [0]).
  const coreM = /\d+(?:[._]\d+)*/.exec(v);
  const release = coreM ? coreM[0].split(/[._]/).map((n) => parseInt(n, 10)) : [0];
  return { epoch, release, preKind, preNum, post, dev };
}

function cmpPip(a: string, b: string): number {
  const ka = pep440Key(a);
  const kb = pep440Key(b);
  if (ka.epoch !== kb.epoch) return ka.epoch < kb.epoch ? -1 : 1;
  const rl = Math.max(ka.release.length, kb.release.length);
  for (let i = 0; i < rl; i++) {
    const x = ka.release[i] ?? 0; const y = kb.release[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  // PEP440 ordering band: X.dev < XpreY.devZ < XpreY < X < XpostY
  const band = (k: ReturnType<typeof pep440Key>): number => {
    const p = k.preKind !== null ? -20000 + k.preKind * 100 + Math.min(k.preNum, 99) : null;
    if (p !== null) return k.dev !== null ? p - 50 : p;
    if (k.dev !== null) return -30000;
    if (k.post !== null) return 1000 + Math.min(k.post, 899);
    return 0;
  };
  const ba = band(ka); const bb = band(kb);
  if (ba !== bb) return ba < bb ? -1 : 1;
  return 0;
}

// ── npm / semver-lite ──────────────────────────────────────────────────────

function cmpNpm(aRaw: string, bRaw: string): number {
  const parse = (raw: string) => {
    let s = normalizeVersionForDialect(raw, 'npm');
    s = s.split('+')[0];
    const pre = s.includes('-') ? s.slice(s.indexOf('-') + 1) : '';
    const core = (pre ? s.slice(0, s.indexOf('-')) : s);
    const nums = (core.match(/\d+/g) || ['0']).map((n) => parseInt(n, 10));
    return { nums, pre };
  };
  const A = parse(aRaw); const B = parse(bRaw);
  const L = Math.max(A.nums.length, B.nums.length);
  for (let i = 0; i < L; i++) {
    const x = A.nums[i] ?? 0; const y = B.nums[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  if (!A.pre && !B.pre) return 0;
  if (!A.pre) return 1;   // release > prerelease
  if (!B.pre) return -1;
  const ai = A.pre.split('.'); const bi = B.pre.split('.');
  const pl = Math.max(ai.length, bi.length);
  for (let i = 0; i < pl; i++) {
    const x = ai[i]; const y = bi[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x); const ny = /^\d+$/.test(y);
    if (nx && ny) { const d = parseInt(x, 10) - parseInt(y, 10); if (d) return d < 0 ? -1 : 1; continue; }
    if (nx !== ny) return nx ? -1 : 1; // numeric identifiers have lower precedence
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/**
 * -1 | 0 | 1. dialect defaults to 'debian' (dpkg) - the platform's historical
 * meaning - so existing 2-arg callers keep working.
 */
export function compareVersions(a: string, b: string, dialect: VersionDialect = 'debian'): number {
  const sa = normalizeVersionForDialect(a, dialect === 'windows' ? 'debian' : dialect) || '0';
  const sb = normalizeVersionForDialect(b, dialect === 'windows' ? 'debian' : dialect) || '0';
  if (dialect === 'pip') return cmpPip(sa, sb);
  if (dialect === 'npm') return cmpNpm(sa, sb);
  if (dialect === 'windows') return cmpWindows(sa, sb);
  return cmpDebianRaw(sa, sb);
}

function cmpWindows(aRaw: string, bRaw: string): number {
  // Numeric dotted compare: split on non-digits, compare part-wise
  // numerically (10.0.19045 > 10.0.17763; KB digits compare as integers).
  const pa = String(aRaw).split(/[^0-9]+/).filter(Boolean).map((n) => parseInt(n, 10));
  const pb = String(bRaw).split(/[^0-9]+/).filter(Boolean).map((n) => parseInt(n, 10));
  const L = Math.max(pa.length, pb.length);
  for (let i = 0; i < L; i++) {
    const x = pa[i] ?? 0; const y = pb[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export function isVersionLess(a: string, b: string, dialect: VersionDialect = 'debian'): boolean {
  return compareVersions(a, b, dialect) < 0;
}

/** Parse aliases: comma-separated string (sqlite) or array (postgres) */
export function parseAliases(v: any): string[] {
  const raw = v?.aliases;
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.map((s: any) => String(s).toLowerCase());
  return String(raw)
    .split(',')
    .map((s: string) => s.trim().toLowerCase())
    .filter(Boolean);
}

/**
 * Data-driven match: software name matches an alias as WHOLE TOKENS (not loose
 * substring) AND installed version < fixedVersion. No fixedVersion -> flag
 * (version unknown = assume vulnerable, analyst triages).
 * Token matching kills false positives like alias "windows" hitting the KDE
 * package "libkf5windowsystem-data" (substring hit). A name token also matches
 * an alias when it is the alias + a pure-digit version suffix ("libssl1" ~ "libssl").
 */
function nameTokens(s: string): string[] {
  return String(s || '').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

/**
 * Alias index for O(software) correlation instead of O(software × vulns).
 * A full fleet scan (4k+ vulns × 2k packages) must not re-tokenize every alias
 * per package - that took minutes and timed out agent inventory POSTs.
 *
 * Two lookup paths:
 *  - EXACT: multi-token aliases (trivy pkg names like "linux-headers-5.15.0-46")
 *    are keyed by their normalized form and matched against the normalized
 *    software NAME. (They must NOT go through the token index - their digit
 *    tokens would pull thousands of candidates per package.)
 *  - TOKEN: single-token aliases ("openssl", "xz") keyed per token, skipping
 *    pure-digit tokens; a software token also hits an alias when it is the
 *    alias + digit suffix ("libssl1" ~ "libssl"), mirrored by stripping.
 */
export interface AliasIndex {
  byToken: Map<string, any[]>;
  byExact: Map<string, any[]>;
}
function normalize(s: string): string {
  return nameTokens(s).join('-');
}
export function buildAliasIndex(vulns: any[]): AliasIndex {
  const byToken = new Map<string, any[]>();
  const byExact = new Map<string, any[]>();
  const push = (m: Map<string, any[]>, k: string, v: any) => {
    const arr = m.get(k);
    if (arr) { if (arr[arr.length - 1] !== v) arr.push(v); } else m.set(k, [v]);
  };
  for (const v of vulns) {
    for (const a of parseAliases(v)) {
      if (PROVENANCE_TAGS.has(a)) continue;
      if (ALIAS_STOP_TOKENS.has(a)) continue;
      const at = nameTokens(a);
      if (!at.length) continue;
      if (at.length === 1) {
        if (!/^\d+$/.test(at[0])) push(byToken, at[0], v);
      } else {
        push(byExact, at.join('-'), v);
      }
    }
  }
  return { byToken, byExact };
}
export function candidateVulns(index: AliasIndex, swName: string): any[] {
  const out = new Set<any>();
  const exact = index.byExact.get(normalize(swName));
  if (exact) for (const v of exact) out.add(v);
  for (const t of nameTokens(swName)) {
    if (/^\d+$/.test(t)) continue; // digit tokens carry no product identity
    const stripped = t.replace(/\d+$/, ''); // "libssl1" -> "libssl"
    for (const key of stripped !== t ? [t, stripped] : [t]) {
      const arr = index.byToken.get(key);
      if (arr) for (const v of arr) out.add(v);
    }
  }
  return [...out];
}
function tokenMatchesAlias(tok: string, alias: string): boolean {
  if (tok === alias) return true;
  // alias + digit suffix: "libssl1" matches "libssl", "httpd2" matches "httpd"
  if (tok.startsWith(alias) && /^\d+$/.test(tok.slice(alias.length))) return true;
  return false;
}
// Product-family prefixes that ship their own variant of generically-named
// tools: <family>-<tool> is a DIFFERENT product, not the aliased one.
// Live E2E FP: CVE-2021-3156 (sudo) matched "lxqt-sudo" - LXQt's own sudo
// frontend, versioned 0.14.x - because "sudo" is a whole token inside it.
// Vendor qualifiers (google-chrome = chrome) and ecosystem qualifiers
// (python3-urllib3 = urllib3) are deliberately NOT in this list: those
// compound names denote the same product and must keep matching.
export const PRODUCT_FAMILY_PREFIXES = new Set([
  'lxqt', 'lxde', 'xfce', 'xfce4', 'kde', 'gnome', 'mate', 'cinnamon',
  'budgie', 'pantheon', 'deepin', 'enlightenment', 'plasma',
]);
// True when toks[i] matches the single-token alias AND the name is not a
// product-family compound (a family prefix token precedes the match).
function aliasHitsToken(toks: string[], i: number, alias: string): boolean {
  if (!tokenMatchesAlias(toks[i], alias)) return false;
  if (toks.length <= 1) return true;
  for (let j = 0; j < i; j++) {
    if (PRODUCT_FAMILY_PREFIXES.has(toks[j])) return false;
  }
  return true;
}
// Provenance tags written by scanner ingest (every trivy row gets alias "trivy").
// They mark WHERE a CVE came from - they are not product names and must never
// match software (otherwise the trivy package itself would hit every trivy CVE).
const PROVENANCE_TAGS = new Set(['trivy', 'osquery']);
// Generic single-word aliases that collide with unrelated compound packages
// (round-5 alias audit: 'diff' hit libalgorithm-diff-perl, 'mime'/'uuid'/'tar'
// same class). They never enter the token index; exact multi-token names are
// unaffected.
export const ALIAS_STOP_TOKENS = new Set(['diff', 'mime', 'uuid', 'tar']);

/**
 * Vulnerability match: alias hit (whole tokens) + installed version below the
 * fix. Multi-branch fixedVersion ("1.26.19, 2.2.2") is evaluated per BRANCH:
 * fixes sharing the installed major line win; with no same-major fix the
 * lowest fix is the bar (older-LTS = vulnerable). Vendor picks the comparison
 * dialect - pip/npm packages are compared with their own semantics.
 */
export function matchesVuln(vuln: any, sw: { name: string; version: string; vendor?: string }): boolean {
  const toks = nameTokens(sw.name);
  if (!toks.length) return false;
  const aliases = parseAliases(vuln).filter((a) => !PROVENANCE_TAGS.has(a) && !ALIAS_STOP_TOKENS.has(a));
  const hit = aliases.some((a) => {
    const at = nameTokens(a);
    if (!at.length) return false;
    if (at.length === 1) {
      return toks.some((t, i) => aliasHitsToken(toks, i, at[0]));
    }
    // multi-token alias = a specific package name ("xz-utils", "linux-headers-5.15.0-46"):
    // exact normalized identity, not a token run (the index serves it as such).
    return at.join('-') === toks.join('-');
  });
  if (!hit) return false;
  const dialect = dialectForVendor((sw as any).vendor);
  const fixes = splitFixes(vuln.fixedVersion);
  if (!fixes.length) return true; // no usable fixedVersion: assume vulnerable, analyst triages
  // dpkg('1:2.3')/pip('1!2.0') epochs must not masquerade as the major number.
  const stripEpoch = (s: string) => s.replace(/^\d+[:!]/, '');
  const installedMajor = parseInt(stripEpoch(normalizeVersionForDialect(sw.version || '0', dialect)).split(/[.~+-]/)[0], 10);
  const majorOf = (fx: string) => parseInt(stripEpoch(normalizeVersionForDialect(fx, dialect)).split(/[.~+-]/)[0], 10);
  const sameLine = fixes.filter((fx) => Number.isFinite(majorOf(fx)) && majorOf(fx) === installedMajor);
  const bars = sameLine.length ? sameLine : fixes;
  const lowest = bars.reduce((m, f) => (compareVersions(f, m, dialect) < 0 ? f : m), bars[0]);
  return isVersionLess(sw.version || '0', lowest, dialect);
}
