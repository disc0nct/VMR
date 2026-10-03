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
 * - 'rpm': NEVRA ordering shared by dnf/yum/zypper (epoch ':'; version-release
 *   split on the LAST '-'; version + release compared via rpmvercmp:
 *   dot/underscore/plus/dash separators segment alphanumeric runs, digit runs
 *   compare numerically with leading zeros stripped, alpha runs compare ASCII,
 *   '~' sorts before everything incl. end-of-string (pre-release), '^' sorts
 *   after the base (post-release snapshot); dist tags like .el9/.fc40 ride in
 *   the release and compare run-by-run). Vendors rpm/dnf/yum/zypper route here.
 * - 'arch': pacman vercmp. Documented semantics (Go-port or vercmp-oracle
 *   mirroring the dpkg-oracle pattern): [epoch:]pkgver[-pkgrel]; epoch numeric,
 *   pkgver + pkgrel each compared with rpmvercmp-equivalent alphanumeric
 *   runs; no pkgrel sorts before any pkgrel. Implemented here as the RPM core
 *   with the pacman epoch/pkgrel split so backend and agent agree.
 * - 'apk': Alpine apk semantics. Upstream[_suffix[N]][-rN] where suffix rank is
 *   _alpha < _beta < _pre < _rc < (no suffix) < _p, then -r revision numeric.
 *   Upstream itself compares dotted-numeric with letter runs ASCII (e.g.
 *   3.20.3 > 3.20.2; 1.2a < 1.2b). Vendors apk/alpine route here.
 * - 'pip': PEP440 (epoch '!'; pre-releases a/b/rc < release, post > release,
 *   dev < pre, local '+...' ignored, 'v' prefix tolerated).
 * - 'npm': semver-lite ('^'/'~'/'v'/range junk stripped, '-pre' < release,
 *   '+build' ignored, dot-separated prerelease identifiers).
 * Dialect is chosen from the SOFTWARE row's vendor, so a pip package is never
 * dpkg-compared again (this class produced a live FP: urllib3 1.26.19 vs
 * multi-fix '1.26.19, 2.2.2' string-compared whole).
 */

export type VersionDialect = 'debian' | 'pip' | 'npm' | 'windows' | 'rpm' | 'arch' | 'apk';

export function dialectForVendor(vendor: unknown): VersionDialect {
  const v = String(vendor || '').trim().toLowerCase();
  if (v === 'pip') return 'pip';
  if (v === 'npm') return 'npm';
  // Windows KB / OS builds are plain numeric dotted versions (10.0.19045,
  // KB5040442 digits) — never dpkg-compared (debian '~'/epoch semantics
  // misorder them). Explicit numeric dialect.
  if (v === 'windows' || v === 'windows-kb' || v.startsWith('windows')) return 'windows';
  // RPM family: the agent reports rpm -qa rows as vendor 'rpm' and the
  // remediation engine drives dnf/yum/zypper — all share NEVRA ordering.
  if (v === 'rpm' || v === 'dnf' || v === 'yum' || v === 'zypper') return 'rpm';
  // Pacman (Arch) and apk (Alpine) have their own tools but version shapes
  // close to RPM; explicit dialects so callers never silently dpkg-compare.
  if (v === 'arch' || v === 'pacman') return 'arch';
  if (v === 'apk' || v === 'alpine') return 'apk';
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
  // dpkg's order() table, in full. The previous form was
  //   (ch === null ? 0 : ch === '~' ? -1 : ch.charCodeAt(0))
  // which scored every other character by its RAW code - so '+' (43), '-' (45) and '.' (46) all
  // sorted BELOW the letters that start at 65, and `1.0+` came out less than `1.0a`. dpkg gives
  // every non-letter, non-'~', non-end character `c + 256`, i.e. ABOVE every letter, so the two
  // were INVERTED on those pairs while the Go agent sat on the correct side. That is AG-036, and
  // it mattered more than a wrong number because this comparator's header claims dpkg-oracle
  // verification - a guarantee the code did not provide.
  //
  // The three branches are the whole of dpkg's table. `~` is the only character that sorts below
  // end-of-string, which is what makes a pre-release ('1.0~rc1') precede its release; letters
  // sort by char code, which is case-SENSITIVE in dpkg too; everything else sorts after.
  const ord = (ch: string | null): number => {
    if (ch === null) return 0;              // end-of-string
    if (ch === '~') return -1;             // before end-of-string, and before everything
    const c = ch.charCodeAt(0);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) return c;   // A-Z, a-z
    return c + 256;                         // every other character, after every letter
  };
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
  const normDialect = dialect === 'windows' ? 'debian' : dialect;
  const sa = normalizeVersionForDialect(a, normDialect) || '0';
  const sb = normalizeVersionForDialect(b, normDialect) || '0';
  if (dialect === 'pip') return cmpPip(sa, sb);
  if (dialect === 'npm') return cmpNpm(sa, sb);
  if (dialect === 'windows') return cmpWindows(sa, sb);
  if (dialect === 'rpm') return cmpRpm(sa, sb);
  if (dialect === 'arch') return cmpArch(sa, sb);
  if (dialect === 'apk') return cmpApk(sa, sb);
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

// ── RPM / NEVRA (dnf/yum/zypper) ────────────────────────────────────────────
// NEVRA = [epoch:]version[-release]. Epoch defaults to 0. Version and release
// each compare via rpmvercmp: '~' sorts before everything including
// end-of-string (pre-release), '^' sorts after the base (post-release
// snapshot), separators (., _, +, -) segment alphanumeric runs, digit runs
// compare numerically (leading zeros stripped), alpha runs compare ASCII.

function splitNevra(v: string): { epoch: number; version: string; release: string } {
  let rest = String(v || '');
  let epoch = 0;
  const em = /^(\d+):/.exec(rest);
  if (em) { epoch = parseInt(em[1], 10); rest = rest.slice(em[0].length); }
  const dash = rest.lastIndexOf('-');
  if (dash < 0) return { epoch, version: rest, release: '' };
  return { epoch, version: rest.slice(0, dash), release: rest.slice(dash + 1) };
}

function rpmvercmp(aIn: string, bIn: string): number {
  let a = aIn || '';
  let b = bIn || '';
  let i = 0;
  let j = 0;
  const isDigit = (s: string, k: number) => k < s.length && s[k] >= '0' && s[k] <= '9';
  const isAlpha = (s: string, k: number) => k < s.length && /[A-Za-z]/.test(s[k]);
  while (i < a.length || j < b.length) {
    // Tilde: sorts before everything including end-of-string.
    const aTilde = a[i] === '~';
    const bTilde = b[j] === '~';
    if (aTilde || bTilde) {
      if (aTilde && bTilde) { i++; j++; continue; }
      return aTilde ? -1 : 1;
    }
    // Caret: sorts after the base (end) but before any other continuation.
    const aCaret = a[i] === '^';
    const bCaret = b[j] === '^';
    if (aCaret || bCaret) {
      if (aCaret && bCaret) { i++; j++; continue; }
      // '^' vs end-of-string: the caret side is greater (post-release).
      // '^' vs any other char: the caret side is smaller (still pre-next).
      const aEnd = i >= a.length || aCaret;
      const bEnd = j >= b.length || bCaret;
      if (aCaret && bEnd && j >= b.length) return 1;
      if (bCaret && aEnd && i >= a.length) return -1;
      return aCaret ? -1 : 1;
    }
    // Skip separators (rpm ignores runs of non-alnum except ~ ^).
    const aSep = i < a.length && !isDigit(a, i) && !isAlpha(a, i) && a[i] !== '~' && a[i] !== '^';
    const bSep = j < b.length && !isDigit(b, j) && !isAlpha(b, j) && b[j] !== '~' && b[j] !== '^';
    if (aSep || bSep) {
      if (aSep) i++;
      if (bSep) j++;
      continue;
    }
    if (i >= a.length || j >= b.length) {
      if (i >= a.length && j >= b.length) break;
      // One side ran out mid-segment class: end sorts before continuation
      // (except ~ ^ handled above), so the longer side is greater.
      return i >= a.length ? -1 : 1;
    }
    const da = isDigit(a, i);
    const db = isDigit(b, j);
    if (da && db) {
      while (isDigit(a, i) && a[i] === '0') i++;
      while (isDigit(b, j) && b[j] === '0') j++;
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
      // Digit run vs alpha run: digit wins in RPM (mirrors dpkg clash rule).
      return da ? 1 : -1;
    }
    // Both alpha: consume the run and compare ASCII.
    let ei = i; while (isAlpha(a, ei)) ei++;
    let ej = j; while (isAlpha(b, ej)) ej++;
    const sa2 = a.slice(i, ei);
    const sb2 = b.slice(j, ej);
    if (sa2 !== sb2) return sa2 < sb2 ? -1 : 1;
    i = ei; j = ej;
  }
  return 0;
}

function cmpRpm(aRaw: string, bRaw: string): number {
  const va = splitNevra(aRaw);
  const vb = splitNevra(bRaw);
  if (va.epoch !== vb.epoch) return va.epoch < vb.epoch ? -1 : 1;
  const v = rpmvercmp(va.version, vb.version);
  if (v !== 0) return v;
  // Empty release sorts before any release (1.0 < 1.0-1).
  if (!va.release && !vb.release) return 0;
  if (!va.release) return -1;
  if (!vb.release) return 1;
  return rpmvercmp(va.release, vb.release);
}

// ── Arch / pacman vercmp ────────────────────────────────────────────────────
// Pacman format [epoch:]pkgver[-pkgrel]. Epoch numeric; pkgver + pkgrel each
// compare with the RPM core above (alphanumeric runs, ~ pre-release, ^
// post-release). No pkgrel sorts before any pkgrel. This mirrors the
// dpkg-oracle pattern: the Go agent ports the same core for remediation
// gating, and this function is the backend oracle for it.
function splitPacman(v: string): { epoch: number; pkgver: string; pkgrel: string } {
  let rest = String(v || '');
  let epoch = 0;
  const em = /^(\d+):/.exec(rest);
  if (em) { epoch = parseInt(em[1], 10); rest = rest.slice(em[0].length); }
  const dash = rest.lastIndexOf('-');
  if (dash < 0) return { epoch, pkgver: rest, pkgrel: '' };
  return { epoch, pkgver: rest.slice(0, dash), pkgrel: rest.slice(dash + 1) };
}

function cmpArch(aRaw: string, bRaw: string): number {
  const va = splitPacman(aRaw);
  const vb = splitPacman(bRaw);
  if (va.epoch !== vb.epoch) return va.epoch < vb.epoch ? -1 : 1;
  const v = rpmvercmp(va.pkgver, vb.pkgver);
  if (v !== 0) return v;
  if (!va.pkgrel && !vb.pkgrel) return 0;
  if (!va.pkgrel) return -1;
  if (!vb.pkgrel) return 1;
  return rpmvercmp(va.pkgrel, vb.pkgrel);
}

// ── APK (Alpine) ────────────────────────────────────────────────────────────
// Format upstream[_suffix[N]][-rN]. Suffix rank: _alpha < _beta < _pre < _rc
// < (no suffix) < _p. Upstream compares dotted-numeric with letter runs
// ASCII; -r revision compares numerically (absent revision == r0).
const APK_SUFFIX_RANK: Record<string, number> = { alpha: 0, beta: 1, pre: 2, rc: 3, '': 4, p: 5 };

function splitApk(v: string): { upstream: string; suffix: string; suffixNum: number; revision: number } {
  let rest = String(v || '');
  let revision = 0;
  const rm = /-r(\d+)$/.exec(rest);
  if (rm) { revision = parseInt(rm[1], 10); rest = rest.slice(0, rm.index); }
  else {
    const dash = rest.lastIndexOf('-');
    if (dash >= 0 && /^\d+$/.test(rest.slice(dash + 1))) {
      revision = parseInt(rest.slice(dash + 1), 10);
      rest = rest.slice(0, dash);
    }
  }
  const sm = /_(alpha|beta|pre|rc|p)(\d*)$/.exec(rest);
  if (sm) {
    return { upstream: rest.slice(0, sm.index), suffix: sm[1], suffixNum: sm[2] ? parseInt(sm[2], 10) : 0, revision };
  }
  return { upstream: rest, suffix: '', suffixNum: 0, revision };
}

function cmpApkUpstream(a: string, b: string): number {
  // Dotted-numeric with letter runs: reuse the RPM core (separators segment,
  // digit runs numeric, alpha ASCII, ~ pre-release). Close enough for Alpine
  // upstream and shares the oracle with the agent port.
  return rpmvercmp(a, b);
}

function cmpApk(aRaw: string, bRaw: string): number {
  const va = splitApk(aRaw);
  const vb = splitApk(bRaw);
  const u = cmpApkUpstream(va.upstream, vb.upstream);
  if (u !== 0) return u;
  const ra = APK_SUFFIX_RANK[va.suffix] ?? 4;
  const rb = APK_SUFFIX_RANK[vb.suffix] ?? 4;
  if (ra !== rb) return ra < rb ? -1 : 1;
  if (va.suffixNum !== vb.suffixNum) return va.suffixNum < vb.suffixNum ? -1 : 1;
  if (va.revision !== vb.revision) return va.revision < vb.revision ? -1 : 1;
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
