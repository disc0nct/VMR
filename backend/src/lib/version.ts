/**
 * Semantic version comparison + alias-based vulnerability matching.
 * Replaces the 3 hardcoded rules (isXz/isNginx/isWin) with a data-driven matcher
 * that works against ALL vulnerabilities in the DB via their `aliases` field.
 */

/** Split "1.18.0-3ubuntu5" → ["1","18","0","3","ubuntu5"] numeric-aware tokens */
function tokenize(v: string): (number | string)[] {
  return String(v || '0')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
    .map((t) => (/^\d+$/.test(t) ? parseInt(t, 10) : t));
}

/** -1 if a<b, 0 if equal, 1 if a>b. Numeric chunks compare numerically. */
export function compareVersions(a: string, b: string): number {
  // Debian epochs ("1:1.2.11"): absent epoch = 0, compared before everything.
  // Without this, "1:0.9" tokenizes as ["1","0","9"] and mis-compares against
  // epoch-less "1.2" → ["1","2"] (epoch token read as a version token).
  const splitEpoch = (v: string): [number, string] => {
    const m = /^(\d+):/.exec(v);
    return m ? [parseInt(m[1], 10), v.slice(m[0].length)] : [0, v];
  };
  const [ea, ra] = splitEpoch(String(a || '0'));
  const [eb, rb] = splitEpoch(String(b || '0'));
  if (ea !== eb) return ea < eb ? -1 : 1;

  // Debian tilde pre-releases ("1.0~rc1" < "1.0"): a '~' suffix sorts BEFORE
  // the same base version. Tokenizing straight through would rank "rc1" as a
  // newer suffix — the exact FN that marks a vulnerable pre-release patched.
  const pa = ra.split('~');
  const pb = rb.split('~');
  const base = cmpTokens(tokenize(pa[0]), tokenize(pb[0]));
  if (base !== 0) return base;
  if (pa.length > 1 && pb.length === 1) return -1;
  if (pa.length === 1 && pb.length > 1) return 1;
  if (pa.length > 1 && pb.length > 1) return cmpTokens(tokenize(pa[1]), tokenize(pb[1]));
  return 0;
}

function cmpTokens(ta: (number | string)[], tb: (number | string)[]): number {
  const len = Math.max(ta.length, tb.length);
  for (let i = 0; i < len; i++) {
    const x = ta[i], y = tb[i];
    if (x === undefined) return -1; // shorter = older
    if (y === undefined) return 1;
    if (typeof x === 'number' && typeof y === 'number') {
      if (x !== y) return x < y ? -1 : 1;
    } else if (typeof x === 'number') return -1; // number < string at same pos (1.0 < 1.0a)
    else if (typeof y === 'number') return 1;
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export function isVersionLess(a: string, b: string): boolean {
  return compareVersions(a, b) === -1;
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
 * substring) AND installed version < fixedVersion. No fixedVersion → flag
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
 * per package — that took minutes and timed out agent inventory POSTs.
 *
 * Two lookup paths:
 *  - EXACT: multi-token aliases (trivy pkg names like "linux-headers-5.15.0-46")
 *    are keyed by their normalized form and matched against the normalized
 *    software NAME. (They must NOT go through the token index — their digit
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
// Live E2E FP: CVE-2021-3156 (sudo) matched "lxqt-sudo" — LXQt's own sudo
// frontend, versioned 0.14.x — because "sudo" is a whole token inside it.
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
// They mark WHERE a CVE came from — they are not product names and must never
// match software (otherwise the trivy package itself would hit every trivy CVE).
const PROVENANCE_TAGS = new Set(['trivy', 'osquery']);
export function matchesVuln(vuln: any, sw: { name: string; version: string }): boolean {
  const toks = nameTokens(sw.name);
  if (!toks.length) return false;
  const aliases = parseAliases(vuln).filter((a) => !PROVENANCE_TAGS.has(a));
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
  if (!vuln.fixedVersion) return true;
  return isVersionLess(sw.version || '0', vuln.fixedVersion);
}
