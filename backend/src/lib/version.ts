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
  const ta = tokenize(a);
  const tb = tokenize(b);
  const len = Math.max(ta.length, tb.length);
  for (let i = 0; i < len; i++) {
    const x = ta[i], y = tb[i];
    if (x === undefined) return typeof y === 'number' ? -1 : -1; // shorter = older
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
 * Data-driven match: software name contains any alias AND installed version < fixedVersion.
 * No fixedVersion → flag (version unknown = assume vulnerable, analyst triages).
 */
export function matchesVuln(vuln: any, sw: { name: string; version: string }): boolean {
  const name = String(sw.name || '').toLowerCase();
  if (!name) return false;
  const aliases = parseAliases(vuln);
  const hit = aliases.some((a) => name.includes(a));
  if (!hit) return false;
  if (!vuln.fixedVersion) return true;
  return isVersionLess(sw.version || '0', vuln.fixedVersion);
}
