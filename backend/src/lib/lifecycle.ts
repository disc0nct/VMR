/**
 * OS canonicalization + lifecycle state machine (pure logic).
 * Consumed by the ingest hook (`lifecycle-sync.ts`, Task 5): agent-reported
 * `{os, osVersion, osBuild}` is normalized to an endoflife.date-style
 * `{product, cycle}` identity, then joined against `LifecycleRelease` rows.
 */

export const APPROACHING_DAYS = 180;
export const GRACE_DAYS = 30;
export const EOL_RISK_UPLIFT = 15;
export const EOL_SLA_DAYS = 15;

const MS_PER_DAY = 86400000;

export interface OsIdentity {
  product: string;
  cycle: string;
}

export interface LifecycleReleaseLike {
  product: string;
  cycle: string;
  eolDate: Date | string | null;
  extendedDate?: Date | string | null;
}

export type LifecycleState =
  | 'supported'
  | 'approaching_eol'
  | 'eol_grace'
  | 'eol'
  | 'extended_support'
  | 'unknown';

export interface LifecycleResult {
  state: LifecycleState;
  daysSinceEol: number | null;
  release?: LifecycleReleaseLike;
}

const SERVER_BUILD_MAP: Record<string, string> = {
  '14393': '2016',
  '17763': '2019',
  '20348': '2022',
  '26100': '2025',
};

/** Extract a Windows build number from osBuild ("17763") or osVersion ("...10.0.17763..."). */
function windowsBuild(osVersion: string, osBuild?: string): string | null {
  const fromBuild = (osBuild || '').match(/(\d{4,5})/);
  if (fromBuild) return fromBuild[1];
  const dotted = String(osVersion || '').match(/(\d+)\.(\d+)\.(\d+)/);
  if (dotted) return dotted[3];
  const trailing = String(osVersion || '').match(/(\d{4,5})/);
  return trailing ? trailing[1] : null;
}

/** Server-cycle detection for the pre-2016 generation (no unique build map). */
function server2012Cycle(haystack: string): string | null {
  if (/2012\s*r2/i.test(haystack)) return '2012-r2';
  if (/2012/i.test(haystack)) return '2012';
  return null;
}

function serverFromBuild(build: string | null, haystack: string): OsIdentity | null {
  if (build && SERVER_BUILD_MAP[build]) {
    return { product: 'windows-server', cycle: SERVER_BUILD_MAP[build] };
  }
  const legacy = server2012Cycle(haystack);
  if (legacy) return { product: 'windows-server', cycle: legacy };
  return null;
}

/**
 * Canonicalize agent-reported OS identity to `{product, cycle}`.
 * Returns `null` when nothing matches — the caller records `unknown`.
 */
export function normalizeOs(os: string, osVersion: string, osBuild?: string): OsIdentity | null {
  const name = String(os || '').toLowerCase();
  const ver = String(osVersion || '');
  const build = String(osBuild || '');
  const hay = `${ver} ${build}`;

  if (name.includes('ubuntu')) {
    const m = hay.match(/(\d{2}\.\d{2})/);
    return m ? { product: 'ubuntu', cycle: m[1] } : null;
  }
  if (name.includes('debian')) {
    const m = hay.match(/(\d+)/);
    return m ? { product: 'debian', cycle: m[1] } : null;
  }
  if (name.includes('rhel') || name.includes('red hat') || name.includes('redhat')) {
    const m = hay.match(/el(\d+)/i) || hay.match(/(\d+)/);
    return m ? { product: 'rhel', cycle: m[m.length - 1] } : null;
  }
  if (name.includes('centos')) {
    const m = hay.match(/el(\d+)/i) || hay.match(/(\d+)/);
    return m ? { product: 'centos', cycle: m[m.length - 1] } : null;
  }
  if (name.includes('alma')) {
    const m = hay.match(/el(\d+)/i) || hay.match(/(\d+)/);
    return m ? { product: 'almalinux', cycle: m[m.length - 1] } : null;
  }
  if (name.includes('rocky')) {
    const m = hay.match(/el(\d+)/i) || hay.match(/(\d+)/);
    return m ? { product: 'rocky-linux', cycle: m[m.length - 1] } : null;
  }
  if (name.includes('oracle')) {
    const m = hay.match(/el(\d+)/i) || hay.match(/(\d+)/);
    return m ? { product: 'oracle-linux', cycle: m[m.length - 1] } : null;
  }
  if (name.includes('windows') || name.includes('microsoft')) {
    const buildNo = windowsBuild(ver, build);
    const serverHay = `${name} ${hay}`;
    if (name.includes('server')) {
      return serverFromBuild(buildNo, serverHay);
    }
    // Ambiguous/generic Windows name: exact server builds win (e.g. 17763
    // is both Win10 1809 and Server 2019 — classified as server), then the
    // 2012 string generation, then desktop patterns.
    const asServer = serverFromBuild(buildNo, serverHay);
    if (asServer) return asServer;
    if (buildNo) {
      if (/^1904\d$/.test(buildNo)) return { product: 'windows', cycle: '10' };
      if (/^(22|26)\d{3}$/.test(buildNo)) return { product: 'windows', cycle: '11' };
    }
    // Desktop string fallback ("Windows 10"/"Windows 11" in os or osVersion).
    if (/\bwindows\s*11\b/i.test(serverHay)) return { product: 'windows', cycle: '11' };
    if (/\bwindows\s*10\b/i.test(serverHay)) return { product: 'windows', cycle: '10' };
    return null;
  }
  return null;
}

/**
 * Join a normalized identity against release rows by exact `[product, cycle]`.
 * `daysSinceEol = floor((now - eolDate) / 86400000)`; clamped to 0 pre-EOL,
 * `null` when there is no matching row.
 */
export function lifecycleStateFor(
  identity: OsIdentity,
  releases: LifecycleReleaseLike[],
  now: Date = new Date(),
): LifecycleResult {
  const release = releases.find((r) => r.product === identity.product && r.cycle === identity.cycle);
  if (!release) return { state: 'unknown', daysSinceEol: null };
  if (!release.eolDate) return { state: 'supported', daysSinceEol: 0, release };
  const eol = new Date(release.eolDate).getTime();
  if (Number.isNaN(eol)) return { state: 'unknown', daysSinceEol: null };
  const diffDays = Math.floor((now.getTime() - eol) / MS_PER_DAY);
  if (diffDays < -APPROACHING_DAYS) {
    return { state: 'supported', daysSinceEol: 0, release };
  }
  if (diffDays < 0) {
    return { state: 'approaching_eol', daysSinceEol: 0, release };
  }
  if (diffDays <= GRACE_DAYS) {
    return { state: 'eol_grace', daysSinceEol: diffDays, release };
  }
  const ext = release.extendedDate ? new Date(release.extendedDate).getTime() : NaN;
  if (!Number.isNaN(ext) && ext > now.getTime()) {
    return { state: 'extended_support', daysSinceEol: diffDays, release };
  }
  return { state: 'eol', daysSinceEol: diffDays, release };
}
