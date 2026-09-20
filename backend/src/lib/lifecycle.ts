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
 * Canonical OS product vocabulary (LOWERCASE, fixed — other tracks code
 * against it verbatim for the lifecycle join, the feed sync, and fix routing).
 * 'unknown' is the caller-recorded state when normalizeOs returns null; it
 * never appears as a LifecycleRelease product.
 */
export const OS_TOKENS = [
  'ubuntu',
  'debian',
  'linuxmint',
  'rhel',
  'centos',
  'almalinux',
  'rocky-linux',
  'oracle-linux',
  'fedora',
  'opensuse-leap',
  'opensuse-tumbleweed',
  'sles',
  'arch',
  'alpine',
  'windows',
  'windows-server',
  'unknown',
] as const;

export type OsProduct = (typeof OS_TOKENS)[number];

/**
 * Mint major -> Ubuntu base (for fix purposes). Mint keeps its own
 * `linuxmint` token for identity (normalizeOs never collapses it to ubuntu),
 * but vulnerability fixes ship on the Ubuntu base line, so fix correlation
 * resolves through this table (codename wins when known).
 */
export const MINT_UBUNTU_BASE: Record<string, string> = {
  '22': '24.04',
  '21': '22.04',
  '20': '20.04',
  '19': '18.04',
  '18': '16.04',
};

const MINT_CODENAME_BASE: Record<string, string> = {
  noble: '24.04',
  jammy: '22.04',
  focal: '20.04',
  bionic: '18.04',
  xenial: '16.04',
};

/** Ubuntu base version for a Mint release (fix purposes only). '' when unknown. */
export function ubuntuBaseForMint(mintCycleOrVersion: string, ubuntuCodename?: string): string {
  const code = String(ubuntuCodename || '').trim().toLowerCase();
  if (code && MINT_CODENAME_BASE[code]) return MINT_CODENAME_BASE[code];
  let major = String(mintCycleOrVersion || '').trim();
  const dot = major.indexOf('.');
  if (dot >= 0) major = major.slice(0, dot);
  return MINT_UBUNTU_BASE[major] || '';
}

/** Rolling-release products have no fixed cycle — they join as `rolling`. */
export function isRollingOsProduct(product: string): boolean {
  return product === 'opensuse-tumbleweed' || product === 'arch';
}

/** Structured distro detail from the agent (osId/osIdLike/osVersionId). Optional. */
export interface DistroDetail {
  id?: unknown;
  idLike?: unknown;
  versionId?: unknown;
  ubuntuCodename?: unknown;
}

/**
 * Canonicalize agent-reported OS identity to `{product, cycle}`.
 * Returns `null` when nothing matches — the caller records `unknown`.
 *
 * The Go agent reports `os: "Linux"` for EVERY distro (agent/supervisor/
 * collectors.go) — the distro name lives in osVersion (PRETTY_NAME:
 * "Ubuntu 22.04.5 LTS (Jammy Jellyfish)", "Debian GNU/Linux 11 (bullseye)", …)
 * and osBuild ("22.04 kernel 5.15.0-91-generic"), plus the additive
 * osId/osIdLike/osVersionId fields (ID/ID_LIKE/VERSION_ID). Product matching
 * therefore runs over all three fields joined, longest/most-specific tokens
 * first so a combined haystack cannot cross-match (e.g. a RHEL-clone
 * PRETTY_NAME that also mentions Red Hat). The optional 4th `distro` param
 * carries the structured ID fields when the caller has them (exact ID match
 * wins); haystack matching keeps old callers working.
 *
 * Mint keeps its own `linuxmint` token (never collapsed to ubuntu); use
 * ubuntuBaseForMint() to resolve its Ubuntu base for fix purposes.
 * Tumbleweed/Arch are rolling (`cycle: 'rolling'` — snapshot dates ignored).
 */
export function normalizeOs(os: string, osVersion: string, osBuild?: string, distro?: DistroDetail | null): OsIdentity | null {
  const name = String(os || '').toLowerCase();
  const ver = String(osVersion || '');
  const build = String(osBuild || '');
  const hay = `${name} ${ver} ${build}`.toLowerCase();
  const did = String((distro as any)?.id ?? '').trim().toLowerCase();
  const dlike = String((distro as any)?.idLike ?? '').trim().toLowerCase();
  const dver = String((distro as any)?.versionId ?? '').trim();

  const elFamily = (product: OsIdentity['product']): OsIdentity | null => {
    const m = hay.match(/el(\d+)/i) || hay.match(/(\d+)/);
    return m ? { product, cycle: m[m.length - 1] } : null;
  };

  // Mint first: ID_LIKE=ubuntu would otherwise cross-match the ubuntu branch.
  // Own token kept; Ubuntu base resolves via ubuntuBaseForMint() for fixes.
  if (did === 'linuxmint' || hay.includes('linuxmint') || hay.includes('linux mint') || /\bmint\b/.test(hay)) {
    const src = dver || hay;
    const m = src.match(/(\d+\.\d+)/) || src.match(/(\d+)/);
    return m ? { product: 'linuxmint', cycle: m[1] } : null;
  }
  // openSUSE Tumbleweed before Leap: both contain 'opensuse'.
  if (did === 'opensuse-tumbleweed' || hay.includes('tumbleweed') || hay.includes('opensuse-tumbleweed')) {
    return { product: 'opensuse-tumbleweed', cycle: 'rolling' };
  }
  if (did === 'opensuse-leap' || hay.includes('opensuse-leap') || hay.includes('opensuse leap')) {
    const src = dver || hay;
    const m = src.match(/(\d+\.\d+)/) || src.match(/(\d+)/);
    return m ? { product: 'opensuse-leap', cycle: m[1] } : null;
  }
  // SLES: 'SUSE Linux Enterprise Server 15 SP5' (ID=sles, ID_LIKE=suse).
  if (did === 'sles' || hay.includes('sles') || hay.includes('suse linux enterprise') || hay.includes('suse enterprise')) {
    const src = dver || hay;
    const sp = src.match(/(\d+)\s*sp\s*(\d+)/i);
    if (sp) return { product: 'sles', cycle: `${sp[1]}.${sp[2]}` };
    const m = src.match(/(\d+\.\d+)/) || src.match(/(\d+)/);
    return m ? { product: 'sles', cycle: m[1] } : null;
  }
  if (did === 'fedora' || hay.includes('fedora')) {
    const src = dver || hay;
    const m = src.match(/(\d+)/);
    return m ? { product: 'fedora', cycle: m[1] } : null;
  }
  // Arch: word-boundaried ('arch linux') so 'search'/'research' never match.
  if (did === 'arch' || /\barch linux\b/.test(hay)) {
    return { product: 'arch', cycle: 'rolling' };
  }
  if (did === 'alpine' || hay.includes('alpine')) {
    const src = dver || hay;
    const mm = src.match(/(\d+)\.(\d+)/);
    if (mm) return { product: 'alpine', cycle: `${mm[1]}.${mm[2]}` };
    const m = src.match(/(\d+)/);
    return m ? { product: 'alpine', cycle: m[1] } : null;
  }
  void dlike;

  if (hay.includes('almalinux') || hay.includes('alma')) return elFamily('almalinux');
  if (hay.includes('rocky')) return elFamily('rocky-linux');
  if (hay.includes('oracle')) return elFamily('oracle-linux');
  if (hay.includes('centos')) return elFamily('centos');
  if (hay.includes('red hat') || hay.includes('rhel') || hay.includes('redhat')) return elFamily('rhel');
  if (hay.includes('ubuntu')) {
    const m = hay.match(/(\d{2}\.\d{2})/);
    return m ? { product: 'ubuntu', cycle: m[1] } : null;
  }
  if (hay.includes('debian')) {
    const m = hay.match(/(\d+)/);
    return m ? { product: 'debian', cycle: m[1] } : null;
  }
  if (hay.includes('windows') || hay.includes('microsoft')) {
    const buildNo = windowsBuild(ver, build);
    const serverHay = `${name} ${hay}`;
    if (name.includes('server')) {
      // Server-token path: 2008 / 2008 R2 share builds with Vista (6001/6002)
      // and Win7 (7600/7601), so they resolve here BEFORE the generic
      // serverFromBuild map. Consumer path below keeps 7600/7601 → '7'.
      if (buildNo) {
        if (/^600[12]$/.test(buildNo)) return { product: 'windows-server', cycle: '2008' };
        if (/^760[01]$/.test(buildNo)) return { product: 'windows-server', cycle: '2008-r2' };
      }
      return serverFromBuild(buildNo, serverHay);
    }
    // Ambiguous/generic Windows name: exact server builds win (e.g. 17763
    // is both Win10 1809 and Server 2019 — classified as server), then the
    // 2012 string generation, then desktop patterns.
    const asServer = serverFromBuild(buildNo, serverHay);
    if (asServer) return asServer;
    if (buildNo) {
      // Legacy consumer Windows — Vista/Win7/8/8.1 report 6.x-era build
      // numbers (6000-6002, 7600/7601, 9200, 9600). All are past
      // end-of-life (Vista is EOL-classified like 7/8), which is exactly
      // why the platform tracks them.
      if (/^600[012]$/.test(buildNo)) return { product: 'windows', cycle: 'vista' };
      if (/^760[01]$/.test(buildNo)) return { product: 'windows', cycle: '7' };
      if (/^920\d$/.test(buildNo)) return { product: 'windows', cycle: '8' };
      if (/^960\d$/.test(buildNo)) return { product: 'windows', cycle: '8.1' };
      if (/^(10240|10586|14393|15063|16299|17134|18362|18363|19041|19042|19043)$/.test(buildNo)) return { product: 'windows', cycle: '10' };
      if (/^1\d{4}$/.test(buildNo)) return { product: 'windows', cycle: '10' };
      if (/^(22|26)\d{3}$/.test(buildNo)) return { product: 'windows', cycle: '11' };
    }
    // Desktop string fallback ("Windows 7"/"Windows 10"/"Windows 11" in os or osVersion).
    if (/\bwindows\s*7\b/i.test(serverHay)) return { product: 'windows', cycle: '7' };
    if (/\bwindows\s*8(\.1)?\b/i.test(serverHay)) {
      return { product: 'windows', cycle: /\.1/.test(serverHay) ? '8.1' : '8' };
    }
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
