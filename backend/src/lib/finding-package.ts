/**
 * Canonical finding-package derivation (production readiness 2026-09-15).
 *
 * The Package column in the UI, the CSV export, and the verification readers
 * all need one answer to "which package does this finding belong to?" from the
 * evidence bag — previously each site improvised its own `||`-chain with `??`,
 * so trivy rows with an EMPTY-STRING pkg rendered as blank cells, and the
 * 3,500+ windows-os catalog rows (whose identity lives in evidence.os) plus
 * resolved rows (identity moved to priorEvidence) showed "—" everywhere.
 *
 * Precedence (first non-blank wins):
 *   software.name > pkg > package > OS label (evidence.os) > lifecycle label
 *   (EOL detectors) > priorEvidence.{software,pkg} (resolved rows) > legacy
 *   bare priorEvidence.name alias > trivy target file (lockfiles etc.) >
 *   '' (genuinely unknown).
 */

export type EvidenceLike = string | Record<string, any> | null | undefined;
export interface DeviceFallback {
  os?: string | null;
  osBuild?: string | null;
}

const WIN10_RELEASES = new Set(['1507', '1511', '1607', '1703', '1709', '1803', '1809', '1903', '1909', '2004', '20H2', '21H1', '21H2']);
const WIN11_RELEASES = new Set(['23H2', '24H2', '25H2']);
const CLASSIC = new Set(['vista', '7', '8', '8.1']);

function buildFamily(build: number): string | null {
  if (build >= 6000 && build <= 6003) return 'Vista';
  if (build >= 7600 && build <= 7603) return '7';
  if (build >= 9200 && build < 9600) return '8';
  if (build >= 9600 && build < 10000) return '8.1';
  if (build >= 10240 && build <= 19045) return '10';
  if (build >= 22000) return '11';
  return null;
}

/** Human label for a Windows-OS evidence row: the "package" is the OS build. */
export function osPackageLabel(os: any): string {
  const product = String(os?.product || '').toLowerCase();
  const release = String(os?.release || '').trim();
  const fullBuild = String(os?.fullBuild || '').trim();
  const parts = fullBuild.split('.');
  const build = parts.length >= 3 ? parts[2] : (fullBuild || '');
  const buildNum = parseInt(build, 10);
  const suffix = build ? ` (${build})` : ' (OS)';
  if (product === 'windows-server') {
    return release ? `Windows Server ${release}${suffix}` : (build ? `Windows Server ${build} (OS)` : 'Windows Server (OS)');
  }
  // windows (or unlabeled — every windows-os row is Windows)
  if (!release) return build ? `Windows ${build} (OS)` : 'Windows (OS)';
  const rel = release.toLowerCase();
  if (CLASSIC.has(rel)) return `Windows ${release}${suffix}`;
  if (WIN11_RELEASES.has(rel)) return `Windows 11 ${release}${suffix}`;
  if (WIN10_RELEASES.has(rel)) return `Windows 10 ${release}${suffix}`;
  if (rel === '22h2') {
    // 22H2 exists on both 10 and 11 — disambiguate by build number
    const fam = Number.isFinite(buildNum) ? buildFamily(buildNum) : null;
    return `Windows ${fam || '10'} ${release}${suffix}`;
  }
  if (rel === '10' || rel === '11') return `Windows ${release}${suffix}`;
  const fam = Number.isFinite(buildNum) ? buildFamily(buildNum) : null;
  if (fam) return `Windows ${fam} ${release}${suffix}`;
  return `Windows ${release}${suffix}`;
}

function lifecycleLabel(lc: any, device?: DeviceFallback): string {
  return eolPackageLabel(lc?.product, lc?.cycle, device);
}

/** Label for OS-level lifecycle/EOL detectors (package = the OS itself). */
export function eolPackageLabel(product?: unknown, cycle?: unknown, device?: DeviceFallback): string {
  const p = String(product || '').toLowerCase();
  const c = String(cycle || '').trim();
  if (p.startsWith('windows-server')) return c ? `Microsoft Windows Server ${c} (OS)` : 'Windows Server (OS)';
  if (p === 'windows') return c ? `Microsoft Windows ${c} (OS)` : 'Windows (OS)';
  if (p) return c ? `${p.charAt(0).toUpperCase() + p.slice(1)} ${c} (OS)` : `${p} (OS)`;
  if (device?.os) return `${device.os}${device.osBuild ? ' ' + device.osBuild : ''} (OS)`.trim();
  return 'OS end-of-life';
}

/** The single derivation every reader must use. */
export function deriveFindingPackage(raw: EvidenceLike, device?: DeviceFallback): string {
  let ev: any = raw;
  if (typeof ev === 'string') {
    try { ev = JSON.parse(ev); } catch { return ''; }
  }
  if (!ev || typeof ev !== 'object') return '';
  const s = (v: any) => String(v ?? '').trim();
  const from = (e: any): string => {
    if (!e || typeof e !== 'object') return '';
    const sw = e.software && typeof e.software === 'object' ? s(e.software.name) : '';
    if (sw) return sw;
    if (s(e.pkg)) return s(e.pkg);
    if (s(e.package)) return s(e.package);
    if (e.os && typeof e.os === 'object') return osPackageLabel(e.os);
    if (e.lifecycle && typeof e.lifecycle === 'object') return lifecycleLabel(e.lifecycle, device);
    return '';
  };
  const top = from(ev);
  if (top) return top;
  const prior = from(ev.priorEvidence);
  if (prior) return prior;
  // Legacy alias (round-8 finding 7): very old writers stored a bare
  // `priorEvidence.name` string instead of the structured software/pkg/
  // package/os/lifecycle fields above. Checked AFTER the structured read so
  // a real identity always wins; scoped to priorEvidence only (a top-level
  // bare `name` is not a package signal and must not match).
  const priorName = ev.priorEvidence && typeof ev.priorEvidence === 'object' ? s((ev.priorEvidence as any).name) : '';
  if (priorName) return priorName;
  const target = s(ev.target);
  if (target && !['/', '.', '\\'].includes(target)) return target;
  return '';
}

/** Narrow software-name derivation for Software-row lookups (P3 single-source
 *  for the `||`-chains previously restated at every lookup site). Unlike
 *  deriveFindingPackage it NEVER returns OS/EOL labels or targets: those are
 *  not software rows, and looking them up wastes a query (same null outcome).
 *  Real software name only, '' when the evidence names no package. */
export function deriveSoftwareName(raw: EvidenceLike): string {
  let ev: any = raw;
  if (typeof ev === 'string') {
    try { ev = JSON.parse(ev); } catch { return ''; }
  }
  if (!ev || typeof ev !== 'object') return '';
  const s = (v: any) => String(v ?? '').trim();
  const sw = ev.software && typeof ev.software === 'object' ? s(ev.software.name) : '';
  if (sw) return sw;
  if (s(ev.pkg)) return s(ev.pkg);
  if (s(ev.package)) return s(ev.package);
  if (s(ev.softwareName)) return s(ev.softwareName);
  const pe = ev.priorEvidence && typeof ev.priorEvidence === 'object' ? ev.priorEvidence : null;
  if (pe) {
    const psw = pe.software && typeof pe.software === 'object' ? s(pe.software.name) : '';
    if (psw) return psw;
    if (s(pe.pkg)) return s(pe.pkg);
  }
  return '';
}

/** First catalogued fix only: multi-fix strings ("5.2.16, 6.0.7") and the
 * 'None' sentinel are not installable as-is (mirrors frontend
 * pickRemediationAction; single source, production readiness 2026-09-15). */
export function firstFixed(raw: unknown): string {
  const first = String(raw ?? '').split(',')[0].trim();
  return !first || /^none$/i.test(first) ? 'latest' : first;
}

/** Alias for cross-stream parity (frontend mirror): same as firstFixed. */
export const firstFixedVersion = firstFixed;
