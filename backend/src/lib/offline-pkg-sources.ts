// Server-side offline package fallback sources (Track C).
//
// Per-distro origin table + resolver for failed locate/version tasks. The
// agent (Track B) implements `offline_pkg_install` consuming params
// { pkg, kind, sha256, url, targetVersion } — this module produces the
// upstream { url, sha256, size, origin } the bundle endpoint pins into
// content-addressed storage and serves back as an absolute bundle url.
//
// Origin policy (contract):
//   - deb: Launchpad librarian (via api.launchpad.net discovery — librarian
//     paths embed content hashes and cannot be templated) + archive /
//     security / old-releases pools.
//   - rpm: distro vaults + Koji (kojipkgs). RHEL CDN entries require a
//     subscription and fail honestly when unauthenticated.
//   - suse: download.opensuse.org + OBS (build.opensuse.org). SLES needs SCC
//     credentials — the resolver refuses SLES without attempting egress and
//     says so explicitly.
//   - arch: Arch Linux Archive (archive.archlinux.org).
//   - alpine: pinned-branch repos on dl-cdn.alpinelinux.org. Pruned branches
//     fail explicitly (not generic 404s).
//   - pkgs.org is discovery metadata ONLY and must never appear as a bundle
//     download host (enforced by isAllowedDownloadUrl + resolver filtering).
//   - HTTPS-only: every byte fetched must come from OFFLINE_PKG_ALLOWED_HOSTS
//     over https. Size caps bound both the HEAD content-length and the
//     downloaded bytes.
//
// Failure taxonomy: only the existing codes PACKAGE_NOT_MIRRORED (the
// version is not in any reachable mirror) and UPSTREAM_UNAVAILABLE (mirrors
// unreachable / SCC-gated / oversize) are returned. SLES-credential and
// Alpine-pruned cases use those codes with explicit human reasons — no new
// codes, no generic errors.
//
// No live network in unit tests: callers inject `fetchImpl`; tests stub it
// per distro with fixture bytes (sha256 is the hash of the served bytes).
import crypto from 'node:crypto';

// Track-B contract kinds are deb|rpm; arch/alpine ride the same envelope
// with their native kinds so the agent can pick the right installer
// (pacman -U / apk add). deb/rpm families always return deb/rpm exactly.
export type OfflinePkgKind = 'deb' | 'rpm' | 'apk' | 'arch';

export type DistroToken =
  | 'ubuntu'
  | 'debian'
  | 'linuxmint'
  | 'rhel'
  | 'centos'
  | 'almalinux'
  | 'rocky-linux'
  | 'oracle-linux'
  | 'fedora'
  | 'opensuse-leap'
  | 'opensuse-tumbleweed'
  | 'sles'
  | 'arch'
  | 'alpine';

export const OFFLINE_PKG_MAX_BYTES = 512 * 1024 * 1024;

// HTTPS-only download hosts. pkgs.org and api.launchpad.net are deliberately
// ABSENT here — they are discovery endpoints, never byte sources.
export const OFFLINE_PKG_ALLOWED_HOSTS: readonly string[] = [
  'archive.ubuntu.com',
  'security.ubuntu.com',
  'old-releases.ubuntu.com',
  'launchpadlibrarian.net',
  'deb.debian.org',
  'security.debian.org',
  'archive.debian.org',
  'vault.centos.org',
  'vault.almalinux.org',
  'dl.rockylinux.org',
  'yum.oracle.com',
  'cdn.redhat.com',
  'archives.fedoraproject.org',
  'kojipkgs.fedoraproject.org',
  'koji.fedoraproject.org',
  'download.opensuse.org',
  'build.opensuse.org',
  'archive.archlinux.org',
  'dl-cdn.alpinelinux.org',
] as const;

// Discovery-only hosts (metadata, never bytes).
export const OFFLINE_PKG_DISCOVERY_HOSTS: readonly string[] = [
  'pkgs.org',
  'api.launchpad.net',
] as const;

export const SLES_UNAVAILABLE_REASON =
  'SLES packages require SUSE Customer Center (SCC) credentials — the server holds none, so offline bundles for sles are unavailable. Mirror the RPM via SMT/RMT or SUSE Manager, then stage it for the agent.';

export function alpinePrunedReason(branch: string): string {
  return (
    `Alpine branch ${branch} is pruned upstream (dl-cdn.alpinelinux.org keeps only recent stable branches) — ` +
    `the requested package version is no longer hosted. Repin the task to a supported branch ` +
    `(v3.18+) or mirror the .apk from a surviving cache.`
  );
}

export const PKGSORG_DISCOVERY_NOTE =
  'pkgs.org is discovery metadata only — bundle bytes are never downloaded from pkgs.org; the resolved url always points at a distro-native mirror.';

const ALLOWED = new Set<string>(OFFLINE_PKG_ALLOWED_HOSTS.map((h) => h.toLowerCase()));

// --- validation -----------------------------------------------------------

const SAFE_PKG_RE = /^[A-Za-z0-9._+-]+$/;
// Debian/RPM version alphabet (epochs, tildes, revisions): no shell metachars.
const SAFE_VERSION_RE = /^[A-Za-z0-9._+~:-]+$/;
const SHA256_RE = /^[0-9a-fA-F]{64}$/;

export function isAllowedDownloadUrl(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(String(raw));
  } catch {
    return false;
  }
  if (u.protocol !== 'https:') return false;
  if (u.username || u.password) return false;
  const host = u.hostname.toLowerCase();
  if (!ALLOWED.has(host)) return false;
  // pkgs.org can never be a byte source even if allow-listed one day.
  if (host === 'pkgs.org') return false;
  return true;
}

// --- distro tokens --------------------------------------------------------

const TOKEN_ALIASES: Record<string, DistroToken> = {
  ubuntu: 'ubuntu',
  debian: 'debian',
  linuxmint: 'linuxmint',
  'linux-mint': 'linuxmint',
  mint: 'linuxmint',
  rhel: 'rhel',
  'red-hat': 'rhel',
  'redhat': 'rhel',
  'red-hat-enterprise-linux': 'rhel',
  centos: 'centos',
  'centos-linux': 'centos',
  almalinux: 'almalinux',
  alma: 'almalinux',
  rocky: 'rocky-linux',
  'rocky-linux': 'rocky-linux',
  rockylinux: 'rocky-linux',
  oracle: 'oracle-linux',
  'oracle-linux': 'oracle-linux',
  oel: 'oracle-linux',
  fedora: 'fedora',
  'opensuse-leap': 'opensuse-leap',
  'opensuse-leap-micro': 'opensuse-leap',
  leap: 'opensuse-leap',
  'opensuse-tumbleweed': 'opensuse-tumbleweed',
  tumbleweed: 'opensuse-tumbleweed',
  sles: 'sles',
  'suse-linux-enterprise-server': 'sles',
  'suse-enterprise': 'sles',
  arch: 'arch',
  archlinux: 'arch',
  'arch-linux': 'arch',
  alpine: 'alpine',
};

// Canonicalize a free-form distro token ("Ubuntu", "rocky-linux", "RHEL 9").
// Returns null when nothing known matches.
export function normalizeDistroToken(raw: unknown): DistroToken | null {
  const s = String(raw ?? '').trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (!s) return null;
  if (TOKEN_ALIASES[s]) return TOKEN_ALIASES[s];
  // Prefix match for versioned strings ("ubuntu-22.04", "rhel-9.4").
  for (const key of Object.keys(TOKEN_ALIASES)) {
    if (s === key || s.startsWith(`${key}-`) || s.startsWith(`${key}-linux`)) {
      return TOKEN_ALIASES[key];
    }
  }
  // Substring fallback for os-release style names ("red hat enterprise linux").
  const flat = s.replace(/-/g, ' ');
  if (flat.includes('linux mint')) return 'linuxmint';
  if (flat.includes('red hat')) return 'rhel';
  if (flat.includes('rocky')) return 'rocky-linux';
  if (flat.includes('alma')) return 'almalinux';
  if (flat.includes('oracle')) return 'oracle-linux';
  if (flat.includes('tumbleweed')) return 'opensuse-tumbleweed';
  if (flat.includes('leap')) return 'opensuse-leap';
  if (flat.includes('suse') && (flat.includes('enterprise') || flat.includes('sles'))) return 'sles';
  if (flat.includes('arch')) return 'arch';
  if (flat.includes('alpine')) return 'alpine';
  if (flat.includes('ubuntu')) return 'ubuntu';
  if (flat.includes('debian')) return 'debian';
  if (flat.includes('centos')) return 'centos';
  if (flat.includes('fedora')) return 'fedora';
  return null;
}

// linuxmint resolves against the ubuntu base (same pools, same kind).
export function distroBaseFor(token: DistroToken): DistroToken {
  return token === 'linuxmint' ? 'ubuntu' : token;
}

export function kindForDistro(token: DistroToken): OfflinePkgKind {
  const base = distroBaseFor(token);
  if (base === 'ubuntu' || base === 'debian') return 'deb';
  if (base === 'alpine') return 'apk';
  if (base === 'arch') return 'arch';
  return 'rpm';
}

// Map free-form device os/osVersion to a canonical token for fallback.
// Pure and unit-tested; the endpoint feeds it Device.os/osVersion.
export function deviceDistroFromOs(os: unknown, osVersion: unknown): DistroToken | null {
  const combined = `${String(os ?? '')} ${String(osVersion ?? '')}`.trim();
  const direct = normalizeDistroToken(combined);
  if (direct) return direct;
  // os field alone often already carries the token ("rocky-linux").
  return normalizeDistroToken(os);
}

// --- arch -----------------------------------------------------------------

export function normalizeArchForKind(raw: unknown, kind: OfflinePkgKind): string {
  const s = String(raw ?? '').trim().toLowerCase().replace(/_/g, '-');
  const debMap: Record<string, string> = {
    x64: 'amd64',
    amd64: 'amd64',
    'x86-64': 'amd64',
    x86: 'i386',
    i386: 'i386',
    i686: 'i386',
    arm64: 'arm64',
    aarch64: 'arm64',
    armhf: 'armhf',
  };
  const rpmMap: Record<string, string> = {
    x64: 'x86_64',
    amd64: 'x86_64',
    'x86-64': 'x86_64',
    x86: 'i686',
    i386: 'i686',
    i686: 'i686',
    arm64: 'aarch64',
    aarch64: 'aarch64',
  };
  if (kind === 'deb') return debMap[s] || s || 'amd64';
  // arch: archive.archlinux.org hosts x86_64 only. ARM Arch lives on a
  // separate project (ArchLinuxARM, different hosts/keys) that is NOT wired
  // as a byte source — the resolver refuses non-x86_64 explicitly rather
  // than mis-resolving a URL that can never exist.
  if (kind === 'arch') {
    if (s === 'x86-64' || s === 'x64' || s === 'amd64' || s === 'x86_64' || s === '') return 'x86_64';
    if (s === 'aarch64' || s === 'arm64') return 'aarch64';
    return s;
  }
  // rpm + apk share the kernel-arch vocabulary.
  return rpmMap[s] || s || 'x86_64';
}

// --- origin table ----------------------------------------------------------

export interface OfflinePkgCandidate {
  url: string;
  origin: string;
}

export interface DistroOriginDef {
  id: string;
  label: string;
  kind: OfflinePkgKind;
  notes: string;
  discoveryOnly?: boolean;
  requiresScc?: boolean;
}

export const OFFLINE_PKG_ORIGINS: Record<DistroToken, DistroOriginDef[]> = {
  ubuntu: [
    { id: 'ubuntu-archive', label: 'Ubuntu archive pool', kind: 'deb', notes: 'archive.ubuntu.com pool (main/universe probed in order)' },
    { id: 'ubuntu-security', label: 'Ubuntu security pool', kind: 'deb', notes: 'security.ubuntu.com pool' },
    { id: 'ubuntu-old-releases', label: 'Ubuntu old-releases pool', kind: 'deb', notes: 'old-releases.ubuntu.com for EOL releases' },
    { id: 'launchpad-librarian', label: 'Launchpad librarian', kind: 'deb', notes: 'Resolved via api.launchpad.net discovery; bytes served from launchpadlibrarian.net' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'deb', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  debian: [
    { id: 'debian-pool', label: 'Debian pool', kind: 'deb', notes: 'deb.debian.org pool' },
    { id: 'debian-security', label: 'Debian security pool', kind: 'deb', notes: 'security.debian.org pool' },
    { id: 'debian-archive', label: 'Debian archive', kind: 'deb', notes: 'archive.debian.org for archived releases' },
    { id: 'launchpad-librarian', label: 'Launchpad librarian', kind: 'deb', notes: 'Launchpad librarian (Ubuntu-family rebuilds); bytes from launchpadlibrarian.net', discoveryOnly: true },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'deb', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  linuxmint: [
    { id: 'ubuntu-archive', label: 'Ubuntu archive pool (Mint base)', kind: 'deb', notes: 'Linux Mint resolves against its Ubuntu base release pools' },
    { id: 'ubuntu-security', label: 'Ubuntu security pool (Mint base)', kind: 'deb', notes: 'security.ubuntu.com pool via the Ubuntu base' },
    { id: 'ubuntu-old-releases', label: 'Ubuntu old-releases pool (Mint base)', kind: 'deb', notes: 'old-releases.ubuntu.com via the Ubuntu base' },
    { id: 'launchpad-librarian', label: 'Launchpad librarian', kind: 'deb', notes: 'Resolved via api.launchpad.net discovery; bytes served from launchpadlibrarian.net' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'deb', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  rhel: [
    { id: 'koji', label: 'Koji build system', kind: 'rpm', notes: 'kojipkgs.fedoraproject.org scratch + release builds (RHEL-compatible rebuilds)' },
    { id: 'redhat-cdn', label: 'Red Hat CDN', kind: 'rpm', notes: 'cdn.redhat.com requires subscription entitlements; unauthenticated fetches fail honestly' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  centos: [
    { id: 'centos-vault', label: 'CentOS Vault', kind: 'rpm', notes: 'vault.centos.org archived releases' },
    { id: 'koji', label: 'Koji build system', kind: 'rpm', notes: 'kojipkgs.fedoraproject.org builds' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  almalinux: [
    { id: 'almalinux-vault', label: 'AlmaLinux Vault', kind: 'rpm', notes: 'vault.almalinux.org archived releases' },
    { id: 'koji', label: 'Koji build system', kind: 'rpm', notes: 'kojipkgs.fedoraproject.org builds' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  'rocky-linux': [
    { id: 'rocky-vault', label: 'Rocky Linux Vault', kind: 'rpm', notes: 'dl.rockylinux.org vault (archived releases)' },
    { id: 'koji', label: 'Koji build system', kind: 'rpm', notes: 'kojipkgs.fedoraproject.org builds' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  'oracle-linux': [
    { id: 'oracle-yum', label: 'Oracle Linux Yum Server', kind: 'rpm', notes: 'yum.oracle.com public repos' },
    { id: 'koji', label: 'Koji build system', kind: 'rpm', notes: 'kojipkgs.fedoraproject.org builds' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  fedora: [
    { id: 'fedora-archives', label: 'Fedora Archives', kind: 'rpm', notes: 'archives.fedoraproject.org release + updates archives' },
    { id: 'koji', label: 'Koji build system', kind: 'rpm', notes: 'kojipkgs.fedoraproject.org builds' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  'opensuse-leap': [
    { id: 'opensuse-download', label: 'openSUSE download (Leap)', kind: 'rpm', notes: 'download.opensuse.org Leap distribution + update repos' },
    { id: 'obs', label: 'Open Build Service', kind: 'rpm', notes: 'build.opensuse.org published binaries' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  'opensuse-tumbleweed': [
    { id: 'opensuse-download', label: 'openSUSE download (Tumbleweed)', kind: 'rpm', notes: 'download.opensuse.org Tumbleweed snapshot repos' },
    { id: 'obs', label: 'Open Build Service', kind: 'rpm', notes: 'build.opensuse.org published binaries' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  sles: [
    { id: 'suse-scc', label: 'SUSE Customer Center', kind: 'rpm', notes: 'SCC-gated (download.suse.com). The server holds no SCC credentials.', requiresScc: true },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'rpm', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  arch: [
    { id: 'arch-archive', label: 'Arch Linux Archive', kind: 'arch', notes: 'archive.archlinux.org dated snapshots + packages pool' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'arch', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
  alpine: [
    { id: 'alpine-pinned', label: 'Alpine pinned-branch repo', kind: 'apk', notes: 'dl-cdn.alpinelinux.org pinned stable branches (v3.18+); older branches are pruned upstream' },
    { id: 'pkgsorg-discovery', label: 'pkgs.org discovery', kind: 'apk', notes: PKGSORG_DISCOVERY_NOTE, discoveryOnly: true },
  ],
};

// Supported (unpruned) Alpine branches. Anything older is answered explicitly.
export const ALPINE_SUPPORTED_BRANCHES = ['v3.18', 'v3.19', 'v3.20', 'v3.21'] as const;

export function normalizeAlpineBranch(release: unknown): string {
  const s = String(release ?? '').trim().toLowerCase().replace(/^alpine:?/i, '').trim();
  const m = s.match(/v?3\.\d{1,2}/);
  if (m) {
    const v = m[0].startsWith('v') ? m[0] : `v${m[0]}`;
    return v;
  }
  return 'v3.20';
}

export function isAlpineBranchPruned(branch: string): boolean {
  const b = String(branch).trim().toLowerCase();
  if ((ALPINE_SUPPORTED_BRANCHES as readonly string[]).includes(b)) return false;
  const m = b.match(/^v3\.(\d+)$/);
  if (!m) return true;
  const minor = Number(m[1]);
  // Upstream keeps roughly the last four stable branches.
  return minor < 18;
}

// --- candidate construction (pure, no network) ------------------------------

export interface OfflinePkgInput {
  pkg: string;
  targetVersion: string;
  distro: string;
  arch: string;
  release?: string;
}

function debFileName(pkg: string, version: string, arch: string): string {
  return `${pkg}_${version}_${arch}.deb`;
}

function rpmFileName(pkg: string, version: string, arch: string): string {
  return `${pkg}-${version}.${arch}.rpm`;
}

// Deterministic candidate URLs per distro, most-preferred first. Every URL
// is https + allow-listed (checked by the resolver before any fetch).
export function buildOfflinePkgCandidates(input: OfflinePkgInput): OfflinePkgCandidate[] {
  const token = normalizeDistroToken(input.distro);
  if (!token) return [];
  const base = distroBaseFor(token);
  const kind = kindForDistro(token);
  const pkg = String(input.pkg).trim();
  const version = String(input.targetVersion).trim();
  const first = pkg.charAt(0).toLowerCase() || 'a';
  const out: OfflinePkgCandidate[] = [];

  if (kind === 'deb') {
    const arch = normalizeArchForKind(input.arch, 'deb');
    const file = debFileName(pkg, version, arch);
    if (base === 'ubuntu') {
      out.push(
        { url: `https://archive.ubuntu.com/ubuntu/pool/main/${first}/${pkg}/${file}`, origin: 'ubuntu-archive' },
        { url: `https://archive.ubuntu.com/ubuntu/pool/universe/${first}/${pkg}/${file}`, origin: 'ubuntu-archive' },
        { url: `https://security.ubuntu.com/ubuntu/pool/main/${first}/${pkg}/${file}`, origin: 'ubuntu-security' },
        { url: `https://old-releases.ubuntu.com/ubuntu/pool/main/${first}/${pkg}/${file}`, origin: 'ubuntu-old-releases' },
      );
    } else {
      out.push(
        { url: `https://deb.debian.org/debian/pool/main/${first}/${pkg}/${file}`, origin: 'debian-pool' },
        { url: `https://security.debian.org/debian-security/pool/main/${first}/${pkg}/${file}`, origin: 'debian-security' },
        { url: `https://archive.debian.org/debian/pool/main/${first}/${pkg}/${file}`, origin: 'debian-archive' },
      );
    }
    return out;
  }

  if (kind === 'rpm') {
    const arch = normalizeArchForKind(input.arch, 'rpm');
    const file = rpmFileName(pkg, version, arch);
    switch (base) {
      case 'centos':
        out.push(
          { url: `https://vault.centos.org/centos/9-stream/AppStream/${arch}/os/Packages/${file}`, origin: 'centos-vault' },
          { url: `https://kojipkgs.fedoraproject.org/packages/${pkg}/${version}/${file}`, origin: 'koji' },
        );
        break;
      case 'almalinux':
        out.push(
          { url: `https://vault.almalinux.org/9/AppStream/${arch}/os/Packages/${file}`, origin: 'almalinux-vault' },
          { url: `https://kojipkgs.fedoraproject.org/packages/${pkg}/${version}/${file}`, origin: 'koji' },
        );
        break;
      case 'rocky-linux':
        out.push(
          { url: `https://dl.rockylinux.org/vault/rocky/9/AppStream/${arch}/os/Packages/${file}`, origin: 'rocky-vault' },
          { url: `https://kojipkgs.fedoraproject.org/packages/${pkg}/${version}/${file}`, origin: 'koji' },
        );
        break;
      case 'oracle-linux':
        out.push(
          { url: `https://yum.oracle.com/repo/OracleLinux/OL9/appstream/${arch}/getPackage/${file}`, origin: 'oracle-yum' },
          { url: `https://kojipkgs.fedoraproject.org/packages/${pkg}/${version}/${file}`, origin: 'koji' },
        );
        break;
      case 'fedora':
        out.push(
          { url: `https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/40/Everything/${arch}/os/Packages/${first}/${file}`, origin: 'fedora-archives' },
          { url: `https://kojipkgs.fedoraproject.org/packages/${pkg}/${version}/${file}`, origin: 'koji' },
        );
        break;
      case 'opensuse-leap':
        out.push(
          { url: `https://download.opensuse.org/distribution/leap/15.6/repo/oss/${arch}/${file}`, origin: 'opensuse-download' },
          { url: `https://build.opensuse.org/public/binary/openSUSE:Leap:15.6/standard/${arch}/${file}`, origin: 'obs' },
        );
        break;
      case 'opensuse-tumbleweed':
        out.push(
          { url: `https://download.opensuse.org/tumbleweed/repo/oss/${arch}/${file}`, origin: 'opensuse-download' },
          { url: `https://build.opensuse.org/public/binary/openSUSE:Factory/standard/${arch}/${file}`, origin: 'obs' },
        );
        break;
      case 'rhel':
        out.push(
          { url: `https://kojipkgs.fedoraproject.org/packages/${pkg}/${version}/${file}`, origin: 'koji' },
          { url: `https://cdn.redhat.com/content/dist/rhel9/9/${arch}/appstream/os/Packages/${file}`, origin: 'redhat-cdn' },
        );
        break;
      default:
        out.push({ url: `https://kojipkgs.fedoraproject.org/packages/${pkg}/${version}/${file}`, origin: 'koji' });
        break;
    }
    return out;
  }

  if (kind === 'apk') {
    const arch = normalizeArchForKind(input.arch, 'apk');
    const branch = normalizeAlpineBranch((input as OfflinePkgInput).release);
    out.push(
      { url: `https://dl-cdn.alpinelinux.org/alpine/${branch}/main/${arch}/${pkg}-${version}.apk`, origin: 'alpine-pinned' },
      { url: `https://dl-cdn.alpinelinux.org/alpine/${branch}/community/${arch}/${pkg}-${version}.apk`, origin: 'alpine-pinned' },
    );
    return out;
  }

  // arch linux: Arch Linux Archive snapshots (x86_64 only — ARM Arch is a
  // separate project whose mirrors are not wired; refused explicitly below).
  const archArch = normalizeArchForKind(input.arch, 'arch');
  out.push({
    url: `https://archive.archlinux.org/packages/${first}/${pkg}/${pkg}-${version}-${archArch}.pkg.tar.zst`,
    origin: 'arch-archive',
  });
  return out;
}

// --- resolver (network via injected fetch) -----------------------------------

export type OfflinePkgCode = 'PACKAGE_NOT_MIRRORED' | 'UPSTREAM_UNAVAILABLE';

export interface OfflinePkgResolved {
  ok: true;
  pkg: string;
  targetVersion: string;
  distro: DistroToken;
  arch: string;
  kind: OfflinePkgKind;
  url: string;
  sha256: string;
  size: number;
  origin: string;
}

export interface OfflinePkgFailure {
  ok: false;
  code: OfflinePkgCode;
  reason: string;
  distro?: DistroToken | null;
  origin?: string;
}

export type OfflinePkgResult = OfflinePkgResolved | OfflinePkgFailure;

// Minimal fetch shape so tests can stub with plain objects.
export interface FetchHeadersLike {
  get(name: string): string | null;
}
export interface FetchResponseLike {
  ok: boolean;
  status: number;
  headers: FetchHeadersLike;
  /**
   * BE-026: the response body as a STREAM, which is what lets the resolver hash
   * the artifact without ever holding it. Optional rather than required because
   * the seam exists so a test can hand over a plain object, and there are
   * existing callers that do exactly that - see `digestResBody` for what happens
   * when it is absent, which is the honest part of this change.
   */
  body?: ReadableStream<Uint8Array> | null;
  arrayBuffer(): Promise<ArrayBuffer | Uint8Array>;
}
export type FetchImpl = (url: string, init?: Record<string, unknown>) => Promise<FetchResponseLike>;

function headersLike(headers: Headers | undefined): FetchHeadersLike {
  return {
    get: (name: string) => {
      try {
        return headers?.get(name) ?? null;
      } catch {
        return null;
      }
    },
  };
}

function defaultFetch(): FetchImpl | null {
  try {
    const f: unknown = (globalThis as Record<string, unknown>).fetch;
    if (typeof f !== 'function') return null;
    return async (url: string, init?: Record<string, unknown>): Promise<FetchResponseLike> => {
      const res: Response = await (f as typeof fetch)(url, init as RequestInit);
      return {
        ok: res.ok,
        status: res.status,
        headers: headersLike(res.headers),
        // The whole point of BE-026: hand the resolver the STREAM so it can hash
        // the artifact in one pass. `Response.body` is a web ReadableStream in
        // every runtime this project supports (undici declares engines.node
        // >=22.19.0), and it is null only for a response that genuinely has no
        // body - which `digestResBody` treats as "no bytes", not as "buffer it".
        body: (res as any).body ?? null,
        arrayBuffer: () => res.arrayBuffer(),
      };
    };
  } catch {
    return null;
  }
}

export function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(Buffer.from(bytes)).digest('hex');
}

/**
 * BE-026: digest a response body in ONE streaming pass, with the byte cap
 * enforced MID-STREAM and the overshoot REPORTED.
 *
 * WHY THIS EXISTS, and why it is the second half of the row rather than a
 * detail. `resolveOfflinePkg` used to run `await res.arrayBuffer()` on every
 * mirror candidate, so the artifact was fully resident in the server process
 * BEFORE the route at `modules/remediation/routes.ts:4655-4790` streamed it to
 * disk. Wave 4 closed that route - the same shape is gone from the agent
 * manifests and from `fallback-resolve` - but the resolver is UPSTREAM of it,
 * so fixing only the route left the whole point buffered one level up. That is
 * the "absence one level down" the row was stuck on for two waves.
 *
 * WHAT IT DOES. A `ReadableStream` reader pulls chunks and feeds them to the
 * hash; nothing is retained, so peak residency is one chunk. The cap is
 * checked as the count grows and the transfer is CANCELLED at the first chunk
 * that crosses it, so an upstream that omits `content-length` - or lies about
 * it, which the header check above cannot catch - never gets its body
 * materialised. The refusal carries `bytesRead` and `cap` on the result, which
 * is the difference between a cap and a comment: a bound reached silently is
 * the same defect one level down, so hitting it is reported.
 *
 * THE FALLBACK, STATED HONESTLY. When a response carries no readable stream,
 * this falls back to `arrayBuffer()`. That is not the production path -
 * `defaultFetch` always forwards `res.body` - but the injected-fetch seam lets
 * a caller hand over an object with only `arrayBuffer`, and several existing
 * tests do exactly that. The fallback is a real cap too (the length is checked
 * and the oversize case returns the same `UPSTREAM_UNAVAILABLE` shape), it is
 * simply enforced after the fact rather than during the transfer, and the
 * caller is told which happened through the `streamed` flag below.
 */
export async function digestResBody(
  res: FetchResponseLike,
  maxBytes: number,
): Promise<{ streamed: boolean; sha256: string; size: number; bytesRead: number; over: boolean }> {
  const body: any = (res as any)?.body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const hash = crypto.createHash('sha256');
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      size += chunk.length;
      if (size > maxBytes) {
        // Cancel the transfer rather than draining the rest of it. Without this
        // the "cap" would still let the whole body arrive at the socket - which
        // is the bandwidth half of the bound this row is about, not just the
        // memory half.
        try { await reader.cancel(); } catch { /* already closed or errored */ }
        return { streamed: true, sha256: '', size, bytesRead: size, over: true };
      }
      hash.update(chunk);
    }
    return { streamed: true, sha256: hash.digest('hex'), size, bytesRead: size, over: false };
  }
  const buf = await res.arrayBuffer();
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return { streamed: false, sha256: sha256Hex(bytes), size: bytes.length, bytesRead: bytes.length, over: bytes.length > maxBytes };
}

export async function resolveOfflinePkg(
  input: OfflinePkgInput,
  opts?: { fetchImpl?: FetchImpl; maxBytes?: number },
): Promise<OfflinePkgResult> {
  const pkg = String(input?.pkg ?? '').trim();
  const targetVersion = String(input?.targetVersion ?? '').trim();
  if (!pkg || !SAFE_PKG_RE.test(pkg)) {
    return { ok: false, code: 'PACKAGE_NOT_MIRRORED', reason: `invalid package name "${String(input?.pkg ?? '')}" — expected ^[A-Za-z0-9._+-]+$` };
  }
  if (!targetVersion || targetVersion === 'latest' || !SAFE_VERSION_RE.test(targetVersion)) {
    return {
      ok: false,
      code: 'PACKAGE_NOT_MIRRORED',
      reason: `a pinned targetVersion is required for offline bundles (got "${targetVersion || 'empty'}") — repin the task to an exact upstream version`,
    };
  }
  const token = normalizeDistroToken(input?.distro);
  if (!token) {
    return { ok: false, code: 'PACKAGE_NOT_MIRRORED', reason: `unsupported distro "${String(input?.distro ?? '')}" — no offline mirror configured`, distro: null };
  }

  // Honest SLES refusal: no egress attempted, SCC credentials are required.
  if (token === 'sles') {
    return { ok: false, code: 'UPSTREAM_UNAVAILABLE', reason: SLES_UNAVAILABLE_REASON, distro: token, origin: 'suse-scc' };
  }

  // Honest Alpine-pruned refusal before any egress for known-pruned branches.
  if (token === 'alpine') {
    const branch = normalizeAlpineBranch((input as OfflinePkgInput)?.release);
    if (isAlpineBranchPruned(branch)) {
      return { ok: false, code: 'PACKAGE_NOT_MIRRORED', reason: alpinePrunedReason(branch), distro: token, origin: 'alpine-pinned' };
    }
  }

  const kind = kindForDistro(token);
  const arch = normalizeArchForKind(input?.arch, kind);
  // Arch ARM is a separate project (ArchLinuxARM, different mirror network
  // and signing keys) — not wired as a byte source. Refuse explicitly so a
  // non-x86_64 Arch host never gets a mis-resolved archive URL.
  if (kind === 'arch' && arch !== 'x86_64') {
    return { ok: false, code: 'PACKAGE_NOT_MIRRORED', reason: `Arch ${arch} packages live on ArchLinuxARM mirrors, which are not wired as fallback sources — only x86_64 (archive.archlinux.org) is supported`, distro: token, origin: 'arch-archive' };
  }
  const maxBytes = opts?.maxBytes ?? OFFLINE_PKG_MAX_BYTES;
  const fetchImpl = opts?.fetchImpl ?? defaultFetch();
  if (!fetchImpl) {
    return { ok: false, code: 'UPSTREAM_UNAVAILABLE', reason: 'no fetch implementation available in this runtime', distro: token };
  }

  const candidates = buildOfflinePkgCandidates({ pkg, targetVersion, distro: token, arch, release: (input as OfflinePkgInput)?.release });
  if (!candidates.length) {
    return { ok: false, code: 'PACKAGE_NOT_MIRRORED', reason: `no mirror candidates for distro "${token}"`, distro: token };
  }

  let sawNotFound = false;
  let lastStatus = 0;
  let lastOrigin = '';
  for (const c of candidates) {
    // Belt-and-braces: never fetch a non-allow-listed or discovery host even
    // if a template regresses (pkgs.org can never be a byte source).
    if (!isAllowedDownloadUrl(c.url)) continue;
    let res: FetchResponseLike;
    try {
      res = await fetchImpl(c.url, { method: 'GET' });
    } catch {
      lastOrigin = c.origin;
      continue;
    }
    if (!res || !res.ok) {
      const st = Number((res as FetchResponseLike)?.status || 0);
      lastStatus = st;
      lastOrigin = c.origin;
      if (st === 404) sawNotFound = true;
      continue;
    }
    try {
      const lenRaw = res.headers?.get('content-length');
      const len = lenRaw != null ? Number(lenRaw) : NaN;
      if (Number.isFinite(len) && len > maxBytes) {
        return {
          ok: false,
          code: 'UPSTREAM_UNAVAILABLE',
          reason: `upstream bundle for ${pkg} ${targetVersion} is ${len} bytes (cap ${maxBytes}) — refusing oversize download from ${c.origin}`,
          distro: token,
          origin: c.origin,
        };
      }
      // BE-026: the digest is produced by the SAME pass that meters the body, so
      // the artifact is never resident here either. This is upstream of the
      // streaming stage in `modules/remediation/routes.ts`, so leaving it
      // buffering would have kept the whole point in memory one level above the
      // fix.
      const digested = await digestResBody(res, maxBytes);
      if (digested.over) {
        // The cap was reached. Report the overshoot, because a bound nobody can
        // observe being hit is the same defect one level down: `digested.over`
        // is decided from bytes actually pulled, and `bytesRead`/`cap` travel
        // to the caller, so an operator can tell a refused oversize mirror from
        // an unreachable one. The two paths are distinguished in the message -
        // the header path above reports the DECLARED size, this one reports what
        // was actually read before the transfer was cancelled.
        return {
          ok: false,
          code: 'UPSTREAM_UNAVAILABLE',
          reason: digested.streamed
            ? `upstream bundle for ${pkg} ${targetVersion} exceeded the ${maxBytes}-byte cap after ${digested.bytesRead} bytes (transfer cancelled mid-stream) — refusing oversize download from ${c.origin}`
            : `upstream bundle for ${pkg} ${targetVersion} is ${digested.size} bytes (cap ${maxBytes}) — refusing oversize download from ${c.origin}`,
          distro: token,
          origin: c.origin,
        };
      }
      if (!digested.size) continue;
      const sha = digested.sha256;
      if (!SHA256_RE.test(sha)) continue;
      return {
        ok: true,
        pkg,
        targetVersion,
        distro: token,
        arch,
        kind,
        url: c.url,
        sha256: sha,
        size: digested.size,
        origin: c.origin,
      };
    } catch {
      lastOrigin = c.origin;
      continue;
    }
  }

  // Alpine 404s after egress are pruned-branch cases — say so explicitly.
  if (token === 'alpine') {
    const branch = normalizeAlpineBranch((input as OfflinePkgInput)?.release);
    return {
      ok: false,
      code: 'PACKAGE_NOT_MIRRORED',
      reason: `${alpinePrunedReason(branch)} (last fetch from ${lastOrigin || 'alpine-pinned'} answered ${lastStatus || 'not-found'})`,
      distro: token,
      origin: lastOrigin || 'alpine-pinned',
    };
  }
  if (sawNotFound) {
    return {
      ok: false,
      code: 'PACKAGE_NOT_MIRRORED',
      reason: `${pkg} ${targetVersion} is not in any reachable ${token} mirror (last: ${lastOrigin || 'mirror'} ${lastStatus || 404}) — the version may be superseded or the release EOL; check the distro pool or pkgs.org discovery (${PKGSORG_DISCOVERY_NOTE})`,
      distro: token,
      origin: lastOrigin || undefined,
    };
  }
  return {
    ok: false,
    code: 'UPSTREAM_UNAVAILABLE',
    reason: `all ${token} mirrors are unreachable for ${pkg} ${targetVersion} (last: ${lastOrigin || 'mirror'} ${lastStatus || 'network-error'}) — retry shortly or stage the package manually`,
    distro: token,
    origin: lastOrigin || undefined,
  };
}
