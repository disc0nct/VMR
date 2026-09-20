import { describe, it, expect, vi } from 'vitest';
import crypto from 'node:crypto';
import {
  OFFLINE_PKG_ORIGINS,
  OFFLINE_PKG_ALLOWED_HOSTS,
  OFFLINE_PKG_MAX_BYTES,
  SLES_UNAVAILABLE_REASON,
  buildOfflinePkgCandidates,
  deviceDistroFromOs,
  distroBaseFor,
  isAllowedDownloadUrl,
  isAlpineBranchPruned,
  kindForDistro,
  normalizeAlpineBranch,
  normalizeArchForKind,
  normalizeDistroToken,
  resolveOfflinePkg,
  type FetchImpl,
} from './offline-pkg-sources.js';

const shaOf = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

// Stub fetch keyed by URL substring -> bytes. Anything unmapped 404s.
function stubFetch(mapped: Array<{ match: string; bytes: string }> = [], defBytes = ''): FetchImpl {
  return async (url: string) => {
    for (const m of mapped) {
      if (url.includes(m.match)) {
        const b = Buffer.from(m.bytes);
        return {
          ok: true,
          status: 200,
          headers: { get: (n: string) => (n.toLowerCase() === 'content-length' ? String(b.length) : null) },
          arrayBuffer: async () => b,
        };
      }
    }
    if (defBytes) {
      const b = Buffer.from(defBytes);
      return {
        ok: true,
        status: 200,
        headers: { get: (n: string) => (n.toLowerCase() === 'content-length' ? String(b.length) : null) },
        arrayBuffer: async () => b,
      };
    }
    return { ok: false, status: 404, headers: { get: () => null }, arrayBuffer: async () => new Uint8Array() };
  };
}

describe('offline-pkg-sources origin table', () => {
  it('covers every canonical token with the contracted kinds', () => {
    const tokens = [
      'ubuntu', 'debian', 'linuxmint', 'rhel', 'centos', 'almalinux', 'rocky-linux',
      'oracle-linux', 'fedora', 'opensuse-leap', 'opensuse-tumbleweed', 'sles', 'arch', 'alpine',
    ] as const;
    for (const t of tokens) {
      expect(OFFLINE_PKG_ORIGINS[t], t).toBeTruthy();
      expect(OFFLINE_PKG_ORIGINS[t].length).toBeGreaterThan(0);
    }
    expect(kindForDistro('ubuntu')).toBe('deb');
    expect(kindForDistro('debian')).toBe('deb');
    expect(kindForDistro('linuxmint')).toBe('deb');
    expect(kindForDistro('rhel')).toBe('rpm');
    expect(kindForDistro('centos')).toBe('rpm');
    expect(kindForDistro('almalinux')).toBe('rpm');
    expect(kindForDistro('rocky-linux')).toBe('rpm');
    expect(kindForDistro('oracle-linux')).toBe('rpm');
    expect(kindForDistro('fedora')).toBe('rpm');
    expect(kindForDistro('opensuse-leap')).toBe('rpm');
    expect(kindForDistro('opensuse-tumbleweed')).toBe('rpm');
    expect(kindForDistro('arch')).toBe('arch');
    expect(kindForDistro('alpine')).toBe('apk');
  });

  it('linuxmint resolves against the ubuntu base', () => {
    expect(distroBaseFor('linuxmint')).toBe('ubuntu');
    expect(normalizeDistroToken('Linux Mint')).toBe('linuxmint');
    const cands = buildOfflinePkgCandidates({ pkg: 'openssl', targetVersion: '3.0.14-1', distro: 'linuxmint', arch: 'x64' });
    expect(cands.length).toBeGreaterThan(0);
    expect(cands[0].url).toContain('archive.ubuntu.com');
    expect(cands[0].origin).toBe('ubuntu-archive');
  });

  it('SLES origin is SCC-gated and pkgs.org is discovery-only', () => {
    const sles = OFFLINE_PKG_ORIGINS.sles;
    expect(sles.some((o) => o.requiresScc)).toBe(true);
    for (const t of Object.keys(OFFLINE_PKG_ORIGINS) as Array<keyof typeof OFFLINE_PKG_ORIGINS>) {
      const disco = OFFLINE_PKG_ORIGINS[t].filter((o) => o.discoveryOnly);
      expect(disco.length).toBeGreaterThan(0);
      // No candidate URL may ever point at pkgs.org.
      const cands = buildOfflinePkgCandidates({ pkg: 'openssl', targetVersion: '1.0', distro: t, arch: 'x64', release: 'v3.19' });
      for (const c of cands) expect(c.url).not.toContain('pkgs.org');
    }
  });

  it('HTTPS-only allowlist: http, pkgs.org and unknown hosts rejected', () => {
    expect(isAllowedDownloadUrl('https://archive.ubuntu.com/ubuntu/pool/main/o/openssl/openssl_1_amd64.deb')).toBe(true);
    expect(isAllowedDownloadUrl('http://archive.ubuntu.com/ubuntu/pool/main/o/openssl/openssl_1_amd64.deb')).toBe(false);
    expect(isAllowedDownloadUrl('https://pkgs.org/search/?q=openssl')).toBe(false);
    expect(isAllowedDownloadUrl('https://evil.example.com/openssl.deb')).toBe(false);
    expect(isAllowedDownloadUrl('not-a-url')).toBe(false);
    expect(OFFLINE_PKG_ALLOWED_HOSTS.every((h) => !h.includes('pkgs.org'))).toBe(true);
  });
});

describe('offline-pkg-sources distro/arch normalization', () => {
  it('normalizes free-form distro strings', () => {
    expect(normalizeDistroToken('Ubuntu')).toBe('ubuntu');
    expect(normalizeDistroToken('debian 12')).toBe('debian');
    expect(normalizeDistroToken('Rocky Linux')).toBe('rocky-linux');
    expect(normalizeDistroToken('AlmaLinux 9')).toBe('almalinux');
    expect(normalizeDistroToken('Red Hat Enterprise Linux')).toBe('rhel');
    expect(normalizeDistroToken('openSUSE Leap')).toBe('opensuse-leap');
    expect(normalizeDistroToken('openSUSE Tumbleweed')).toBe('opensuse-tumbleweed');
    expect(normalizeDistroToken('SUSE Linux Enterprise Server')).toBe('sles');
    expect(normalizeDistroToken('Arch Linux')).toBe('arch');
    expect(normalizeDistroToken('Alpine')).toBe('alpine');
    expect(normalizeDistroToken('windows 11')).toBeNull();
    expect(deviceDistroFromOs('Ubuntu', '22.04')).toBe('ubuntu');
    expect(deviceDistroFromOs('Rocky Linux', '9.3')).toBe('rocky-linux');
  });

  it('normalizes arch per kind', () => {
    expect(normalizeArchForKind('x64', 'deb')).toBe('amd64');
    expect(normalizeArchForKind('x64', 'rpm')).toBe('x86_64');
    expect(normalizeArchForKind('amd64', 'rpm')).toBe('x86_64');
    expect(normalizeArchForKind('arm64', 'deb')).toBe('arm64');
    expect(normalizeArchForKind('arm64', 'rpm')).toBe('aarch64');
    expect(normalizeArchForKind('x64', 'arch')).toBe('x86_64');
    expect(normalizeArchForKind('aarch64', 'arch')).toBe('aarch64');
    expect(normalizeArchForKind('arm64', 'arch')).toBe('aarch64');
  });

  it('alpine branch pinning + pruned detection', () => {
    expect(normalizeAlpineBranch('v3.19')).toBe('v3.19');
    expect(normalizeAlpineBranch('3.20')).toBe('v3.20');
    expect(isAlpineBranchPruned('v3.20')).toBe(false);
    expect(isAlpineBranchPruned('v3.12')).toBe(true);
  });
});

describe('resolveOfflinePkg per-distro fixtures (stubbed fetch, no live network)', () => {
  const cases: Array<{ distro: string; host: string; kind: string; release?: string }> = [
    { distro: 'ubuntu', host: 'archive.ubuntu.com', kind: 'deb' },
    { distro: 'debian', host: 'deb.debian.org', kind: 'deb' },
    { distro: 'linuxmint', host: 'archive.ubuntu.com', kind: 'deb' },
    { distro: 'rhel', host: 'kojipkgs.fedoraproject.org', kind: 'rpm' },
    { distro: 'centos', host: 'vault.centos.org', kind: 'rpm' },
    { distro: 'almalinux', host: 'vault.almalinux.org', kind: 'rpm' },
    { distro: 'rocky-linux', host: 'dl.rockylinux.org', kind: 'rpm' },
    { distro: 'oracle-linux', host: 'yum.oracle.com', kind: 'rpm' },
    { distro: 'fedora', host: 'archives.fedoraproject.org', kind: 'rpm' },
    { distro: 'opensuse-leap', host: 'download.opensuse.org', kind: 'rpm' },
    { distro: 'opensuse-tumbleweed', host: 'download.opensuse.org', kind: 'rpm' },
    { distro: 'arch', host: 'archive.archlinux.org', kind: 'arch' },
    { distro: 'alpine', host: 'dl-cdn.alpinelinux.org', kind: 'apk', release: 'v3.19' },
  ];
  for (const c of cases) {
    it(`resolves ${c.distro} from ${c.host} with stubbed bytes`, async () => {
      const bytes = `FAKE-${c.distro}-openssl-1.2.3`;
      const r = await resolveOfflinePkg(
        { pkg: 'openssl', targetVersion: '1.2.3', distro: c.distro, arch: 'x64', release: c.release ?? '22.04' },
        { fetchImpl: stubFetch([], bytes) },
      );
      expect(r.ok).toBe(true);
      if (r.ok !== true) return;
      expect(r.kind).toBe(c.kind);
      expect(r.url).toContain(c.host);
      expect(r.url.startsWith('https://')).toBe(true);
      expect(r.sha256).toBe(shaOf(bytes));
      expect(r.size).toBe(Buffer.from(bytes).length);
      expect(r.origin).toBeTruthy();
    });
  }

  it('SLES returns an explicit SCC failure without any fetch', async () => {
    const spy = vi.fn(async () => ({ ok: false, status: 500, headers: { get: () => null }, arrayBuffer: async () => new Uint8Array() }));
    const r = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '1.2.3', distro: 'sles', arch: 'x86_64' },
      { fetchImpl: spy as unknown as FetchImpl },
    );
    expect(r.ok).toBe(false);
    if (r.ok !== false) return;
    expect(r.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(r.reason).toContain('SCC');
    expect(r.reason).toBe(SLES_UNAVAILABLE_REASON);
    expect(spy).not.toHaveBeenCalled();
  });

  it('Alpine pruned branch returns an explicit reason without egress', async () => {
    const spy = vi.fn(async () => ({ ok: false, status: 500, headers: { get: () => null }, arrayBuffer: async () => new Uint8Array() }));
    const r = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '1.2.3', distro: 'alpine', arch: 'x86_64', release: 'v3.12' },
      { fetchImpl: spy as unknown as FetchImpl },
    );
    expect(r.ok).toBe(false);
    if (r.ok !== false) return;
    expect(r.code).toBe('PACKAGE_NOT_MIRRORED');
    expect(r.reason).toMatch(/pruned/i);
    expect(r.reason).toContain('v3.12');
    expect(spy).not.toHaveBeenCalled();
  });

  it('Alpine 404s after egress are reported as pruned, not generic', async () => {
    const r = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '9.9.9', distro: 'alpine', arch: 'x86_64', release: 'v3.19' },
      { fetchImpl: stubFetch() },
    );
    expect(r.ok).toBe(false);
    if (r.ok !== false) return;
    expect(r.code).toBe('PACKAGE_NOT_MIRRORED');
    expect(r.reason).toMatch(/pruned/i);
  });

  it('Arch non-x86_64 refuses explicitly without egress (ArchLinuxARM not wired)', async () => {
    const spy = vi.fn(async () => ({ ok: false, status: 500, headers: { get: () => null }, arrayBuffer: async () => new Uint8Array() }));
    const r = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '3.0.14-1', distro: 'arch', arch: 'aarch64' },
      { fetchImpl: spy as unknown as FetchImpl },
    );
    expect(r.ok).toBe(false);
    if (r.ok !== false) return;
    expect(r.code).toBe('PACKAGE_NOT_MIRRORED');
    expect(r.reason).toMatch(/ArchLinuxARM/i);
    expect(spy).not.toHaveBeenCalled();
  });

  it('Arch x86_64 candidate URL carries the normalized arch suffix', () => {
    const cands = buildOfflinePkgCandidates({ pkg: 'openssl', targetVersion: '3.0.14-1', distro: 'arch', arch: 'amd64' });
    expect(cands.length).toBeGreaterThan(0);
    expect(cands[0].url).toContain('-x86_64.pkg.tar.zst');
  });

  it('unknown distro and invalid inputs use the existing taxonomy', async () => {
    const unk = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '1.0', distro: 'windows', arch: 'x64' },
      { fetchImpl: stubFetch([], 'x') },
    );
    expect(unk.ok).toBe(false);
    if (unk.ok === false) expect(unk.code).toBe('PACKAGE_NOT_MIRRORED');

    const badPkg = await resolveOfflinePkg(
      { pkg: 'evil;rm', targetVersion: '1.0', distro: 'ubuntu', arch: 'x64' },
      { fetchImpl: stubFetch([], 'x') },
    );
    expect(badPkg.ok).toBe(false);

    const latest = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: 'latest', distro: 'ubuntu', arch: 'x64' },
      { fetchImpl: stubFetch([], 'x') },
    );
    expect(latest.ok).toBe(false);
    if (latest.ok === false) expect(latest.reason).toMatch(/pinned/i);
  });

  it('404-then-success: a 404 first candidate falls through to the next mirror in order', async () => {
    // The old stubFetch([], bytes) answered 200 for ANY url, so ordering was
    // never exercised. Here the first ubuntu candidate (pool/main) 404s and
    // the second (pool/universe) succeeds - the resolver must skip and win.
    const bytes = 'FAKE-ubuntu-ordering-1.2.3';
    const seen: string[] = [];
    const fetchImpl: FetchImpl = async (url: string) => {
      seen.push(url);
      if (url.includes('/pool/main/')) {
        return { ok: false, status: 404, headers: { get: () => null }, arrayBuffer: async () => new Uint8Array() };
      }
      const b = Buffer.from(bytes);
      return {
        ok: true,
        status: 200,
        headers: { get: (n: string) => (n.toLowerCase() === 'content-length' ? String(b.length) : null) },
        arrayBuffer: async () => b,
      };
    };
    const r = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '1.2.3', distro: 'ubuntu', arch: 'x64' },
      { fetchImpl },
    );
    expect(r.ok).toBe(true);
    if (r.ok !== true) return;
    expect(r.sha256).toBe(shaOf(bytes));
    expect(r.url).toContain('/pool/universe/');
    expect(seen.length).toBeGreaterThanOrEqual(2);
    expect(seen[0]).toContain('/pool/main/');
  });

  it('all-404 maps to PACKAGE_NOT_MIRRORED; size cap maps to UPSTREAM_UNAVAILABLE', async () => {
    const miss = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '0.0.0-missing', distro: 'ubuntu', arch: 'x64' },
      { fetchImpl: stubFetch() },
    );
    expect(miss.ok).toBe(false);
    if (miss.ok === false) expect(miss.code).toBe('PACKAGE_NOT_MIRRORED');

    const big: FetchImpl = async () => ({
      ok: true,
      status: 200,
      headers: { get: (n: string) => (n.toLowerCase() === 'content-length' ? String(OFFLINE_PKG_MAX_BYTES + 1) : null) },
      arrayBuffer: async () => new Uint8Array(),
    });
    const over = await resolveOfflinePkg(
      { pkg: 'openssl', targetVersion: '1.0', distro: 'ubuntu', arch: 'x64' },
      { fetchImpl: big },
    );
    expect(over.ok).toBe(false);
    if (over.ok === false) expect(over.code).toBe('UPSTREAM_UNAVAILABLE');
  });
});
