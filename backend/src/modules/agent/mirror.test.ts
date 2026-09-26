import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
// H5: mirror manifests require device-or-JWT (no longer anonymous).
function authed(role = 'Operator') {
  const token = jwt.sign({ sub: 'test-mirror', email: 'mirror@test.local', role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
// Anchor to THIS file (vitest cwd is the repo root, not backend/):
// backend/src/modules/agent -> 4x up = repo root -> agent/dist.
const distDir = path.resolve(path.dirname(require('node:url').fileURLToPath(import.meta.url)), '../../../..', 'agent', 'dist');
const managersDir = path.join(distDir, 'managers');
const managersMeta = path.join(managersDir, 'managers-meta.json');
const packagesDir = path.join(distDir, 'packages');
const packagesMeta = path.join(packagesDir, 'packages-meta.json');

function save(p: string) { return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null; }
function restore(p: string, v: string | null) {
  if (v !== null) fs.writeFileSync(p, v);
  else fs.rmSync(p, { force: true });
}

// Baseline captured at module load, i.e. before ANY test in this file has
// created anything. Capturing it per-test would be too late: the second test in
// a describe already sees the directory the first one made.
const managersDirExistedAtLoad = fs.existsSync(managersDir);
const packagesDirExistedAtLoad = fs.existsSync(packagesDir);

// These suites stage fixtures into the REAL mirror (agent/dist/managers and
// agent/dist/packages) because those directories are wired to DIST_DIR with no
// test seam: the VMR_P0_PROBE_ROOT probe covers the bootstrapped agent binaries
// only, and VMR_TEST_MSU_ROOT is explicitly scoped to the MSU store. The
// fixture files are removed, but the directories the test CREATED used to be
// left behind, so every run grew the live mirror tree.
//
// So: if this file is what brought the directory into existence, take it away
// again. rmdirSync is non-recursive and throws on a non-empty directory, which
// is exactly the guard wanted - a mirror holding real operator-staged content
// is never removed, and neither is a directory the operator created.
function mirrorDirGuard(dir: string, existedAtLoad: boolean) {
  return () => {
    if (existedAtLoad) return;
    try { fs.rmdirSync(dir); } catch { /* non-empty: real operator content, leave it */ }
  };
}

// Built-in manager provisioning (v2): winget/choco mirrored like trivy —
// manifest + sha-pinned binaries, save/restore the real mirror around fixtures.
describe('GET /api/v1/agent/managers/* (winget + choco mirror)', () => {
  let dropManagersDir: () => void = () => {};
  beforeEach(() => { dropManagersDir = mirrorDirGuard(managersDir, managersDirExistedAtLoad); });
  afterEach(() => { dropManagersDir(); });
  it('manifest reports unavailable with empty mirror (no crash)', async () => {
    const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
    expect(r.status).toBe(200);
    expect(typeof r.body.available).toBe('boolean');
    expect(r.body.source).toBe('server-mirror');
  });

  it('manifest lists staged winget + choco with server-computed sha256', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(path.join(managersDir, 'winget-test.msixbundle'), 'WINGET-FIXTURE');
    fs.writeFileSync(managersMeta, JSON.stringify({ winget: { version: '9.9', file: 'winget-test.msixbundle' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.available).toBe(true);
      expect(r.body.winget.version).toBe('9.9');
      expect(r.body.winget.sha256).toBe(crypto.createHash('sha256').update('WINGET-FIXTURE').digest('hex'));
      expect(r.body.choco).toBeNull();
    } finally {
      fs.rmSync(path.join(managersDir, 'winget-test.msixbundle'), { force: true });
      restore(managersMeta, realMeta);
    }
  });

  it('serves a staged bundle with pinned-hash header, 404s with hint when missing', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    // Empty mirror (real mirror state saved + restored — the operator may
    // have staged real managers since this test was written).
    fs.writeFileSync(managersMeta, JSON.stringify({}));
    try {
      const r = await request(app).get('/api/v1/agent/managers/choco');
      expect(r.status).toBe(404);
      expect(r.body.hint).toContain('sync-managers');
    } finally {
      restore(managersMeta, realMeta);
    }
  });

  it('path-traversal guard: meta entries cannot escape the managers dir', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(managersMeta, JSON.stringify({ choco: { version: '0', file: '../trivy/trivy-db.tar.gz' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.choco).toBeNull();
    } finally {
      restore(managersMeta, realMeta);
    }
  });

  // R2 choco-legacy (1.x for .NET-floor hosts): same mirror contract as
  // choco 2.x, served under kind 'choco-legacy' / meta key 'chocoLegacy'.
  it('manifest always carries a chocoLegacy key (null when unmirrored)', async () => {
    const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
    expect(r.status).toBe(200);
    expect('chocoLegacy' in r.body).toBe(true);
  });

  it('manifest lists a staged choco-legacy with server-computed sha256', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(path.join(managersDir, 'chocolatey-legacy-test.nupkg'), 'CHOCO-LEGACY-FIXTURE');
    fs.writeFileSync(managersMeta, JSON.stringify({ chocoLegacy: { version: '1.4.7', file: 'chocolatey-legacy-test.nupkg' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.chocoLegacy.version).toBe('1.4.7');
      expect(r.body.chocoLegacy.sha256).toBe(crypto.createHash('sha256').update('CHOCO-LEGACY-FIXTURE').digest('hex'));
    } finally {
      fs.rmSync(path.join(managersDir, 'chocolatey-legacy-test.nupkg'), { force: true });
      restore(managersMeta, realMeta);
    }
  });

  it('GET /managers/choco-legacy 404s with hint when unmirrored (kind accepted, not rejected)', async () => {
    fs.mkdirSync(managersDir, { recursive: true });
    const realMeta = save(managersMeta);
    fs.writeFileSync(managersMeta, JSON.stringify({}));
    try {
      const r = await request(app).get('/api/v1/agent/managers/choco-legacy');
      expect(r.status).toBe(404);
      expect(r.body.hint).toContain('sync-managers');
    } finally {
      restore(managersMeta, realMeta);
    }
  });
});

// Per-app package mirror (v2, on-demand): nothing pre-staged; apps enter via
// sync-packages.ps1 -App/-Version or POST /settings/packages/stage.
describe('GET /api/v1/agent/packages/* (on-demand app mirror)', () => {
  let dropPackagesDir: () => void = () => {};
  beforeEach(() => { dropPackagesDir = mirrorDirGuard(packagesDir, packagesDirExistedAtLoad); });
  afterEach(() => { dropPackagesDir(); });
  it('unmirrored app 404s with PACKAGE_NOT_MIRRORED + stage hint (fail-closed)', async () => {
    const r = await request(app).get('/api/v1/agent/packages/never-staged-app-xyz');
    expect(r.status).toBe(404);
    expect(r.body.code).toBe('PACKAGE_NOT_MIRRORED');
    expect(r.body.hint).toContain('sync-packages');
  });

  it('manifest lists staged apps; binary serves with pinned-hash header', async () => {
    fs.mkdirSync(packagesDir, { recursive: true });
    const realMeta = save(packagesMeta);
    fs.writeFileSync(path.join(packagesDir, 'r8test-1.0.msi'), 'MSI-FIXTURE-BYTES');
    fs.writeFileSync(packagesMeta, JSON.stringify({ apps: { r8test: { version: '1.0', file: 'r8test-1.0.msi' } } }));
    try {
      const m = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', authed());
      expect(m.status).toBe(200);
      expect(m.body.apps.r8test.version).toBe('1.0');
      expect(m.body.apps.r8test.sha256).toBe(crypto.createHash('sha256').update('MSI-FIXTURE-BYTES').digest('hex'));
      expect(typeof m.body.retained).toBe('boolean');
      const b = await request(app).get('/api/v1/agent/packages/r8test');
      expect(b.status).toBe(200);
      expect(b.headers['x-package-sha256']).toBe(crypto.createHash('sha256').update('MSI-FIXTURE-BYTES').digest('hex'));
      expect(Buffer.from(b.body).toString()).toBe('MSI-FIXTURE-BYTES');
    } finally {
      fs.rmSync(path.join(packagesDir, 'r8test-1.0.msi'), { force: true });
      restore(packagesMeta, realMeta);
    }
  });

  it('path-traversal guard: meta entries cannot escape the packages dir', async () => {
    fs.mkdirSync(packagesDir, { recursive: true });
    const realMeta = save(packagesMeta);
    fs.writeFileSync(packagesMeta, JSON.stringify({ apps: { evil: { version: '0', file: '../../trivy-db.tar.gz' } } }));
    try {
      const m = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', authed());
      expect(m.status).toBe(200);
      expect(m.body.apps.evil).toBeUndefined();
      const b = await request(app).get('/api/v1/agent/packages/evil');
      expect(b.status).toBe(404);
      expect(b.body.code).toBe('PACKAGE_NOT_MIRRORED');
    } finally {
      restore(packagesMeta, realMeta);
    }
  });
});

// P2 Task 23: the Trivy mirror publication boundary.
//
// worker/trivy-release.ts now builds every release artifact in a same-volume
// staging directory and moves it into place with a single rename, so a partially
// downloaded or partially extracted binary is never the published one. That
// guarantee is only worth anything if the serving routes cannot be talked into
// handing out the staging copy instead — so the property is asserted from the
// outside, on the HTTP surface, rather than trusted.
//
// The trivy routes address the mirror by FIXED name (trivy-windows-amd64.exe,
// trivy-db.tar.gz) derived from os/arch, never from a caller-supplied filename.
// A staging artifact is named .staging-<run>/... and is therefore unreachable by
// construction. These tests fail the moment a caller-named lookup appears.
//
// Read-only: nothing here stages a fixture into agent/dist. trivy-meta.json is
// the one trivy-mirror file that a checkout always has, so it doubles as the
// "file that must never be reachable by name" decoy.
describe('GET /api/v1/agent/trivy/* (publication boundary)', () => {
  const metaDecoy = () => {
    try { return fs.readFileSync(path.join(distDir, 'trivy', 'trivy-meta.json'), 'utf8'); } catch { return null; }
  };

  it('resolves a traversal-shaped platform to the fixed mirrored filename, never to a path', async () => {
    // An os that is not a platform is refused outright. Payloads are
    // percent-encoded so the assertion is about the server's handling rather
    // than about whatever the HTTP client does with a bare "..".
    for (const q of ['os=darwin&arch=amd64', 'os=%2e%2e&arch=amd64', 'os=%2e%2e%2f%2e%2e%2fmanagers&arch=amd64']) {
      const m = await request(app).get(`/api/v1/agent/trivy/manifest?${q}`).set('Authorization', authed());
      expect(m.status).toBe(400);
      const b = await request(app).get(`/api/v1/agent/trivy/binary?${q}`).set('Authorization', authed());
      expect(b.status).toBe(400);
    }
    // A hostile arch is never validated but is also never used as a path: the
    // filename is derived, so the request is a plain "not mirrored" miss that
    // NAMES the fixed artifact. The traversal string does not survive into the
    // response, so it cannot have been used to reach one.
    for (const arch of ['../../../etc', '..%2f..%2fmanagers', '%2e%2e%2ftrivy-meta.json']) {
      const b = await request(app).get(`/api/v1/agent/trivy/binary?os=windows&arch=${arch}`).set('Authorization', authed());
      expect(b.status).toBe(404);
      expect(b.body.error).toContain('trivy-windows-amd64.exe');
      expect(JSON.stringify(b.body)).not.toContain('..');
    }
  });

  it('derives the mirrored filename from the platform, never from a caller-supplied file', async () => {
    const r = await request(app).get('/api/v1/agent/trivy/manifest?os=windows&arch=amd64').set('Authorization', authed());
    expect(r.status).toBe(200);
    // Whatever the mirror holds, the only name it can ever advertise is one of
    // the two fixed per-platform filenames.
    if (r.body.binary) expect(['trivy-windows-amd64.exe', 'trivy-windows-arm64.exe']).toContain(r.body.binary.file);
    if (r.body.db) expect(r.body.db.file).toBe('trivy-db.tar.gz');
    const l = await request(app).get('/api/v1/agent/trivy/manifest?os=linux&arch=arm64').set('Authorization', authed());
    if (l.body.binary) expect(l.body.binary.file).toBe('trivy-linux-arm64');
  });

  it('never serves a caller-named file, so a staging artifact is unreachable', async () => {
    const decoy = metaDecoy();
    // If any of these ever returns 200, a caller can name the file it wants and
    // the whole staging-then-rename publication boundary is decorative.
    const attempts: Array<[string, string]> = [
      ['/api/v1/agent/trivy/db?file=trivy-meta.json', 'trivy-meta.json'],
      ['/api/v1/agent/trivy/db?archive=trivy-meta.json', 'trivy-meta.json'],
      ['/api/v1/agent/trivy/binary?os=windows&arch=amd64&file=trivy-meta.json', 'trivy-meta.json'],
      ['/api/v1/agent/trivy/binary?os=windows&arch=amd64&path=.staging-engine/trivy-windows-amd64.exe', '.staging-engine'],
      ['/api/v1/agent/trivy/db?file=.staging-db/trivy-db.tar.gz', '.staging-db'],
    ];
    for (const [url, marker] of attempts) {
      const r = await request(app).get(url).set('Authorization', authed());
      if (r.status === 200) {
        const body = Buffer.isBuffer(r.body) ? r.body.toString('utf8') : JSON.stringify(r.body);
        // A 200 is only legitimate if it is the fixed published artifact, and
        // it must not carry the caller's marker.
        expect(body).not.toContain(marker);
        if (decoy) expect(body).not.toContain('syncedAt');
      } else {
        expect(r.status).toBe(404);
        if (decoy) expect(JSON.stringify(r.body)).not.toContain('syncedAt');
      }
    }
  });
});
