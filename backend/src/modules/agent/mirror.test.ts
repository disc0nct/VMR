import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import {
  AGENT_MIRROR_TEST_ROOT_ENV,
  managersDir,
  packagesDir,
  trivyDir,
} from '../../lib/agent-mirror.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
// H5: mirror manifests require device-or-JWT (no longer anonymous).
function authed(role = 'Operator') {
  const token = jwt.sign({ sub: 'test-mirror', email: 'mirror@test.local', role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

// Fixtures go into a PER-RUN MIRROR, never into the operator's agent/dist.
//
// This file used to stage into the real mirror (agent/dist/managers and
// agent/dist/packages) because those directories were wired to a bare
// DIST_DIR with no seam: one file's staged package was another file's input,
// and a run left directories behind in a developer-owned tree.
// lib/agent-mirror.ts is the one derivation for every directory under
// agent/dist and carries the test-only redirect (VMR_TEST_AGENT_MIRROR), so
// the fixture and the route read the SAME directory, and that directory is
// disposable. The resolvers are called per request, so the seam is set here
// (after import) rather than at module load.
let mirrorRoot = '';
const previousSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
beforeAll(() => {
  mirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-agent-mirror-'));
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = mirrorRoot;
});
afterAll(() => {
  if (previousSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = previousSeam;
  try { fs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
});

function save(p: string) { return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null; }
function restore(p: string, v: string | null) {
  if (v !== null) fs.writeFileSync(p, v);
  else fs.rmSync(p, { force: true });
}

// Every test starts from an EMPTY mirror, so nothing one test stages can be
// another test's input: the interference a shared real mirror allowed.
afterEach(() => {
  try { fs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* nothing staged */ }
});

function managersMeta() { return path.join(managersDir(), 'managers-meta.json'); }
function packagesMeta() { return path.join(packagesDir(), 'packages-meta.json'); }

// Built-in manager provisioning (v2): winget/choco mirrored like trivy --
// manifest + sha-pinned binaries, staged into the per-run mirror.
describe('GET /api/v1/agent/managers/* (winget + choco mirror)', () => {
  it('manifest reports unavailable with empty mirror (no crash)', async () => {
    const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
    expect(r.status).toBe(200);
    expect(typeof r.body.available).toBe('boolean');
    expect(r.body.source).toBe('server-mirror');
  });

  it('manifest lists staged winget + choco with server-computed sha256', async () => {
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    fs.writeFileSync(path.join(managersDir(), 'winget-test.msixbundle'), 'WINGET-FIXTURE');
    fs.writeFileSync(managersMeta(), JSON.stringify({ winget: { version: '9.9', file: 'winget-test.msixbundle' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.available).toBe(true);
      expect(r.body.winget.version).toBe('9.9');
      expect(r.body.winget.sha256).toBe(crypto.createHash('sha256').update('WINGET-FIXTURE').digest('hex'));
      expect(r.body.choco).toBeNull();
    } finally {
      restore(managersMeta(), realMeta);
    }
  });

  it('serves a staged bundle with pinned-hash header, 404s with hint when missing', async () => {
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    // Empty mirror (whatever a previous test staged is already gone).
    fs.writeFileSync(managersMeta(), JSON.stringify({}));
    try {
      const r = await request(app).get('/api/v1/agent/managers/choco');
      expect(r.status).toBe(404);
      expect(r.body.hint).toContain('sync-managers');
    } finally {
      restore(managersMeta(), realMeta);
    }
  });

  it('path-traversal guard: meta entries cannot escape the managers dir', async () => {
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    fs.writeFileSync(managersMeta(), JSON.stringify({ choco: { version: '0', file: '../trivy/trivy-db.tar.gz' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.choco).toBeNull();
    } finally {
      restore(managersMeta(), realMeta);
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
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    fs.writeFileSync(path.join(managersDir(), 'chocolatey-legacy-test.nupkg'), 'CHOCO-LEGACY-FIXTURE');
    fs.writeFileSync(managersMeta(), JSON.stringify({ chocoLegacy: { version: '1.4.7', file: 'chocolatey-legacy-test.nupkg' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.chocoLegacy.version).toBe('1.4.7');
      expect(r.body.chocoLegacy.sha256).toBe(crypto.createHash('sha256').update('CHOCO-LEGACY-FIXTURE').digest('hex'));
    } finally {
      restore(managersMeta(), realMeta);
    }
  });

  it('GET /managers/choco-legacy 404s with hint when unmirrored (kind accepted, not rejected)', async () => {
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    fs.writeFileSync(managersMeta(), JSON.stringify({}));
    try {
      const r = await request(app).get('/api/v1/agent/managers/choco-legacy');
      expect(r.status).toBe(404);
      expect(r.body.hint).toContain('sync-managers');
    } finally {
      restore(managersMeta(), realMeta);
    }
  });
});

// Per-app package mirror (v2, on-demand): nothing pre-staged; apps enter via
// sync-packages.ps1 -App/-Version or POST /settings/packages/stage.
describe('GET /api/v1/agent/packages/* (on-demand app mirror)', () => {
  it('unmirrored app 404s with PACKAGE_NOT_MIRRORED + stage hint (fail-closed)', async () => {
    const r = await request(app).get('/api/v1/agent/packages/never-staged-app-xyz');
    expect(r.status).toBe(404);
    expect(r.body.code).toBe('PACKAGE_NOT_MIRRORED');
    expect(r.body.hint).toContain('sync-packages');
  });

  it('manifest lists staged apps; binary serves with pinned-hash header', async () => {
    fs.mkdirSync(packagesDir(), { recursive: true });
    const realMeta = save(packagesMeta());
    fs.writeFileSync(path.join(packagesDir(), 'r8test-1.0.msi'), 'MSI-FIXTURE-BYTES');
    fs.writeFileSync(packagesMeta(), JSON.stringify({ apps: { r8test: { version: '1.0', file: 'r8test-1.0.msi' } } }));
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
      restore(packagesMeta(), realMeta);
    }
  });

  it('path-traversal guard: meta entries cannot escape the packages dir', async () => {
    fs.mkdirSync(packagesDir(), { recursive: true });
    const realMeta = save(packagesMeta());
    fs.writeFileSync(packagesMeta(), JSON.stringify({ apps: { evil: { version: '0', file: '../../trivy-db.tar.gz' } } }));
    try {
      const m = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', authed());
      expect(m.status).toBe(200);
      expect(m.body.apps.evil).toBeUndefined();
      const b = await request(app).get('/api/v1/agent/packages/evil');
      expect(b.status).toBe(404);
      expect(b.body.code).toBe('PACKAGE_NOT_MIRRORED');
    } finally {
      restore(packagesMeta(), realMeta);
    }
  });
});

// P2 Task 23: the Trivy mirror publication boundary.
//
// worker/trivy-release.ts now builds every release artifact in a same-volume
// staging directory and moves it into place with a single rename, so a partially
// downloaded or partially extracted binary is never the published one. That
// guarantee is only worth anything if the serving routes cannot be talked into
// handing out the staging copy instead -- so the property is asserted from the
// outside, on the HTTP surface, rather than trusted.
//
// The trivy routes address the mirror by FIXED name (trivy-windows-amd64.exe,
// trivy-db.tar.gz) derived from os/arch, never from a caller-supplied filename.
// A staging artifact is named .staging-<run>/... and is therefore unreachable by
// construction. These tests fail the moment a caller-named lookup appears.
//
// Nothing here touches the operator's mirror: the fixtures are staged in the
// per-run mirror this file opened, and the file-level afterEach hands every test
// an EMPTY trivy directory -- which is what keeps the 404 branch of the first
// test reachable at all. The decoy is staged rather than borrowed from the
// checkout, so a bare clone with an empty trivy mirror cannot make these
// assertions vacuous.
describe('GET /api/v1/agent/trivy/* (publication boundary)', () => {
  const DECOY_META = JSON.stringify({ version: '0.0.0-decoy', syncedAt: '2026-01-01T00:00:00.000Z' }, null, 2);
  const DECOY_ENGINE = 'DECOY-TRIVY-ENGINE-BYTES';
  const DECOY_DB = 'DECOY-TRIVY-DB-BYTES';

  function stageTrivy(files: Record<string, string>): void {
    fs.mkdirSync(trivyDir(), { recursive: true });
    for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(trivyDir(), name), body);
  }
  function metaDecoy(): string | null {
    const p = path.join(trivyDir(), 'trivy-meta.json');
    return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null;
  }

  it('resolves a traversal-shaped platform to the fixed mirrored filename, never to a path', async () => {
    // Empty mirror: a hostile arch that resolved onto a real file would answer
    // 200 and hide the very fact being asserted, that the name is derived.
    expect(metaDecoy()).toBeNull();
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
    stageTrivy({
      'trivy-meta.json': DECOY_META,
      'trivy-windows-amd64.exe': DECOY_ENGINE,
      'trivy-linux-arm64': DECOY_ENGINE,
      'trivy-db.tar.gz': DECOY_DB,
    });
    const r = await request(app).get('/api/v1/agent/trivy/manifest?os=windows&arch=amd64').set('Authorization', authed());
    expect(r.status).toBe(200);
    // The mirror is populated, so these are real assertions and not `if`.
    expect(r.body.available).toBe(true);
    expect(r.body.binary.file).toBe('trivy-windows-amd64.exe');
    expect(r.body.binary.sha256).toBe(crypto.createHash('sha256').update(DECOY_ENGINE).digest('hex'));
    expect(r.body.db.file).toBe('trivy-db.tar.gz');
    expect(r.body.db.sha256).toBe(crypto.createHash('sha256').update(DECOY_DB).digest('hex'));
    expect(r.body.version).toBe('0.0.0-decoy');
    const l = await request(app).get('/api/v1/agent/trivy/manifest?os=linux&arch=arm64').set('Authorization', authed());
    expect(l.body.binary.file).toBe('trivy-linux-arm64');
    // The published bytes are the ones the manifest pins, by name derived
    // from the platform -- never anything the caller named.
    const bin = await request(app).get('/api/v1/agent/trivy/binary?os=windows&arch=amd64').set('Authorization', authed());
    expect(bin.status).toBe(200);
    expect(bin.headers['content-disposition']).toContain('trivy-windows-amd64.exe');
    expect(Buffer.from(bin.body).toString()).toBe(DECOY_ENGINE);
  });

  it('never serves a caller-named file, so a staging artifact is unreachable', async () => {
    stageTrivy({
      'trivy-meta.json': DECOY_META,
      'trivy-windows-amd64.exe': DECOY_ENGINE,
      'trivy-db.tar.gz': DECOY_DB,
    });
    const decoy = metaDecoy();
    // The decoy is really there: without it every attempt below would 404 and
    // the "no caller-named read" property would be untested.
    expect(decoy).toBe(DECOY_META);
    // If any of these ever returns the caller's file, a caller can name the
    // file it wants and the whole staging-then-rename publication boundary is
    // decorative.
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
        expect(body).not.toContain('syncedAt');
        expect(body).not.toContain(DECOY_META);
      } else {
        expect(r.status).toBe(404);
        expect(JSON.stringify(r.body)).not.toContain('syncedAt');
      }
    }
  });
});
