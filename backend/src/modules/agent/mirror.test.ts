import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import {
  AGENT_MIRROR_TEST_ROOT_ENV,
  managersDir,
  packagesDir,
  trivyDir,
} from '../../lib/agent-mirror.js';
import { MIN_USABLE_TRIVY_ENGINE_BYTES } from './routes.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
// H5: mirror manifests require device-or-JWT (no longer anonymous).
function authed(role = 'Operator') {
  const token = jwt.sign({ sub: 'test-mirror', email: 'mirror@test.local', role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
// New tests mint their token with the SHARED helper rather than the per-file
// constant above: a per-file `process.env.JWT_SECRET || '<default>'` only works
// by accident of the gitignored backend/.env, and the helper's subject really
// exists (tests/setup-test-identities.ts seeds the catalogue before every
// file). The legacy `authed()` above is left as-is for its existing callers.
function authedHelper() {
  return testBearer('Operator', 't_default', 'test-mirror');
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

  // Linux osquery .debs (air-gapped): Debian/Ubuntu main carry no osquery
  // package, so the mirror is the only source that works without an operator
  // signing key. The manifest nests them by arch; the agent picks GOARCH.
  it('manifest lists staged Linux osquery .debs per arch with server-computed sha256', async () => {
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    fs.writeFileSync(path.join(managersDir(), 'osquery-test-amd64.deb'), 'OSQUERY-AMD64-FIXTURE');
    fs.writeFileSync(managersMeta(), JSON.stringify({ osqueryAmd64: { version: '5.12.1', file: 'osquery-test-amd64.deb' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
      expect(r.status).toBe(200);
      expect(r.body.osquery.amd64.version).toBe('5.12.1');
      expect(r.body.osquery.amd64.sha256).toBe(crypto.createHash('sha256').update('OSQUERY-AMD64-FIXTURE').digest('hex'));
      // An unmirrored arch is null, not an invented entry.
      expect(r.body.osquery.arm64).toBeNull();
      // The Windows entries are unaffected by the Linux block.
      expect(r.body.choco).toBeNull();
    } finally {
      restore(managersMeta(), realMeta);
    }
  });

  it('serves the mirrored osquery .deb under its kind with the pinned hash header', async () => {
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    fs.writeFileSync(path.join(managersDir(), 'osquery-test-amd64.deb'), 'OSQUERY-AMD64-FIXTURE');
    fs.writeFileSync(managersMeta(), JSON.stringify({ osqueryAmd64: { version: '5.12.1', file: 'osquery-test-amd64.deb' } }));
    try {
      const r = await request(app).get('/api/v1/agent/managers/osquery-amd64');
      expect(r.status).toBe(200);
      expect(String(r.headers['x-manager-sha256'])).toBe(
        crypto.createHash('sha256').update('OSQUERY-AMD64-FIXTURE').digest('hex'),
      );
    } finally {
      restore(managersMeta(), realMeta);
    }
  });

  it('404s an unmirrored osquery arch instead of serving another arch', async () => {
    fs.mkdirSync(managersDir(), { recursive: true });
    const realMeta = save(managersMeta());
    fs.writeFileSync(managersMeta(), JSON.stringify({}));
    try {
      const r = await request(app).get('/api/v1/agent/managers/osquery-arm64');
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
  // The engine fixture must clear MIN_USABLE_TRIVY_ENGINE_BYTES, or these tests
  // would be asserting the publication boundary of an artifact the server now
  // (correctly) refuses to call a scanner. The digest assertions below are over
  // these exact bytes, so making the fixture realistic does not soften them.
  const DECOY_ENGINE = Buffer.alloc(MIN_USABLE_TRIVY_ENGINE_BYTES + 4096, 0x54);
  const DECOY_DB = 'DECOY-TRIVY-DB-BYTES';

  function stageTrivy(files: Record<string, string | Buffer>): void {
    fs.mkdirSync(trivyDir(), { recursive: true });
    for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(trivyDir(), name), body);
  }
  function metaDecoy(): string | null {
    const p = path.join(trivyDir(), 'trivy-meta.json');
    return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null;
  }

  it('an unmirrored DB names the writer that CAN seed it, not a script that cannot', async () => {
    // POSITIVE CONTROL, in this same test. The seed is really stageable and
    // really served, so the 404 below is the missing-artifact branch of a
    // route that EXISTS. Without it, every assertion about the hint would also
    // pass against a route deleted outright - the "no hint" shape of an
    // unfailable test.
    stageTrivy({ 'trivy-db.tar.gz': DECOY_DB });
    const served = await request(app).get('/api/v1/agent/trivy/db').set('Authorization', authedHelper());
    expect(served.status).toBe(200);
    expect(Buffer.from(served.body).equals(Buffer.from(DECOY_DB))).toBe(true);

    // Now take it away. Same route, same auth, one artifact missing.
    fs.rmSync(path.join(trivyDir(), 'trivy-db.tar.gz'), { force: true });
    const r = await request(app).get('/api/v1/agent/trivy/db').set('Authorization', authedHelper());
    expect(r.status).toBe(404);
    expect(r.body.code).toBe('TRIVY_DB_SEED_NOT_MIRRORED');
    // The hint must name the route that actually seeds the DB
    // (settings/trivy/check -> syncTrivyDbIfStale).
    expect(r.body.hint).toContain('/settings/trivy/check');
    // And must NOT send an operator to scripts/sync-trivy.ps1. That script's
    // trivy-db URL is a hard 404 for every version (the trivy-db repo's newest
    // release is v1-end-of-support, 2023, zero assets), so a hint naming it
    // sends the operator to re-run a command that cannot fix this. This is the
    // assertion that goes red if the stale hint ever comes back.
    expect(r.body.hint).not.toContain('sync-trivy');
    // The preconditions are part of the remedy, not decoration: the worker's
    // refreshDbSeed REFUSES without a staged engine.
    expect(r.body.hint).toContain('trivy_auto_update_db');
  });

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
    expect(Buffer.from(bin.body).equals(DECOY_ENGINE)).toBe(true);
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

// P2 Task 27 (AG-026): a mirrored engine is a CAPABILITY claim, and file
// existence is not evidence for one.
//
// The trivy binary is a statically linked Go executable measured in tens of
// megabytes. The mirror manifest used to answer `available: true` for any file
// at the derived name, at any size, and it answered with a sha256 computed over
// those same bytes. So a 0-byte engine - an interrupted `curl -o`, a partial
// sync, an operator's placeholder - produced a manifest the agent would
// download, a download that MATCHED its own pin, and the agent's own words:
// "scanner is ready". The host was then recorded as scanning, with no scanner.
// Nothing anywhere failed, which is what makes it worth a gate.
//
// The two rules under test:
//   1. the manifest and the stream are ONE decision (they cannot disagree), and
//   2. the decision is a size floor, not `existsSync`.
//
// Everything is staged in the per-run mirror opened in this file's beforeAll
// (VMR_TEST_AGENT_MIRROR, set after import) and resolved PER TEST through
// lib/agent-mirror.js, so the operator's agent/dist is never read or written and
// the file-level afterEach hands every test an empty trivy directory.
describe('GET /api/v1/agent/trivy/* (capability floor)', () => {
  const ENGINE = 'trivy-linux-amd64';
  // Minted per request, not once at collection time: the helper reads the live
  // secret (getJwtSecret) precisely so a token is never captured at import, and
  // a describe-scope constant would do exactly that.
  const authHeader = () => authedHelper();

  function stageEngine(bytes: Buffer): void {
    fs.mkdirSync(trivyDir(), { recursive: true });
    fs.writeFileSync(path.join(trivyDir(), ENGINE), bytes);
  }

  it('refuses to advertise or stream an engine that is not a usable scanner', async () => {
    // The premise, established before the claim: the file EXISTS and is empty.
    // Without this the "not advertised" assertion could be satisfied by the
    // file simply not being there.
    stageEngine(Buffer.alloc(0));
    expect(fs.existsSync(path.join(trivyDir(), ENGINE))).toBe(true);
    expect(fs.statSync(path.join(trivyDir(), ENGINE)).size).toBe(0);

    const m = await request(app).get('/api/v1/agent/trivy/manifest?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(m.status).toBe(200);
    expect(m.body.available).toBe(false);
    expect(m.body.binary).toBeNull();
    // The operator needs to tell "not mirrored" from "mirrored but partial":
    // they are different problems with different fixes.
    expect(m.body.unavailableReason).toContain('below the');

    // The same decision on the stream. If these two could disagree, an agent
    // that asks for the binary directly would still be handed the stub.
    const b = await request(app).get('/api/v1/agent/trivy/binary?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(b.status).toBe(404);
    expect(b.body.code).toBe('TRIVY_ENGINE_NOT_USABLE');
    expect(b.body.reason).toContain('below the');
    // And the same answer for the OTHER platform: the floor is a property of
    // the artifact kind, not of one query string, and an absent file is still
    // reported as absent rather than as partial.
    const other = await request(app).get('/api/v1/agent/trivy/manifest?os=windows&arch=amd64').set('Authorization', authHeader());
    expect(other.body.unavailableReason).toBe('not-mirrored');

    // Positive control, in the same test: the moment real bytes are staged the
    // very same two calls advertise and serve them. Without this, a manifest
    // route that always said `available: false` would pass everything above.
    const real = Buffer.alloc(MIN_USABLE_TRIVY_ENGINE_BYTES + 1, 0x7a);
    stageEngine(real);
    const m2 = await request(app).get('/api/v1/agent/trivy/manifest?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(m2.body.available).toBe(true);
    expect(m2.body.binary.sizeBytes).toBe(real.length);
    expect(m2.body.binary.sha256).toBe(crypto.createHash('sha256').update(real).digest('hex'));
    expect(m2.body.unavailableReason).toBeNull();
    const b2 = await request(app).get('/api/v1/agent/trivy/binary?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(b2.status).toBe(200);
    expect(Buffer.from(b2.body).equals(real)).toBe(true);
  });

  it('draws the floor at exactly MIN_USABLE_TRIVY_ENGINE_BYTES, not near it', async () => {
    // One byte under: refused. Exactly at: served. A floor that is off by a
    // factor, or that silently became `> 0`, passes the 0-byte case above and
    // fails this one.
    stageEngine(Buffer.alloc(MIN_USABLE_TRIVY_ENGINE_BYTES - 1, 0x31));
    const under = await request(app).get('/api/v1/agent/trivy/manifest?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(under.body.available).toBe(false);
    const underBin = await request(app).get('/api/v1/agent/trivy/binary?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(underBin.status).toBe(404);

    stageEngine(Buffer.alloc(MIN_USABLE_TRIVY_ENGINE_BYTES, 0x32));
    const at = await request(app).get('/api/v1/agent/trivy/manifest?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(at.body.available).toBe(true);
    const atBin = await request(app).get('/api/v1/agent/trivy/binary?os=linux&arch=amd64').set('Authorization', authHeader());
    expect(atBin.status).toBe(200);
    expect(atBin.body.length).toBe(MIN_USABLE_TRIVY_ENGINE_BYTES);
  });

  it('reads the mirror through the one derivation, per call', async () => {
    // The seam is the whole reason these tests can exist: the route and the
    // fixture must agree on WHICH directory is the trivy mirror, or the suite
    // would be writing into the operator's agent/dist. The decoy below puts a
    // USABLE engine one directory away: a route carrying its own path (the
    // deleted `resolveTrivyDir` probes were exactly that) would answer
    // `available: true` from the wrong place, or the fixture would land
    // somewhere the route never looks.
    const decoy = path.join(mirrorRoot, 'decoy-trivy');
    fs.mkdirSync(decoy, { recursive: true });
    fs.writeFileSync(path.join(decoy, ENGINE), Buffer.alloc(MIN_USABLE_TRIVY_ENGINE_BYTES + 1, 0x41));
    try {
      stageEngine(Buffer.alloc(0));
      expect(trivyDir()).toBe(path.join(mirrorRoot, 'trivy'));
      const m = await request(app).get('/api/v1/agent/trivy/manifest?os=linux&arch=amd64').set('Authorization', authHeader());
      expect(m.body.available).toBe(false);
      expect(m.body.unavailableReason).toContain('below the');
    } finally {
      fs.rmSync(decoy, { recursive: true, force: true });
    }
  });
});

// P2 Task 27: ONE answer to "where are the agent binaries".
//
// /api/v1/agent/download/:file carried a second candidate beside
// agentBinaryDir(): agent/supervisor/vmr-agent.exe, a repo path restated inline
// outside lib/agent-mirror.ts, behind a `basename === entry.file` guard that
// could never match (every allow-listed name is `vmr-agent-<os>-<arch>`). So it
// was a silent second answer no caller could ever reach - and the 404 body
// echoed both candidates' ABSOLUTE paths to an ANONYMOUS caller, because
// bootstrap installs fetch the binary with no Authorization header.
//
// Observable here, so it is a test and not a comment: the 404 must not name the
// server's local layout, and a staged artifact must still be served. The agent
// binaries deliberately keep their own narrower seam (VMR_P0_PROBE_ROOT) - the
// mirror seam must NOT be widened to cover them.
describe('GET /api/v1/agent/download/* (one answer for where the binaries are)', () => {
  function isAbsolutePath(s: string): boolean {
    return /^[A-Za-z]:[\\/]/.test(s) || s.startsWith('/') || s.startsWith('\\\\');
  }
  function collectStrings(v: unknown, into: string[] = []): string[] {
    if (typeof v === 'string') into.push(v);
    else if (Array.isArray(v)) for (const x of v) collectStrings(x, into);
    else if (v && typeof v === 'object') for (const x of Object.values(v)) collectStrings(x, into);
    return into;
  }

  it('404s without echoing the server filesystem layout, and still serves a staged artifact', async () => {
    const probeRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-p0-probe-'));
    const previous = process.env.VMR_P0_PROBE_ROOT;
    try {
      // Positive control for the 404 below: the root this route reads really is
      // empty, so a 404 is a missing artifact and not a route that resolves
      // nothing at all.
      expect(fs.readdirSync(probeRoot)).toEqual([]);
      process.env.VMR_P0_PROBE_ROOT = probeRoot;

      // No Authorization header: bootstrap installs must reach this route.
      const missing = await request(app).get('/api/v1/agent/download/vmr-agent-linux-amd64');
      expect(missing.status).toBe(404);
      expect(missing.body.file).toBe('vmr-agent-linux-amd64');
      for (const s of collectStrings(missing.body)) {
        expect(isAbsolutePath(s)).toBe(false);
        expect(s).not.toContain('supervisor');
        expect(s).not.toContain(probeRoot);
      }
      // The old body named a restated repo path even in its error text.
      expect(JSON.stringify(missing.body)).not.toContain('vmr-agent.exe');
      expect(JSON.stringify(missing.body)).not.toContain('candidates');

      // And the route really does serve from that one root, so the assertions
      // above are about the 404 body and not about a dead route.
      const bytes = Buffer.from('AGENT-BINARY-FIXTURE-BYTES');
      fs.writeFileSync(path.join(probeRoot, 'vmr-agent-linux-amd64'), bytes);
      const ok = await request(app).get('/api/v1/agent/download/vmr-agent-linux-amd64');
      expect(ok.status).toBe(200);
      expect(ok.headers['content-disposition']).toContain('vmr-agent-linux-amd64');
      expect(Buffer.from(ok.body).equals(bytes)).toBe(true);
    } finally {
      if (previous === undefined) delete process.env.VMR_P0_PROBE_ROOT;
      else process.env.VMR_P0_PROBE_ROOT = previous;
      fs.rmSync(probeRoot, { recursive: true, force: true });
    }
  });
});
