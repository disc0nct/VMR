import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../main.js';
import { msuDir as storeMsuDir, msuStoreRoot } from './msu-store.js';
import {
  AGENT_MIRROR_TEST_ROOT_ENV,
  REPO_AGENT_DIST_DIR,
  agentBinaryDir,
  agentMirrorRoot,
  managersDir,
  msuDir,
  packagesDir,
  postureDir,
  trivyDir,
} from './agent-mirror.js';

/**
 * The mirror seam, exercised as behaviour.
 *
 * Two properties matter, and neither is visible from a type signature:
 *
 *   1. Under a test process the seam genuinely redirects every mirror
 *      directory, so a suite can stage fixtures into a disposable mirror
 *      instead of the operator's agent/dist. Asserted through the HTTP
 *      surface (a fixture staged in the mirror IS the fixture the route
 *      serves) and not from the resolver's return value alone.
 *
 *   2. OUTSIDE a test process the seam is inert: the variable is set and the
 *      real agent/dist is still what every resolver returns. Without this
 *      test "test-only" is a claim, and a production process that inherited
 *      the variable (a copied .env, a container image, a stray export) would
 *      serve its fleet from a caller-chosen directory.
 *
 * afterEach restores every variable this file touches, so the file is
 * hermetic even when a test clears NODE_ENV/VITEST mid-file.
 */

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
// The canonical per-role principals seeded by tests/setup-test-identities.ts.
// A token whose subject has no (or a differently-roled) User row is refused
// with 401 before the route runs, so the sub must follow the role.
function authed(role = 'Operator') {
  const sub = `test-${role.toLowerCase()}`;
  const token = jwt.sign({ sub, email: `${sub}.fixture.test.local`, role, tenantId: 't_default', ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

const originals: Record<string, string | undefined> = {};
const temps: string[] = [];

function setEnv(name: string, value: string | undefined): void {
  if (!(name in originals)) originals[name] = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

function tempMirror(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `vmr-mirror-${prefix}-`));
  temps.push(dir);
  return dir;
}

afterEach(() => {
  for (const name of Object.keys(originals)) {
    if (originals[name] === undefined) delete process.env[name];
    else process.env[name] = originals[name];
  }
  for (const d of temps.splice(0)) {
    try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* Windows may still hold a handle */ }
  }
});

describe('agent mirror: ONE derivation for every directory under agent/dist', () => {
  it('every mirror directory hangs off the one root', () => {
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, undefined);
    expect(agentMirrorRoot()).toBe(REPO_AGENT_DIST_DIR);
    expect(managersDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'managers'));
    expect(packagesDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'packages'));
    expect(postureDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'posture'));
    expect(trivyDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'trivy'));
    // The MSU store is DELEGATED, not reimplemented: this module re-exports
    // msu-store's own resolvers, so the two can never answer differently.
    expect(msuDir()).toBe(storeMsuDir());
    expect(msuStoreRoot()).toBe(path.dirname(storeMsuDir()));
    // With no seam anywhere, the MSU store still resolves under the real
    // mirror — the provisioner's root is an input to msu-store, not a second
    // notion of where agent/dist is.
    setEnv('VMR_TEST_MSU_ROOT', undefined);
    expect(storeMsuDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'msu'));
    // The module resolves agent/dist from ITS OWN location, so the built
    // server (dist/lib/agent-mirror.js) and the source tree agree — that is
    // exactly what the deleted ../../../ vs ../../../../ probes disagreed
    // about, and what made "which directory is this" a runtime question.
    expect(path.basename(REPO_AGENT_DIST_DIR)).toBe('dist');
    expect(path.basename(path.dirname(REPO_AGENT_DIST_DIR))).toBe('agent');
    expect(fs.existsSync(REPO_AGENT_DIST_DIR)).toBe(true);
  });

  it('the trivy directory is the SAME answer for the agent route, the settings page and the worker', async () => {
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, undefined);
    const worker = await import('../worker/trivy-release.js');
    // One derivation means one answer: the worker module imports this file's
    // resolver, and /api/v1/agent/trivy/* reads it per request.
    expect(typeof worker.syncTrivyDbIfStale).toBe('function');
    const r = await request(app).get('/api/v1/agent/trivy/manifest?os=windows&arch=amd64').set('Authorization', authed());
    expect(r.status).toBe(200);
    expect(r.body.source).toBe('server-mirror');
    // Whatever the mirror holds, the worker would publish into and the route
    // serves from the one directory named above — proven by staging a meta
    // file in a SEAM mirror and seeing the worker's staged version follow it
    // (the redirect half of this file covers that); here we only assert the
    // un-redirected roots agree.
    expect(trivyDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'trivy'));
  });
});

describe('agent mirror: the test-only seam', () => {
  it('redirects every mirror directory under a test process', () => {
    const root = tempMirror('seam');
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, root);
    expect(agentMirrorRoot()).toBe(root);
    expect(managersDir()).toBe(path.join(root, 'managers'));
    expect(packagesDir()).toBe(path.join(root, 'packages'));
    expect(postureDir()).toBe(path.join(root, 'posture'));
    expect(trivyDir()).toBe(path.join(root, 'trivy'));
  });

  it('serves a managers fixture staged through the seam, and never writes it to the real mirror', async () => {
    const root = tempMirror('serve');
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, root);
    const dir = managersDir();
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'seam-winget.msixbundle'), 'SEAM-WINGET-BYTES');
    fs.writeFileSync(path.join(dir, 'managers-meta.json'), JSON.stringify({ winget: { version: '9.9', file: 'seam-winget.msixbundle' } }));

    const m = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
    expect(m.status).toBe(200);
    expect(m.body.available).toBe(true);
    expect(m.body.winget.version).toBe('9.9');
    const b = await request(app).get('/api/v1/agent/managers/winget');
    expect(b.status).toBe(200);
    expect(Buffer.from(b.body).toString()).toBe('SEAM-WINGET-BYTES');
    expect(fs.existsSync(path.join(REPO_AGENT_DIST_DIR, 'managers', 'seam-winget.msixbundle'))).toBe(false);
  });

  it('stages through the settings route into the same mirror the agent route serves', async () => {
    const root = tempMirror('stage');
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, root);
    const up = await request(app).post('/api/v1/settings/packages/stage')
      .set('Authorization', authed('SuperAdmin'))
      .field('app', 'seamapp')
      .field('version', '2.0')
      .attach('installer', Buffer.from('SEAM-STAGED-BYTES'), 'seamapp-2.0.msi');
    expect(up.status).toBe(200);
    expect(fs.existsSync(path.join(packagesDir(), 'seamapp-2.0.msi'))).toBe(true);
    expect(fs.existsSync(path.join(REPO_AGENT_DIST_DIR, 'packages', 'seamapp-2.0.msi'))).toBe(false);
    const b = await request(app).get('/api/v1/agent/packages/seamapp');
    expect(b.status).toBe(200);
    expect(Buffer.from(b.body).toString()).toBe('SEAM-STAGED-BYTES');
  });

  it('the worker default mirror follows the seam, while an explicit env.dir still wins', async () => {
    const root = tempMirror('worker');
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, root);
    const worker = await import('../worker/trivy-release.js');
    // Staged into the seam: the release check reports THAT version as staged,
    // which is only possible if the worker resolves the same root the HTTP
    // routes do. fetch is stubbed to fail, so the assertion is about the
    // mirror the worker read — never about the network.
    const dir = trivyDir();
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'trivy-meta.json'), JSON.stringify({ version: '0.99.0', syncedAt: '2026-01-01T00:00:00.000Z' }));
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async () => { throw new Error('seam test: no network'); }) as typeof fetch;
    try {
      const r = await worker.checkTrivyRelease();
      expect(r.staged).toBe('0.99.0');
      expect(r.error).toContain('seam test');
      expect(r.updateAvailable).toBe(false);
    } finally {
      globalThis.fetch = originalFetch;
    }
    // T23's own injection point still wins over the seam default: with dir
    // pinned to a different temp mirror (which has a meta file and no engine
    // binary) the failure names the engine, i.e. it read the explicit dir.
    const other = tempMirror('worker-explicit');
    fs.mkdirSync(other, { recursive: true });
    fs.writeFileSync(path.join(other, 'trivy-meta.json'), JSON.stringify({ version: '0.98.0' }));
    worker.__resetTrivySyncState();
    try {
      const r2 = await worker.syncTrivyDbIfStale(0, { dir: other, backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } } });
      expect(JSON.stringify(r2)).toContain('staged trivy binary missing');
    } finally {
      worker.__resetTrivySyncState();
    }
  });
});

describe('agent mirror: the seam is INERT outside a test process', () => {
  // The guarantee that makes the variable safe to leave lying around in a .env:
  // setting it in production is a no-op, not a redirection.
  for (const nodeEnv of ['production', 'development', undefined]) {
    it(`NODE_ENV=${String(nodeEnv)}: the real agent/dist is still returned with the variable set`, () => {
      const root = tempMirror('inert');
      setEnv(AGENT_MIRROR_TEST_ROOT_ENV, root);
      setEnv('NODE_ENV', nodeEnv);
      // VITEST is set in a worker, so it is cleared for the "not a test
      // process" half of the guard too — otherwise this would assert nothing.
      setEnv('VITEST', undefined);
      expect(agentMirrorRoot()).toBe(REPO_AGENT_DIST_DIR);
      expect(managersDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'managers'));
      expect(packagesDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'packages'));
      expect(postureDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'posture'));
      expect(trivyDir()).toBe(path.join(REPO_AGENT_DIST_DIR, 'trivy'));
    });
  }

  it('a production process serves the real mirror, never the directory the variable names', async () => {
    const PLANTED = 'NEVER-SERVED';
    const root = tempMirror('inert-http');
    fs.mkdirSync(path.join(root, 'managers'), { recursive: true });
    fs.writeFileSync(path.join(root, 'managers', 'planted.msixbundle'), PLANTED);
    fs.writeFileSync(path.join(root, 'managers', 'managers-meta.json'), JSON.stringify({ winget: { version: '6.6', file: 'planted.msixbundle' } }));
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, root);

    // POSITIVE CONTROL FIRST, in this same case. With the seam LIVE, the manifest names
    // the PLANTED file and the file route serves the planted bytes. Without it,
    // everything below is satisfied by a route that serves nothing at all — which is the
    // unfailable shape this file has refused twice already (see the packages case above).
    const ctl = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', authed());
    expect(ctl.status, 'POSITIVE CONTROL FAILED: the seam did not redirect the manifest route').toBe(200);
    expect(ctl.body?.winget?.file, 'POSITIVE CONTROL FAILED: the manifest is not the planted one').toBe('planted.msixbundle');
    expect(ctl.body?.winget?.version, 'POSITIVE CONTROL FAILED: the manifest is not the planted one').toBe('6.6');
    const ctlFile = await request(app).get('/api/v1/agent/managers/winget').set('Authorization', authed());
    expect(ctlFile.status, 'POSITIVE CONTROL FAILED: the seam did not redirect the file route').toBe(200);
    expect(Buffer.from(ctlFile.body).toString()).toBe(PLANTED);

    // Now the property under test: the same seam INERT.
    setEnv('NODE_ENV', 'production');
    setEnv('VITEST', undefined);
    // A PRODUCTION-GRADE SECRET, or this half answers 401 and asserts nothing. Measured:
    // with the file's dev-default secret, `getJwtSecret()` refuses it under
    // NODE_ENV=production, so the token minted by `authed()` is rejected and the request
    // 401s BEFORE the mirror is ever read. That is the auth boundary working correctly —
    // but a 401 would have satisfied "the production process did not serve the planted
    // file" for entirely the wrong reason, so the secret is raised here rather than the
    // 401 being allowed to pass as evidence.
    const prodSecret = 'agent_mirror_production_secret_0123456789abcdef';
    setEnv('JWT_SECRET', prodSecret);
    const prodAuth = `Bearer ${jwt.sign(
      { sub: 'test-operator', email: 'test-operator.fixture.test.local', role: 'Operator', tenantId: 't_default', ver: 1 },
      prodSecret,
      { expiresIn: '1h' },
    )}`;

    // THE MANIFEST ROUTE IS THE ASSERTION, AND IT IS A FAITHFUL PROXY FOR THE FILE
    // ROUTE. `routes.ts:1081` reads `managers-meta.json` through `mirrorManagersDir()`;
    // `routes.ts:1094` resolves the artifact through the SAME resolver, and
    // `routes.ts:1125` sends it from `path.join(mirrorManagersDir(), artifact.file)`.
    // All three read the resolver PER REQUEST with no caching, so a manifest that names
    // the planted file would mean the file route serves the planted bytes — which is
    // exactly what the positive control above demonstrates while the seam is live.
    const realMetaPath = path.join(REPO_AGENT_DIST_DIR, 'managers', 'managers-meta.json');
    const realMeta = fs.existsSync(realMetaPath) ? JSON.parse(fs.readFileSync(realMetaPath, 'utf8')) : null;
    const prod = await request(app).get('/api/v1/agent/managers/manifest').set('Authorization', prodAuth);
    expect(prod.status, 'the production process did not answer the manifest route').toBe(200);
    expect(prod.body?.source, 'the production manifest is not the server mirror').toBe('server-mirror');
    expect(prod.body?.winget?.file, 'a production process served the manifest planted in the test variable').not.toBe('planted.msixbundle');
    if (realMeta?.winget?.file) {
      // When the operator really has mirrored winget, the production answer must name
      // THEIR file. This is the strong half: not merely "not the planted one" but "the
      // one on disk", so a route pointed at any other directory fails.
      expect(prod.body?.winget?.file, 'the production manifest does not name the file mirrored on disk').toBe(realMeta.winget.file);
      expect(prod.body?.winget?.version).toBe(realMeta.winget.version ?? null);
    }

    // THE FILE ROUTE IS DELIBERATELY NOT REQUESTED AGAIN UNDER PRODUCTION, and this is
    // the finding rather than an omission.
    //
    // The obvious version of this case — `GET /managers/winget` and read the body —
    // FAILED ON MAIN, DETERMINISTICALLY. superagent's node parser caps a buffered
    // response at `_maxResponseSize || 200000000` bytes and throws `Maximum response size
    // reached` past it, and this machine's real mirror holds
    // `winget-1.29.290.msixbundle` at 206.7 MB. The request never resolves, so `r` is
    // never assigned and the case ERRORS rather than failing an assertion.
    //
    // **THE CAMPAIGN'S GREEN SUITE WAS PARTLY A PROPERTY OF AN EMPTY MIRROR.** Every
    // full-suite run in this campaign was measured in a worktree whose `agent/dist` was
    // 49 MB and held no winget bundle, so the route 404'd and the `else` arm was taken.
    // On main, where the mirror is 1053 MB, the same test takes the 200 arm and dies in
    // the transfer. No CODE changed between those runs — the developer's mirror contents
    // decided whether the suite was green, which is the same class as a fixture whose
    // timestamp decides whether a guard passes.
    //
    // Raising the cap is NOT the fix: it only moves the threshold to whatever the next
    // operator mirrors, and a 2 GB package would then exhaust the runner. The fix is to
    // stop transferring the operator's payload in order to assert something about a
    // directory NAME, which is what `expect(postureDir()).toBe(...)` above already
    // decides, and which the positive control proves the HTTP layer honours.
  });

  it('the agent binaries stay pinned: the mirror seam cannot move them', () => {
    const root = tempMirror('binaries');
    setEnv(AGENT_MIRROR_TEST_ROOT_ENV, root);
    setEnv('VMR_P0_PROBE_ROOT', undefined);
    expect(agentBinaryDir()).toBe(REPO_AGENT_DIST_DIR);
    // The narrower P0 seam is what redirects them, and only under a test
    // process — same guarantee, same reason.
    const probe = tempMirror('probe');
    setEnv('VMR_P0_PROBE_ROOT', probe);
    expect(agentBinaryDir()).toBe(probe);
    setEnv('NODE_ENV', 'production');
    setEnv('VITEST', undefined);
    expect(agentBinaryDir()).toBe(REPO_AGENT_DIST_DIR);
  });
});
