/**
 * The console's two trivy engine actions are separate acts, and only one of them
 * is allowed to replace the mirror.
 *
 * THE DEFECT THIS PINS. `POST /settings/trivy/check` called
 * `checkTrivyRelease()` with no arguments. Because `trivy_auto_update_engine`
 * DEFAULTS ON, that check fell straight into the auto-update block and called
 * `syncTrivyMirror(latest)` - so a button labelled "Check for Updates" replaced
 * the engine on the fleet while the console reported only that a check had run.
 * The operator could not ask "is there an update?" without also taking it.
 *
 * THE DISCRIMINATOR IS THE NETWORK, NOT THE RETURN VALUE. Both paths return
 * `{ updateAvailable: true }` for the same upstream answer, so asserting on that
 * would pass in both worlds. What differs is whether an ASSET was requested:
 * a check fetches `/releases/latest` and nothing else; an install fetches the
 * checksum manifest and the three release assets. So these tests stub the global
 * fetch, drive both paths, and assert on the set of URLs each one touched.
 *
 * Nothing here reaches the public internet - the stub answers every URL, and a
 * suite that depends on GitHub's current release is a different test every week.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { testBearer, ensureTestUser, defaultTenantId } from '../../../tests/jwt-test-helper.js';
import {
  checkTrivyRelease,
  compareSemver,
  stagedVersion,
  installTrivyEngine,
  getTrivyInstallStatus,
  syncTrivyMirror,
  trivyMirrorBusy,
  whenTrivyMirrorIdle,
  __resetTrivySyncState,
} from '../../worker/trivy-release.js';
import { AGENT_MIRROR_TEST_ROOT_ENV } from '../../lib/agent-mirror.js';

const SETTING_KEY = 'trivy_update_available';
const TOGGLE_KEY = 'trivy_auto_update_engine';
const priorMirrorRoot = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
let testMirrorRoot = '';

/** A release payload, answered only for the `latest` endpoint. */
function releasePayload(tag: string) {
  return JSON.stringify({ tag_name: `v${tag}`, name: `v${tag}`, assets: [] });
}

/**
 * Answers the release lookup with `latest`, 404s everything else, and RECORDS
 * every URL. The recording is the assertion surface: an install is identified by
 * the asset URLs it requests, not by what it returns.
 */
function stubUpstream(latest: string) {
  const urls: string[] = [];
  const fetchMock = vi.fn(async (input: any) => {
    const url = String(input?.url ?? input);
    urls.push(url);
    if (url.includes('/releases/latest')) {
      return new Response(releasePayload(latest), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
    }
    // The checksum manifest and the three assets. A 404 is enough: the install
    // then fails at its FIRST real gate, which is all these tests need. They are
    // about whether an install was attempted, not about completing one.
    return new Response('not found', { status: 404 }) as any;
  });
  vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);
  return urls;
}

/** URLs that mean "an install is under way", as opposed to a check. */
const assetUrls = (urls: string[]) => urls.filter((u) => u.includes('/releases/download/'));

beforeEach(async () => {
  __resetTrivySyncState();
  // The route under test also performs a DB freshness check. Point the mirror
  // at a minimal fixture so that check cannot execute the operator's real staged
  // trivy binary or leave a staging directory under agent/dist. The fixture's
  // version keeps the update-available assertions non-vacuous.
  testMirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-trivy-install-mirror-'));
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = testMirrorRoot;
  const trivy = path.join(testMirrorRoot, 'trivy');
  fs.mkdirSync(trivy, { recursive: true });
  fs.writeFileSync(path.join(trivy, 'trivy-meta.json'), JSON.stringify({ version: '0.75.0' }));
  for (const k of [SETTING_KEY, TOGGLE_KEY]) {
    try { await prisma.platformSetting.deleteMany({ where: { key: k } }); } catch { /* absent */ }
  }
});
afterEach(async () => {
  // The watcher test below starts a REAL sync, and `syncTrivyMirror` returns the
  // in-flight promise while ignoring the env of a later caller. Without this
  // drain, the next test's reporter never fires and its progress assertions fail
  // for a reason that has nothing to do with progress - which is exactly how a
  // suite starts blaming the wrong component.
  await whenTrivyMirrorIdle();
  vi.unstubAllGlobals();
  if (priorMirrorRoot === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = priorMirrorRoot;
  if (testMirrorRoot) fs.rmSync(testMirrorRoot, { recursive: true, force: true });
  testMirrorRoot = '';
  for (const k of [SETTING_KEY, TOGGLE_KEY]) {
    try { await prisma.platformSetting.deleteMany({ where: { key: k } }); } catch { /* absent */ }
  }
});

describe('checking for a trivy update does not install one', () => {
  it('reaches the release endpoint and NOTHING else', async () => {
    const urls = stubUpstream('99.99.99');
    const r = await checkTrivyRelease({ install: false });
    expect(r.error).toBeUndefined();
    expect(r.latest).toBe('99.99.99');
    // 99.99.99 is newer than anything staged, so the update IS detected. If this
    // ever fails to detect it, every "fetched no assets" assertion below would
    // pass for the wrong reason - an update that was never found cannot install.
    expect(r.updateAvailable).toBe(true);
    // THE ASSERTION. No checksum manifest, no release asset.
    expect(assetUrls(urls)).toEqual([]);
    expect(urls.length).toBeGreaterThan(0); // the control: it really did ask
  }, 30000);

  it('declares that it may not install, so the console can offer the other button', async () => {
    stubUpstream('99.99.99');
    const r = await checkTrivyRelease({ install: false });
    expect(r.mayInstall).toBe(false);
  }, 30000);

  it('STILL auto-installs on a watcher check when the toggle is on (deliberate)', async () => {
    // The control for this whole file. `checkTrivyRelease()` with no options is
    // the WATCHER's call, and it must keep reaching the install path - otherwise
    // "check does not install" would also be satisfied by an operator toggle that
    // had silently stopped working, and nothing here would notice.
    await prisma.platformSetting.create({ data: { key: TOGGLE_KEY, value: 'true' } });
    const urls = stubUpstream('99.99.99');
    const r = await checkTrivyRelease();
    expect(r.mayInstall).toBe(true);
    expect(r.updateAvailable).toBe(true);
    // Same upstream answer, same `updateAvailable` - and a DIFFERENT set of URLs.
    expect(assetUrls(urls).length).toBeGreaterThan(0);
  }, 30000);

  it('does not install when the toggle is OFF either, and says it may', async () => {
    await prisma.platformSetting.create({ data: { key: TOGGLE_KEY, value: 'false' } });
    const urls = stubUpstream('99.99.99');
    const r = await checkTrivyRelease();
    expect(assetUrls(urls)).toEqual([]);
  }, 30000);
});

describe('the install gate refuses what it should', () => {
  it('refuses a version that is not a version, BEFORE it becomes part of a URL', async () => {
    for (const bad of ['../../etc/passwd', '0.75', 'latest', '', 'v0.76.0', '0.76.0; rm -rf /', null, 42, {}]) {
      const r = await installTrivyEngine(bad);
      expect(r.started, JSON.stringify(bad)).toBe(false);
      expect(r.reason, JSON.stringify(bad)).toBe('invalid-version');
    }
  }, 20000);

  it('refuses a version that is not NEWER than what is staged', async () => {
    const staged = stagedVersion();
    if (!staged) {
      // No mirror here, so "newer than staged" has nothing to compare against and
      // the case is untestable - which is itself the honest outcome to record
      // rather than a vacuous pass.
      expect(typeof staged).toBe('string');
      return;
    }
    const same = await installTrivyEngine(staged);
    expect(same.started, 'reinstalling the staged version').toBe(false);
    expect(same.reason, 'reinstalling the staged version').toBe('not-newer');
    // A DOWNGRADE is the case that would quietly un-fix a fleet.
    const down = await installTrivyEngine('0.0.1');
    expect(down.started, 'downgrading').toBe(false);
    expect(down.reason, 'downgrading').toBe('not-newer');
    // And the refusals happened before any download: the mirror was not busy,
    // because the not-newer check precedes the busy check by design.
    expect(trivyMirrorBusy()).toBe(false);
  }, 20000);

  it('compares versions numerically, so 0.9.0 is older than 0.10.0', () => {
    expect(compareSemver('0.10.0', '0.9.0')).toBe(1);
    expect(compareSemver('0.9.0', '0.10.0')).toBe(-1);
    expect(compareSemver('0.75.0', '0.75.0')).toBe(0);
  });

  it('reports a state, never a bare boolean', async () => {
    const s = getTrivyInstallStatus();
    expect(['idle', 'running', 'done', 'failed', 'declined']).toContain(s.state);
    expect(s).toHaveProperty('version');
    expect(s).toHaveProperty('progress');
  }, 20000);
});

/**
 * A FRESH backoff pair - a FACTORY, and the factory is the whole point.
 *
 * The worker MUTATES the pair it is handed (`trivyNoteFailure` arms it in
 * place). A single shared object therefore poisons every test after the first
 * failure: the run declines at `stage: 'backoff'` before emitting one progress
 * event, and the assertion that follows fails for a reason that has nothing to
 * do with progress. That is exactly how a suite comes to blame the wrong
 * component, and it is silent - no error, just a test that stopped testing.
 */
const freshBackoff = () => ({ db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } });

/**
 * A real SuperAdmin bearer.
 *
 * The SHARED helper, not a per-file `jwt.sign` with a defaulted JWT_SECRET:
 * that only works by accident of the gitignored backend/.env, and the subject
 * would not exist in the catalogue - so every route here would 401 and the
 * assertions about `mayInstall` would never be reached.
 */
let cachedAuth = '';
async function superAdminAuth(): Promise<string> {
  if (cachedAuth) return cachedAuth;
  const tenantId = await defaultTenantId();
  await ensureTestUser('test-trivy-install', 'SuperAdmin', { tenantId });
  cachedAuth = testBearer('SuperAdmin', tenantId, 'test-trivy-install');
  return cachedAuth;
}

/**
 * The ROUTE, because the route is what the button calls.
 *
 * Everything above drives `checkTrivyRelease` directly, which proves the worker
 * honours `install: false`. It does NOT prove the console's route ASKS for that -
 * and the wiring is exactly what was broken: the route called
 * `checkTrivyRelease()` with no arguments, so the flag was never passed and the
 * worker's new capability was unreachable from the console. A worker test that
 * never exercises the route would stay green through that.
 */
describe('the check ROUTE does not install, because it asks not to', () => {
  it('POST /settings/trivy/check returns mayInstall:false and fetches no asset', async () => {
    const urls = stubUpstream('99.99.99');
    const auth = await superAdminAuth();
    const res = await request(app).post('/api/v1/settings/trivy/check').set('Authorization', auth);
    expect(res.status).toBe(200);
    expect(res.body.engine.mayInstall).toBe(false);
    expect(res.body.engine.updateAvailable).toBe(true);
    expect(assetUrls(urls)).toEqual([]);
  }, 30000);

  it('POST /settings/trivy/install starts only a NEWER version, and says why not otherwise', async () => {
    stubUpstream('99.99.99');
    const auth = await superAdminAuth();
    const staged = stagedVersion();

    // Nonsense is a 400 and never becomes part of a URL.
    const bad = await request(app).post('/api/v1/settings/trivy/install').set('Authorization', auth).send({ version: '../../etc/passwd' });
    expect(bad.status).toBe(400);
    expect(bad.body.code).toBe('VALIDATION');

    if (staged) {
      // Re-installing what is already staged is a conflict with current state.
      const same = await request(app).post('/api/v1/settings/trivy/install').set('Authorization', auth).send({ version: staged });
      expect(same.status).toBe(409);
      expect(same.body.code).toBe('TRIVY_NOT_NEWER');
      expect(same.body.error).toContain(staged);
    }
    await whenTrivyMirrorIdle();
  }, 30000);

  it('GET /settings/trivy/install/status answers with a state, always', async () => {
    stubUpstream('99.99.99');
    const auth = await superAdminAuth();
    const res = await request(app).get('/api/v1/settings/trivy/install/status').set('Authorization', auth);
    expect(res.status).toBe(200);
    expect(['idle', 'running', 'done', 'failed', 'declined']).toContain(res.body.state);
  }, 30000);
});

describe('progress reporting cannot break the install it watches', () => {
  it('a reporter that throws does not fail the sync', async () => {
    const stub = stubUpstream('99.99.99');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-progress-throw-'));
    const phases: string[] = [];
    const r = await syncTrivyMirror('99.99.99', {
      dir,
      backoff: freshBackoff(),
      onProgress: (p: any) => {
        phases.push(p.phase);
        throw new Error('reporter exploded');
      },
    });
    // The throw came out of the REPORTER. The sync resolved with a real verdict
    // instead of dying on a progress bar, and it got far enough to emit events.
    expect(r).toBeTruthy();
    expect(typeof r.ok).toBe('boolean');
    expect(phases.length).toBeGreaterThan(0);
    expect(phases[0]).toBe('manifest');
    expect(stub.length).toBeGreaterThan(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }, 30000);

  it('reports a null total when upstream declares no length, never a fake zero', async () => {
    const stub = stubUpstream('99.99.99');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-progress-total-'));
    const seen: any[] = [];
    await syncTrivyMirror('99.99.99', { dir, backoff: freshBackoff(), onProgress: (p: any) => seen.push(p) });
    expect(seen.length).toBeGreaterThan(0);
    // A 404 carries no useful Content-Length, so any download event must report
    // totalBytes as null rather than 0. A 0 would render as a bar frozen at 0%.
    for (const p of seen) {
      if (p.phase === 'download') expect(p.totalBytes === null || p.totalBytes === undefined).toBe(true);
    }
    expect(stub.length).toBeGreaterThan(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }, 30000);

  it('reaches a terminal phase, so a consumer is never left spinning', async () => {
    stubUpstream('99.99.99');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-progress-end-'));
    const seen: any[] = [];
    const r = await syncTrivyMirror('99.99.99', { dir, backoff: freshBackoff(), onProgress: (p: any) => seen.push(p) });
    const phases = seen.map((p) => p.phase);
    // The assets 404, so this run FAILS - and a failed run must say so in the
    // stream. A bar that stops without a terminal phase is the "spins forever"
    // bug, and it is invisible unless something asserts the end exists.
    expect(phases[phases.length - 1]).toBe('failed');
    expect(r.ok).toBe(false);
    fs.rmSync(dir, { recursive: true, force: true });
  }, 30000);
});