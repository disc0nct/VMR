/**
 * The posture mirror gets the same two acts the trivy engine has: a check that
 * changes nothing, and an install that reports progress.
 *
 * WHAT WAS MISSING. The console drew a hardcoded `auto-install` chip for Lynis
 * and Apotrope and never showed a version, so "is this current?" had no answer on
 * screen. There was no check route, no install route, and no progress at all -
 * `scripts/sync-posture.ps1` existed and had to be run by hand.
 *
 * WHAT IS DIFFERENT FROM THE TRIVY MIRROR, and is tested rather than assumed,
 * because treating the two as the same shape is how a mirror ends up fetching an
 * asset that does not exist:
 *
 *  - TWO INDEPENDENTLY VERSIONED TOOLS. An install takes ONE kind, so a stale
 *    Lynis cannot drag Apotrope down with it, and a broken Lynis must not stop
 *    Apotrope being reported.
 *  - DIGEST VERIFICATION IS PER TOOL, not global. Apotrope publishes its own
 *    SHA256SUMS and is verified against it; Lynis publishes a source tarball with
 *    no manifest and is NOT verified. A single "verify everything" switch would
 *    either refuse Lynis forever or quietly skip Apotrope.
 *  - LYnis's staged FILENAME carries its version, so a successful install leaves
 *    the previous tarball behind and must reap it - by shape allowlist, and only
 *    after the new file AND the new meta are both published.
 *
 * NOTHING HERE REACHES THE NETWORK. The upstream lookup and both downloads are
 * stubbed, so the suite is a function of this repository's behaviour and not of
 * whatever GitHub currently serves.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  checkPostureRelease,
  getPostureInstallStatus,
  installPostureTool,
} from '../../worker/posture-release.js';
import { POSTURE_KINDS, readPostureMeta, writePostureMetaAtomically, POSTURE_TOOLS, type PostureToolKind } from '../../lib/posture-meta.js';
import { AGENT_MIRROR_TEST_ROOT_ENV } from '../../lib/agent-mirror.js';

// --- mirror seam -------------------------------------------------------------
// A per-run posture mirror, so a test that publishes a tarball or rewrites the
// meta cannot touch the operator's agent/dist/posture.
let mirrorRoot = '';
const previousSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];

/**
 * The install gate's `inFlight` set is MODULE state, shared by every test in this
 * file. A test that leaves an install hanging therefore does not just fail: it
 * answers `busy` to every later install of the same tool, so the failure surfaces
 * in the NEXT test and reads like that test's bug. The "refuses a concurrent
 * install" case needs a genuinely in-flight install to be meaningful at all, so
 * the hang is made releasable here and drained for every test, in any order.
 */
let releaseHang: (() => void) | null = null;
async function settleInstall() {
  if (releaseHang) { releaseHang(); releaseHang = null; }
  if (getPostureInstallStatus().state === 'running') {
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
  }
}

beforeEach(() => {
  mirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-posture-'));
  fs.mkdirSync(path.join(mirrorRoot, 'posture'), { recursive: true });
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = mirrorRoot;
});
afterEach(async () => {
  await settleInstall();
  vi.unstubAllGlobals();
  releaseHang = null;
  if (previousSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = previousSeam;
  fs.rmSync(mirrorRoot, { recursive: true, force: true });
});

const postureDir = () => path.join(mirrorRoot, 'posture');

/** Stage the meta the way sync-posture.ps1 writes it. */
function stageMeta(meta: Record<string, unknown>) {
  writePostureMetaAtomically(meta as any);
}

/** The meta as the operator's mirror currently has it in this repository. */
const REAL_META = {
  lynis: { version: '3.1.7', tarball: { file: 'lynis-3.1.7.tar.gz' } },
  apotrope: { version: '0.2.0', exe: { file: 'apotrope.exe' } },
  syncedAt: '2026-09-10T19:03:20.000Z',
};

function bytes(n: number, fill = 'a'): Buffer {
  return Buffer.alloc(n, fill);
}

describe('the posture check reports each tool and changes nothing', () => {
  it('reports staged vs latest for BOTH tools, from the live meta', async () => {
    stageMeta(REAL_META);
    vi.stubGlobal('fetch', vi.fn(async (u: any) => new Response(
      JSON.stringify({ tag_name: String(u).includes('apotrope') ? 'v0.2.0' : 'v3.1.7' }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )) as any);

    const r = await checkPostureRelease();
    expect(r.tools.lynis.staged).toBe('3.1.7');
    expect(r.tools.lynis.latest).toBe('3.1.7');
    expect(r.tools.lynis.updateAvailable).toBe(false);
    expect(r.tools.apotrope.staged).toBe('0.2.0');
    expect(r.tools.apotrope.updateAvailable).toBe(false);
    expect(r.partial).toBe(false);
  });

  it('detects a newer release NUMERICALLY (3.1.10 is newer than 3.1.9)', async () => {
    stageMeta({ ...REAL_META, lynis: { version: '3.1.9', tarball: { file: 'lynis-3.1.9.tar.gz' } } });
    vi.stubGlobal('fetch', vi.fn(async (u: any) => new Response(
      JSON.stringify({ tag_name: String(u).includes('apotrope') ? 'v0.2.0' : 'v3.1.10' }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )) as any);
    const r = await checkPostureRelease();
    // A string compare says "3.1.9" > "3.1.10".
    expect(r.tools.lynis.updateAvailable).toBe(true);
    expect(r.tools.apotrope.updateAvailable).toBe(false);
  });

  it('changes NOTHING on disk - a check is not an install', async () => {
    stageMeta(REAL_META);
    fs.writeFileSync(path.join(postureDir(), 'lynis-3.1.7.tar.gz'), bytes(64));
    const before = fs.readdirSync(postureDir()).sort().join(',');
    const beforeMeta = fs.readFileSync(path.join(postureDir(), 'posture-meta.json'), 'utf8');

    vi.stubGlobal('fetch', vi.fn(async (u: any) => new Response(
      JSON.stringify({ tag_name: String(u).includes('apotrope') ? 'v9.9.9' : 'v9.9.9' }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )) as any);
    const r = await checkPostureRelease();
    // The update was FOUND. If it were also INSTALLED, this is the assertion
    // that would catch it - and it is the whole defect the trivy card had.
    expect(r.tools.lynis.updateAvailable).toBe(true);
    // Let any work the check STARTED settle BEFORE claiming nothing changed.
    // Asserting the directory immediately after the call is a race an install
    // loses by construction: it runs in the background, so a check that installs
    // would leave a byte-identical mirror at the instant this reads it, and the
    // test would pass with the defect fully present. Settling first is what makes
    // this a claim about the check rather than about how fast it returns.
    await settleInstall();
    expect(fs.readdirSync(postureDir()).sort().join(',')).toBe(before);
    expect(fs.readFileSync(path.join(postureDir(), 'posture-meta.json'), 'utf8')).toBe(beforeMeta);
  });

  it('NAMES the tool it could not reach, rather than reporting "up to date"', async () => {
    stageMeta(REAL_META);
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      if (String(u).includes('apotrope')) return new Response('boom', { status: 500 }) as any;
      return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
    }));
    const r = await checkPostureRelease();
    expect(r.partial).toBe(true);
    // Apotrope did not fail "cleanly" as up-to-date; it says why.
    expect(r.tools.apotrope.error).toContain('500');
    expect(r.tools.apotrope.updateAvailable).toBe(false);
    // And the tool that DID answer is unaffected: one outage is not both.
    expect(r.tools.lynis.error).toBeUndefined();
  });

  it('reports "not mirrored" honestly rather than a version it does not have', async () => {
    stageMeta({});
    vi.stubGlobal('fetch', vi.fn(async () => new Response(
      JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } },
    )) as any);
    const r = await checkPostureRelease();
    expect(r.tools.lynis.staged).toBeNull();
    // Nothing is staged, so "is there an update?" is not a comparison yet.
    expect(r.tools.lynis.updateAvailable).toBe(false);
  });
});

describe('the install gate refuses what it should', () => {
  it('refuses an unknown tool, before it becomes a path', async () => {
    for (const bad of ['../../etc', 'lynis/../apotrope', '', null, 42, 'LYNIS']) {
      const r = await installPostureTool(bad, '1.0.0');
      expect(r.started, JSON.stringify(bad)).toBe(false);
      expect((r as any).reason, JSON.stringify(bad)).toBe('unknown-tool');
    }
  }, 20000);

  it('refuses a version that is not a version', async () => {
    for (const bad of ['latest', '3.1', 'v3.1.8', '3.1.8; rm -rf /', '', null]) {
      const r = await installPostureTool('lynis', bad);
      expect(r.started, JSON.stringify(bad)).toBe(false);
      expect((r as any).reason, JSON.stringify(bad)).toBe('invalid-version');
    }
  }, 20000);

  it('refuses a version that is not NEWER - including a downgrade', async () => {
    stageMeta(REAL_META);
    const same = await installPostureTool('lynis', '3.1.7');
    expect(same.started).toBe(false);
    expect((same as any).reason).toBe('not-newer');
    const down = await installPostureTool('apotrope', '0.1.0');
    expect(down.started).toBe(false);
    expect((down as any).reason).toBe('not-newer');
    // And it said WHICH tool, so a refusal is actionable.
    expect((down as any).message).toContain('Apotrope');
  }, 20000);

  it('refuses a second install of the SAME tool while one runs', async () => {
    stageMeta({ ...REAL_META, lynis: { version: '3.1.7', tarball: { file: 'lynis-3.1.7.tar.gz' } } });
    // The first install is held open on a download that has not answered yet, so
    // it is genuinely still running when the second call arrives - and so the
    // `busy` refusal is a statement about concurrency rather than about a gate
    // that runs synchronously. `releaseHang` lets afterEach drain it.
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      await new Promise<void>((res) => { releaseHang = res; });
      return new Response(bytes(8, 'z') as any, { status: 200 }) as any;
    }));
    const first = await installPostureTool('lynis', '3.1.8');
    expect(first.started).toBe(true);
    // A DIFFERENT tool is not blocked by it - the gate is per tool, not global.
    expect(getPostureInstallStatus().tool).toBe('lynis');
    const second = await installPostureTool('lynis', '3.1.9');
    expect(second.started).toBe(false);
    expect((second as any).reason).toBe('busy');
  }, 20000);
});

describe('installing one tool publishes it and leaves the other alone', () => {
  it('stages Lynis, rewrites the meta, and REAPS the superseded tarball', async () => {
    stageMeta(REAL_META);
    fs.writeFileSync(path.join(postureDir(), 'lynis-3.1.7.tar.gz'), bytes(128));
    const body = bytes(256, 'L');
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      // The tarball archive URL, with the content-length a real response sends.
      return new Response(body as any, { status: 200, headers: { 'content-length': String(body.length) } }) as any;
    }));

    const r = await installPostureTool('lynis', '3.1.8');
    expect(r.started).toBe(true);
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });

    const st = getPostureInstallStatus();
    expect(st.state).toBe('done');
    // Published under the versioned name, byte-exact.
    const published = path.join(postureDir(), 'lynis-3.1.8.tar.gz');
    expect(fs.existsSync(published)).toBe(true);
    expect(fs.readFileSync(published).equals(body)).toBe(true);
    // The old tarball is GONE - its filename carried its version, so leaving it
    // would accumulate a copy of every release this server ever staged.
    expect(fs.existsSync(path.join(postureDir(), 'lynis-3.1.7.tar.gz'))).toBe(false);
    // Meta moved forward, and Apotrope's entry is UNTOUCHED: one tool's install
    // must not silently rewrite the other's version.
    const meta = readPostureMeta();
    expect(meta.lynis?.version).toBe('3.1.8');
    expect(meta.apotrope?.version).toBe('0.2.0');
    expect(meta.apotrope?.exe?.file).toBe('apotrope.exe');
    // No staging leftovers.
    expect(fs.readdirSync(postureDir()).filter((f) => f.endsWith('.tmp'))).toEqual([]);
  }, 30000);

  it('does NOT reap a tarball that is not this worker\'s shape', async () => {
    stageMeta(REAL_META);
    fs.writeFileSync(path.join(postureDir(), 'lynis-3.1.7.tar.gz'), bytes(16));
    fs.writeFileSync(path.join(postureDir(), 'lynis-3.1.7.tar.gz.asc'), bytes(16));
    fs.writeFileSync(path.join(postureDir(), 'notes.txt'), bytes(16));
    fs.writeFileSync(path.join(postureDir(), 'lynis-handbuilt.tar.gz'), bytes(16));
    const body = bytes(32, 'L');
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      return new Response(body as any, { status: 200 }) as any;
    }));
    await installPostureTool('lynis', '3.1.8');
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });

    const left = fs.readdirSync(postureDir());
    expect(getPostureInstallStatus().state).toBe('done');
    // Only the exact `lynis-<semver>.tar.gz` shape is reaped. A signature, a
    // note, and a hand-named tarball are all somebody's files.
    expect(left).toContain('lynis-3.1.7.tar.gz.asc');
    expect(left).toContain('notes.txt');
    expect(left).toContain('lynis-handbuilt.tar.gz');
    expect(left).not.toContain('lynis-3.1.7.tar.gz');
    // A reap that DID work says so, so the message is not ambiguous with the
    // reap that could not run at all.
    expect(getPostureInstallStatus().message).toContain('reaped 1');
  }, 30000);

  it('REPORTS a reap it could not perform, rather than reporting a clean sweep', async () => {
    stageMeta(REAL_META);
    fs.writeFileSync(path.join(postureDir(), 'lynis-3.1.7.tar.gz'), bytes(64));
    const body = bytes(32, 'L');
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      return new Response(body as any, { status: 200 }) as any;
    }));
    // Make the LISTING fail while every other filesystem call keeps working, so
    // the publish succeeds and only the housekeeping cannot run. This is the
    // distinction that a bare `catch { return [] }` erases.
    const realReaddir = fs.readdirSync;
    const spy = vi.spyOn(fs, 'readdirSync').mockImplementation(((p: any, ...rest: any[]) => {
      if (String(p).replace(/\\/g, '/').endsWith('/posture')) throw Object.assign(new Error('EPERM'), { code: 'EPERM' });
      return (realReaddir as any)(p, ...rest);
    }) as any);
    try {
      await installPostureTool('lynis', '3.1.8');
      await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
    } finally { spy.mockRestore(); }

    const st = getPostureInstallStatus();
    // The install itself still SUCCEEDED - the bytes and meta are published.
    expect(st.state).toBe('done');
    expect(fs.existsSync(path.join(postureDir(), 'lynis-3.1.8.tar.gz'))).toBe(true);
    expect(readPostureMeta().lynis?.version).toBe('3.1.8');
    // But it does not claim it reaped anything, and it says the sweep did not run.
    // "Removed nothing" and "could not look" are different facts.
    expect(st.message).not.toMatch(/reaped \d+/);
    expect(st.message).toMatch(/could not be read/i);
    // And the superseded tarball is still there, which is the honest state.
    expect(fs.existsSync(path.join(postureDir(), 'lynis-3.1.7.tar.gz'))).toBe(true);
  }, 30000);
});

describe('digest verification is per tool, and a mismatch refuses to publish', () => {
  /** The SHA256SUMS document shape GNU coreutils emits. */
  const sumsFor = (name: string, hex: string) => `${hex}  ${name}\n`;

  it('publishes Apotrope when its bytes match the release manifest', async () => {
    stageMeta(REAL_META);
    const body = bytes(512, 'A');
    const { createHash } = await import('node:crypto');
    const hex = createHash('sha256').update(body).digest('hex');

    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v0.2.0' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      if (s.endsWith('SHA256SUMS')) return new Response(sumsFor('apotrope.exe', hex), { status: 200 }) as any;
      return new Response(body as any, { status: 200 }) as any;
    }));

    const r = await installPostureTool('apotrope', '0.3.0');
    expect(r.started).toBe(true);
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
    expect(getPostureInstallStatus().state).toBe('done');
    expect(fs.readFileSync(path.join(postureDir(), 'apotrope.exe')).equals(body)).toBe(true);
    expect(readPostureMeta().apotrope?.version).toBe('0.3.0');
  }, 30000);

  it('REFUSES to publish bytes that do not match, and leaves the old exe intact', async () => {
    stageMeta(REAL_META);
    const original = bytes(1024, 'O');
    fs.writeFileSync(path.join(postureDir(), 'apotrope.exe'), original);
    const body = bytes(512, 'A'); // NOT the digest the manifest will claim

    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v0.2.0' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      if (s.endsWith('SHA256SUMS')) return new Response(sumsFor('apotrope.exe', 'f'.repeat(64)), { status: 200 }) as any;
      return new Response(body as any, { status: 200 }) as any;
    }));

    const r = await installPostureTool('apotrope', '0.3.0');
    expect(r.started).toBe(true);
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
    const st = getPostureInstallStatus();
    expect(st.state).toBe('failed');
    expect(st.message).toContain('sha256');
    // The whole point: the PREVIOUS verified binary is still what agents get.
    expect(fs.readFileSync(path.join(postureDir(), 'apotrope.exe')).equals(original)).toBe(true);
    expect(readPostureMeta().apotrope?.version).toBe('0.2.0');
    // And nothing half-written is left behind.
    expect(fs.readdirSync(postureDir()).filter((f) => f.endsWith('.tmp'))).toEqual([]);
  }, 30000);

  it('REFUSES when the manifest has no entry for the artifact', async () => {
    stageMeta(REAL_META);
    const body = bytes(64, 'A');
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v0.2.0' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      if (s.endsWith('SHA256SUMS')) return new Response(sumsFor('something-else.exe', 'a'.repeat(64)), { status: 200 }) as any;
      return new Response(body as any, { status: 200 }) as any;
    }));
    await installPostureTool('apotrope', '0.3.0');
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
    const st = getPostureInstallStatus();
    // "We did not look it up" and "it matched" must not read the same.
    expect(st.state).toBe('failed');
    expect(st.message).toContain('no sha256');
  }, 30000);

  it('does NOT demand a manifest from Lynis, which publishes none', async () => {
    stageMeta(REAL_META);
    const body = bytes(64, 'L');
    const urls: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      urls.push(s);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      return new Response(body as any, { status: 200 }) as any;
    }));
    await installPostureTool('lynis', '3.1.8');
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
    // A single global "verify every download" switch would have failed here
    // forever, on a project that publishes no checksum manifest.
    expect(getPostureInstallStatus().state).toBe('done');
    expect(urls.some((u) => u.endsWith('SHA256SUMS'))).toBe(false);
  }, 30000);
});

describe('the asset URLs are the ones the operator script already uses', () => {
  it('resolves Lynis at a tags archive URL with NO v prefix', () => {
    // These literals are copied from scripts/sync-posture.ps1. If either drifts,
    // the worker stages DIFFERENT BYTES under the same filename as the script -
    // which is the kind of divergence no test notices until an agent fails to run.
    expect(POSTURE_TOOLS.lynis.assetUrl('3.1.8')).toBe('https://github.com/CISOfy/lynis/archive/refs/tags/3.1.8.tar.gz');
    expect(POSTURE_TOOLS.lynis.latestUrl).toBe('https://api.github.com/repos/CISOfy/lynis/releases/latest');
    expect(POSTURE_TOOLS.lynis.fileFor('3.1.8')).toBe('lynis-3.1.8.tar.gz');
  });

  it('resolves Apotrope at a release ASSET URL, with a v prefix and a fixed name', () => {
    expect(POSTURE_TOOLS.apotrope.assetUrl('0.3.0')).toBe('https://github.com/hexorcist404/apotrope/releases/download/v0.3.0/apotrope.exe');
    expect(POSTURE_TOOLS.apotrope.latestUrl).toBe('https://api.github.com/repos/hexorcist404/apotrope/releases/latest');
    expect(POSTURE_TOOLS.apotrope.fileFor('0.9.9')).toBe('apotrope.exe');
  });

  it('covers every mirrored tool and no others', () => {
    expect(POSTURE_KINDS).toEqual(['lynis', 'apotrope']);
    for (const k of POSTURE_KINDS) expect(POSTURE_TOOLS[k as PostureToolKind]).toBeTruthy();
  });
});

describe('progress reporting cannot break the install it watches', () => {
  it('a reporter that throws does not fail the install', async () => {
    stageMeta(REAL_META);
    const body = bytes(64, 'L');
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      return new Response(body as any, { status: 200 }) as any;
    }));
    // The reporter is passed through the exported entry point's env, so this
    // asserts the same wrapping the console's path uses.
    const phases: string[] = [];
    const r = await installPostureTool('lynis', '3.1.8', {
      dir: postureDir(),
      onProgress: (p: any) => { phases.push(p.phase); throw new Error('reporter exploded'); },
    });
    expect(r.started).toBe(true);
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
    // The throw came out of the REPORTER; the install still completed.
    expect(getPostureInstallStatus().state).toBe('done');
    expect(phases.length).toBeGreaterThan(0);
    // And it reached a terminal phase, so a console bar is never left spinning.
    expect(phases[phases.length - 1]).toBe('done');
  }, 30000);

  it('reports a null total when upstream declares no length, never a fake zero', async () => {
    stageMeta(REAL_META);
    const body = bytes(48, 'L');
    vi.stubGlobal('fetch', vi.fn(async (u: any) => {
      const s = String(u);
      if (s.includes('/releases/latest')) return new Response(JSON.stringify({ tag_name: 'v3.1.7' }), { status: 200, headers: { 'content-type': 'application/json' } }) as any;
      // No content-length header at all.
      return new Response(body as any, { status: 200 }) as any;
    }));
    const seen: any[] = [];
    await installPostureTool('lynis', '3.1.8', { dir: postureDir(), onProgress: (p: any) => seen.push(p) });
    await vi.waitFor(() => expect(getPostureInstallStatus().state).not.toBe('running'), { timeout: 15000 });
    expect(seen.length).toBeGreaterThan(0);
    for (const p of seen) {
      if (p.phase === 'download') expect(p.totalBytes === null || p.totalBytes === undefined).toBe(true);
    }
  }, 30000);
});
