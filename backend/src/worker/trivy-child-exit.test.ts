/**
 * P2 Task 23 — a child process that fails must NEVER be recorded as a
 * successful Trivy release, and must never damage the artifact already in the
 * mirror.
 *
 * This worker downloads a trivy release and EXECUTES it. So a bug here is not a
 * cosmetic one: a child that is killed, times out, or dies mid-write used to be
 * indistinguishable from a clean exit, which meant the console recorded a
 * scanner as installed when it was not, or published a truncated vulnerability
 * database that every agent then scanned against.
 *
 * The specific defects these tests lock:
 *
 *   1. `execFile` callbacks discarded their `err` argument. A nonzero exit, a
 *      signal kill and our own timeout all resolved as success.
 *   2. A failed download was then "rescued" by the presence of the OLD
 *      `trivy.db` left in the local cache by a previous run, so the worker
 *      re-archived the stale DB and wrote a `trivy.db_synced` success audit for
 *      a download that never happened.
 *   3. `tar -czf` pointed at the PUBLISHED path. tar truncates its output on
 *      open, so a tar child killed mid-write destroyed the previous complete
 *      archive and left a corrupt one in the mirror — with a success audit
 *      written anyway.
 *   4. Nothing bounded a retry: a down dependency cost one full attempt
 *      (up to a 900s child) on every tick, forever.
 *
 * WHY REAL CHILDREN IN PART A. The four error shapes node collapses into one
 * non-null `err` are asserted against the actual `child_process.execFile`, not
 * against a hand-built error object. A test double would only prove the double
 * works. Part A also pins the classification itself, which every other test
 * here depends on.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  runChecked,
  extractZip,
  trivyShouldAttempt,
  trivyNoteFailure,
  trivyNoteSuccess,
  BACKOFF_BASE_MS,
  BACKOFF_MAX_MS,
  CHILD_MAX_BUFFER,
  __resetTrivySyncState,
  syncTrivyDbIfStale,
  syncTrivyMirror,
  type TrivyBackoff,
  type TrivyExecFile,
  type TrivySyncEnv,
} from './trivy-release.js';

const NODE = process.execPath;

/** temp dir, so nothing here can write into agent/dist. */
function tmp(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `vmr-t23-${prefix}-`));
}

/** A "trivy" stand-in: any real file works, because the child is faked. */
function stageFakeEngine(dir: string): string {
  fs.writeFileSync(path.join(dir, 'trivy-windows-amd64.exe'), 'FAKE-ENGINE-BYTES');
  return path.join(dir, 'trivy-windows-amd64.exe');
}

interface Call { file: string; args: string[]; opts: any }

interface Harness {
  env: TrivySyncEnv;
  calls: Call[];
  audits: Array<{ action: string; afterJson?: any }>;
  backoff: { db: TrivyBackoff; engine: TrivyBackoff };
  dir: string;
  cacheDir: string;
  seedPath: string;
  /** Content of the published seed as the very last fake child saw it. */
  seedDuringRun: () => string | null;
}

/**
 * A recording exec double. `outcomes` maps a substring of the command line to
 * the child verdict; the probe runs INSIDE the fake child, so a test can observe
 * the published artifact while the archive step is "in flight" — which is
 * exactly the window a torn publication is visible in.
 */
function harness(opts: {
  dir: string;
  cacheDir: string;
  outcomes: Array<{ match: string; code: number | string | null; signal?: string | null; killed?: boolean }>;
  probe?: () => void;
  /** Succeed every child but leave NO output behind, to exercise the guards. */
  produceNothing?: boolean;
}): Harness {
  const { dir, cacheDir, outcomes } = opts;
  const seedPath = path.join(dir, 'trivy-db.tar.gz');
  const calls: Call[] = [];
  const audits: Array<{ action: string; afterJson?: any }> = [];
  let seenSeed: string | null = null;
  const fake: TrivyExecFile = (file, args, o, cb) => {
    const argv = (args || []).map(String);
    calls.push({ file, args: argv, opts: o });
    const joined = `${file} ${argv.join(' ')}`;
    const hit = outcomes.find((m) => joined.includes(m.match));
    // A real child runs concurrently with the rest of the process, so the
    // observation has to be taken here rather than after the await.
    if (opts.probe) { seenSeed = fs.existsSync(seedPath) ? fs.readFileSync(seedPath, 'utf8') : null; opts.probe(); }
    if (!hit && !opts.produceNothing) {
      // A succeeding `tar -czf` leaves its output file behind. Reproduce that,
      // so the publication assertions are about the real filesystem state.
      if (argv.includes('-czf')) {
        const out = argv[argv.indexOf('-czf') + 1];
        if (out) fs.writeFileSync(out, 'NEW-STAGED-ARCHIVE-BYTES');
      }
      if (argv.includes('-xzf')) {
        const dest = argv[argv.indexOf('-C') + 1];
        if (dest) fs.writeFileSync(path.join(dest, 'trivy'), 'EXTRACTED-ENGINE-BYTES');
      }
      // A succeeding Expand-Archive leaves the archive's member behind. The
      // upstream member is `trivy.exe`, which the mirror renames on publish.
      // The destination now crosses the process boundary as an ENV var (the
      // old argv-after--Command form bound nothing in a real PowerShell), so
      // the emulation reads the same env the real child does.
      if (file === 'powershell.exe' && argv.some((a) => a.includes('Expand-Archive'))) {
        const dest = String(o?.env?.VMR_TRIVY_DEST || '');
        if (dest) fs.writeFileSync(path.join(dest, 'trivy.exe'), 'EXTRACTED-WINDOWS-ENGINE');
      }
    }
    const err: any = hit
      ? Object.assign(new Error(`Command failed: ${joined}`), { code: hit.code, signal: hit.signal ?? null, killed: hit.killed === true })
      : null;
    setImmediate(() => cb(err, '', ''));
    return undefined;
  };
  const env: TrivySyncEnv = {
    dir,
    cacheDir,
    exec: fake,
    audit: async (e) => { audits.push({ action: e.action, afterJson: e.afterJson }); },
    backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } },
    now: () => Date.now(),
  };
  return { env, calls, audits, backoff: env.backoff as any, dir, cacheDir, seedPath, seedDuringRun: () => seenSeed };
}

// ---------------------------------------------------------------------------

describe('A. child-exit classification against real child_process', () => {
  const real = execFile as unknown as TrivyExecFile;

  it('treats a clean exit-0 as success', async () => {
    const r = await runChecked(real, NODE, ['-e', 'process.exit(0)'], { timeout: 20_000 });
    expect(r).toMatchObject({ ok: true, childCode: 0, signal: null, timedOut: false });
  });

  it('treats a NONZERO exit as a failure carrying its exit code', async () => {
    const r = await runChecked(real, NODE, ['-e', 'process.exit(3)'], { timeout: 20_000 });
    // This is the defect: the old callback ignored `err` and resolved, so a
    // failing trivy was recorded as a completed download.
    expect(r.ok).toBe(false);
    expect(r.childCode).toBe(3);
    expect(r.timedOut).toBe(false);
    expect(r.error).toContain('exit 3');
  });

  it('treats a child killed by our own timeout as a failure, not a success', async () => {
    const r = await runChecked(real, NODE, ['-e', 'setTimeout(() => {}, 60000)'], { timeout: 400 });
    expect(r.ok).toBe(false);
    expect(r.timedOut).toBe(true);
    expect(r.signal).toBe('SIGTERM');
    expect(r.childCode).toBeNull();
  });

  it('treats a missing binary (spawn error) as a failure, not a success', async () => {
    const missing = path.join(os.tmpdir(), 'vmr-t23-no-such-binary-9f2a.exe');
    const r = await runChecked(real, missing, ['--version'], { timeout: 20_000 });
    expect(r.ok).toBe(false);
    expect(r.childCode).toBe('ENOENT');
  });

  it('classifies a child whose stdout exceeds maxBuffer as a failure', async () => {
    // `tar -tzf` on a large archive can produce a big listing; the point here is
    // that a truncated/overrun child can never read as success.
    const r = await runChecked(real, NODE, ['-e', `process.stdout.write("x".repeat(${CHILD_MAX_BUFFER + 4096}))`], { timeout: 30_000 });
    expect(r.ok).toBe(false);
    expect(r.childCode).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
  });

  it('handles an exec that throws synchronously as a failure, not a success', async () => {
    const boom: TrivyExecFile = () => { throw new Error('spawn exploded'); };
    const r = await runChecked(boom, NODE, ['-e', ''], { timeout: 1000 });
    expect(r.ok).toBe(false);
    expect(r.error).toContain('spawn exploded');
  });

  it('runs a verification child with its stdout ignored and still classifies it', async () => {
    // The archive re-read passes stdio:['ignore','ignore','pipe'] so a huge
    // listing cannot trip maxBuffer. Prove the option is honoured and that a
    // nonzero exit through it is still a failure.
    const ok = await runChecked(real, NODE, ['-e', 'process.exit(0)'], { timeout: 20_000, stdio: ['ignore', 'ignore', 'pipe'] });
    expect(ok.ok).toBe(true);
    const bad = await runChecked(real, NODE, ['-e', 'process.exit(7)'], { timeout: 20_000, stdio: ['ignore', 'ignore', 'pipe'] });
    expect(bad.ok).toBe(false);
    expect(bad.childCode).toBe(7);
  });
});

describe('B. a failed child never becomes a successful db sync', () => {
  const dirs: string[] = [];
  afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });
  function make(): { dir: string; cacheDir: string } {
    const dir = tmp('db');
    const cacheDir = tmp('cache');
    dirs.push(dir, cacheDir);
    fs.mkdirSync(path.join(cacheDir, 'db'), { recursive: true });
    stageFakeEngine(dir);
    return { dir, cacheDir };
  }
  const OLD_SEED = 'PREVIOUS-COMPLETE-SEED-BYTES';

  beforeEach(() => { __resetTrivySyncState(); });

  it('rejects a NONZERO trivy child and leaves the previous seed published', async () => {
    const { dir, cacheDir } = make();
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), OLD_SEED);
    // A previous run left a db in the local cache. The old code saw this file,
    // concluded the download had succeeded, re-archived the STALE db and wrote
    // a success audit — the "old cache counts as success" trap.
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'STALE-DB-FROM-LAST-WEEK');
    const h = harness({ dir, cacheDir, outcomes: [{ match: '--download-db-only', code: 1 }] });

    const r = await syncTrivyDbIfStale(0, h.env);

    expect(r.ok).toBe(false);
    expect(r.childCode).toBe(1);
    expect(r.stage).toBe('db-child');
    // No success audit, and no failure reported as success.
    expect(h.audits.map((a) => a.action)).not.toContain('trivy.db_synced');
    // The archive step must not have run at all: the old db was never eligible.
    expect(h.calls.some((c) => c.args.includes('-czf'))).toBe(false);
    // The previously complete archive is byte-for-byte intact.
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe(OLD_SEED);
  });

  it('rejects a trivy child killed by the timeout, with the timeout reported', async () => {
    const { dir, cacheDir } = make();
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), OLD_SEED);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'STALE');
    const h = harness({ dir, cacheDir, outcomes: [{ match: '--download-db-only', code: null, signal: 'SIGTERM', killed: true }] });

    const r = await syncTrivyDbIfStale(0, h.env);

    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/timed out/);
    expect(r.childCode).toBeNull();
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe(OLD_SEED);
  });

  it('keeps the previous seed when the ARCHIVE child fails, instead of a truncated one', async () => {
    const { dir, cacheDir } = make();
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), OLD_SEED);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'FRESH-DB');
    const h = harness({ dir, cacheDir, outcomes: [{ match: '-czf', code: 2 }] });

    const r = await syncTrivyDbIfStale(0, h.env);

    expect(r.ok).toBe(false);
    expect(r.stage).toBe('archive');
    expect(r.childCode).toBe(2);
    // The old code pointed `tar -czf` at the published path: tar truncates on
    // open, so a failure here destroyed the good archive.
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe(OLD_SEED);
    expect(h.audits.map((a) => a.action)).not.toContain('trivy.db_synced');
  });

  it('refuses to publish an archive the archiver itself cannot read back', async () => {
    const { dir, cacheDir } = make();
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), OLD_SEED);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'FRESH');
    // The create child "succeeds" but the re-read fails: the shape a child
    // killed mid-write leaves behind — a plausible-looking gzip that is not a
    // valid archive.
    const h = harness({ dir, cacheDir, outcomes: [{ match: '-tzf', code: 1 }] });

    const r = await syncTrivyDbIfStale(0, h.env);

    expect(r.ok).toBe(false);
    expect(r.stage).toBe('verify');
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe(OLD_SEED);
  });

  it('never opens the published path for writing while the archive child runs', async () => {
    const { dir, cacheDir } = make();
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), OLD_SEED);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'FRESH');
    // Observed from inside the archive child, i.e. during the window in which a
    // direct write would have been visible to a downloading agent.
    let duringArchive: string | null = null;
    const h = harness({
      dir,
      cacheDir,
      outcomes: [],
      probe: () => { duringArchive = fs.existsSync(path.join(dir, 'trivy-db.tar.gz')) ? fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8') : null; },
    });

    const r = await syncTrivyDbIfStale(0, h.env);

    expect(r.ok).toBe(true);
    expect(duringArchive).toBe(OLD_SEED);
    // After publication the new bytes are in place.
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).not.toBe(OLD_SEED);
  });

  it('publishes and audits only when every child exits 0 (the valid-path control)', async () => {
    const { dir, cacheDir } = make();
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), OLD_SEED);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'FRESH');
    const h = harness({ dir, cacheDir, outcomes: [] });

    const r = await syncTrivyDbIfStale(0, h.env);

    expect(r.ok).toBe(true);
    expect(h.audits.map((a) => a.action)).toEqual(['trivy.db_synced']);
    // The archive was written to a staging path, not the published one.
    const archiveCall = h.calls.find((c) => c.args.includes('-czf'))!;
    expect(archiveCall).toBeTruthy();
    expect(path.resolve(path.dirname(archiveCall.args[archiveCall.args.indexOf('-czf') + 1]))).not.toBe(path.resolve(dir));
    // The re-read happened.
    expect(h.calls.some((c) => c.args.includes('-tzf'))).toBe(true);
  });

  it('leaves no staging directory behind on success or failure', async () => {
    const { dir, cacheDir } = make();
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'FRESH');
    await syncTrivyDbIfStale(0, harness({ dir, cacheDir, outcomes: [{ match: '-czf', code: 9 }] }).env);
    expect(fs.readdirSync(dir).filter((f) => f.startsWith('.staging'))).toEqual([]);
  });

  it('does not treat a future-dated seed as fresh (clock skew must not read as "current")', async () => {
    const { dir, cacheDir } = make();
    const seed = path.join(dir, 'trivy-db.tar.gz');
    fs.writeFileSync(seed, OLD_SEED);
    // A 24h max age would normally skip this outright. An mtime ahead of the
    // clock — FS timestamp granularity, a clock step, a restored backup — must
    // not be taken as "the archive is current", or the worker sleeps on a
    // vulnerability database of unknown age and reports itself healthy.
    const future = new Date(Date.now() + 3600 * 1000);
    fs.utimesSync(seed, future, future);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'FRESH');
    const h = harness({ dir, cacheDir, outcomes: [] });

    const r = await syncTrivyDbIfStale(24 * 3600 * 1000, h.env);

    expect(r.skipped).toBeUndefined();
    expect(r.ok).toBe(true);
    expect(fs.readFileSync(seed, 'utf8')).not.toBe(OLD_SEED);
  });

  it('reports a missing engine without arming a backoff (it is not a dependency outage)', async () => {
    const dir = tmp('noengine');
    dirs.push(dir);
    const cacheDir = tmp('cache2');
    dirs.push(cacheDir);
    const h = harness({ dir, cacheDir, outcomes: [] });
    const r = await syncTrivyDbIfStale(0, h.env);
    expect(r.ok).toBe(false);
    expect(r.error).toContain('staged trivy binary missing');
    expect(h.backoff.db.negativeUntil).toBe(0);
  });
});

describe('C. retry cost: a down dependency must not cost a full attempt per tick', () => {
  const dirs: string[] = [];
  afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });
  beforeEach(() => { __resetTrivySyncState(); });

  it('suppresses the next attempt inside the window, spawning no child at all', async () => {
    const dir = tmp('bo'); const cacheDir = tmp('bocache'); dirs.push(dir, cacheDir);
    fs.mkdirSync(path.join(cacheDir, 'db'), { recursive: true });
    stageFakeEngine(dir);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'STALE');
    const h = harness({ dir, cacheDir, outcomes: [{ match: '--download-db-only', code: 1 }] });

    const first = await syncTrivyDbIfStale(0, h.env);
    expect(first.ok).toBe(false);
    const callsAfterFirst = h.calls.length;
    expect(callsAfterFirst).toBeGreaterThan(0);

    // The next tick. The whole point: zero new children, and the operator is
    // told WHY rather than being handed a bare "skipped".
    const second = await syncTrivyDbIfStale(0, h.env);
    expect(second.ok).toBe(false);
    expect(second.skipped).toMatch(/backoff until/);
    expect(second.skipped).toMatch(/last attempt: db-child/);
    expect(h.calls.length).toBe(callsAfterFirst);
  });

  it('retries once the window elapses, so a recovered dependency is picked up', async () => {
    const dir = tmp('bo2'); const cacheDir = tmp('bo2cache'); dirs.push(dir, cacheDir);
    fs.mkdirSync(path.join(cacheDir, 'db'), { recursive: true });
    stageFakeEngine(dir);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'STALE');
    let now = 1_000_000;
    const h = harness({ dir, cacheDir, outcomes: [{ match: '--download-db-only', code: 1 }] });
    h.env.now = () => now;

    await syncTrivyDbIfStale(0, h.env);
    const first = h.calls.length;
    now += BACKOFF_BASE_MS + 1;
    const again = await syncTrivyDbIfStale(0, h.env);
    expect(again.skipped).toBeUndefined();
    expect(h.calls.length).toBeGreaterThan(first);
  });

  it('clears the verdict after a success so the next tick runs normally', () => {
    const s: TrivyBackoff = { negativeUntil: 0, failures: 0 };
    trivyNoteFailure(s, 1000, 'boom');
    expect(trivyShouldAttempt(s, 1000)).toBe(false);
    trivyNoteSuccess(s);
    expect(trivyShouldAttempt(s, 1000)).toBe(true);
    expect(s.failures).toBe(0);
  });

  it('doubles the window on repeated failures instead of re-arming the same one', () => {
    const s: TrivyBackoff = { negativeUntil: 0, failures: 0 };
    const w1 = trivyNoteFailure(s, 0);
    const w2 = trivyNoteFailure(s, 0);
    const w3 = trivyNoteFailure(s, 0);
    expect(w2).toBe(w1 * 2);
    expect(w3).toBe(w1 * 4);
    for (let i = 0; i < 20; i++) trivyNoteFailure(s, 0);
    expect(s.negativeUntil).toBe(BACKOFF_MAX_MS);
  });

  it('collapses concurrent callers onto one run (no two archives to the same path)', async () => {
    const dir = tmp('sf'); const cacheDir = tmp('sfcache'); dirs.push(dir, cacheDir);
    fs.mkdirSync(path.join(cacheDir, 'db'), { recursive: true });
    stageFakeEngine(dir);
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'STALE');
    const h = harness({ dir, cacheDir, outcomes: [] });
    const [a, b] = await Promise.all([syncTrivyDbIfStale(0, h.env), syncTrivyDbIfStale(0, h.env)]);
    expect(a).toBe(b);
    expect(h.calls.filter((c) => c.args.includes('-czf')).length).toBe(1);
    expect(h.audits.filter((x) => x.action === 'trivy.db_synced').length).toBe(1);
  });
});

describe('D. the engine mirror never advances on a failed child', () => {
  const dirs: string[] = [];
  afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });
  beforeEach(() => { __resetTrivySyncState(); });

  const ASSETS = [
    'trivy_9.9.9_Windows-64bit.zip',
    'trivy_9.9.9_Linux-64bit.tar.gz',
    'trivy_9.9.9_Linux-ARM64.tar.gz',
  ];

  /** A fetch double serving every requested release asset, plus the
   * release's own sha256 manifest (WK-025). The manifest is generated FROM
   * the bytes served, so this stub models a release whose digests are
   * correct; a stub modelling a BAD release is `wk-025.test.ts`'s job. */
  function fakeFetch(bytes = 8): typeof fetch {
    const body = Buffer.alloc(bytes, 0x41);
    const digest = createHash('sha256').update(body).digest('hex');
    return (async (url: any) => {
      const name = String(url).split('/').pop()!;
      if (/checksums\.txt$/.test(name)) {
        return new Response(['# stub release manifest', ...ASSETS.map((a) => `${digest}  ${a}`), ''].join('\n'), { status: 200 });
      }
      if (!ASSETS.includes(name)) return new Response('nope', { status: 404 });
      return new Response(body, { status: 200, headers: { 'content-length': String(body.length) } });
    }) as unknown as typeof fetch;
  }

  /** Every response this harness's fetch gives is the same bytes, so the
   *  manifest can be generated for them too - used by the two cap tests,
   *  which must still fail at `download` (the cap is checked before the
   *  digest, so a matching manifest does not move the stage). */
  function uniformFetch(body: Buffer, headers?: Record<string, string>): typeof fetch {
    const digest = createHash('sha256').update(body).digest('hex');
    return (async (url: any) => {
      const name = String(url).split('/').pop()!;
      if (/checksums\.txt$/.test(name)) {
        return new Response(['# stub release manifest', ...ASSETS.map((a) => `${digest}  ${a}`), ''].join('\n'), { status: 200 });
      }
      return new Response(new Uint8Array(body), { status: 200, headers });
    }) as unknown as typeof fetch;
  }

  it('publishes every platform artifact and the new staged version when all children exit 0', async () => {
    const dir = tmp('happy'); dirs.push(dir);
    const h = harness({ dir, cacheDir: tmp('happyc'), outcomes: [] });
    h.env.fetch = fakeFetch();

    const r = await syncTrivyMirror('9.9.9', h.env);

    // The engine publication is a success; the DB seed refresh is reported on
    // its own because the fake cache has no trivy binary to drive the download.
    expect(r.stage).not.toBe('download');
    expect(r.stage).not.toBe('extract');
    expect(fs.readFileSync(path.join(dir, 'trivy-windows-amd64.exe'), 'utf8')).toBe('EXTRACTED-WINDOWS-ENGINE');
    expect(fs.readFileSync(path.join(dir, 'trivy-linux-amd64'), 'utf8')).toBe('EXTRACTED-ENGINE-BYTES');
    expect(fs.readFileSync(path.join(dir, 'trivy-linux-arm64'), 'utf8')).toBe('EXTRACTED-ENGINE-BYTES');
    expect(JSON.parse(fs.readFileSync(path.join(dir, 'trivy-meta.json'), 'utf8')).version).toBe('9.9.9');
    expect(fs.readdirSync(dir).filter((f) => f.startsWith('.staging'))).toEqual([]);
  });

  it('refuses a download whose declared length exceeds the byte cap', async () => {
    const dir = tmp('cap'); dirs.push(dir);
    const h = harness({ dir, cacheDir: tmp('capc'), outcomes: [] });
    h.env.fetch = uniformFetch(Buffer.alloc(64, 0x41), { 'content-length': '64' });
    h.env.maxAssetBytes = 16;

    const r = await syncTrivyMirror('9.9.9', h.env);

    expect(r.ok).toBe(false);
    expect(r.stage).toBe('download');
    expect(r.error).toMatch(/exceeds the 16 byte cap/);
    // No child was even spawned, and no meta was published.
    expect(h.calls).toEqual([]);
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json'))).toBe(false);
  });

  it('refuses a lying content-length that streams past the cap', async () => {
    const dir = tmp('liar'); dirs.push(dir);
    const h = harness({ dir, cacheDir: tmp('liarc'), outcomes: [] });
    h.env.maxAssetBytes = 32;
    h.env.fetch = uniformFetch(Buffer.alloc(4096, 7));

    const r = await syncTrivyMirror('9.9.9', h.env);

    expect(r.ok).toBe(false);
    expect(r.stage).toBe('download');
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json'))).toBe(false);
  });

  it('does not advance the staged version when the extraction child fails', async () => {
    const dir = tmp('ext'); dirs.push(dir);
    fs.writeFileSync(path.join(dir, 'trivy-meta.json'), JSON.stringify({ version: '0.74.0' }));
    const h = harness({ dir, cacheDir: tmp('extc'), outcomes: [{ match: 'Expand-Archive', code: 1 }] });
    h.env.fetch = fakeFetch();

    const r = await syncTrivyMirror('9.9.9', h.env);

    expect(r.ok).toBe(false);
    expect(r.stage).toBe('extract');
    expect(r.childCode).toBe(1);
    // The old code wrote trivy-meta.json unconditionally, after which
    // updateAvailable was false forever and nothing ever retried.
    expect(JSON.parse(fs.readFileSync(path.join(dir, 'trivy-meta.json'), 'utf8')).version).toBe('0.74.0');
    expect(fs.existsSync(path.join(dir, 'trivy-windows-amd64.exe'))).toBe(false);
  });

  it('does not advance the staged version when an archive lacks the expected member', async () => {
    const dir = tmp('nomem'); dirs.push(dir);
    fs.writeFileSync(path.join(dir, 'trivy-meta.json'), JSON.stringify({ version: '0.74.0' }));
    // Every child exits 0 but produces no file: the shape of an archive that
    // unpacks to nothing. Publishing it would advertise an engine that is not
    // there, and meta.json would then suppress every future retry.
    const h = harness({ dir, cacheDir: tmp('nomemc'), outcomes: [], produceNothing: true });
    h.env.fetch = fakeFetch();

    const r = await syncTrivyMirror('9.9.9', h.env);

    expect(r.ok).toBe(false);
    expect(r.stage).toBe('extract');
    expect(r.error).toMatch(/did not contain trivy\.exe/);
    expect(JSON.parse(fs.readFileSync(path.join(dir, 'trivy-meta.json'), 'utf8')).version).toBe('0.74.0');
    expect(fs.existsSync(path.join(dir, 'trivy-windows-amd64.exe'))).toBe(false);
  });

  it('suppresses the mirror retry inside the backoff window', async () => {
    const dir = tmp('mbo'); dirs.push(dir);
    const h = harness({ dir, cacheDir: tmp('mboc'), outcomes: [] });
    h.env.fetch = (async () => { throw new Error('getaddrinfo ENOTFOUND github.com'); }) as any;

    const first = await syncTrivyMirror('9.9.9', h.env);
    expect(first.ok).toBe(false);
    const second = await syncTrivyMirror('9.9.9', h.env);
    expect(second.stage).toBe('backoff');
    expect(second.error).toMatch(/backoff until/);
  });

  it('reports a failed db child separately, and does not replace the published seed with a broken one', async () => {
    const dir = tmp('mdb'); dirs.push(dir);
    const cacheDir = tmp('mdbc'); dirs.push(cacheDir);
    fs.mkdirSync(path.join(cacheDir, 'db'), { recursive: true });
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'STALE');
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), 'PREVIOUS-COMPLETE-SEED');
    // The engine artifacts extract fine; the DB refresh child then fails.
    const h = harness({ dir, cacheDir, outcomes: [{ match: '--download-db-only', code: 1 }] });
    h.env.fetch = fakeFetch();

    const r = await syncTrivyMirror('9.9.9', h.env);

    // The engine DID update — that is reported as the engine's own verdict.
    expect(r.ok).toBe(true);
    expect(JSON.parse(fs.readFileSync(path.join(dir, 'trivy-meta.json'), 'utf8')).version).toBe('9.9.9');
    // But the DB verdict is not laundered into that success, and the previous
    // seed survives intact instead of being replaced by a partial archive.
    expect(r.db?.ok).toBe(false);
    expect(r.db?.childCode).toBe(1);
    expect(r.db?.error).toMatch(/db download failed/);
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');
  });
});

describe('E. extraction helper passes paths out of band', () => {
  it('never interpolates the archive path into the PowerShell command text', async () => {
    const calls: Call[] = [];
    const fake: TrivyExecFile = (file, args, o, cb) => { calls.push({ file, args: (args || []).map(String), opts: o }); setImmediate(() => cb(null, '', '')); return undefined; };
    const archive = "C:\\mirror's dir\\a.zip";
    const dest = 'C:\\mirror dir\\out';
    await extractZip(fake, archive, dest, 'win32');
    expect(calls).toHaveLength(1);
    const argv = calls[0].args;
    // The script text names no path: the values cross the process boundary
    // as ENVIRONMENT, which Windows PowerShell 5.1 actually binds. The old
    // form appended the paths as argv after -Command and read them as
    // $args[0]/$args[1] — live, those were NULL and Expand-Archive refused
    // ("Cannot validate argument on parameter 'LiteralPath'"), so every
    // engine install on Windows died at the extract stage while this test
    // stayed green against the mocked contract. The real child is what the
    // assertions below must describe.
    expect(argv[3]).toContain('Expand-Archive');
    expect(argv[3]).toContain('-LiteralPath');
    expect(argv[3]).toContain('$env:VMR_TRIVY_ARCHIVE');
    expect(argv[3]).toContain('$env:VMR_TRIVY_DEST');
    expect(argv[3]).not.toContain('mirror');
    expect(argv.join(' ')).not.toContain(archive);
    expect(argv.join(' ')).not.toContain(dest);
    // The paths arrive in the child's environment, merged over the parent's.
    expect(calls[0].opts?.env?.VMR_TRIVY_ARCHIVE).toBe(archive);
    expect(calls[0].opts?.env?.VMR_TRIVY_DEST).toBe(dest);
    // And the POSIX branch keeps its plain argv form.
    await extractZip(fake, '/mirror/a.zip', '/mirror/out', 'linux');
    expect(calls[calls.length - 1].file).toBe('unzip');
    expect(calls[calls.length - 1].args).toContain('/mirror/a.zip');
  });
});
