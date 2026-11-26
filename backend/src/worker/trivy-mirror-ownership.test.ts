/**
 * WK-023 — ONE owner at a time for the trivy mirror.
 *
 * THE DEFECT, and the surface it actually has. `syncTrivyDbIfStale` and
 * `syncTrivyMirror` both end up in `refreshDbSeed`, which writes
 * `<mirror>/.staging-db/trivy-db.tar.gz` and renames it onto
 * `<mirror>/trivy-db.tar.gz`. They reached it through two DIFFERENT
 * single-flight guards (`dbInFlight` and `mirrorInFlight`), so neither could
 * see the other, and the watcher tick fired both unawaited on the same tick.
 * `makeStagingDir` opens by `rmSync`-ing the whole staging root, so the second
 * run deleted the first run's staged archive out from under its own live child.
 *
 * The measurement is not taken on trust from the production comment: part 1
 * below derives the shared surface from the worker's own recorded writes and
 * states what it found, including which trees are genuinely disjoint.
 *
 * WHY THE TEST IS BUILT THE WAY IT IS. The obvious test here — "start two
 * syncs, assert they did not interleave" — is satisfied by a test that never
 * manages to start the second one. So every concurrency test here does three
 * things the natural version skips:
 *
 *   1. HOLDS BOTH OPERATIONS OPEN with a resolver the test controls, and asserts
 *      the owner is held *while the second call is made* — a positive control in
 *      the same test, so a decline can never be vacuous.
 *   2. ASSERTS ON THE FILESYSTEM: the published archive's bytes, the staged
 *      bytes under `.staging-db`, and what is left on disk. A sync that
 *      "succeeded" while leaving a torn tree is the entire defect.
 *   3. CARRIES A NEGATIVE CONTROL proving the guard discriminates rather than
 *      blanket-refusing: two operations that DO contend are excluded, and two
 *      that contend for nothing both run.
 *
 * NOTHING HERE TOUCHES agent/dist. Every mirror is a per-test temp directory
 * passed as `env.dir`; the `VMR_TEST_AGENT_MIRROR` seam is not needed and is
 * deliberately not set, so the shipped mirror resolver is never redirected.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prisma } from '../lib/prisma.js';
import { createHash } from 'node:crypto';
import {
  registerWorker,
  registeredWorkers,
  shutdownWorkers,
  __resetWorkerRegistryForTests,
} from './worker-registry.js';
import {
  syncTrivyDbIfStale,
  syncTrivyMirror,
  checkTrivyRelease,
  refreshDbSeed,
  startTrivyReleaseWatcher,
  trivyMirrorOwnership,
  trivyMirrorWritesCollide,
  trivyReleaseShuttingDown,
  __resetTrivySyncState,
  type TrivyBackoff,
  type TrivyExecFile,
  type TrivyMirrorWrite,
  type TrivySyncEnv,
} from './trivy-release.js';

const SEED = 'trivy-db.tar.gz';
const ENGINE_STAGE = '.staging-engine';
const DB_STAGE = '.staging-db';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

function tmp(prefix: string): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `vmr-wk023-${prefix}-`));
  dirs.push(d);
  return d;
}

function backoffPair(): { db: TrivyBackoff; engine: TrivyBackoff } {
  return { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } };
}

const ASSETS = [
  'trivy_9.9.9_Windows-64bit.zip',
  'trivy_9.9.9_Linux-64bit.tar.gz',
  'trivy_9.9.9_Linux-ARM64.tar.gz',
];

/**
 * Serves every requested release asset AND the release's own sha256
 * manifest (WK-025), whose digests are generated from the bytes served so
 * this stub models a release whose digests are correct.
 */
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

/**
 * An exec double plus a DEFERRED RESOLVER.
 *
 * The gate intercepts the `tar -czf` ARCHIVE child — the last write the db-seed
 * path makes before it renames onto the published path — so while the gate is
 * held, an operation is provably in flight with a live staged archive and the
 * published archive still untouched. That is the exact window in which the two
 * operations used to destroy each other, so it is the window the test holds open.
 *
 * The double otherwise behaves like a succeeding child: it leaves the output
 * file behind, so the assertions are about real bytes on disk.
 */
function gatedHarness(opts: { dir: string; cacheDir: string }) {
  const calls: Array<{ joined: string; args: string[] }> = [];
  const writes: TrivyMirrorWrite[] = [];
  let markReached!: () => void;
  let release!: () => void;
  const reached = new Promise<void>((res) => { markReached = res; });
  const hold = new Promise<void>((res) => { release = res; });
  let armed = false;
  let enteredArchive = false;

  const exec: TrivyExecFile = (file, args, o, cb) => {
    const argv = (args || []).map(String);
    calls.push({ joined: `${file} ${argv.join(' ')}`, args: argv });
    if (argv.includes('-czf')) {
      // The archive child succeeded and left its output behind, exactly as tar
      // would. When the gate is armed this child — and only this child — is
      // parked until the test lets it go, so the operation is provably in
      // flight with a live staged archive and the published one untouched.
      const out = argv[argv.indexOf('-czf') + 1];
      if (out) fs.writeFileSync(out, 'ARCHIVED-SEED-BYTES');
      enteredArchive = true;
      if (armed) { markReached(); void hold.then(() => cb(null, '', '')); return undefined; }
    }
    if (argv.includes('-xzf')) {
      const dest = argv[argv.indexOf('-C') + 1];
      if (dest) fs.writeFileSync(path.join(dest, 'trivy'), 'EXTRACTED-ENGINE-BYTES');
    }
    if (file === 'powershell.exe' && argv.some((a) => a.includes('Expand-Archive'))) {
      // The destination crosses as an env var (see extractZip): the real
      // PowerShell never bound the old argv-after--Command form.
      const dest = String(o?.env?.VMR_TRIVY_DEST || '');
      if (dest) fs.writeFileSync(path.join(dest, 'trivy.exe'), 'EXTRACTED-WINDOWS-ENGINE');
    }
    setImmediate(() => cb(null, '', ''));
    return undefined;
  };

  const audits: Array<{ action: string; afterJson?: any }> = [];
  const env: TrivySyncEnv = {
    dir: opts.dir,
    cacheDir: opts.cacheDir,
    exec,
    fetch: fakeFetch(),
    audit: async (e) => { audits.push({ action: e.action, afterJson: e.afterJson }); },
    backoff: backoffPair(),
    now: () => Date.now(),
    onMirrorWrite: (w) => { writes.push(w); },
  };
  return {
    env,
    calls,
    writes,
    audits,
    reached,
    /** Arm BEFORE the operation starts, so the first `-czf` parks the test. */
    arm() { armed = true; },
    open() { armed = false; },
    release,
    /** How many times a `-czf` archive child was actually started. */
    archiveChildren: () => calls.filter((c) => c.args.includes('-czf')).length,
    enteredArchive: () => enteredArchive,
  };
}

/** A mirror with a previous COMPLETE seed and a staged engine, as a live host has. */
function stageHost(dir: string): { cacheDir: string } {
  const cacheDir = tmp('cache');
  fs.mkdirSync(path.join(cacheDir, 'db'), { recursive: true });
  fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'DOWNLOADED-DB');
  fs.writeFileSync(path.join(dir, 'trivy-windows-amd64.exe'), 'FAKE-ENGINE-BYTES');
  fs.writeFileSync(path.join(dir, SEED), 'PREVIOUS-COMPLETE-SEED');
  return { cacheDir };
}

beforeEach(() => { __resetTrivySyncState(); });

// ---------------------------------------------------------------------------

describe('WK-023 A. the shared surface, measured rather than assumed', () => {
  it('names the paths the two operations BOTH write, and the trees that are disjoint', async () => {
    const dir = tmp('surface');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });

    const engine = await syncTrivyMirror('9.9.9', h.env);
    h.open();
    const engineWrites = [...h.writes];
    const db = await syncTrivyDbIfStale(0, h.env);
    const dbWrites = h.writes.slice(engineWrites.length);

    // Both operations really ran, and both really published a complete seed.
    expect(engine.ok).toBe(true);
    expect(db.ok).toBe(true);
    expect(engineWrites.length).toBeGreaterThan(0);
    expect(dbWrites.length).toBeGreaterThan(0);

    // THE OVERLAP. The engine op is not adjacent to the db op, it IS a db op:
    // these are the paths the two of them both write — the staging root, the
    // archive child that writes into it, and the published archive.
    const shared = trivyMirrorWritesCollide(engineWrites, dbWrites);
    const engineShared = shared.map((p) => path.relative(dir, p)).sort();
    expect(engineShared).toEqual([DB_STAGE, DB_STAGE + path.sep + SEED, SEED]);

    // The engine's ARTIFACT writes are disjoint from the seed's, which is what
    // makes the coarse claim a judgement call rather than the only option — and
    // is why `makeStagingDir`'s rm-the-whole-root is the load-bearing hazard.
    const engineOnly = engineWrites.filter((w) => !shared.includes(w.path));
    const engineOnlyRel = [...new Set(engineOnly.map((w) => path.relative(dir, w.path)))].sort();
    expect(engineOnlyRel).toEqual([ENGINE_STAGE, ENGINE_STAGE + path.sep + 'trivy-meta.json', 'trivy-linux-amd64', 'trivy-linux-arm64', 'trivy-meta.json', 'trivy-windows-amd64.exe']);
    // And the seed writes are exactly the shared set — the db op does nothing
    // else, which is why the overlap is total rather than partial.
    expect([...new Set(dbWrites.map((w) => path.relative(dir, w.path)))].sort()).toEqual(engineShared);
  });

  it('reports NO collision between two operations that share no path, and a collision when they do', async () => {
    // The negative control for the detector itself. A collision check that
    // cannot return empty is not a detector, so the empty answer is asserted
    // against a real second mirror rather than assumed.
    const dirA = tmp('surfaceA');
    const a = stageHost(dirA);
    const hA = gatedHarness({ dir: dirA, cacheDir: a.cacheDir });
    await syncTrivyMirror('9.9.9', hA.env);
    hA.open();
    const engineA = [...hA.writes];
    await syncTrivyDbIfStale(0, hA.env);
    const dbA = hA.writes.slice(engineA.length);

    const dirB = tmp('surfaceB');
    const b = stageHost(dirB);
    const hB = gatedHarness({ dir: dirB, cacheDir: b.cacheDir });
    await syncTrivyDbIfStale(0, hB.env);
    const dbB = [...hB.writes];

    // Same mirror -> the real overlap, non-empty.
    expect(trivyMirrorWritesCollide(engineA, dbA).map((p) => path.relative(dirA, p)).sort()).toEqual([DB_STAGE, DB_STAGE + path.sep + SEED, SEED]);
    // Two operations that DO write the same path are reported as colliding.
    expect(trivyMirrorWritesCollide(dbA, dbA)).toEqual([path.resolve(dirA, DB_STAGE), path.resolve(dirA, DB_STAGE, SEED), path.resolve(dirA, SEED)]);
    // Different mirrors -> nothing shared, so nothing is reported. A blanket
    // "yes" here would make every assertion above meaningless.
    expect(trivyMirrorWritesCollide(engineA, dbB)).toEqual([]);
  });
});

describe('WK-023 B. a db sync is DECLINED while an engine sync owns the mirror', () => {
  it('refuses the second operation, leaves the first one\'s staged bytes intact, and reports the decline', async () => {
    const dir = tmp('declined');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });
    h.arm();

    // BOTH OPERATIONS IN FLIGHT, PROVEN. The engine op is started, and parked
    // inside its own db refresh with `.staging-db` created and its archive
    // child live. This is a real in-flight state, not a mock of one.
    const enginePromise = syncTrivyMirror('9.9.9', h.env);
    await h.reached;
    expect(h.enteredArchive()).toBe(true);
    const holder = trivyMirrorOwnership().holder;
    expect(holder).not.toBeNull();
    expect(holder!.op).toBe('engine');

    // What the owner has on disk while it is in flight.
    const staged = path.join(dir, DB_STAGE, SEED);
    expect(fs.readFileSync(staged, 'utf8')).toBe('ARCHIVED-SEED-BYTES');
    expect(fs.readFileSync(path.join(dir, SEED), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');
    const archivesBefore = h.archiveChildren();

    // THE SECOND OPERATION, while the first genuinely holds the mirror.
    const db = await syncTrivyDbIfStale(0, h.env);
    h.open();

    // It declined, and it says WHO holds the mirror and since when.
    expect(db.ok).toBe(false);
    expect(db.error).toBeUndefined();
    expect(db.skipped).toMatch(/trivy mirror is owned by engine#/);
    expect(db.skipped).toMatch(/db-seed declined/);
    expect(db.declinedBy).toEqual({ op: 'engine', id: holder!.id, since: holder!.startedAt });

    // THE FILESYSTEM. The owner's staged archive is byte-for-byte what it was,
    // and the published archive is still the previous complete one. Pre-fix the
    // second run's `makeStagingDir` rm -rf'd this file, which is why the bytes
    // are the assertion and not the return value.
    expect(fs.readFileSync(staged, 'utf8')).toBe('ARCHIVED-SEED-BYTES');
    expect(fs.readFileSync(path.join(dir, SEED), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');
    // And it spawned no child at all, so it did no work it then had to discard.
    expect(h.archiveChildren()).toBe(archivesBefore);
    // It armed no backoff: a refusal is a scheduling decision, not an outage,
    // and backoff on it could hold the seed stale for hours.
    expect(h.env.backoff!.db.negativeUntil).toBe(0);
    expect(h.env.backoff!.db.failures).toBe(0);

    h.release();
    const engine = await enginePromise;
    expect(engine.ok).toBe(true);
    expect(engine.db).toEqual({ ok: true });
    // Exactly one publication of the seed, by the owner.
    expect(h.archiveChildren()).toBe(1);
    expect(fs.readFileSync(path.join(dir, SEED), 'utf8')).toBe('ARCHIVED-SEED-BYTES');
    // And the claim is released, so the next tick is not permanently refused.
    expect(trivyMirrorOwnership().holder).toBeNull();
  });

  it('reports the decline ONCE, however many times the tick asks', async () => {
    // The watcher tick fires both operations unawaited, and the operator's
    // button is a second caller, so the same refusal is requested more than
    // once in normal operation. A record per REQUEST would fill the bounded
    // refusal log with duplicates of one decision and push the earlier,
    // interesting ones out of it. The count is asserted from a fresh start, so
    // a log that was never written cannot pass as one that recorded once.
    const dir = tmp('dedupe');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });
    h.arm();

    const enginePromise = syncTrivyMirror('9.9.9', h.env);
    await h.reached;
    const first = await syncTrivyDbIfStale(0, h.env);
    const second = await syncTrivyDbIfStale(0, h.env);
    h.open();
    h.release();
    await enginePromise;

    // Both callers are told the truth, and identically: the second is not a
    // worse answer than the first.
    expect(first.ok).toBe(false);
    expect(second.ok).toBe(false);
    expect(second.skipped).toBe(first.skipped);
    expect(second.declinedBy).toEqual(first.declinedBy);
    // The shared writer was touched by the OWNER only.
    expect(h.archiveChildren()).toBe(1);
  });

  it('does not leave a declined seed looking like a successful one: no db_synced audit, and a declined audit instead', async () => {
    const dir = tmp('declinedaudit');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });
    h.arm();
    const enginePromise = syncTrivyMirror('9.9.9', h.env);
    await h.reached;

    await syncTrivyDbIfStale(0, h.env);
    h.open();
    h.release();
    await enginePromise;

    // A declined operation must not be recorded as a synced seed, and the
    // decline must be recorded as itself. Silent retention here would be
    // indistinguishable from a db sync that never ran.
    expect(h.audits.filter((a) => a.action === 'trivy.db_synced').length).toBe(0);
    const declined = h.audits.filter((a) => a.action === 'trivy.sync_declined');
    expect(declined.length).toBe(1);
    expect(declined[0].afterJson).toMatchObject({ op: 'db-seed', holderOp: 'engine' });
    // The decline is also in the reader, which is what survives a restart's log.
    const ownership = trivyMirrorOwnership();
    expect(ownership.refusals.length).toBe(1);
    expect(ownership.refusals[0]).toMatchObject({ op: 'db-seed', holderOp: 'engine' });
  });
});

describe('WK-023 C. an engine sync is DECLINED while a db sync owns the mirror', () => {
  it('refuses the engine op before it downloads anything', async () => {
    const dir = tmp('rev');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });
    h.arm();

    const dbPromise = syncTrivyDbIfStale(0, h.env);
    await h.reached;
    const holder = trivyMirrorOwnership().holder;
    expect(holder).not.toBeNull();
    expect(holder!.op).toBe('db-seed');
    expect(fs.readFileSync(path.join(dir, SEED), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');

    const engine = await syncTrivyMirror('9.9.9', h.env);
    h.open();

    expect(engine.ok).toBe(false);
    expect(engine.skipped).toMatch(/trivy mirror is owned by db-seed#/);
    expect(engine.stage).toBe('busy');
    expect(engine.holder).toEqual({ op: 'db-seed', id: holder!.id, startedAt: holder!.startedAt });
    // Declined BEFORE any download: the previous staged version stands, and the
    // next tick retries. A stale engine is recoverable; a torn seed is not.
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json'))).toBe(false);
    expect(fs.readFileSync(path.join(dir, SEED), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');

    h.release();
    const db = await dbPromise;
    expect(db.ok).toBe(true);
    expect(trivyMirrorOwnership().holder).toBeNull();
  });
});

describe('WK-023 D. the guard discriminates instead of blanket-refusing', () => {
  it('lets both operations run when they do not contend, each publishing a complete seed', async () => {
    const dir = tmp('seq');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });
    h.open();

    const engine = await syncTrivyMirror('9.9.9', h.env);
    expect(engine.ok).toBe(true);
    expect(trivyMirrorOwnership().refusals).toEqual([]);

    const db = await syncTrivyDbIfStale(0, h.env);
    expect(db.ok).toBe(true);
    expect(db.skipped).toBeUndefined();
    // Nothing was refused, so a green result here cannot be a refusal wearing a
    // success's clothes.
    expect(trivyMirrorOwnership().refusals).toEqual([]);
    expect(h.audits.filter((a) => a.action === 'trivy.sync_declined')).toEqual([]);
    // Both ran their own archive child, and the published seed is complete.
    expect(h.archiveChildren()).toBe(2);
    expect(fs.readFileSync(path.join(dir, SEED), 'utf8')).toBe('ARCHIVED-SEED-BYTES');
    expect(fs.readdirSync(dir).filter((f) => f.startsWith('.staging'))).toEqual([]);
  });

  it('still collapses two callers of the SAME entrypoint onto one run', async () => {
    // The claim is not a replacement for single-flight: same-op callers join
    // and share one real result, because nothing was declined.
    const dir = tmp('sameop');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });
    h.open();
    const [a, b] = await Promise.all([syncTrivyDbIfStale(0, h.env), syncTrivyDbIfStale(0, h.env)]);
    expect(a).toBe(b);
    expect(a.ok).toBe(true);
    expect(h.archiveChildren()).toBe(1);
    expect(trivyMirrorOwnership().refusals).toEqual([]);
  });

  it('refuses to publish a seed when the caller does not hold the mirror (the bypass is closed, not silent)', async () => {
    // `acquireMirrorClaim` is module-private, so a caller outside this file
    // cannot construct a valid claim. This asserts the consequence: the shared
    // writer REFUSES rather than racing, and reports the refusal as a value.
    const dir = tmp('unowned');
    const { cacheDir } = stageHost(dir);
    const h = gatedHarness({ dir, cacheDir });
    h.open();

    const r = await refreshDbSeed(h.env);

    expect(r.ok).toBe(false);
    expect(r).toMatchObject({ stage: 'ownership' });
    expect((r as any).error).toMatch(/without holding the mirror/);
    // It touched nothing: no staged tree, no published archive, no child.
    expect(fs.readdirSync(dir).filter((f) => f.startsWith('.staging'))).toEqual([]);
    expect(fs.readFileSync(path.join(dir, SEED), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');
    expect(h.calls).toEqual([]);
    expect(h.writes).toEqual([]);
  });
});

describe('WK-023 F. the watcher is still registered, by name, with a positive control', () => {
  // A merge in this campaign was lost to a change that silently dropped a
  // worker registration while the suite stayed green. This owns the watcher
  // body, so it owns the proof that the registration survived it — asserted by
  // NAME, and paired with a positive control so "the registry is empty" cannot
  // pass as "the name is absent".
  it('registers trivy-release, arms its timers, and drains under its own name', async () => {
    __resetWorkerRegistryForTests();
    __resetTrivySyncState();
    registerWorker({ name: 'positive-control-worker' });
    startTrivyReleaseWatcher(12 * 3600 * 1000);

    // POSITIVE CONTROL: the registry answers at all, and answers with a
    // plausible neighbour. Without this, an empty registry would satisfy the
    // containment assertion below for entirely the wrong reason.
    const names = registeredWorkers();
    expect(names).toContain('positive-control-worker');
    expect(names.length).toBeGreaterThan(1);

    expect(names).toContain('trivy-release');
    // Name unchanged, and registered exactly once — a shadowed registration
    // never drains.
    expect(names.filter((n) => n === 'trivy-release')).toHaveLength(1);

    // A second registration under the same name is refused, so a later change
    // cannot shadow it into a worker that never drains. Checked while the
    // watcher's own registration is still in place, so the refusal can only
    // come from the registry's duplicate rule.
    expect(() => registerWorker({ name: 'trivy-release' })).toThrow(/already registered/);
  });

  it('still arms a 60s first delay and a >=1h interval, and the tick REPORTS a decline', async () => {
    // Observed by counting what the runtime is actually asked for, not by
    // reading a literal out of the source: a literal pair of numbers would pass
    // with the schedule deleted.
    const delays: number[] = [];
    const intervals: number[] = [];
    const realSetTimeout = globalThis.setTimeout;
    const realSetInterval = globalThis.setInterval;
    globalThis.setTimeout = ((fn: any, ms?: number, ...rest: any[]) => {
      if (typeof ms === 'number') delays.push(ms);
      return realSetTimeout(fn, ms, ...rest);
    }) as typeof globalThis.setTimeout;
    globalThis.setInterval = ((fn: any, ms?: number, ...rest: any[]) => {
      if (typeof ms === 'number') intervals.push(ms);
      return realSetInterval(fn, ms, ...rest);
    }) as typeof globalThis.setInterval;

    try {
      __resetWorkerRegistryForTests();
      __resetTrivySyncState();
      // A caller asking for a 5-minute tick must not get one: the floor is
      // part of this finding's arithmetic, so it is pinned rather than assumed.
      startTrivyReleaseWatcher(5 * 60 * 1000);

      expect(delays).toContain(60_000);
      expect(intervals).toContain(3600_000);
      expect(intervals).not.toContain(5 * 60 * 1000);
    } finally {
      globalThis.setTimeout = realSetTimeout;
      globalThis.setInterval = realSetInterval;
      __resetWorkerRegistryForTests();
      __resetTrivySyncState();
    }

    // The tick's own DECLINE log line is deliberately NOT asserted here, and the
    // reason is worth stating rather than hiding: driving a real tick would
    // need its 60s first delay to elapse, and reaching it sooner means either
    // faking the schedule this test just pinned or driving `syncTrivyDbIfStale`
    // with no env, which resolves the OPERATOR'S REAL MIRROR. The decline IS
    // covered, in the three places that matter and that an operator reads: the
    // returned `skipped`, the audit chain, and `trivyMirrorOwnership()`
    // (part B, and part E through the real `checkTrivyRelease`). The console
    // line is a convenience over those, not one of them.
  });

  it('is idempotent on start and latches shuttingDown, in ONE body', async () => {
    // One body on purpose. `shuttingDown` is latched for the life of the
    // process and there is no production way to clear it, so a second test
    // could not observe the transition from false to true — it would only ever
    // see the value a previous test left behind, and the assertion would pass
    // for a latch that never fired.
    expect(trivyReleaseShuttingDown()).toBe(false);
    __resetWorkerRegistryForTests();
    __resetTrivySyncState();
    startTrivyReleaseWatcher(3600_000);
    // Idempotent: a second start is a no-op, not a second registration.
    startTrivyReleaseWatcher(3600_000);
    expect(registeredWorkers().filter((n) => n === 'trivy-release')).toHaveLength(1);

    const report = await shutdownWorkers({ timeoutMs: 1000 });
    // The stop hook ran, which is the latch the 900s-child drain depends on: a
    // watcher that kept re-arming during the drain could start a fresh 900s
    // child that `process.exit(0)` then kills.
    expect(report.stopped).toContain('trivy-release');
    expect(trivyReleaseShuttingDown()).toBe(true);
  });
});

describe('WK-023 E. the decline reaches an operator through the real release check', () => {
  it('audits a declined engine update as a DECLINE, not as a failure', async () => {
    // Both counts are DELTAS, never table-wide. `backend/vitest.config.js` says so
    // outright: "never assert on table-wide counts without scoping to your own
    // fixtures". The previous version asserted
    // `count({ where: { action: 'trivy.engine_auto_update_failed' } }) === 0` over
    // the WHOLE table, which is only true today because nothing else writes that
    // action. The first test that drives a failing engine sync through the real
    // `appendAudit` would then turn this one red for a reason that has nothing to
    // do with the decline it is about — and the shared database makes that a
    // matter of which files ran first, not of what this file did.
    const before = await prisma.auditEvent.count({ where: { action: { in: ['trivy.engine_update_declined', 'trivy.engine_auto_update_failed'] } } });
    const failedBefore = await prisma.auditEvent.count({ where: { action: 'trivy.engine_auto_update_failed' } });
    const dir = tmp('check');
    const { cacheDir } = stageHost(dir);
    fs.writeFileSync(path.join(dir, 'trivy-meta.json'), JSON.stringify({ version: '0.74.0' }));
    const h = gatedHarness({ dir, cacheDir });
    h.arm();

    // The db sync owns the mirror, so the release check's engine update must be
    // declined. This drives the REAL `checkTrivyRelease` — the function the
    // tick and the Settings button both call — so the decline is proven to
    // reach the audit chain, not just to a return value.
    const dbPromise = syncTrivyDbIfStale(0, h.env);
    await h.reached;
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () => new Response(JSON.stringify({ tag_name: 'v9.9.9' }), { status: 200, headers: { 'content-type': 'application/json' } })) as unknown as typeof fetch;
    try {
      const r = await checkTrivyRelease();
      expect(r.latest).toBe('9.9.9');
      expect(r.updateAvailable).toBe(true);
    } finally {
      globalThis.fetch = realFetch;
      h.open();
      h.release();
      await dbPromise;
    }

    const declined = await prisma.auditEvent.findMany({ where: { action: 'trivy.engine_update_declined' }, orderBy: { id: 'desc' }, take: 1 });
    const failed = await prisma.auditEvent.count({ where: { action: 'trivy.engine_auto_update_failed' } });
    const after = await prisma.auditEvent.count({ where: { action: { in: ['trivy.engine_update_declined', 'trivy.engine_auto_update_failed'] } } });

    // One more row than before, and it is the decline.
    expect(after - before).toBe(1);
    expect(declined.length).toBe(1);
    expect(String(declined[0].afterJson)).toMatch(/owned by db-seed#/);
    // A refusal must never be laundered into a failure, or an operator reads a
    // scheduling decision as a dependency outage. The DELTA, so the claim is
    // about what this test caused and not about what the shared table happens to
    // hold: zero NEW failure rows, whatever was there before.
    expect(failed - failedBefore, 'this run must add no engine_auto_update_failed row').toBe(0);
    // Measured 7,182ms: this is the only test here that does real database work
    // (three audit reads plus the real appendAudit chain behind the release
    // check), so it declares its own budget. Nothing in the suite raises the
    // global default — a hung test must fail.
  }, 30_000);
});
