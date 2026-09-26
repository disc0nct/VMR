/**
 * P2 Task 23 — the Trivy worker's own contract, exercised through the REAL
 * child_process and the REAL audit chain.
 *
 * `trivy-child-exit.test.ts` drives the worker through an injected exec double,
 * which is the only way to reach every branch deterministically. This file is
 * the counterweight: it uses no exec double at all. The "trivy" binary in the
 * temp mirror is a real copy of the node executable, so
 * `trivy-windows-amd64.exe image --download-db-only` really does spawn, really
 * does reject those arguments, and really does exit nonzero. Everything the
 * test then observes — the result, the published archive, the audit table — is
 * produced by production code with production wiring.
 *
 * That matters because the failure being locked is a wiring failure. An
 * injected double proves the branch; a real child proves the branch is
 * REACHED.
 *
 * Nothing here reads or writes agent/dist: the mirror directory and the trivy
 * cache are both per-test temp directories.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prisma } from '../lib/prisma.js';
import {
  compareSemver,
  syncTrivyDbIfStale,
  __resetTrivySyncState,
  type TrivySyncEnv,
} from './trivy-release.js';

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) {
    // Windows can still hold a handle on an executable we just spawned, so a
    // single rmSync can hit EPERM. Retry briefly rather than failing the suite
    // on a cleanup race.
    for (let i = 0; i < 5; i++) {
      try { fs.rmSync(d, { recursive: true, force: true }); break; }
      catch { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100); }
    }
  }
});

function tmp(prefix: string): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `vmr-t23b-${prefix}-`));
  dirs.push(d);
  return d;
}

/**
 * A real executable that is NOT trivy, staged under the name the worker uses.
 * `image --download-db-only` is not a valid invocation of it, so the child
 * really spawns and really exits nonzero — no exec double, no stub.
 *
 * `fc.exe` rejects the argument shape with exit 2 and cannot be made to succeed
 * by whatever happens to be in PATH. (`cmd.exe` is the obvious first choice and
 * is wrong: given arguments that are not `/c`, it drops into an interactive
 * REPL and waits on stdin forever.)
 */
function stageRealNonTrivyEngine(dir: string): void {
  const candidates = process.platform === 'win32'
    ? ['C:\\Windows\\System32\\fc.exe', 'C:\\Windows\\System32\\find.exe', 'C:\\Windows\\System32\\xcopy.exe']
    : ['/bin/false', '/usr/bin/false'];
  const src = candidates.find((p) => fs.existsSync(p));
  if (!src) throw new Error(`no stand-in executable found for ${process.platform}`);
  fs.copyFileSync(src, path.join(dir, 'trivy-windows-amd64.exe'));
}

async function syncedAudits(): Promise<number> {
  return prisma.auditEvent.count({ where: { action: 'trivy.db_synced' } });
}

beforeEach(() => { __resetTrivySyncState(); });

describe('F. a real failing child, no injection anywhere', () => {
  it('reports the child failure and writes no trivy.db_synced audit row', async () => {
    const dir = tmp('real');
    const cacheDir = tmp('realcache');
    fs.mkdirSync(path.join(cacheDir, 'db'), { recursive: true });
    stageRealNonTrivyEngine(dir);
    // The previous complete archive, and the stale local cache a prior run left.
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), 'PREVIOUS-COMPLETE-SEED');
    fs.writeFileSync(path.join(cacheDir, 'db', 'trivy.db'), 'STALE-DB-FROM-A-PREVIOUS-RUN');
    const before = await syncedAudits();

    // No `exec` override: the real child_process runs the real binary.
    const env: TrivySyncEnv = { dir, cacheDir, backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } } };
    const r = await syncTrivyDbIfStale(0, env);

    expect(r.ok).toBe(false);
    // The stand-in rejects the arguments the worker passes, so this is a
    // genuine nonzero exit carrying a real exit code.
    expect(typeof r.childCode).toBe('number');
    expect(r.stage).toBe('db-child');
    expect(r.error).toMatch(/db download failed/);

    // The durable, hash-chained audit chain gained no success row.
    expect(await syncedAudits()).toBe(before);
    // And the archive agents download is untouched.
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');
    // No staging residue.
    expect(fs.readdirSync(dir).filter((f) => f.startsWith('.staging'))).toEqual([]);
  }, 30_000);

  it('skips cleanly when the published seed is genuinely fresh', async () => {
    const dir = tmp('fresh');
    const cacheDir = tmp('freshcache');
    stageRealNonTrivyEngine(dir);
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), 'RECENT-SEED');
    const env: TrivySyncEnv = { dir, cacheDir, backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } } };

    const r = await syncTrivyDbIfStale(24 * 3600 * 1000, env);

    expect(r.ok).toBe(false);
    expect(r.skipped).toMatch(/db seed fresh/);
    // A fresh seed is not a dependency failure, so it must not arm a backoff.
    expect(env.backoff!.db.negativeUntil).toBe(0);
  });

  it('refuses to refresh when no engine is staged, without touching the cache', async () => {
    const dir = tmp('noengine');
    const cacheDir = tmp('noenginecache');
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), 'PREVIOUS-COMPLETE-SEED');
    const env: TrivySyncEnv = { dir, cacheDir, backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } } };

    const r = await syncTrivyDbIfStale(0, env);

    expect(r.ok).toBe(false);
    expect(r.stage).toBe('engine');
    expect(r.childCode).toBeNull();
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe('PREVIOUS-COMPLETE-SEED');
  });
});

describe('H. a refresh request is a refresh, whatever the archive mtime says', () => {
  // The intermittent failure in this file lived here, and it was NOT the child.
  // The assertion that "a child was never run" (`childCode === null`) is only
  // reachable if the worker gets PAST the freshness gate, and the freshness gate
  // admitted a NEGATIVE age: `age = now - mtime` is negative whenever the archive
  // was written inside the same millisecond the clock was read, and the two
  // syscalls that decide it are tens of microseconds apart. When that happened
  // the gate answered "db seed fresh (0h old)", no child ran, and the result
  // carried neither `stage` nor `childCode` - the suite reported 1-in-3 red for a
  // reason the machine's load decided rather than the code. A negative age has to
  // stay legal (a clock step or a restored backup must not read as "current",
  // see trivy-child-exit.test.ts), so the fix is that `maxAgeMs <= 0` is a
  // REQUEST and never a window an archive can satisfy.

  it('reaches the engine gate on a real clock, whatever the archive mtime is', async () => {
    const dir = tmp('force');
    const cacheDir = tmp('forcecache');
    fs.writeFileSync(path.join(dir, 'trivy-db.tar.gz'), 'PUBLISHED-SEED');
    const env: TrivySyncEnv = { dir, cacheDir, backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } } };

    // No injected clock: this is the shape the flake actually took - the
    // archive is written and the worker reads the clock microseconds later. The
    // request now short-circuits before any stat, so nothing here depends on
    // which millisecond those two syscalls land in.
    const r = await syncTrivyDbIfStale(0, env);

    expect(r.ok).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.stage).toBe('engine');
    // Unchanged and load-bearing: a child that never ran has no exit code.
    expect(r.childCode).toBeNull();
    expect(fs.readFileSync(path.join(dir, 'trivy-db.tar.gz'), 'utf8')).toBe('PUBLISHED-SEED');
  });

  it('does not call a seed fresh when the clock reads behind the archive mtime', async () => {
    // The exact input the load-induced race produced, pinned so it cannot recur
    // by chance: the archive's mtime is half a millisecond AHEAD of the clock
    // reading. With the old predicate this returned `skipped: db seed fresh`,
    // the engine gate was never reached, and this test failed every time.
    const dir = tmp('behind');
    const cacheDir = tmp('behindcache');
    const seed = path.join(dir, 'trivy-db.tar.gz');
    fs.writeFileSync(seed, 'PUBLISHED-SEED');
    const mtime = fs.statSync(seed).mtimeMs;
    const env: TrivySyncEnv = {
      dir,
      cacheDir,
      now: () => mtime - 0.5,
      backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } },
    };

    const r = await syncTrivyDbIfStale(0, env);

    expect(r.ok).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.stage).toBe('engine');
    expect(r.childCode).toBeNull();
    expect(fs.readFileSync(seed, 'utf8')).toBe('PUBLISHED-SEED');
  });

  it('still calls a just-written seed current when a real window was asked for', async () => {
    // The counterweight, and the reason the fix is not a widening: a 24h request
    // keeps tolerating the sub-millisecond mtime lead, so "just published" is
    // still "current" and the worker still does not re-download for nothing.
    // trivy-child-exit.test.ts owns the far-future half of the same rule.
    const dir = tmp('keepfresh');
    const cacheDir = tmp('keepfreshcache');
    const seed = path.join(dir, 'trivy-db.tar.gz');
    fs.writeFileSync(seed, 'PUBLISHED-SEED');
    const mtime = fs.statSync(seed).mtimeMs;
    const env: TrivySyncEnv = {
      dir,
      cacheDir,
      now: () => mtime - 0.5,
      backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } },
    };

    const r = await syncTrivyDbIfStale(24 * 3600 * 1000, env);

    expect(r.ok).toBe(false);
    expect(r.skipped).toMatch(/db seed fresh/);
    expect(r.stage).toBeUndefined();
    // A dependency-free skip must not arm a backoff.
    expect(env.backoff!.db.negativeUntil).toBe(0);
  });
});

describe('G. version comparison delegates to the canonical dialect-aware compare', () => {
  it('orders plain semver', () => {
    expect(compareSemver('0.75.1', '0.74.0')).toBe(1);
    expect(compareSemver('0.74.0', '0.75.1')).toBe(-1);
    expect(compareSemver('0.74.0', '0.74.0')).toBe(0);
  });

  it('does not treat a prerelease as newer than its release', () => {
    // The hand-rolled 3-segment loop this replaced called 0.75.0-rc.1 newer
    // than 0.75.0, which would have made the worker "upgrade" to a prerelease.
    expect(compareSemver('0.75.0', '0.75.0-rc.1')).toBe(1);
    expect(compareSemver('0.75.0-rc.1', '0.75.0')).toBe(-1);
  });

  it('compares a fourth segment rather than truncating it', () => {
    expect(compareSemver('0.75.1.2', '0.75.1')).toBe(1);
  });
});
