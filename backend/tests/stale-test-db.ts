import { readdirSync, statSync, unlinkSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Reaps per-run throwaway test databases.
 *
 * `VMR_TEST_DB=<name>` is how a parallel vitest run gets its own file, and the provisioner creates
 * `backend/prisma/<name>.db` and never removes it. Measured on this checkout: 106 files, 368 MB,
 * from the whole campaign. The provisioner refuses to touch `dev.db` — which protects the LIVE
 * database — and nothing at all protects the operator's disk from the throwaway ones.
 *
 * This is deliberately the same shape as `msu-mirror-reaper.mjs`, and it inherits its rule: decide
 * from positive evidence, and never from a name you merely recognise. Age is the evidence. A file
 * belonging to a run in flight is *young*, so age cannot take one.
 */

/** 24 hours. A full backend suite is ~8 min and the Windows e2e contract ~14, so nothing
 * legitimate lives for a day — and the number is asserted in the test so lowering it is a
 * deliberate act. */
export const STALE_TEST_DB_AGE_MS = 24 * 60 * 60 * 1000;

/**
 * Databases that are NOT per-run throwaways, whatever their age.
 *
 * This is an ALLOWLIST by shape, not an exclusion list, and that is the point: an exclusion list
 * (`skip dev.db, skip e2e.db, …`) has to be extended every time a new precious name appears, and
 * the day someone forgets, a sweep deletes the live database. A per-run name is recognisable —
 * `VMR_TEST_DB` is a BARE filename, so it must start with `test-` or be exactly `test.db`.
 */
const NEVER_SWEEP = new Set(['dev.db', 'e2e.db', 'production.db', 'prod.db', 'postgres.db']);

/** SQLite sidecars that belong to a per-run database. */
const SIDECAR_SUFFIXES = ['-wal', '-shm', '-journal'];

/**
 * The whole decision, on its own, so the sweeper and any caller cannot disagree.
 * `mtimeMs` is passed in rather than read here so the rule is decidable without touching disk.
 */
export function isStaleTestDatabase(
  name: string,
  mtimeMs: number,
  now: number,
  olderThanMs: number = STALE_TEST_DB_AGE_MS,
): boolean {
  const sidecar = suffixOf(name);
  const base = sidecar ? name.slice(0, -sidecar.length) : name;
  if (NEVER_SWEEP.has(base.toLowerCase())) return false;
  // A per-run name: exactly `test.db`, or `test-<anything>.db`. The suffix is stripped first, so
  // `test-a.db-wal` is judged as `test-a.db`.
  if (!/^test(-.+)?\.db$/i.test(base)) return false;
  return now - mtimeMs > olderThanMs;
}

function suffixOf(name: string): string {
  for (const s of SIDECAR_SUFFIXES) if (name.endsWith(s)) return s;
  return '';
}

export interface SweepOptions {
  /** Directory to sweep. Defaults to `backend/prisma`, derived from THIS MODULE's location. */
  dir?: string;
  olderThanMs?: number;
  /** Injected so the rule is testable without waiting; defaults to the wall clock. */
  now?: number;
  /** Report what would go, delete nothing. */
  dryRun?: boolean;
}

/**
 * Where the provisioner writes, resolved from this file rather than from `process.cwd()`.
 *
 * This repository has been bitten by cwd assumptions more than once, and `vitest.config.js`
 * says so in as many words ("cwd-independent globs", "a cwd bug can leave fixtures for later
 * files"). A sweeper pointed at `process.cwd()/prisma` silently sweeps NOTHING - an empty
 * result that looks exactly like "there was nothing to clean" - the moment it is invoked from
 * the repo root instead of `backend/`. Deriving from `import.meta.url` cannot have that failure
 * mode: the path is right or the module is not where it thinks it is.
 */
export const PRISMA_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'prisma');

export interface SweepResult {
  removed: string[];
  kept: number;
  bytesFreed: number;
  errors: string[];
  /**
   * Set when the DIRECTORY could not be read at all.
   *
   * This is not the same as "there was nothing to do", and conflating them is the defect this
   * field exists to prevent. A missing or unreadable directory produces an empty sweep, which
   * from the outside is indistinguishable from a clean checkout - so a sweeper pointed at the
   * wrong path (a cwd slip, a renamed directory) reports success forever while removing nothing.
   * A test caught exactly that: it pointed the hook at a file, and the hook's failure path
   * printed nothing at all. Kept non-fatal deliberately; a cleanup must not fail the run.
   */
  scanError?: string;
}

/**
 * Deletes per-run test databases older than `olderThanMs`.
 *
 * A MISSING directory is an empty result, not a throw: a cleanup step that fails the run which
 * invoked it is worse than no cleanup, and this is exactly the shape of the defect it fixes
 * (a silent, unbounded accumulation that nobody is harmed by until the disk is full).
 *
 * A file that cannot be removed is COLLECTED into `errors` and the sweep continues. A sweep that
 * stops at the first locked file leaves everything after it.
 */
export function sweepStaleTestDatabases(opts: SweepOptions = {}): string[] {
  return sweepStaleTestDatabasesDetailed(opts).removed;
}

export function sweepStaleTestDatabasesDetailed(opts: SweepOptions = {}): SweepResult {
  const dir = resolve(opts.dir ?? PRISMA_DIR);
  const now = opts.now ?? Date.now();
  const olderThanMs = opts.olderThanMs ?? STALE_TEST_DB_AGE_MS;
  const result: SweepResult = { removed: [], kept: 0, bytesFreed: 0, errors: [] };

  let names: string[];
  try {
    names = readdirSync(dir);
  } catch (e) {
    // Absent or unreadable: nothing to do, and nothing to complain about loudly. But RECORD it,
    // so a caller can tell this apart from a directory that was read and had nothing stale in
    // it - see SweepResult.scanError.
    result.scanError = `${dir}: ${e instanceof Error ? e.message : String(e)}`;
    return result;
  }

  for (const name of names) {
    const full = join(dir, name);
    let mtimeMs: number;
    let size: number;
    try {
      const st = statSync(full);
      if (!st.isFile()) continue;
      mtimeMs = st.mtimeMs;
      size = st.size;
    } catch {
      continue; // vanished between readdir and stat; another sweeper or a run got there first
    }

    if (!isStaleTestDatabase(name, mtimeMs, now, olderThanMs)) {
      result.kept += 1;
      continue;
    }
    if (opts.dryRun) {
      result.removed.push(name);
      result.bytesFreed += size;
      continue;
    }
    try {
      unlinkSync(full);
      result.removed.push(name);
      result.bytesFreed += size;
    } catch (e) {
      // A file held open by a live run is expected on Windows. Record it and keep going:
      // stopping here would strand every file after it.
      result.errors.push(`${name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return result;
}
