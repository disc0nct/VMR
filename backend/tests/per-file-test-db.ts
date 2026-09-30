/**
 * PER-FILE TEST DATABASE — one throwaway database per test FILE, cloned from the
 * one the run already provisioned.
 *
 * WHY THIS EXISTS (measured, not inferred)
 * ---------------------------------------
 * Every backend test file used to run against ONE per-run database, so one file's
 * leftover rows decided another file's result. Two rows in the ledger are that
 * defect in two forms, and both were proven by bisection with a fresh database per
 * arm:
 *
 *   - `WK-041`: `src/modules/inventory/posture.test.ts` creates a disposable tenant
 *     and `cleanupPosture` deletes it, while the `posture.audit_ingested` events
 *     written under it CANNOT be deleted — the audit ledger is append-only by
 *     design, and the guard refusing that is that guard working. Each run left four
 *     orphaned events. `auditScope` counts every event outside the default tenant's
 *     scope as evidence the default chain is non-contiguous, so a later
 *     `GET /api/v1/audit` correctly refused to certify an unfiltered chain, and
 *     `src/modules/vuln/bulk.test.ts`, which asserts on that field, failed in a
 *     full run and passed alone.
 *   - `WK-038`: one leaked enabled `scan_freq` policy with `group: '*'` and
 *     `criticality` 1 puts ANOTHER file's device into the scheduler's
 *     `policyCovered` set, blinding that file's positive control. `WK-037`'s
 *     teardown removed the KNOWN source; it did not make the control
 *     order-independent, and `WK-038`'s own measurement shows order cannot be
 *     relied on in EITHER direction.
 *
 * A positive control whose validity depends on a sibling's teardown is not a
 * control. Cloning per file removes the sibling.
 *
 * WHY A CLONE AND NOT 341 PROVISIONS
 * ----------------------------------
 * Measured on this checkout: a provisioned database is ~1.05 MB, and a full
 * `provisionIsolatedTestDb()` — 24 migrations through the Prisma CLI, the seed, the
 * read-back schema proof, and a 12.5 MB hash-checked MSU mirror — costs SECONDS.
 * Times 341 files that is a measured net loss, and the row's Verification cell
 * carries the numbers. The migration history is applied ONCE per run exactly as
 * before, and the per-file database is a BYTE COPY of the result. Nothing here runs
 * Prisma, spawns a process, or re-verifies the schema: the source was already proven
 * by `verifyProvisionedSchema()` in the run's global setup.
 *
 * The rule that a per-run test database is built by applying the MIGRATION HISTORY
 * — never `db push`, never a copy of `dev.db` — is therefore still true of every
 * file: the bytes are a copy of a migrated database, not of the live one.
 *
 * WHERE THE SOURCE COMES FROM
 * ---------------------------
 * The source is the absolute `file:` URL the RUN's config published in
 * `DATABASE_URL`, not a path re-derived from `VMR_TEST_DB`. Both vitest configs
 * publish that URL and both derive it from `import.meta.url`, so this module has
 * exactly one thing to ask and no second derivation to keep in agreement — and the
 * rule this repository keeps re-learning is that a cwd-derived or restated path has
 * two answers for one file.
 *
 * The clone lands NEXT TO the source, which is what keeps
 * `tests/destructive-db.ts` working: it resolves its root from the provisioner's own
 * `PRISMA_DIR` and refuses anything not directly inside it, so a clone in a temp
 * directory would fail the destructive gate rather than run a half-guarded wipe.
 * Both `VMR_TEST_DB` and `DATABASE_URL` are republished together, because that gate
 * REFUSES unless the two agree exactly — so moving one without the other would turn
 * `src/modules/settings/reset.test.ts` into a thrown
 * `DestructiveDatabaseRefused`, i.e. a green run with the wipe missing, which is the
 * precise defect that module exists to prevent.
 *
 * WHAT THIS DOES NOT DO
 * ---------------------
 *   - It does not make `fileParallelism: true` safe. Parallel workers still fork the
 *     audit hash-chain, and the two remaining copies in the tree (`VMR_TEST_DB` lane
 *     separation, `msu-mirror-reaper.mjs`) still apply.
 *   - It does not run under the REPO-ROOT config, which deliberately loads no
 *     `setupFiles` (see the comment there). A root run keeps the shared per-run
 *     database. CI runs the backend config, and both configs still publish the SAME
 *     run-level URL — the divergence is the per-file clone, not the path.
 *   - It does not touch `dev.db`, which is only ever hashed. A source that resolves
 *     to `dev.db` is refused rather than cloned.
 *   - It does not clone on a non-`file:` URL. A postgres-backed run has no file to
 *     copy, and answering "no isolation" there is honest; answering anything else
 *     would be a claim nothing backs.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, expect } from 'vitest';
import { BACKEND_DIR, LIVE_DEV_DB, resolveTestDatabase, testDatabaseUrl } from './provision-isolated-db.mjs';

export const PER_FILE_ENV = 'VMR_TEST_PER_FILE_DB';

/** SQLite sidecars that belong to a per-file database and must not survive it. */
const SIDECARS = ['-wal', '-shm', '-journal'] as const;

function disabled(): boolean {
  const v = String(process.env[PER_FILE_ENV] ?? '').toLowerCase();
  return v === 'off' || v === '0' || v === 'false';
}

/** The absolute path behind a `file:` DATABASE_URL, or null if it is not one. */
export function fileUrlToPath(url: string | undefined): string | null {
  const raw = String(url ?? '');
  if (!raw.startsWith('file:')) return null;
  const rest = raw.slice('file:'.length).split('?')[0];
  if (!rest) return null;
  return path.resolve(rest.replace(/^\/\//, '//').replace(/^\/([A-Za-z]:)/, '$1'));
}

/**
 * The RUN database's bare filename, read from the `file:` URL the run's config
 * published.
 *
 * One derivation, and it is a separate function because the obvious inline version is
 * wrong in a way this repository has paid for before: after the module body publishes
 * the clone, `path.basename(process.env.DATABASE_URL)` is the CLONE's name, so a
 * check that re-derives from the published name derives a name OF a name and fails
 * every file. The reused-worker tripwire below caught exactly that during this lane's
 * own first run, which is the tripwire earning its place.
 */
export function runDatabaseName(source: string | null = fileUrlToPath(process.env.DATABASE_URL)): string | null {
  return source ? path.basename(source) : null;
}

/**
 * The per-file database's bare filename, derived from the RUN database's name and
 * the test file's own path.
 *
 * Derived, not invented: the run's name keeps its lane so two lanes can never
 * collide, and the hash is of the file's path RELATIVE TO THE BACKEND ROOT so the
 * same file always gets the same name — a name you can read back in a directory
 * listing is worth more than a short one. The result is a bare filename matching
 * `^test(-.+)?\.db$`, which is the shape `tests/stale-test-db.ts` recognises, and
 * that is not cosmetic: a per-file database this module creates must be one the
 * age-based reaper can still take away, and the reaper's whole safety argument is
 * that it decides by shape and age rather than by recognising a precious name.
 */
export function perFileDatabaseName(runDatabaseName: string, testFile: string | null, backendDir: string = BACKEND_DIR): string {
  const stem = String(runDatabaseName).replace(/\.db$/i, '').replace(/^test-?/i, '');
  const label = stem || 'run';
  // A null file still DERIVES a name here, because this function is pure and is
  // called by tests. What must never happen is for the module body to PUBLISH one:
  // `requireNamedTestFile` refuses that before it gets this far. The pid form is
  // kept so a test can show the two names that would otherwise agree.
  const rel = testFile ? path.relative(backendDir, testFile).split(path.sep).join('/') : `pid-${process.pid}`;
  const h = crypto.createHash('sha256').update(rel).digest('hex').slice(0, 12);
  return `test-${label}-${h}.db`;
}

/**
 * Which file is running, from inside a setup file.
 *
 * `expect.getState().testPath` is the documented per-file context, and the pid
 * fallback is not decoration: a hook that silently produced ONE name for a whole
 * run would point every file at the same clone and reintroduce the sibling leak
 * this module exists to remove. So the two answers are told apart, and the weaker
 * one is visible rather than silent.
 */
export function currentTestFile(): string | null {
  try {
    const p = (expect.getState() as { testPath?: string | null }).testPath;
    if (p) return p;
  } catch {
    /* not in a test context — the caller decides what that means */
  }
  return null;
}

/**
 * The per-file clone needs a FILE to name itself after, and running without one
 * is a REFUSAL rather than a fallback.
 *
 * `perFileDatabaseName(runName, null)` used to answer `pid-<pid>`, which is a
 * per-PROCESS name — so a worker that ran two files would hand both of them the
 * same clone and every control in the second would be blindable again. The
 * tripwire could not see it either, and that is the part worth writing down:
 * `assertThisFileOwnsTheDatabase` derives its expectation from
 * `currentTestFile()` TOO, so on a null `testPath` both sides produced the same
 * `pid-<pid>` string, agreed with each other, and passed. A guard whose expected
 * value and actual value are derived from the same missing input cannot fail, and
 * the isolation was gone in exactly the runs where it was gone.
 *
 * So a clone is not provisioned without a file, and the answer is thrown rather
 * than defaulted. A suite that cannot name itself does not get a shared database;
 * it gets a loud failure naming the setup file that owns the contract.
 */
export function requireNamedTestFile(testFile: string | null): string {
  if (!testFile) {
    throw new Error(
      'per-file db: this process cannot name the test file it is running (expect.getState().testPath is empty). ' +
        'Cloning per process instead of per file would point every file sharing this worker at ONE database, and ' +
        'the reused-worker tripwire cannot detect it because it derives its expectation from the same empty value. ' +
        'Refusing rather than silently losing isolation.',
    );
  }
  return testFile;
}

/**
 * Clone the run's database for THIS file and republish the identity.
 *
 * Exported so a test can drive it against a disposable root rather than only
 * trusting that a real run called it.
 *
 * @param {object} [opts]
 * @param {string} [opts.source] absolute path of the run database; defaults to the
 *   `file:` URL in `DATABASE_URL`, i.e. what the run's config published
 * @param {string|null} [opts.testFile]
 * @returns {string|null} the clone's absolute path, or null when this run has no
 *   per-file cloning to do — no database, a non-`file:` URL, or an explicit opt-out.
 */
export function provisionPerFileDatabase({
  source = fileUrlToPath(process.env.DATABASE_URL),
  testFile = currentTestFile(),
}: { source?: string | null; testFile?: string | null } = {}): string | null {
  if (!source) return null;
  const root = path.dirname(source);
  const runName = path.basename(source);

  // The live database is only ever hashed, everywhere else in this repository.
  // Cloning it would be the one thing that copies it, and a per-file suite would
  // then be writing into the operator's real data.
  if (path.resolve(source) === path.resolve(root, LIVE_DEV_DB)) {
    throw new Error(`per-file db: refusing to clone the LIVE database ${source} — it is only ever hashed`);
  }
  if (!fs.existsSync(source)) return null; // no provisioned database: nothing to clone, nothing to claim

  // A hot WAL means committed pages live OUTSIDE the main file, and a copy of the
  // main file alone would be a silent rollback to an older state wearing the same
  // name. Refuse rather than clone something that is not what the run provisioned.
  const wal = source + '-wal';
  if (fs.existsSync(wal) && fs.statSync(wal).size > 0) {
    throw new Error(
      `per-file db: refusing to clone ${source} — its -wal sidecar holds ${fs.statSync(wal).size} unmerged bytes, ` +
        'so a copy of the main file would be an older database under a fresh name',
    );
  }

  const name = perFileDatabaseName(runName, testFile);
  const target = resolveTestDatabase({ root, databaseName: name });
  if (path.resolve(target.dbPath) === path.resolve(source)) {
    throw new Error(`per-file db: derived ${name}, the run database's own name, as this file's clone — refusing to clone onto the source`);
  }

  fs.mkdirSync(root, { recursive: true });
  for (const s of SIDECARS) fs.rmSync(target.dbPath + s, { force: true, maxRetries: 3, retryDelay: 50 });
  fs.copyFileSync(source, target.dbPath);

  // The copy is the whole mechanism, so its one cheap falsifiable check is that the
  // bytes arrived. A truncated clone that every suite then reads is a green run
  // against a partial schema — the absence class this repository keeps meeting.
  const copied = fs.statSync(target.dbPath).size;
  const expected = fs.statSync(source).size;
  if (copied !== expected) {
    throw new Error(`per-file db: clone of ${source} is ${copied} bytes, expected ${expected} — refusing to run a file against a partial database`);
  }

  process.env.VMR_TEST_DB = name;
  process.env.DATABASE_URL = testDatabaseUrl({ dbPath: target.dbPath, root: target.root });
  return target.dbPath;
}

/**
 * One unlink, with the retry budget ACTUALLY SPENT.
 *
 * `fs.rmSync(path, { maxRetries, retryDelay })` looks like a bounded retry and is
 * not one for a plain file. MEASURED on Node v24.20.0, with a positive control in
 * the same run (a `FileShare.None` handle on the target, so the unlink really does
 * fail, established by the probe observing its own EBUSY before measuring):
 *
 *   rmSync(file, { force, maxRetries: 5, retryDelay: 100 }) -> 0.21ms, EPERM
 *   rmSync(file, { force, maxRetries: 3, retryDelay: 500 }) -> 0.12ms, EPERM
 *   rmSync(file, { force, recursive: false, maxRetries: 3, retryDelay: 500 }) -> 0.11ms, EPERM
 *
 * A linear backoff over 3 retries at 500 ms cannot cost 0.12 ms, so `maxRetries`
 * is being accepted, stored, and ignored: Node only implements the retry list on
 * its recursive rimraf path, and a single-file removal never reaches it. Every
 * unlink this module performed was ONE attempt wearing a budget's name — which is
 * also why the old comment could say "the retry budget was spent against a lock
 * that was never going to break" and be wrong about its own mechanism.
 *
 * So the retry is here, written out, and bounded TWICE: a per-file attempt cap and
 * a total deadline, because a cleanup that can slow a 342-file suite is a
 * different defect. The sleep is synchronous (`Atomics.wait`) because this runs
 * from a `process.on('exit')` handler, where a promise would never settle.
 */
export const UNLINK_ATTEMPTS = 6;
export const UNLINK_BUDGET_MS = 750;

const RETRYABLE_UNLINK_CODES = new Set(['EBUSY', 'EPERM', 'EACCES', 'EMFILE', 'ENFILE']);

/** Errors that mean "someone still has it", as opposed to "it is not there". */
function isRetryableUnlinkError(e: unknown): boolean {
  const code = (e as { code?: string } | null)?.code;
  return typeof code === 'string' && RETRYABLE_UNLINK_CODES.has(code);
}

/** A synchronous, bounded sleep. `Atomics.wait` on a SharedArrayBuffer is the only one. */
function sleepSync(ms: number): void {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {
    /* a runtime without SharedArrayBuffer still gets its attempts, just not the wait */
  }
}

/**
 * Remove one file, retrying a handle that has not been released yet.
 *
 * @returns `{ removed, attempts, waitedMs, lastError }`. The count and the wait are
 *   RETURNED rather than swallowed, so a caller can report a bound that was hit
 *   instead of a bare "gone", and so a test can assert the retry really happened.
 */
export function unlinkWithBoundedRetry(
  file: string,
  { attempts = UNLINK_ATTEMPTS, budgetMs = UNLINK_BUDGET_MS }: { attempts?: number; budgetMs?: number } = {},
): { removed: boolean; attempts: number; waitedMs: number; lastError: unknown } {
  const deadline = Date.now() + budgetMs;
  let waitedMs = 0;
  let used = 0;
  let lastError: unknown = null;
  for (let i = 0; i < attempts; i++) {
    used = i + 1;
    try {
      fs.rmSync(file, { force: true });
      return { removed: !fs.existsSync(file), attempts: used, waitedMs, lastError };
    } catch (e) {
      lastError = e;
      if (!isRetryableUnlinkError(e)) break;
    }
    // Not a missing file: a handle. Back off linearly, but never past the budget,
    // so a 342-file suite cannot be slowed by a lock that is never going to break.
    const wait = Math.min(UNLINK_RETRY_STEP_MS * used, Math.max(0, deadline - Date.now()));
    if (wait <= 0) break;
    sleepSync(wait);
    waitedMs += wait;
  }
  return { removed: !fs.existsSync(file), attempts: used, waitedMs, lastError };
}

const UNLINK_RETRY_STEP_MS = 125;

/** Remove a per-file database and its sidecars. Idempotent; never throws. */
export function releasePerFileDatabase(dbPath: string | null): string[] {
  if (!dbPath) return [];
  const missed: string[] = [];
  for (const s of ['', ...SIDECARS]) {
    const f = dbPath + s;
    try {
      if (!unlinkWithBoundedRetry(f).removed) missed.push(f);
    } catch {
      missed.push(f);
    }
  }
  return missed;
}

/**
 * Release the clone, and CLOSE THE DATABASE FIRST.
 *
 * Measured, not assumed: with the removal alone, all 29 files of one arm reported
 * `could not remove 1 file(s) for this file` and left 29 databases behind. The cause
 * is not a slow filesystem — it is that `src/lib/prisma.ts` is a module-level
 * singleton and SQLite on Windows will not unlink a file a live handle is open on, so
 * every `rmSync` returned EBUSY and the retry budget was spent against a lock that
 * was never going to break.
 *
 * That matters beyond tidiness. 341 files at ~1.03 MB is ~350 MB PER RUN, and the
 * age reaper would only take it 24 hours later — which is the accumulation the reaper
 * exists to stop, manufactured by the thing meant to stop it. So the client is
 * disconnected before the unlink, and the unlink is still verified: a file that
 * survives is REPORTED, not assumed gone.
 *
 * The client is imported lazily so this module's own import order is unchanged: the
 * first setup file must not be the thing that constructs the Prisma singleton, since
 * the whole mechanism depends on `DATABASE_URL` being published before anything
 * constructs it.
 */
async function releaseClone(dbPath: string): Promise<void> {
  try {
    const mod = (await import('../src/lib/prisma.js')) as { prisma?: { $disconnect?: () => Promise<unknown> } };
    await mod.prisma?.$disconnect?.();
  } catch {
    /* no client, or a client that never connected — there is no handle to release */
  }
  const missed = releasePerFileDatabase(dbPath);
  if (missed.length) {
    console.warn(
      `[per-file-db] could not remove ${missed.length} file(s) for this file; the age reaper will: ${missed.join('; ')}`,
    );
  }
}

/**
 * The database this process published must be THIS file's.
 *
 * A reused worker keeps one Prisma client, so a second file inheriting the first
 * file's database is a silent, total loss of the isolation this module provides —
 * every control in it blindable again, from an unknown position. Failing loudly is
 * the only honest answer.
 *
 * @param {string} runName the RUN database's name — NOT the published clone's. Passing
 *   the clone's name here re-derives a name of a name and fails every file, which is
 *   what this lane's first run did before the tripwire caught it.
 * @param {string} published what the module body actually published, for the message
 * @param {string} [expected] the name this file SHOULD have been given
 */
export function assertThisFileOwnsTheDatabase(runName: string, published: string, expected?: string): void {
  const wanted = expected ?? perFileDatabaseName(runName, requireNamedTestFile(currentTestFile()));
  const now = String(process.env.VMR_TEST_DB || '');
  if (now !== wanted) {
    throw new Error(
      `per-file db: this worker published ${published} but the file now running needs ${expected}. ` +
        "A reused worker keeps ONE Prisma client, so this file would read a sibling's database and every " +
        'positive control in it would be blindable again. Isolation is silently gone; failing here is correct.',
    );
  }
}

// The setup file itself. Loaded once per test FILE, before that file's module graph
// is imported — the only moment at which `DATABASE_URL` can be set before
// `src/lib/prisma.ts` constructs the client every suite uses.
if (!disabled() && String(process.env.VMR_PROVISION_MODE || '').toLowerCase() !== 'none') {
  // Read the RUN's name ONCE, before the module body replaces DATABASE_URL with the
  // clone's. Everything downstream derives from this value and nothing re-derives it
  // from the published name.
  const runName = runDatabaseName();
  // Named BEFORE anything is cloned: a process that cannot name its own test file
  // must not be handed a clone at all, and must not be handed the run database
  // either while pretending to have isolated it. See requireNamedTestFile.
  const testFile = requireNamedTestFile(currentTestFile());
  const dbPath = provisionPerFileDatabase({ testFile });
  if (dbPath && runName) {
    const published = String(process.env.VMR_TEST_DB);

    const remove = () => {
      const missed = releasePerFileDatabase(dbPath);
      if (missed.length) {
        // Reported, not thrown: a file Windows still holds open is reaped by
        // `sweepStaleTestDatabases` 24h later, and a cleanup that turns a green
        // run red is worse than a leftover the reaper already owns.
        console.warn(`[per-file-db] could not remove ${missed.length} file(s) for this file; the age reaper will: ${missed.join('; ')}`);
      }
    };

    // THE REUSED-WORKER TRIPWIRE, and it is in a `beforeAll` on purpose.
    //
    // This module's BODY is the only place a clone can be published, because the
    // Prisma client is constructed at import time and cannot be re-pointed
    // afterwards. But an ES module body runs ONCE PER PROCESS, so if the pool ever
    // reused a worker across files, the second file would silently read the first
    // file's database — the sibling leak, back, in a form no assertion catches. A
    // `beforeAll` in a setup file DOES re-run per file (which is why
    // setup-test-identities.ts re-seeds its catalogue for every file), so that is
    // the only place a per-file check can actually fire. Asserting it in the body
    // would be a guard that cannot fail, which is the defect class this repository
    // keeps paying for.
    beforeAll(() => assertThisFileOwnsTheDatabase(runName, published));

    // Primary: the file's own end, with the database CLOSED first — without the
    // disconnect every unlink came back EBUSY and one 29-file arm left 29 databases
    // behind, which is the accumulation the age reaper exists to stop, manufactured
    // by the thing meant to stop it. Backstop: a worker killed between files never
    // reaches an `afterAll`, so a synchronous removal is registered on process exit
    // as well. A cleanup that only runs on the happy path is not a cleanup.
    afterAll(() => releaseClone(dbPath));
    process.on('exit', remove);

    if (process.env.VMR_TEST_VERBOSE_SEED) console.log(`[per-file-db] ${published}`);
  }
}
