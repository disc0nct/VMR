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
 *
 * THE PARENT IS SEALED BEFORE IT IS COPIED, because a clone of a WRITABLE parent is
 * not isolation
 * --------------------------------------------------------------------------
 * A clone is a byte copy of the run database, so the run database is the PARENT of
 * every clone, and this module used to leave that parent writable for the whole run.
 * A row written into the parent is therefore inherited by every clone created after
 * that write: silently, with no error, no warning and no tripwire, because each
 * sibling genuinely published its own clone of a genuinely-written parent. That is
 * the shared-database defect `WK-038` and `WK-041` record, arriving through a
 * different door, and it is why those two rows are NOT closed by this module alone.
 *
 * So `provisionPerFileDatabase` SEALS the parent (chmod 0444) before it copies it and
 * VERIFIES the seal took, and then unseals the CLONE, because MEASURED on this box
 * `fs.copyFileSync` carries the read-only attribute across and every clone would
 * otherwise be born unwritable.
 *
 * The seal is applied HERE, in the one module that makes the copy, rather than in the
 * provisioning code, for a reason worth stating: this file is a `setupFiles` entry,
 * so the repo-root config - which loads none, and has no clones to protect - never
 * seals anything. There is no configuration flag to forget and no divergence between
 * two configs to keep in agreement, which is the class of problem this repository has
 * been bitten by repeatedly.
 *
 * A suite that genuinely has to write the run database says so with
 * `withWritableRunDatabase(dbPath, fn, { reason })` in `provision-isolated-db.mjs`,
 * which is REFUSED outside a test run, demands a stated reason, and RE-SEALS in a
 * `finally`. An override nobody can see is an override nobody notices paying for it.
 */
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, expect } from 'vitest';
import {
  DB_SIDECARS as SIDECARS,
  LIVE_DEV_DB,
  isPerFileCloneName,
  perFileDatabaseName,
  releaseTestDatabase,
  releaseTestDatabase as releasePerFileDatabase,
  resolveTestDatabase,
  runDatabaseSealState,
  sealRunDatabase,
  testDatabaseUrl,
  unlinkWithBoundedRetry,
  UNLINK_ATTEMPTS,
  UNLINK_BUDGET_MS,
} from './provision-isolated-db.mjs';

/**
 * The shape helpers, the bounded unlink and the release live in the provisioner,
 * because three places have to agree about them: this module NAMES a clone, its own
 * test asserts the name, and the run teardown has to RECOGNISE the names this run left
 * behind. A restated pattern in the sweeper is a pattern that one day stops matching
 * the files it exists to remove - and a sweep that matches nothing reports a clean zero.
 * Re-exported here so this file's import surface is unchanged for its test.
 */
export {
  isPerFileCloneName,
  perFileDatabaseName,
  releaseTestDatabase as releasePerFileDatabase,
  unlinkWithBoundedRetry,
  UNLINK_ATTEMPTS,
  UNLINK_BUDGET_MS,
};

export const PER_FILE_ENV = 'VMR_TEST_PER_FILE_DB';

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
  for (const s of SIDECARS) fs.rmSync(target.dbPath + s, { force: true });

  // SEAL THE PARENT, and prove the seal took, BEFORE the copy. This is the line that
  // makes the clone an isolation boundary rather than a copy of a shared, writable
  // file. `sealRunDatabase` throws rather than returning on a seal that did not take,
  // because a seal that silently failed would report per-file isolation over a parent
  // that is still writable - which is the exact claim this closes.
  //
  // It is idempotent on purpose: the FIRST file of a run seals, and every file after
  // it finds the parent already sealed, so a 342-file run pays one chmod rather than
  // 342 and there is no ordering question about which file owns the seal.
  sealRunDatabase(source);

  fs.copyFileSync(source, target.dbPath);

  // ... and UNSEAL the clone, because MEASURED on this box `fs.copyFileSync` carries
  // the read-only attribute across: a clone of a sealed parent is born 0444 and every
  // write in every suite fails with SQLITE_READONLY. Copying a read-only file is fine;
  // the clone is a working database, not a read-only exhibit.
  fs.chmodSync(target.dbPath, 0o666);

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
 * The PARENT this clone came from must still be sealed, and this is the check that
 * runs PER FILE.
 *
 * The seal is established by the first file's setup and never lifted on the happy
 * path, so a file that finds a writable parent is evidence that something unsealed it
 * mid-run - a suite that reached for the parent and left it that way, or a
 * `withWritableRunDatabase` whose `finally` did not run. Both are the same defect: a
 * row written into the parent after this point would be inherited by this file's own
 * clone and by every clone made after it.
 *
 * It lives in a `beforeAll` for the reason the reused-worker tripwire does: an ES
 * module body runs ONCE PER PROCESS, so a per-file assertion made there would be
 * evaluated for one file out of 342 and be a guard that cannot fail. `beforeAll` in a
 * setup file DOES re-run per file.
 *
 * @param {string} runName the RUN database's name, NOT the published clone's
 * @param {string} source the run database's absolute path
 */
export function assertRunDatabaseIsStillSealed(runName: string, source: string): void {
  const state = runDatabaseSealState(source);
  if (state.sealed) return;
  throw new Error(
    `per-file db: the RUN database ${source} is WRITABLE again (${state.note}) before ${runName} cloned it. ` +
      'It is the PARENT of every clone, so a row written into it from this point on is inherited by this file and ' +
      'by every file after it, with no error and no tripwire. A suite that must write it has to say so with ' +
      'withWritableRunDatabase(..., { reason }), which re-seals in a finally.',
  );
}

/**
 * Remove a per-file database and its sidecars. Idempotent; never throws.
 *
 * A thin alias over `releaseTestDatabase` in the provisioner, where the bounded
 * unlink lives, because the run teardown's sweep has to unlink the same class of
 * file with the same retry and there is no version of "the bounded retry" that two
 * copies of it can agree about. Re-exported under this name at the top of the file.
 */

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
  // The PARENT, captured before DATABASE_URL is replaced with the clone's. The seal
  // check below needs the parent's real path, and re-deriving it from the published
  // name afterwards would derive a name OF a name and check the clone instead.
  const runPath = fileUrlToPath(process.env.DATABASE_URL);
  const dbPath = provisionPerFileDatabase({ testFile });
  if (dbPath && runName && runPath) {
    const published = String(process.env.VMR_TEST_DB);

    const remove = () => {
      const missed = releasePerFileDatabase(dbPath);
      if (missed.length) {
        // Reported, not thrown: a file Windows still holds open is not recoverable from
        // here, because the holder is a Prisma client a suite created for itself and it
        // is still open. The 24h age reaper would eventually take it, but the run
        // teardown in tests/global-setup-isolated-db.mjs gets there first and
        // deterministically, once every worker has exited. What is left here is the
        // report, because a bound that is hit and never printed is the absence class.
        console.warn(`[per-file-db] could not remove ${missed.length} file(s) for this file; the run teardown will: ${missed.join('; ')}`);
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

    // THE PARENT-SEAL CHECK, in a `beforeAll` for the same reason as the one above.
    // Sealing happens in the module body, which is once per PROCESS, so the check has
    // to be per FILE to mean anything — and it is the check that turns "the parent is
    // sealed" from a claim in a comment into a reading taken 342 times a run.
    beforeAll(() => assertRunDatabaseIsStillSealed(runName, runPath));

    // Primary: the file's own end, with the database CLOSED first — without the
    // disconnect every unlink came back EBUSY and one 29-file arm left 29 databases
    // behind. Backstop: a worker killed between files never reaches an `afterAll`,
    // so a synchronous removal is registered on process exit as well. A cleanup that
    // only runs on the happy path is not a cleanup. NEITHER reaches every orphan,
    // though: the holder is a client the FILE created, so on exit the file is still
    // locked. The run teardown owns what these two cannot have.
    afterAll(() => releaseClone(dbPath));
    process.on('exit', remove);

    if (process.env.VMR_TEST_VERBOSE_SEED) console.log(`[per-file-db] ${published}`);
  }
}
