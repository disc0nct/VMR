/**
 * DESTRUCTIVE-TEST GATE — the one place that decides which database a
 * destructive suite is allowed to wipe, and the one place that snapshots and
 * restores it. Test-only (tests/ is excluded from tsconfig.json's build and
 * from dist/).
 *
 * THE DEFECT THIS EXISTS TO KILL
 * -----------------------------
 * `src/modules/settings/reset.test.ts` used to recognise the throwaway
 * database by its LITERAL FILENAME:
 *
 *     const isolatedTestDb = /(^|[\\/])test\.db(\?.*)?$/.test(dbUrl);
 *     const itDestructive = destructive ? it : it.skip;
 *     if (!isolatedTestDb || !fs.existsSync(path.join(PRISMA_DIR, 'test.db'))) return;
 *
 * AGENTS.md tells every parallel lane to run
 *
 *     VMR_TEST_DB=test-<lane>.db npx vitest run --fileParallelism false
 *
 * and `backend/vitest.config.js` publishes `file:./<that name>` to every
 * worker. With a lane name, `prisma/test.db` does not exist, the gate
 * evaluated false, `itDestructive` became `it.skip`, and the destructive test
 * VANISHED from the run while the suite still reported green — a suite
 * reporting coverage it did not provide, triggered by the repo's own
 * documented practice.
 *
 * A NAME IS NOT AN IDENTITY. The throwaway database is recognised here by what
 * it IS: the file the provisioner derived and published as this run's isolated
 * database. That derivation is NOT restated — it comes from
 * `provision-isolated-db.mjs`, the module that actually created the file and
 * published the URL, through `resolveTestDatabase()` (which also refuses a
 * name that resolves to the live `dev.db`) and `testDatabaseUrl()` (which is
 * the same function `vitest.config.js`'s `env.DATABASE_URL` mirrors). A lane
 * name, the default name, an absolute URL from a disposable root — all of them
 * are accepted, because the question asked is no longer "is this spelled
 * test.db" but "is this the database this run provisioned".
 *
 * WHY THERE IS NO `it.skip` ANY MORE
 * ----------------------------------
 * A skip is how this defect survived: it produced a green run with the
 * coverage missing. A gate that answers "I don't know, so skip" is
 * indistinguishable, in the output, from a gate that answers "no". So
 * `resolveDestructiveTarget()` REFUSES — it throws, naming what it saw and
 * what it expected — and a refused gate fails the file. The caller can still
 * not get a green suite out of an unrecognised target.
 *
 * `VMR_TEST_DESTRUCTIVE=1` USED TO BE the operator escape hatch here, and the
 * runbook described it as "forces the live dev.db proof … the wipe is PERMANENT
 * (no snapshot)". That is a documented instruction to delete the operator's
 * database, authored before BE-037 showed what a teardown can do. There is no
 * opt-in: the only database this gate will ever authorise is the isolated
 * per-run one, because a per-run one is disposable and dev.db is not. For a
 * live-fleet proof, copy dev.db to a scratch path and drive the API there.
 *
 * WHY THE SNAPSHOT IS NOT OPTIONAL
 * --------------------------------
 * Half a fix would be worse than none. Recognising `test-reset.db` as isolated
 * while the snapshot still copied a hard-coded `test.db` would enable a wipe
 * whose rollback was a no-op: the wipe would land and the lane database would
 * stay wiped for every later file. So both halves are here and they are the
 * same object — `snapshotDestructiveDatabase(target)` snapshots exactly the
 * `target.databasePath` the gate resolved and its sidecars, and
 * `restoreDestructiveDatabase()` puts exactly those bytes back, VERIFIED. A
 * snapshot that could not be taken throws; a restore that did not reproduce the
 * snapshot throws after its retries.
 *
 * THE BE-037 RULE, kept explicitly
 * -------------------------------
 * BE-037: a `finally` block removed a path the caller had passed and destroyed
 * 118 MB of live data. Two consequences, both structural here:
 *   1. Nothing in this module deletes a database. It deletes only the snapshot
 *      directory IT created, and only after a restore that verified.
 *   2. `restoreDestructiveDatabase(target, null)` is a no-op, not a cleanup.
 *      A teardown that "tidies up" a path it was handed is the BE-037 shape,
 *      so the no-snapshot case does nothing at all.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_TEST_DB, LIVE_DEV_DB, resolveTestDatabase, testDatabaseUrl } from './provision-isolated-db.mjs';

/**
 * SQLite writes to sidecar files next to the database, not inside it. The set
 * is a fixed list (there is no directory scan to go wrong) and it is
 * EXPORTED, because a snapshot that copied `db` but not `db-wal` restores a
 * database whose committed pages are still in a file that no longer exists.
 * `-journal` is the rollback journal: same reasoning, and the provisioner
 * already deletes it (removeThrowaway) — so it is a real suffix on this
 * platform, not a hypothetical one.
 */
export const DATABASE_SIDECAR_SUFFIXES = ['', '-wal', '-shm', '-journal'] as const;

/**
 * Prefix of the per-run snapshot directory.
 *
 * It lives in the OS temp directory, NOT beside the database. The old code
 * wrote `<prisma>/test.db.r6snap`, a name that only `test.db*` / `test.db-*`
 * cover: a LANE database's snapshot would be `test-<lane>.db.<something>`,
 * which no ignore pattern ends with, so every parallel run would leave an
 * untracked directory in the developer's tree. `git status` cleanliness is not
 * cosmetic here — a dirty tree is how a test run quietly contaminates the next
 * one. The provisioner already uses os.tmpdir() for the per-run MSU mirror.
 */
export const SNAPSHOT_DIR_PREFIX = 'vmr-destructive-snap-';

/** The suffix a live-database refusal is keyed on. Only ever used to refuse. */
const LIVE_DB_SUFFIX_RE = new RegExp(`(^|[\\\\/])${LIVE_DEV_DB.replace('.', '\\.')}(\\?.*)?$`);

export interface DestructiveTarget {
  /** Directory the throwaway lives in (backend/prisma in the real run). */
  root: string;
  /** Bare filename the provisioner used for this run's lane. */
  databaseName: string;
  /** Absolute path of the isolated per-run database. The ONLY wipe target. */
  databasePath: string;
  /** Absolute path of the live operator database. Never a wipe target. */
  livePath: string;
  /** The URL the provisioner publishes for this run (what a worker must hold). */
  expectedUrl: string;
  /** The URL this process actually holds, kept for the refusal message. */
  observedUrl: string;
}

export interface DestructiveSnapshot {
  directory: string;
  /** basename -> sha256, as taken. The restore is verified against this. */
  files: Record<string, string>;
}

/** Thrown when a destructive operation is pointed at a database it may not wipe. */
export class DestructiveDatabaseRefused extends Error {
  readonly code = 'DESTRUCTIVE_DATABASE_REFUSED';
  constructor(message: string) {
    super(message);
    this.name = 'DestructiveDatabaseRefused';
  }
}

export interface ResolveOptions {
  /** Defaults to `process.env`. Tests pass an explicit object. */
  env?: Record<string, string | undefined>;
  /** Defaults to the provisioner's own PRISMA_DIR — never restated here. */
  root?: string;
}

/**
 * Resolve — and authorise — the database a destructive suite may wipe.
 *
 * THROWS `DestructiveDatabaseRefused` unless all of the following hold:
 *   1. the `DATABASE_URL` this process holds does not name the live `dev.db`
 *      (checked FIRST, so the refusal names the thing an operator would panic
 *      about, in plain words);
 *   2. `VMR_TEST_DB` names a bare filename that is not the live `dev.db`
 *      (the provisioner's own rule, via `resolveTestDatabase`);
 *   3. the URL is EXACTLY the URL the provisioner publishes for that name
 *      (`testDatabaseUrl`) — so the answer is derived from the provisioner,
 *      never from the spelling of the filename;
 *   4. the file is actually on disk (the old code's silent no-op, now loud).
 */
export function resolveDestructiveTarget({ env = process.env, root }: ResolveOptions = {}): DestructiveTarget {
  const databaseName = String(env.VMR_TEST_DB || DEFAULT_TEST_DB);
  const observedUrl = String(env.DATABASE_URL || '');

  if (LIVE_DB_SUFFIX_RE.test(observedUrl)) {
    throw new DestructiveDatabaseRefused(
      `refusing to wipe the LIVE database: DATABASE_URL=${JSON.stringify(observedUrl)} names ${LIVE_DEV_DB}. ` +
        `The destructive tests only ever run against the isolated per-run database, which is provisioned ` +
        `per run (VMR_TEST_DB, default ${DEFAULT_TEST_DB}) and deleted on the next run. ` +
        `Nothing was opened, snapshotted or deleted.`,
    );
  }

  let paths: { root: string; databaseName: string; dbPath: string; livePath: string };
  try {
    paths = resolveTestDatabase({ ...(root === undefined ? {} : { root }), databaseName });
  } catch (e) {
    throw new DestructiveDatabaseRefused(
      `refusing to run a destructive test: ${String((e as Error)?.message || e)} ` +
        `(VMR_TEST_DB=${JSON.stringify(databaseName)})`,
    );
  }

  const expectedUrl = testDatabaseUrl({ dbPath: paths.dbPath, root: paths.root });

  if (observedUrl !== expectedUrl) {
    throw new DestructiveDatabaseRefused(
      `refusing to wipe: DATABASE_URL=${JSON.stringify(observedUrl || '(unset)')} is not the isolated ` +
        `per-run database this lane provisioned (${expectedUrl} for VMR_TEST_DB=${JSON.stringify(databaseName)}). ` +
        `Skipping instead would hide a destructive suite behind a green run, so this fails instead.`,
    );
  }

  if (!fs.existsSync(paths.dbPath)) {
    throw new DestructiveDatabaseRefused(
      `refusing to wipe: the isolated per-run database ${paths.dbPath} does not exist. ` +
        `Provisioning (npm run test:provision) must run before the suite.`,
    );
  }

  return {
    root: paths.root,
    databaseName: paths.databaseName,
    databasePath: paths.dbPath,
    livePath: paths.livePath,
    expectedUrl,
    observedUrl,
  };
}

function sha256(file: string): string {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

/** Every `<databasePath><suffix>` that currently exists. */
export function existingDatabaseFiles(target: DestructiveTarget): string[] {
  return DATABASE_SIDECAR_SUFFIXES.map((s) => target.databasePath + s).filter((p) => fs.existsSync(p));
}

/**
 * Copy the resolved database and every existing sidecar into a per-run snapshot
 * directory, and hash what was copied.
 *
 * THROWS unless the main database file itself was copied: a snapshot without
 * the database is the half-fix this module exists to make impossible.
 */
export function snapshotDestructiveDatabase(target: DestructiveTarget): DestructiveSnapshot {
  const files: Record<string, string> = {};

  if (!fs.existsSync(target.databasePath)) {
    throw new DestructiveDatabaseRefused(
      `refusing to run a destructive test: nothing to snapshot at ${target.databasePath}.`,
    );
  }
  // Refuse BEFORE creating anything if the target is the live database. This is
  // redundant with resolveDestructiveTarget (defence in depth for a caller that
  // hand-built a target), and it is cheap: the check is a string compare on a
  // path the gate already produced.
  if (path.resolve(target.databasePath) === path.resolve(target.livePath)) {
    throw new DestructiveDatabaseRefused(
      `refusing to snapshot the LIVE database: ${target.databasePath}. Snapshotting it is one ` +
        `copy away from wiping it.`,
    );
  }

  // A hand-built target must still name the sidecars the wipe will touch, so the
  // database must be inside its own root or the restore would copy to the wrong
  // place. That is a wiring bug, and it fails here rather than halfway through a
  // wipe.
  if (path.dirname(path.resolve(target.databasePath)) !== path.resolve(target.root)) {
    throw new DestructiveDatabaseRefused(
      `refusing to snapshot ${target.databasePath}: it is not directly inside its root ${target.root}.`,
    );
  }

  const directory = fs.mkdtempSync(path.join(os.tmpdir(), SNAPSHOT_DIR_PREFIX));
  for (const src of existingDatabaseFiles(target)) {
    const base = path.basename(src);
    fs.copyFileSync(src, path.join(directory, base));
    files[base] = sha256(src);
  }
  if (!Object.prototype.hasOwnProperty.call(files, path.basename(target.databasePath))) {
    fs.rmSync(directory, { recursive: true, force: true });
    throw new DestructiveDatabaseRefused(
      `refusing to run a destructive test: the snapshot at ${directory} does not contain ` +
        `${path.basename(target.databasePath)}. A wipe with no rollback is not a test.`,
    );
  }
  return { directory, files };
}

/**
 * Put the snapshot back: delete sidecars the wipe created, copy every snapshotted
 * file back, VERIFY each against its recorded hash, then remove the snapshot
 * directory. Retries because Windows holds SQLite handles for a moment after
 * `$disconnect`.
 *
 * `snapshot === null` is a NO-OP. It is not a cleanup and it does not touch the
 * database: BE-037 was a teardown that removed a path it had been handed.
 */
export function restoreDestructiveDatabase(target: DestructiveTarget, snapshot: DestructiveSnapshot | null): void {
  if (!snapshot) return;
  if (!fs.existsSync(snapshot.directory)) {
    throw new Error(
      `refusing to finish a destructive run: the snapshot directory ${snapshot.directory} is gone, so ` +
        `${target.databasePath} cannot be rolled back.`,
    );
  }

  const attempt = () => {
    // A sidecar the wipe created but the snapshot did not capture would be
    // replayed on top of the restored file and corrupt it.
    for (const suffix of DATABASE_SIDECAR_SUFFIXES) {
      if (suffix === '') continue;
      const live = target.databasePath + suffix;
      const snap = path.join(snapshot.directory, path.basename(live));
      if (fs.existsSync(live) && !fs.existsSync(snap)) fs.rmSync(live, { force: true });
    }
    for (const base of fs.readdirSync(snapshot.directory)) {
      fs.copyFileSync(path.join(snapshot.directory, base), path.join(target.root, base));
    }
  };

  let lastErr: unknown = null;
  for (let i = 0; i < 6; i++) {
    try {
      attempt();
      lastErr = null;
      break;
    } catch (e) {
      lastErr = e;
      const t = Date.now();
      while (Date.now() - t < 200) {
        /* spin — Windows is still holding the handle */
      }
    }
  }
  if (lastErr) throw lastErr;

  // A restore that silently restored nothing is the other half of the half-fix.
  for (const [base, digest] of Object.entries(snapshot.files)) {
    const restored = path.join(target.root, base);
    if (!fs.existsSync(restored)) {
      throw new Error(`destructive restore incomplete: ${restored} is missing after restore`);
    }
    const now = sha256(restored);
    if (now !== digest) {
      throw new Error(
        `destructive restore MISMATCH: ${restored} is sha256 ${now} after restore, snapshot recorded ${digest}`,
      );
    }
  }

  fs.rmSync(snapshot.directory, { recursive: true, force: true });
}

/* -------------------------------------------------------------------------- */
/* Executed-count registry                                                     */
/* -------------------------------------------------------------------------- */

/**
 * Bookkeeping that makes a re-introduced skip FAIL.
 *
 * The defect was a destructive test quietly becoming `it.skip`: a green run
 * missing a wipe. A count of destructive tests that actually EXECUTED turns
 * that back into a failure. The registry is deliberately dumb and the rule is
 * one line: every declared destructive test must have executed.
 */
export interface DestructiveRegistry {
  declared: string[];
  executed: string[];
}

export function createDestructiveRegistry(): DestructiveRegistry {
  return { declared: [], executed: [] };
}

/** Names declared destructive but never executed (i.e. skipped, or not reached). */
export function unexecutedDestructiveTests(registry: DestructiveRegistry): string[] {
  const ran = new Set(registry.executed);
  return registry.declared.filter((n) => !ran.has(n));
}
