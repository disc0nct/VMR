/**
 * Sweep the orphaned Prisma query-engine temp files that `prisma generate`
 * leaves behind on Windows.
 *
 * THE DEFECT, MEASURED IN THIS CHECKOUT. `node_modules/.prisma/client` held 110
 * files named `query_engine-windows.dll.node.tmpNNNN`, 19,261,952 bytes each -
 * 1.97 GB of dead weight - every one of them written inside a single minute.
 * They are the residue of one incident, and it is the shape this repo keeps
 * hitting: there is ONE generated Prisma client per checkout, `prisma generate`
 * replaces it, and on Windows a process that has already loaded the engine
 * cannot have it overwritten (EPERM on the rename). So the generate writes a
 * 19 MB temp, fails the rename, and abandons the temp. Do it concurrently and
 * you get one per attempt.
 *
 * `scripts/provider-gate.ts` already DETECTS this - `isEngineLocked()` sees the
 * EPERM and records the generate as `deferred` rather than silently ok, which is
 * why the checkout still works. What it does not do is clean up the mess it just
 * made. This module is that missing half, so the cost is bounded by one attempt
 * rather than by however many a test run happens to fire.
 *
 * WHY A MODULE AND NOT A LINE IN THE GATE. The gate's job is to answer "did the
 * provider half happen". A cleanup is a different question, it needs to be
 * callable on its own (a lane's pre-flight, an operator's one-off repair), and
 * putting it in the gate would mean a cleanup failure could fail a migration
 * check - the exact conflation of "something went wrong" with "did not happen"
 * that provider-gate.ts goes out of its way to avoid.
 *
 * THE SAFETY PROPERTY THIS MODULE EXISTS TO HOLD. A sweep that deletes files in
 * `node_modules` is one bad glob away from deleting the ONLY copy of the query
 * engine, and the failure mode is not a clean error - it is a checkout that
 * cannot open a database, discovered later, in a lane, with no obvious cause.
 * This repo has already had a gate delete the file it was protecting (BE-037).
 * So:
 *
 *   1. The live engine must be PROVEN PRESENT before a single temp is removed.
 *      If `query_engine-windows.dll.node` is not there, the temps may be the
 *      only copies of anything and the sweep refuses and says so. A sweep that
 *      cleans up during a broken install destroys the evidence AND the repair
 *      material.
 *   2. Only names matching Prisma's OWN temp convention are eligible, and the
 *      eligibility test is anchored: `<engine-name>.tmp<digits>`, nothing else.
 *      Not a glob, not a substring test - the real engine has no `.tmpNNNN`, so
 *      it can never match.
 *   3. Only inside the two directories Prisma writes the client to. A sweep that
 *      walks a tree is a sweep with a traversal bug.
 *   4. A file that cannot be removed is RETAINED and reported, not thrown. The
 *      cleanup is best-effort by nature; making it fatal would turn garbage into
 *      a red gate, which is how a green run starts hiding real failures.
 *   5. No symlink is ever followed. A directory entry that is a link is skipped
 *      by name, before any stat of the target.
 */
import { readdirSync, unlinkSync, lstatSync, existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/**
 * The engine binaries Prisma materialises into the generated client. These are
 * the real (non-temp) names; the sweep only ever removes `<one of these>.tmpNNNN`.
 * A new engine family added by a Prisma upgrade is simply not swept until it is
 * listed here, which fails toward leaving a file alone.
 */
const ENGINE_NAMES = [
  /^query_engine-[^\\/]+\.dll\.node$/,
  /^libquery_engine-[^\\/]+\.so(\.\d+)*$/,
  /^libquery_engine-[^\\/]+\.dylib$/,
  /^schema-engine-[^\\/]+\.exe$/,
];

/** The two directories Prisma writes the generated client into. */
const CLIENT_DIRS = ["node_modules/.prisma/client", "node_modules/@prisma/client"];

/**
 * True only for a filename of the form `<engine-name>.tmp<digits>`, where
 * `<engine-name>` is a real engine. Anchored on both ends and requiring at least
 * one digit, so `query_engine-windows.dll.node` itself is NOT eligible and
 * `query_engine-windows.dll.node.tmp` (no digits) is not either.
 */
export function isEngineTempName(name: string): boolean {
  const m = /^(.*)\.tmp(\d+)$/.exec(name);
  if (!m) return false;
  return ENGINE_NAMES.some((re) => re.test(m[1]));
}

export interface OrphanSweepResult {
  /** Absolute paths actually removed. */
  removed: string[];
  /** Absolute paths that matched but could not be removed (still held). */
  retained: string[];
  /** Directories that were not present, which is normal and not a failure. */
  missingDirs: string[];
  /**
   * Set when the sweep REFUSED to run. When this is non-null nothing was
   * removed, and it explains why - the live engine being absent is the case that
   * matters, because that is the one where the temps may be all that is left.
   */
  refused: string | null;
}

/**
 * The live engine files that must be present before any temp is removed. At
 * least one must exist; a checkout with none of them is broken, and cleaning it
 * would destroy the evidence.
 */
function liveEnginesPresent(dir: string): boolean {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return false;
  }
  return names.some((n) => ENGINE_NAMES.some((re) => re.test(n)));
}

/**
 * Remove the orphaned engine temps from one generated-client directory.
 *
 * Refuses (returning with `refused` set and removing nothing) when the directory
 * holds no live engine, so a broken checkout is never "cleaned up".
 */
export interface SweepOptions {
  /**
   * Internal: answer only "would this directory refuse?", and report nothing.
   * Used by the first pass of the whole-checkout sweep, which must decide
   * whether ANY removal is safe before it removes anything. It deliberately
   * returns an EMPTY result - it is a question, not an answer.
   */
  probeOnly?: boolean;
  /**
   * Report what WOULD be removed, in `removed`, without touching the disk.
   *
   * Distinct from `probeOnly`, and the distinction matters: a dry run that
   * returns nothing reads as "nothing to do", which is the most dangerous
   * possible output for a tool whose entire job is finding orphans. The first
   * version conflated the two and cheerfully reported a clean checkout over 110
   * real orphan files.
   */
  dryRun?: boolean;
  /**
   * The removal step, injectable so the "a removal failed" PATH is provable on
   * every platform.
   *
   * This is a seam, not a mock of the behaviour under test. What needs proving
   * here is the module's RESPONSE to a failed removal - retained and reported,
   * never thrown, because making a cleanup fatal turns garbage into a red gate
   * and a red gate is where a green run starts hiding real failures. That the
   * filesystem can fail a delete is not in doubt and is not what is under test.
   *
   * It could not be triggered for real on Windows: a read-only file still
   * deletes, and a file held without FILE_SHARE_DELETE needs a separate process
   * holding it open for the duration of the assertion, which is a flake waiting
   * to happen. On Linux a read-only *directory* blocks the unlink of its
   * children, so the seam is what makes the property portable rather than
   * platform-dependent.
   */
  remove?: (path: string) => void;
}

export function sweepEngineTempsIn(dir: string, options: SweepOptions = {}): OrphanSweepResult {
  const result: OrphanSweepResult = { removed: [], retained: [], missingDirs: [], refused: null };

  let entries: import("node:fs").Dirent[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    result.missingDirs.push(dir);
    return result;
  }

  // The danger is TEMPS WITHOUT AN ENGINE, not a directory without an engine.
  // `node_modules/@prisma/client` legitimately holds only JavaScript - Prisma
  // puts the engine in `node_modules/.prisma/client` - so "no engine here" is
  // the normal state of half the tree and must not block the sweep. Refuse only
  // when there is something to delete AND deleting it cannot be shown to be safe.
  const eligible = entries.filter((e) => isEngineTempName(e.name));
  if (eligible.length > 0 && !liveEnginesPresent(dir)) {
    result.refused =
      eligible.length + " orphaned temp engine file(s) in " + dir +
      " but no live Prisma engine beside them, so they may be the only copies of anything; " +
      "not removing them. Repair with: npx prisma generate --schema=prisma/schema.sqlite.prisma";
    return result;
  }

  if (options.probeOnly) return result;

  for (const entry of entries) {
    if (!isEngineTempName(entry.name)) continue;
    const full = join(dir, entry.name);
    // An entry that MATCHED the temp convention but is not a plain file is
    // REPORTED, not silently skipped. `Dirent.isFile()` is derived from the
    // dirent type and never follows a link, so a symlink planted under an
    // eligible name lands here rather than being unlinked through to its
    // target, and `lstatSync` confirms it against the real object. Swallowing it
    // would leave a file we declined to remove with no trace, which is the
    // invisibility class this repo keeps having to fix - a `catch{}` that ate a
    // missing sort key, a swallowed audit append, a `catch{}` that let a
    // zero-row page hide behind a worker reporting success.
    if (!entry.isFile() || !lstatSync(full).isFile()) {
      result.retained.push(full);
      continue;
    }
    try {
      if (options.dryRun) {
        // Reported as a removal, because that is what a dry run is FOR: the
        // caller has to be able to see the list. Silence here is the bug.
        result.removed.push(full);
        continue;
      }
      (options.remove ?? unlinkSync)(full);
      result.removed.push(full);
    } catch {
      // Held by a live process, or a race. Retained, never thrown: making a
      // cleanup fatal would turn garbage into a red gate.
      result.retained.push(full);
    }
  }
  return result;
}

/**
 * The directory that CONTAINS `node_modules`, found by walking up from a start
 * directory.
 *
 * THIS IS NOT COSMETIC. This repo is an npm WORKSPACE, so npm hoists
 * `node_modules/.prisma/client` to the REPOSITORY ROOT, not to `backend/`. A
 * sweep that resolved relative to `backend/` therefore found nothing at all and
 * reported "nothing to do" over 110 real orphans - a silent no-op that reads
 * exactly like a clean checkout. The dry run is what caught it. So the root is
 * DISCOVERED, never assumed, and a caller that guesses wrong gets a missing
 * directory rather than a confident false all-clear.
 */
export function findClientRoot(startDir: string): string | null {
  let dir = resolve(startDir);
  for (;;) {
    for (const rel of CLIENT_DIRS) {
      if (existsSync(join(dir, rel))) return dir;
    }
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

/**
 * Sweep every generated-client directory under `rootDir`, and report the
 * aggregate. Safe to call when nothing is wrong: with no orphans it removes
 * nothing, refuses nothing, and reports both directories as present.
 *
 * TWO PASSES, DELIBERATELY. The refusal check is global, not per-directory. If
 * EITHER client directory cannot prove it holds a live engine, NOTHING is removed
 * anywhere - because the reason to refuse is that the temps might be the only
 * copies of anything, and that reasoning applies to the whole tree, not to the
 * half that happened to look healthy. Sweeping the good half on the way to
 * reporting a refusal would delete material the operator needs to repair the
 * broken half. (A test caught this: the single-pass version swept directory A
 * and then reported directory B's refusal.)
 */
export function sweepPrismaEngineOrphans(rootDir: string, options: SweepOptions = {}): OrphanSweepResult {
  const dirs = CLIENT_DIRS.map((rel) => join(rootDir, rel));

  // Pass 1 - may refuse, and refuses for the whole sweep.
  const refusals: string[] = [];
  for (const dir of dirs) {
    const probe = sweepEngineTempsIn(dir, { probeOnly: true });
    if (probe.refused) refusals.push(probe.refused);
  }
  if (refusals.length > 0) {
    return { removed: [], retained: [], missingDirs: [], refused: refusals.join("; ") };
  }

  // Pass 2 - every directory proved safe, so the sweep may act.
  const aggregate: OrphanSweepResult = { removed: [], retained: [], missingDirs: [], refused: null };
  for (const dir of dirs) {
    const one = sweepEngineTempsIn(dir, options);
    aggregate.removed.push(...one.removed);
    aggregate.retained.push(...one.retained);
    aggregate.missingDirs.push(...one.missingDirs);
  }
  return aggregate;
}

/** One line, fit to be logged. The verb follows what actually happened. */
export function describeSweep(r: OrphanSweepResult, dryRun = false): string {
  if (r.refused) return "prisma engine orphan sweep REFUSED: " + r.refused;
  if (r.removed.length === 0 && r.retained.length === 0) return "prisma engine orphan sweep: nothing to do";
  return (
    "prisma engine orphan sweep: " + (dryRun ? "would remove " : "removed ") + r.removed.length +
    " orphaned temp engine file(s)" +
    (r.retained.length ? ", retained " + r.retained.length + " (held by a live process, or not a plain file)" : "")
  );
}

/**
 * CLI. An operator command, NOT something wired into the provider gate: the
 * gate's steps are check outcomes, and its own `tests/migration-provider.test.ts`
 * calls it without a `backendDir`, so a cleanup inside it would make a TEST
 * delete files out of the real checkout. That is the hazard `agent-dist-guard`
 * exists to prevent, pointed at a different tree.
 *
 * Exit 0 when the sweep ran (including when it had nothing to do, and including
 * when files were retained), and 1 only on a REFUSAL - because a refusal is the
 * one outcome an operator must not be able to scroll past.
 */
function runSweepCli(): number {
  const dryRun = process.argv.slice(2).includes("--dry-run");
  const backendDir = resolve(fileURLToPath(import.meta.url), "../..");
  // DISCOVER the client root rather than assuming `backend/`: this is an npm
  // workspace and npm hoists the generated client to the repository root.
  const root = findClientRoot(backendDir);
  if (!root) {
    process.stderr.write(
      "no node_modules/.prisma/client found at or above " + backendDir + ".\n" +
      "Run `npx prisma generate --schema=prisma/schema.sqlite.prisma` first; there is nothing to sweep.\n"
    );
    return 1;
  }
  const before = sweepPrismaEngineOrphans(root, dryRun ? { dryRun: true } : {});
  process.stdout.write("client root: " + root + "\n");
  process.stdout.write(describeSweep(before, dryRun) + (dryRun ? "  [DRY RUN - nothing was removed]" : "") + "\n");
  if (before.refused) {
    process.stderr.write("nothing was removed; see the message above\n");
    return 1;
  }
  for (const p of before.removed) process.stdout.write("  " + (dryRun ? "would remove " : "removed ") + p + "\n");
  for (const p of before.retained) process.stdout.write("  retained " + p + "\n");
  if (dryRun && before.removed.length > 0) {
    process.stdout.write("re-run without --dry-run to remove them\n");
  }
  return 0;
}

/** The same guard shape scripts/provider-gate.ts uses - not a second mechanism. */
function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return resolve(entry) === fileURLToPath(import.meta.url) || pathToFileURL(resolve(entry)).href === import.meta.url;
}

if (isMainModule()) {
  process.exitCode = runSweepCli();
}
