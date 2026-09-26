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
import { readdirSync, unlinkSync, lstatSync } from "node:fs";
import { join } from "node:path";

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
  /** Report what would happen without removing anything. */
  probeOnly?: boolean;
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

  if (!liveEnginesPresent(dir)) {
    result.refused =
      "no live Prisma engine in " + dir +
      ", so the .tmp files may be the only copies of anything; not removing them. " +
      "Repair with: npx prisma generate --schema=prisma/schema.sqlite.prisma";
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
 * Sweep every generated-client directory this checkout has, and report the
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
export function sweepPrismaEngineOrphans(backendDir: string): OrphanSweepResult {
  const dirs = CLIENT_DIRS.map((rel) => join(backendDir, rel));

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
    const one = sweepEngineTempsIn(dir);
    aggregate.removed.push(...one.removed);
    aggregate.retained.push(...one.retained);
    aggregate.missingDirs.push(...one.missingDirs);
  }
  return aggregate;
}

/** One line, fit to be logged. */
export function describeSweep(r: OrphanSweepResult): string {
  if (r.refused) return "prisma engine orphan sweep REFUSED: " + r.refused;
  if (r.removed.length === 0 && r.retained.length === 0) return "prisma engine orphan sweep: nothing to do";
  return (
    "prisma engine orphan sweep: removed " + r.removed.length +
    " orphaned temp engine file(s)" +
    (r.retained.length ? ", retained " + r.retained.length + " still held by a live process" : "")
  );
}
