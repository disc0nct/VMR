/**
 * Reaps per-run test databases BEFORE the suite runs, so they cannot accumulate.
 *
 * The sibling reaper for the same reason is `tests/msu-mirror-reaper.mjs`, wired into the other
 * global setup: a per-vitest-worker MSU mirror accumulated ~12 MB each with no owner until someone
 * wrote something to take them away. A test database is smaller and there are more of them —
 * **106 files, 368 MB** measured on this checkout, one per `VMR_TEST_DB=<name>` run, spanning
 * the whole campaign. Nothing took them away.
 *
 * **Why a global setup and not a test.** A test that asserts the sweep works belongs in
 * `stale-test-db.test.ts`, and it is there. But a test that *calls* the sweep on the real
 * directory is the wrong instrument twice over: it runs once per file rather than once per run,
 * and — the reason `prisma-engine-orphans` is deliberately NOT wired into the provider gate — a
 * cleanup invoked from inside a test can delete files out of a developer's real checkout. A
 * global setup runs ONCE per vitest invocation, before any test process exists, which is the
 * only place from which "delete these" is a safe statement about the operator's disk.
 *
 * **IT NEVER FAILS THE RUN.** A cleanup step that can turn a green suite red is worse than no
 * cleanup, and the accumulation it fixes is harmless until the disk is full. So every outcome —
 * including a total failure to sweep — is reported and swallowed. What it must never be is
 * SILENT: a sweep that quietly does nothing is indistinguishable from a clean checkout, which is
 * how "the reaper is wired up" becomes a claim nobody checked.
 */
import { sweepStaleTestDatabasesDetailed, STALE_TEST_DB_AGE_MS, PRISMA_DIR } from './stale-test-db.js';
import type { SweepOptions } from './stale-test-db.js';

/**
 * vitest calls `setup()` with its own project context in v4, and the tests call it with sweep
 * options so a throwaway directory can be exercised. The two are told apart by SHAPE, not by
 * argument position, because the caller's argument count is a detail of the vitest version and
 * guessing at it is how a hook silently starts sweeping the real directory during a test run.
 * A vitest context has `config`; a `SweepOptions` never does.
 */
function asSweepOptions(arg: unknown): SweepOptions {
  if (arg && typeof arg === 'object' && !('config' in arg)) return arg as SweepOptions;
  return {};
}

/**
 * THE EXPORT MUST BE `default`. NOT a named `setup`.
 *
 * vitest 4.1.11 does not merely ignore a named `setup` export from a globalSetup module - it
 * refuses the file outright: `Error: invalid globalSetup file <path>. Must ...` and the entire
 * run aborts before a single test executes. This was measured, not read: a harness with two
 * globalSetup entries, one default-exporting and one named-exporting, failed the whole run,
 * while the same harness with both default-exporting passed and ran BOTH returned teardowns.
 *
 * It is the exact defect this file's sibling records - "a hook Vitest no longer calls is green
 * forever" - with the polarity reversed. There, a hook nobody called looked like protection.
 * Here, a hook exported the wrong way takes the entire suite down, and a registration check that
 * asserts "the module exports a function" cannot tell the two apart, because both versions do.
 * So the check that guards this asserts the DEFAULT export specifically, and
 * `stale-test-db-wiring.test.ts` additionally runs a real child vitest with this module
 * registered, which is the only thing that can fail for this particular mistake.
 */
export default async function setup(projectOrOptions?: unknown): Promise<void> {
  // An explicit opt-out, for an operator who wants the files kept (debugging a run from last
  // week, sharing a checkout). Default is ON, because the thing being prevented is unbounded.
  if (process.env.VMR_SWEEP_TEST_DBS === 'off' || process.env.VMR_SWEEP_TEST_DBS === '0') return;
  try {
    const result = sweepStaleTestDatabasesDetailed(asSweepOptions(projectOrOptions));
    if (result.removed.length > 0) {
      const mb = (result.bytesFreed / (1024 * 1024)).toFixed(1);
      // The names are in the report on purpose. "removed 52 databases" is a claim; the list is
      // the evidence, and for a sweeper whose entire safety argument is "never dev.db" the
      // operator's ability to SEE that dev.db is not in the list is the point.
      const names = result.removed.slice(0, 12).join(', ') + (result.removed.length > 12 ? `, +${result.removed.length - 12} more` : '');
      console.log(
        `[sweep] removed ${result.removed.length} stale test database(s), ${mb} MB, from ${PRISMA_DIR} ` +
          `(older than ${Math.round(STALE_TEST_DB_AGE_MS / 3600_000)}h): ${names}`,
      );
    }
    // A directory that could not be read is NOT "nothing to do" and must not look like it.
    if (result.scanError) {
      console.warn(`[sweep] could not read the test-database directory, so nothing was swept: ${result.scanError}`);
    }
    // A file held open by a live run is expected on Windows, so this is reported rather than
    // thrown — but reported, because "3 files could not be removed, every day" is a real
    // condition and one nobody can see if the sweep says nothing.
    if (result.errors.length > 0) {
      console.warn(
        `[sweep] could not remove ${result.errors.length} file(s) (likely in use); the next run will retry: ` +
          result.errors.slice(0, 5).join('; '),
      );
    }
  } catch (e) {
    console.warn(`[sweep] stale test-database sweep did not run: ${e instanceof Error ? e.message : String(e)}`);
  }
}
