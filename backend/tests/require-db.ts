/**
 * A test that returns early when its dependency is missing does not fail — it
 * reports success having asserted nothing. Across this suite that pattern
 * appeared 373 times in 127 files, almost always written as:
 *
 *     if (!(await isDbAvailable())) return;
 *
 * It is defensible as a guard and indefensible as a guard, because
 * `isDbAvailable()` (src/lib/prisma.ts) returns false for two very different
 * reasons:
 *
 *   1. `DATABASE_URL` is unset. That is a BROKEN ENVIRONMENT - a misconfigured
 *      run, a wrong cwd, a missing provision. It is never a legitimate reason to
 *      pass, and it should stop the run loudly.
 *   2. `SELECT 1` threw - typically SQLite returning "database is locked" under
 *      contention. That is TRANSIENT, and treating it as "skip" is how a suite
 *      goes quietly green on a busy machine.
 *
 * The second is how `lifecycle-feed.test.ts` ended up simultaneously too flaky
 * (failing in the full 227-file run, where a contended status write lost the
 * values it then asserted on) and vacuous (passing outright whenever the probe
 * missed). The same guard shape cannot be both.
 *
 * Use `requireDb()` at the top of a test instead. It distinguishes the two
 * cases, retries the transient one, and throws rather than returning.
 *
 * `silent-skip.test.ts` counts the remaining occurrences and fails if the number
 * rises, so the debt can shrink but not grow.
 */
import { isDbAvailable } from "../src/lib/prisma.js";

const PROBE_ATTEMPTS = 3;

export class TestEnvironmentError extends Error {
  readonly code = "TEST_ENVIRONMENT_BROKEN";
  constructor(message: string) {
    super(message);
    this.name = "TestEnvironmentError";
  }
}

/**
 * Assert the test database is usable, or throw.
 *
 * Never returns a boolean: there is no value a caller could use to skip, which
 * is the entire point. A missing DATABASE_URL and an unreachable database are
 * different failures and get different messages.
 */
export async function requireDb(context = "test"): Promise<void> {
  if (!process.env.DATABASE_URL) {
    throw new TestEnvironmentError(
      `${context}: DATABASE_URL is unset, so the isolated test database was never ` +
        `provisioned. The provisioner (npm run test:provision, delegated to by ` +
        `tests/global-setup-isolated-db.mjs) must run before any suite. Refusing to ` +
        `pass silently - a green run that asserted nothing is worse than a red one.`
    );
  }

  let lastError: unknown = null;
  for (let attempt = 1; attempt <= PROBE_ATTEMPTS; attempt++) {
    if (await isDbAvailable()) return;
    lastError = "SELECT 1 did not succeed";
    if (attempt < PROBE_ATTEMPTS) {
      // A locked SQLite file is a contention symptom, not a missing database.
      await new Promise((r) => setTimeout(r, 150 * attempt));
    }
  }

  throw new TestEnvironmentError(
    `${context}: the test database at ${process.env.DATABASE_URL} did not answer ` +
      `SELECT 1 after ${PROBE_ATTEMPTS} attempts (${String(lastError)}). If this is a ` +
      `clean run, the provisioner failed. If it is a loaded machine, lower the ` +
      `concurrency rather than skipping - a test that skips under load reports ` +
      `success it did not earn.`
  );
}
