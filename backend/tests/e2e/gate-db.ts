/**
 * The release-blocking T01-T10 gate's PRECONDITION, as an executable check.
 *
 * WHY A MODULE AND NOT A LINE IN `beforeAll`
 * -----------------------------------------
 * `tests/e2e/t01-t10.e2e.test.ts:180` has always opened with
 *
 *     expect(await isDbAvailable(), 'E2E gate requires DB: isolated test.db unavailable …').toBe(true)
 *
 * and the belief it licenses is that the gate knows the database is there. It does not.
 * `isDbAvailable()` (`src/lib/prisma.ts:45`) is a **connectivity** probe: it returns false
 * when `DATABASE_URL` is unset or `$queryRaw\`SELECT 1\`` throws, and true otherwise.
 * SQLite **creates a database file on open**, so a connected, empty, completely unmigrated
 * file answers `SELECT 1` and the gate reports the precondition satisfied.
 *
 * Measured, not assumed (`tests/e2e/gate-db.test.ts` re-measures it on every run):
 *
 *     SELECT 1 on a freshly created empty sqlite file   -> succeeds
 *     isDbAvailable() on that same file                 -> true
 *     tenant.count() on that same file                 -> throws P2021 "table main.Tenant does not exist"
 *
 * So a lane whose provisioning produced (or never produced) the schema passed the gate, and
 * the suite's own `ensureVulnDb`/`findFindingDb` helpers then failed their queries, returned
 * `null`, and the suite quietly continued against the in-memory demo arrays in
 * `src/modules/vuln/routes.ts`. That is the whole defect: a release gate reporting on state it
 * did not read.
 *
 * WHAT THIS IS
 * ------------
 * Reachability is not readiness, so readiness is its own check, and it is derived rather than
 * restated: the required table list comes from **the Prisma client the suite is about to use**
 * (`Prisma.dmmf.datamodel.models`), not from a hand-written array of table names that would rot
 * the first time a model is added. The check is therefore complete by construction — a partially
 * migrated database is refused, naming every model still missing, not just the first.
 *
 * WHY IT REFUSES RATHER THAN SKIPS OR WARNS
 * -----------------------------------------
 * A skip is indistinguishable from a pass in the output, which is precisely how this defect
 * survived: `backend/tests/destructive-db.ts` says so at length, and `AGENTS.md` records that a
 * green run which skipped its own work lost a fleet wipe once. The 10/10 gate is
 * release-blocking, so the same rule applies with more force: an unusable database is a
 * **failure with a name**, not a quiet downgrade.
 *
 * SCOPE — THIS IS NOT THE AIR-GAPPED DEMO
 * ---------------------------------------
 * `src/lib/prisma.ts` keeps its documented in-memory fallback so an on-prem air-gapped demo
 * boots with no database at all, and `src/modules/vuln/routes.ts` keeps the in-memory `vulns`
 * and `findings` arrays that serve it. Neither is touched here, and neither is touched by the
 * gate: a *product* with no database is a supported configuration, a *release gate* with no
 * database is a broken lane. This module is the second of those.
 *
 * PROVIDER SCOPE
 * --------------
 * The probe reads `sqlite_master`, because the isolated test database is sqlite by construction
 * (`vitest.config.js` publishes `file:./<name>`, and the migration history is sqlite-locked). A
 * non-sqlite `DATABASE_URL` is **refused with a message naming the reason** rather than guessed
 * at, because a second silent answer to "is the database ready" is the defect all over again.
 */
import { Prisma } from '@prisma/client';
import type { PrismaClient } from '@prisma/client';

/**
 * The stable token that appears in a refusal, in the thrown error's `code`, and in the vitest
 * output of a gate run against an unusable database. It is asserted on by
 * `tests/e2e-gate-locked.test.ts`, which requires the child process to fail **for this reason**
 * rather than merely to exit non-zero — an untyped non-zero exit is also what a broken harness,
 * a missing file and a provisioning crash all produce, so it proves nothing on its own.
 */
export const GATE_DB_REFUSED = 'E2E_GATE_DB_REFUSED';

/** Thrown by {@link requireGateDatabase} when the database cannot serve the Prisma client. */
export class GateDatabaseRefused extends Error {
  /** `${GATE_DB_REFUSED}` — assertable without parsing a message. */
  readonly code = GATE_DB_REFUSED;
  /** The models with no table, in schema order. Empty when the provider was not sqlite. */
  readonly missing: readonly string[];
  /** The underlying failure, when there was one. */
  readonly cause?: unknown;

  constructor(detail: string, opts: { missing?: readonly string[]; cause?: unknown } = {}) {
    super(`${GATE_DB_REFUSED}: ${detail}`);
    this.name = 'GateDatabaseRefused';
    this.missing = opts.missing ?? [];
    if (opts.cause !== undefined) this.cause = opts.cause;
  }
}

/** What a passing gate reports, so a caller can log what it actually proved. */
export interface GateDatabaseReady {
  /** The `DATABASE_URL` the probe ran against, as the caller named it. */
  readonly databaseUrl: string;
  /** How many models the client declares — the number that were all found. */
  readonly models: number;
}

/**
 * The tables the Prisma client this process will use needs, in schema order.
 *
 * From `Prisma.dmmf`, not from a list maintained here: a hand-written list is a second place to
 * forget a model, and the failure mode of forgetting one is a gate that passes on a database
 * missing the table — the same class of defect this module exists to remove.
 */
export function gateModelNames(): string[] {
  return Prisma.dmmf.datamodel.models.map((m) => m.name);
}

/**
 * The required models that have **no table** in the connected database.
 *
 * Reads `sqlite_master` rather than querying a model, so it answers the question once instead
 * of aborting on the first missing table: a caller (and a failure message) learns the whole
 * set. An empty array means ready; a non-empty one is the list a refusal will name.
 */
export async function missingGateTables(client: PrismaClient): Promise<string[]> {
  const required = gateModelNames();
  let rows: Array<{ name: string }>;
  try {
    rows = (await client.$queryRawUnsafe(
      "SELECT name FROM sqlite_master WHERE type = 'table'",
    )) as Array<{ name: string }>;
  } catch (e) {
    throw new GateDatabaseRefused(
      `the database could not be inspected for tables: ${errText(e)}`,
      { cause: e },
    );
  }
  const present = new Set(rows.map((r) => String(r.name)));
  return required.filter((name) => !present.has(name));
}

function errText(e: unknown): string {
  if (e instanceof Error) return `${e.name}: ${e.message.split('\n')[0]}`.slice(0, 400);
  return String(e).slice(0, 400);
}

/**
 * Refuse unless the database can serve the WHOLE Prisma client, and report what it proved.
 *
 * Throws {@link GateDatabaseRefused} otherwise. A throw in `beforeAll` fails the file and takes
 * the run's exit code with it, which is what a release gate has to do: there is no third
 * outcome in which an unusable database is reported as 10/10.
 */
export async function requireGateDatabase(
  client: PrismaClient,
  databaseUrl: string = process.env.DATABASE_URL || '(unset)',
): Promise<GateDatabaseReady> {
  if (!/^file:/i.test(databaseUrl)) {
    throw new GateDatabaseRefused(
      `this gate's readiness probe reads sqlite_master, so it only answers for a sqlite ` +
        `file: URL; DATABASE_URL is ${JSON.stringify(databaseUrl)}. Run the 10/10 gate ` +
        `against the isolated sqlite database vitest provisions (vitest.config.js publishes ` +
        `file:./<VMR_TEST_DB>) rather than guessing at another provider.`,
    );
  }
  const missing = await missingGateTables(client);
  if (missing.length) {
    throw new GateDatabaseRefused(
      `the gate's database is REACHABLE but not READY — ${missing.length} of ` +
        `${gateModelNames().length} tables the Prisma client declares do not exist in ` +
        `${databaseUrl}. The migration history was not applied to this file (or was applied ` +
        `to a different one), and a run against it can only be reporting on something other ` +
        `than the database. First missing: ${missing[0]}. All missing: ${missing.join(', ')}.`,
      { missing },
    );
  }
  return { databaseUrl, models: gateModelNames().length };
}
