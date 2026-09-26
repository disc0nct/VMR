/**
 * Operator audit-chain integrity gate (fail-closed).
 *
 * Run it after any restore, before any promotion/release decision, and before
 * the launcher starts the servers:
 *   cd backend; npx tsx scripts/chain-check.ts
 *   cd backend; npx tsx scripts/chain-check.ts --db C:\path\to\other.db
 *
 * EXIT CONTRACT (this is the whole point of the script — it is called from
 * PowerShell launchers and from CI, so "printed a warning" is not a verdict):
 *   0  the full chain verified: every row's recomputed sha256 reproduces its
 *      stored hashChain AND every row's PERSISTED prevHash names the row that
 *      precedes it. legacyTolerated > 0 is still 0 (intact pre-v2 rows).
 *   1  the chain is broken (content mismatch and/or link break).
 *   2  the check could not be performed (query error, missing file, garbage
 *      path). An unverifiable chain is NOT a passing chain.
 *
 * WHAT CHANGED (P1 Task 36 / OP-014): this script used to print
 * `mismatches: N` and always exit 0, and it carried its OWN copy of the
 * canonical payload. It now imports the ONE verifier the API uses
 * (src/lib/audit-chain.ts) and validates the persisted link field as well as
 * the recomputed hash. Before, a `prevHash`-only rewrite — payload and hash
 * untouched — walked straight through: the recompute fed the *previous row's
 * hash* into the payload, so the edited link column was never read.
 */
import { PrismaClient } from '@prisma/client';
import { existsSync, statSync } from 'node:fs';
import { resolve as resolvePath } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
// The leaf JSON codec, NOT lib/db.js: this script constructs its own client and
// must not boot the application's Prisma engine (or print its "connect failed"
// warning) just to normalize a column.
import { parseJsonField } from '../src/lib/json-field.js';
import { verifyChainReport, type ChainReport } from '../src/lib/audit-chain.js';

export type ChainCheckResult = {
  /** The operator-facing exit code: 0 verified, 1 broken, 2 could not verify. */
  exitCode: number;
  ok: boolean;
  /** Rows walked (the whole table, in chain order). */
  rows: number;
  mismatches: ChainReport['mismatches'];
  linkBreaks: ChainReport['linkBreaks'];
  legacyTolerated: number;
  /** Human-readable reasons for a nonzero exit; empty when ok. */
  reasons: string[];
  /** The database the check actually read. */
  database: string;
};

const MAX_PRINTED = 3;

/**
 * Map a Prisma row into chain shape: sqlite stores the JSON columns as TEXT
 * (lib/db.ts parseJsonField) and the append path hashed the ISO createdAt
 * string, so both must be normalized before the verifier recomputes anything.
 */
function toChainEvent(e: any) {
  return {
    ...e,
    beforeJson: parseJsonField(e.beforeJson),
    afterJson: parseJsonField(e.afterJson),
    createdAt: e.createdAt?.toISOString ? e.createdAt.toISOString() : String(e.createdAt),
  };
}

function shortDb(url: string): string {
  return url.replace(/^file:/, '');
}

/**
 * Verify the whole audit chain of one database.
 *
 * @param dbPath absolute or repo-relative path to a SQLite file. Omit to use
 *   the process DATABASE_URL (what the CLI and the launchers do).
 * @param quiet print nothing; return the verdict only.
 */
export async function runChainCheck(dbPath?: string, { quiet = false }: { quiet?: boolean } = {}): Promise<ChainCheckResult> {
  const say = (...a: any[]) => { if (!quiet) console.log(...a); };
  // A relative `file:` URL resolves against the SCHEMA dir, so an operator
  // path is turned into an absolute file: URL — otherwise a typo silently
  // verified some other database (or none at all). Same shape the provisioner
  // hands out (tests/provision-isolated-db.mjs testDatabaseUrl).
  let datasourceUrl: string | undefined;
  if (dbPath) {
    // Refuse BEFORE constructing a client: SQLite happily CREATES an empty
    // database for a path that does not exist, so a typo'd argument would
    // otherwise litter the tree and then "verify" a chain of zero rows.
    if (!existsSync(dbPath)) {
      say(`CHAIN CHECK ERROR: no database at ${dbPath}`);
      return {
        exitCode: 2, ok: false, rows: 0, mismatches: [], linkBreaks: [], legacyTolerated: 0,
        reasons: [`database file not found (${dbPath})`], database: dbPath,
      };
    }
    if (!statSync(dbPath).isFile()) {
      say(`CHAIN CHECK ERROR: ${dbPath} is not a file`);
      return {
        exitCode: 2, ok: false, rows: 0, mismatches: [], linkBreaks: [], legacyTolerated: 0,
        reasons: [`not a database file (${dbPath})`], database: dbPath,
      };
    }
    datasourceUrl = `file:${resolvePath(dbPath).replace(/\\/g, '/')}`;
  }
  const prisma: any = datasourceUrl
    ? new PrismaClient({ datasources: { db: { url: datasourceUrl } } })
    : new PrismaClient();
  const database = shortDb(datasourceUrl || process.env.DATABASE_URL || 'DATABASE_URL');

  let rows: any[];
  try {
    rows = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
  } catch (e: any) {
    const detail = String(e?.message || e).split('\n')[0].slice(0, 200);
    say(`CHAIN CHECK ERROR: cannot read the audit chain from ${database}: ${detail}`);
    await prisma.$disconnect().catch(() => {});
    return {
      exitCode: 2, ok: false, rows: 0, mismatches: [], linkBreaks: [], legacyTolerated: 0,
      reasons: [`unreadable database (${database}): ${detail}`], database,
    };
  }

  const report = verifyChainReport(rows.map(toChainEvent));
  await prisma.$disconnect().catch(() => {});

  if (report.mismatches.length) {
    say(`MISMATCH at ${report.mismatches.length} row(s):`);
    for (const m of report.mismatches.slice(0, MAX_PRINTED)) {
      say(`  ${m.id} ${m.action}  stored=${m.stored}  ${m.detail}`);
    }
    if (report.mismatches.length > MAX_PRINTED) say(`  ... and ${report.mismatches.length - MAX_PRINTED} more`);
  }
  if (report.linkBreaks.length) {
    say(`LINK BREAK at ${report.linkBreaks.length} row(s):`);
    for (const l of report.linkBreaks.slice(0, MAX_PRINTED)) {
      say(`  ${l.id} ${l.action}  storedLink=${l.stored}  expected=${l.expected}  ${l.detail}`);
    }
    if (report.linkBreaks.length > MAX_PRINTED) say(`  ... and ${report.linkBreaks.length - MAX_PRINTED} more`);
  }

  const reasons: string[] = [];
  if (report.mismatches.length) reasons.push(`${report.mismatches.length} row(s) whose recomputed hash does not reproduce hashChain`);
  if (report.linkBreaks.length) reasons.push(`${report.linkBreaks.length} row(s) whose stored prevHash does not name the preceding row`);
  if (!reasons.length) {
    say(`rows: ${rows.length} mismatches: 0 linkBreaks: 0 legacyTolerated: ${report.legacyTolerated} — CHAIN INTACT (${database})`);
  } else {
    say(`rows: ${rows.length} mismatches: ${report.mismatches.length} linkBreaks: ${report.linkBreaks.length} — CHAIN BROKEN (${database})`);
  }
  return {
    exitCode: reasons.length ? 1 : 0,
    ok: reasons.length === 0,
    rows: rows.length,
    mismatches: report.mismatches,
    linkBreaks: report.linkBreaks,
    legacyTolerated: report.legacyTolerated,
    reasons,
    database,
  };
}

export function formatChainCheckResult(r: ChainCheckResult): string {
  const head = r.ok
    ? `CHAIN INTACT: ${r.rows} row(s), 0 mismatches, 0 link breaks`
    : r.exitCode === 2
      ? `CHAIN UNVERIFIABLE: ${r.reasons.join('; ')}`
      : `CHAIN BROKEN: ${r.reasons.join('; ')}`;
  const legacy = r.legacyTolerated ? ` (${r.legacyTolerated} pre-v2 row(s) tolerated)` : '';
  return `${head}${legacy} [db=${r.database}]`;
}

/** CLI: `npx tsx scripts/chain-check.ts [--db <path>] [--quiet]` */
async function main(argv: string[]): Promise<number> {
  let dbPath: string | undefined;
  let quiet = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--db' || a === '--database') { dbPath = argv[++i]; continue; }
    if (a.startsWith('--db=')) { dbPath = a.slice('--db='.length); continue; }
    if (a === '--quiet') { quiet = true; continue; }
  }
  const result = await runChainCheck(dbPath, { quiet });
  if (!quiet) console.log(formatChainCheckResult(result));
  return result.exitCode;
}

const invokedDirectly = (() => {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return pathToFileURL(resolvePath(entry)).href === import.meta.url;
  } catch {
    return pathToFileURL(fileURLToPath(import.meta.url)).href === pathToFileURL(resolvePath(entry)).href;
  }
})();

if (invokedDirectly) {
  main(process.argv.slice(2))
    .then((code) => { process.exit(code); })
    .catch((e) => {
      // A crash is not a pass: an operator gate that dies with a stack trace
      // and no verdict must still be a nonzero exit.
      console.error(`CHAIN CHECK ERROR: ${String(e?.stack || e).slice(0, 400)}`);
      process.exit(2);
    });
}
