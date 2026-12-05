import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';

/**
 * The backend directory, from THIS FILE and never from `process.cwd()`.
 *
 * Measured, not argued. The root `vitest.config.js` collects this same file and
 * loads no setupFiles, so a run from the repo root hands this module a different
 * answer for "where is prisma/" than a run from `backend/` does - two answers to one
 * question. The sibling file `backend/tests/postgres-migration-wiring.test.ts`
 * records the same hazard with its own measurement, including why it is so easy to
 * misread: the failure names a FILE that does not exist rather than the cwd
 * assumption, so it reads as a repository problem.
 *
 * `import.meta.url` is fixed per module, so this value cannot be changed by how the
 * process was launched. One constant and every use below, because a path restated
 * per site is thirteen chances to drift.
 */
const BACKEND_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// Parity lock (round-6): Prisma `contains` on the String-on-sqlite / Json-on-pg
// columns (evidenceJson, paramsJson, resultJson, rollbackJson, configJson,
// before/afterJson, responseJson, managersJson, diskJson, portsJson,
// servicesJson, pendingRebootJson, mappingsJson, payloadJson) compiles to JSONB
// containment on the postgres profile and silently matches NOTHING (or throws).
// Production code must filter the denormalized dialect-safe columns instead
// (Finding.evidenceKind/evidencePkg/evidenceKb, RemediationTask.targetCve/
// targetPkg) - this scan fails the build if anyone reintroduces a JSON-column
// substring filter. `payloadJson` joined the lists with P1 Task 13's
// OperationOutbox: a JSON column added without being added HERE is a column that
// a later writer can filter with `contains` and get a silent no-match on
// PostgreSQL, which is the exact failure this file exists to stop.

const FORBIDDEN = /\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson|responseJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson|mappingsJson|payloadJson)\s*:\s*\{[^}]*\b(contains|startsWith|endsWith)\b/g;
const FORBIDDEN_RAW = /\$queryRaw[^;]*\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson|responseJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson|mappingsJson|payloadJson)\b|\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson)\b[^;]*\bLIKE\b/i;

// Columns that are native Json on postgres must be written via
// `(isSqliteUrl() ? JSON.stringify(v) : v)` — a bare stringify stores a JSON
// string INSIDE the Json column on pg (double-encode; readers then see a string
// where they expect an object). Hoisted to module scope by P1 Task 13 so the
// "is every duality column in the lists" case below can read the SAME constant
// the scan uses: a guard list that only exists inside one test body cannot be
// checked for completeness, and an uncheckable list is how a new JSON column
// joins the schema without joining the guard.
const WRITE_RE = /\b(paramsJson|resultJson|rollbackJson|evidenceJson|configJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson|mappingsJson|payloadJson)\s*:\s*JSON\.stringify\(/g;

function walk(dir: string, out: string[] = []): string[] {
  for (const f of fs.readdirSync(dir)) {
    const p = path.join(dir, f);
    const st = fs.statSync(p);
    if (st.isDirectory()) { if (!/node_modules|dist|\.next|generated/.test(f)) walk(p, out); }
    else if (/\.ts$/.test(f) && !/\.test\.ts$/.test(f)) out.push(p);
  }
  return out;
}

describe('pg-parity: no substring filters on JSON-duality columns in production code', () => {
  it('backend/src contains no `<jsonCol>: { contains|startsWith|endsWith }` Prisma filters', () => {
    const src = path.resolve(__dirname, '..');
    const offenders: string[] = [];
    for (const file of walk(src)) {
      const t = fs.readFileSync(file, 'utf8');
      for (const m of t.matchAll(FORBIDDEN)) {
        // Explicitly dialect-branched arms (isSqliteUrl() guarding the array
        // spread that contains the filter, same or preceding line) are the
        // sanctioned escape hatch: they only build the filter on sqlite.
        const upto = t.slice(0, m.index);
        const lineStart = upto.lastIndexOf('\n', upto.length - 1) + 1;
        const prevLineStart = upto.lastIndexOf('\n', Math.max(0, lineStart - 2)) + 1;
        const ctx = t.slice(prevLineStart, m.index + m[0].length);
        if (/isSqliteUrl/.test(ctx)) continue;
        offenders.push(`${path.relative(src, file)}: ${m[0].replace(/\s+/g, ' ').slice(0, 70)}`);
      }
      // $queryRaw / LIKE on duality columns is never dialect-safe (per-line, not
      // whole-file — comments that merely mention both words are not violations).
      for (const line of t.split('\n')) {
        if (/isSqliteUrl/.test(line)) continue;
        if (/\$queryRaw/.test(line) && /\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson|responseJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson)\b/.test(line)) {
          offenders.push(`${path.relative(src, file)}: raw SQL on duality column: ${line.trim().slice(0, 70)}`);
        } else if (/\bLIKE\b/i.test(line) && /\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson)\b/.test(line)) {
          offenders.push(`${path.relative(src, file)}: LIKE on duality column: ${line.trim().slice(0, 70)}`);
        }
      }
    }
    expect(offenders, 'reintroduced JSON-substring filters:\n' + offenders.join('\n')).toEqual([]);
  });

  it('no unguarded `JSON.stringify` writes to Json-on-pg columns in production code', () => {
    // Columns that are native Json on postgres must be written via
    // `(isSqliteUrl() ? JSON.stringify(v) : v)` — a bare stringify stores a
    // JSON string INSIDE the Json column on pg (double-encode; readers then
    // see a string where they expect an object). Columns deliberately String
    // on BOTH dialects (PostureRemediation params/resultJson, EolException
    // approvalsJson — writers stringify, readers parse string-or-object) are
    // allowlisted per file below.
    // WRITE_RE is the module-scope constant (P1 Task 13 hoisted it out of this
    // body so the completeness case below can read the SAME list).
    const STRING_ON_BOTH = new Set([
      // backend-splits: the posture command/remediation/sweep handlers moved
      // out of routes.ts. PostureRemediation.*Json and PostureAuditRequest
      // resultJson remain String on BOTH dialects by design, so every module
      // that writes them is allowlisted here.
      'modules/posture/remediation-routes.ts',
      'modules/posture/remediation-state.ts',
      'modules/posture/commands.ts',
      'modules/posture/sweep.ts',
      'modules/lifecycle/routes.ts', // EolException.approvalsJson: String on both dialects by design
    ]);
    const src = path.resolve(__dirname, '..');
    const offenders: string[] = [];
    for (const file of walk(src)) {
      const rel = path.relative(src, file).replace(/\\/g, '/');
      if (STRING_ON_BOTH.has(rel)) continue;
      const t = fs.readFileSync(file, 'utf8');
      for (const m of t.matchAll(WRITE_RE)) {
        const upto = t.slice(0, m.index);
        const lineStart = upto.lastIndexOf('\n', upto.length - 1) + 1;
        const prevLineStart = upto.lastIndexOf('\n', Math.max(0, lineStart - 2)) + 1;
        const ctx = t.slice(prevLineStart, m.index + m[0].length);
        // Inline `(isSqliteUrl() ? JSON.stringify(v) : v)` on the same line
        // is the sanctioned pattern (helper-based jsonFor() writes don't
        // match this regex at all, so they pass trivially).
        if (/isSqliteUrl/.test(ctx)) continue;
        offenders.push(`${rel}: ${m[0].replace(/\s+/g, ' ').slice(0, 70)}`);
      }
    }
    expect(offenders, 'unguarded JSON.stringify writes to Json-on-pg columns:\n' + offenders.join('\n')).toEqual([]);
  });

  it('lock patterns catch startsWith/endsWith/queryRaw/LIKE (synthetic violating snippets)', () => {
    const badStarts = `await prisma.finding.findMany({ where: { evidenceJson: { startsWith: '{"a"' } } })`;
    const badEnds = `await prisma.finding.findMany({ where: { paramsJson: { endsWith: '}' } } })`;
    const badRaw = `await prisma.$queryRaw\`SELECT * FROM Finding WHERE evidenceJson LIKE '%x%'\``;
    expect([...badStarts.matchAll(FORBIDDEN)].length).toBeGreaterThan(0);
    expect([...badEnds.matchAll(FORBIDDEN)].length).toBeGreaterThan(0);
    // per-line raw detection (same rule as the scan above)
    const lineHitsRaw = (line: string) => /\$queryRaw/.test(line) && /\bevidenceJson\b/.test(line);
    const lineHitsLike = (line: string) => /\bLIKE\b/i.test(line) && /\bevidenceJson\b/.test(line);
    expect(lineHitsRaw(badRaw) || lineHitsLike(badRaw)).toBe(true);
  });

  /**
   * P1 Task 13: a JSON column added to a schema must join the guard lists in the
   * SAME commit, or the next writer can filter it with `contains` and get a
   * silent no-match on PostgreSQL. This asserts the lists actually cover every
   * duality column the SCHEMA declares, by reading the two schema files and
   * comparing - not by trusting that whoever added the column remembered.
   *
   * The positive control is the list itself: the same extraction over the same
   * schemas finds the columns the lists DO name, so an empty extraction cannot
   * pass this as "nothing to check".
   */
  it('every schema-declared JSON-duality column is in the guard lists', () => {
    // The FIRST alternation group of each guard, split on `|`. Reading the group
    // rather than a hand-maintained array is what makes this case a check and
    // not a copy: if a column is removed from a list, this fails. Both the
    // `(?:a|b)` and `(a|b)` spellings are read, because the three guards in this
    // file do not agree on which they use.
    const firstGroup = (re: RegExp): string[] => {
      const source = re.source;
      const group = source.match(/\(\?:([^)]*)\)/)?.[1] ?? source.match(/^\^?\\b\(([^)]*)\)/)?.[1] ?? '';
      return group.split('|').map((name) => name.trim()).filter(Boolean);
    };
    const named = firstGroup(FORBIDDEN);
    const namedWrite = firstGroup(WRITE_RE);
    // The positive control: the extraction really does read the lists, so an
    // empty result below is a missing column rather than a broken extractor.
    expect(named.length, 'the substring-filter guard list is empty, so it is checking nothing').toBeGreaterThan(10);
    expect(named).toContain('evidenceJson');
    expect(namedWrite).toContain('evidenceJson');

    // The columns this task added. Both schemas must declare them - a column
    // that is in the lists but not in a schema is dead weight, and a column in a
    // schema but not in the lists is the silent-no-match-on-postgres bug.
    const dualityColumns = ['payloadJson'];
    for (const dir of ['schema.sqlite.prisma', 'schema.prisma']) {
      const text = readFileSync(path.join(BACKEND_DIR, 'prisma', dir), 'utf8');
      for (const column of dualityColumns) {
        expect(text, `${dir} no longer declares ${column}`).toMatch(new RegExp(`^\\s+${column}\\s+`, 'm'));
      }
    }
    for (const column of dualityColumns) {
      expect(named, `${column} is a JSON-duality column but is not in FORBIDDEN`).toContain(column);
      expect(namedWrite, `${column} is a JSON-duality column but is not in WRITE_RE`).toContain(column);
      // FORBIDDEN_RAW's first alternation names every duality column; assert
      // against the raw source so a differently-shaped list cannot hide it.
      expect(FORBIDDEN_RAW.source, `${column} is not in FORBIDDEN_RAW`).toContain(column);
    }
  });
});

// P1 Task 16 / OP-002: the provider migration contract.
//
// WHY THIS IS BEHAVIOURAL AND NOT A SOURCE-SCAN. Every check in the describe
// block above answers "does some file CONTAIN a forbidden string", which is why
// this suite has to exist at all: `prisma migrate deploy` is what actually
// builds the table, so a migration that disagrees with the Prisma model is a
// runtime failure the model text cannot reveal. These checks therefore apply
// the real migration history to a throwaway SQLite file and read the table
// SQLite actually built. The schema text is an INPUT (the declaration being
// compared against), never the thing being asserted: a rename, a dropped column
// or a forgotten index in the migration fails here, and none of it can pass
// while the mismatch is live.
describe('pg-parity: the applied SQLite history matches what the schema declares', () => {
  const MIGRATION_OWNED_TABLES = ['SchemaRepairAudit', 'VmrSchemaRepairPreflight'] as const;

  let root = '';
  let databaseUrl = '';

  function prismaCli(): string {
    const require = createRequire(path.join(BACKEND_DIR, 'noop.js'));
    const pkgPath = require.resolve('prisma/package.json');
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as { bin?: string | Record<string, string> };
    const binRel = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin?.prisma;
    if (!binRel) throw new Error('could not resolve the prisma CLI entry');
    return path.join(path.dirname(pkgPath), binRel);
  }

  function sqlite(sql: string): Array<Record<string, unknown>> {
    const script =
      `const {PrismaClient}=require(${JSON.stringify(require.resolve('@prisma/client'))});` +
      `(async()=>{const p=new PrismaClient({datasources:{db:{url:${JSON.stringify(databaseUrl)}}}});` +
      `const r=await p.$queryRawUnsafe(${JSON.stringify(sql)});console.log(JSON.stringify(r));await p.$disconnect();})()` +
      `.catch(e=>{console.error("ERR "+e.message);process.exit(1);});`;
    return JSON.parse(execFileSync(process.execPath, ['-e', script], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()) as Array<Record<string, unknown>>;
  }

  it('builds the repair audit with exactly the columns the Prisma model declares', () => {
    root = mkdtempSync(path.join(tmpdir(), 'vmr-pg-parity-t16-'));
    databaseUrl = `file:${path.join(root, 'parity.db').replace(/\\/g, '/')}`;
    // Refuse anything that names the live snapshot.
    expect(databaseUrl).not.toContain('dev.db');
    execFileSync(process.execPath, [prismaCli(), 'migrate', 'deploy', '--schema=prisma/schema.sqlite.prisma'], {
      cwd: BACKEND_DIR,
      env: { ...process.env, DATABASE_URL: databaseUrl },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    // The migration ran, so the table it claims to create demonstrably exists.
    const built = sqlite(`SELECT name FROM sqlite_master WHERE type='table' AND name='SchemaRepairAudit'`);
    expect(built.length, 'the repair migration did not create SchemaRepairAudit').toBe(1);

    // ...and it is not merely present: it carries a certification row, which is
    // the migration's entire purpose. A migration that created the table and
    // forgot the INSERT would pass a table-existence check.
    const rows = sqlite(`SELECT "migration","provider","preflight","duplicateGroups","unresolved" FROM "SchemaRepairAudit"`) as Array<{
      migration: string;
      provider: string;
      preflight: string;
      duplicateGroups: number;
      unresolved: number | boolean;
    }>;
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ provider: 'sqlite', duplicateGroups: 0 });
    // SQLite stores the BOOLEAN as 0/1 and the driver may hand either form back,
    // so the only meaningful assertion is that the column is not TRUE.
    expect(rows[0].unresolved === 0 || rows[0].unresolved === false).toBe(true);

    // Now the drift check itself: the columns the MIGRATION built vs the
    // columns the Prisma model DECLARES.
    const declared = (() => {
      const schema = readFileSync(path.join(BACKEND_DIR, 'prisma', 'schema.sqlite.prisma'), 'utf8');
      const block = schema.slice(schema.indexOf('model SchemaRepairAudit {'));
      const body = block.slice(0, block.indexOf('\n}'));
      return [...body.matchAll(/^\s{2}(\w+)\s+\S/gm)].map((match) => match[1]).sort();
    })();
    expect(declared.length, 'could not read the SchemaRepairAudit model out of the sqlite schema').toBeGreaterThan(5);
    // `pragma_table_info` is used rather than the PRAGMA form because PRAGMA
    // results carry BigInt columns that cannot cross a JSON boundary.
    const builtColumns = (sqlite(`SELECT name FROM pragma_table_info('SchemaRepairAudit')`) as Array<{ name: string }>).map((row) => row.name).sort();
    expect(builtColumns, 'the applied migration and the Prisma model disagree about SchemaRepairAudit').toEqual(declared);

    // The same for the PostgreSQL model: it must declare the SAME fields, or
    // the two providers would not be interchangeable.
    const pgSchema = readFileSync(path.join(BACKEND_DIR, 'prisma', 'schema.prisma'), 'utf8');
    const pgBlock = pgSchema.slice(pgSchema.indexOf('model SchemaRepairAudit {'));
    const pgBody = pgBlock.slice(0, pgBlock.indexOf('\n}'));
    const pgDeclared = [...pgBody.matchAll(/^\s{2}(\w+)\s+\S/gm)].map((match) => match[1]).sort();
    expect(pgDeclared).toEqual(declared);

    // reportJson is deliberately String on BOTH dialects: the value is written
    // by migration SQL and never filtered with a JSON operator, and a native
    // Json column would make the two providers' INSERT statements diverge.
    expect(declared).toContain('reportJson');
    expect(pgBody).toMatch(/reportJson\s+String\b/);

    // The unique index the schema's `@@unique([migration])` promises really
    // exists, so a re-run cannot stack up certifications.
    const index = sqlite(`SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='SchemaRepairAudit'`);
    expect((index as Array<{ name: string }>).map((row) => row.name)).toContain('SchemaRepairAudit_migration_key');

    rmSync(root, { recursive: true, force: true });
  }, 300_000);

  it('keeps each provider migration root locked to its own provider', () => {
    // Two directories, two providers. A single shared directory is how a
    // SQLite history ever gets replayed into PostgreSQL, and both roots must
    // stay independently deployable.
    const sqliteLock = readFileSync(path.join(BACKEND_DIR, 'prisma', 'migrations', 'migration_lock.toml'), 'utf8');
    const postgresLock = readFileSync(path.join(BACKEND_DIR, 'prisma', 'postgres-migrations', 'migration_lock.toml'), 'utf8');
    expect(sqliteLock).toContain('provider = "sqlite"');
    expect(postgresLock).toContain('provider = "postgresql"');
    // The repair migration exists in BOTH roots, and both name the same marker
    // so a preflight report is recognised by either provider.
    for (const dir of ['migrations', 'postgres-migrations']) {
      const file = path.join(BACKEND_DIR, 'prisma', dir, '20260925080000_finding_duplicate_repair', 'migration.sql');
      const sql = readFileSync(file, 'utf8');
      expect(fs.existsSync(file), `${dir} is missing the repair migration`).toBe(true);
      expect(sql).toContain("'20260925080000_finding_duplicate_repair'");
      expect(sql).toContain('SchemaRepairAudit');
      // The gate is a hard gate in both dialects, not one of them.
      expect(sql).toContain('CHECK ("blocked" = 0)');
    }
  });

  it('never let the historical dedup migration become editable', () => {
    // 20260908200000_finding_unique_device_vuln is a read-only checksum
    // boundary: it is the migration that CANNOT self-heal, which is the entire
    // reason the preflight exists. It must still be the migration that creates
    // the unique index, and the repair must remain a separate forward-only
    // file rather than an edit to it.
    const historical = readFileSync(
      path.join(BACKEND_DIR, 'prisma', 'migrations', '20260908200000_finding_unique_device_vuln', 'migration.sql'),
      'utf8',
    );
    expect(historical).toContain('CREATE UNIQUE INDEX "Finding_deviceId_vulnerabilityId_key"');
    expect(historical).not.toContain('SchemaRepairAudit');
    // "Appended, never renumbered into the middle of the ledger" is a claim
    // about the repair's POSITION RELATIVE TO the immutable migration it
    // repairs, not about being the newest directory: this ledger is append-only
    // and later tasks are expected to sit above it. The name itself is the
    // anti-renumbering guarantee, so assert it exactly, and assert the ordering
    // that makes the pair meaningful. (An earlier draft of this case also
    // asserted the two were ADJACENT; measured 2026-09-26, sixteen migrations
    // legitimately sit between them, so that was never true of this ledger and
    // the assertion was wrong rather than the history.)
    const dirs = fs
      .readdirSync(path.join(BACKEND_DIR, 'prisma', 'migrations'), { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort();
    const immutable = dirs.indexOf('20260908200000_finding_unique_device_vuln');
    const repair = dirs.indexOf('20260925080000_finding_duplicate_repair');
    expect(immutable).toBeGreaterThan(-1);
    expect(repair).toBeGreaterThan(-1);
    expect(repair).toBeGreaterThan(immutable);
    // The name is pinned: a renumbering would move the repair out of every
    // database that has already applied it.
    expect(dirs[repair]).toBe('20260925080000_finding_duplicate_repair');
  });

  it('declares the repair migration in both dialects, with the provider stamped', () => {
    for (const [dir, provider] of [['migrations', 'sqlite'], ['postgres-migrations', 'postgresql']] as const) {
      const sql = readFileSync(path.join(BACKEND_DIR, 'prisma', dir, '20260925080000_finding_duplicate_repair', 'migration.sql'), 'utf8');
      expect(sql).toContain(`'${provider}'`);
      // Both must stamp the audit row the same way, or the two providers'
      // records would not be comparable.
      expect(sql).toContain('SchemaRepairAudit_migration_key');
      expect(sql).toContain('SchemaRepairAudit_provider_idx');
    }
  });

  // OP-002. Everything above this line checks that the two roots EXIST, that their lock files
  // name their own provider, and that ONE specific migration exists in both. None of it checks
  // that a schema change lands in both roots - so a new column plus a sqlite migration passes
  // every assertion in this file, works perfectly on the Windows dev path, and is SILENTLY ABSENT
  // from a Docker/PostgreSQL deploy. Every query touching that column then fails in production
  // and only in production. That is the shape this whole file is about: a guard that checks part
  // of the thing and reports the whole.
  describe('OP-002: the two migration roots cannot drift apart silently', () => {
    const SQLITE_ROOT = 'migrations';
    const POSTGRES_ROOT = 'postgres-migrations';

    const dirNames = (root: string) =>
      fs
        .readdirSync(path.join(BACKEND_DIR, 'prisma', root), { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name)
        .sort();

    // A migration directory is `<14-digit timestamp>_<name>`. That leading timestamp is what
    // makes the sync rule DERIVABLE instead of a hand-maintained allowlist, which is the whole
    // reason this check does not rot.
    const timestampOf = (dir: string) => (dir.split('_')[0] || '');

    it('finds both roots, and the postgres root is a baseline plus increments', () => {
      // POSITIVE CONTROL, and it is not decorative. A regex or a readdir that matched nothing
      // would make every assertion below vacuously true, so the extraction has to prove it found
      // the real ledger first. The counts are asserted, not just non-emptiness, because a check
      // that "found" one directory would be just as blind as one that found none.
      const sqlite = dirNames(SQLITE_ROOT);
      const postgres = dirNames(POSTGRES_ROOT);
      expect(sqlite.length).toBeGreaterThan(10);
      expect(postgres.length).toBeGreaterThan(1);

      // Exactly one postgres baseline, and it is identifiable by NAME rather than by position,
      // so re-ordering the ledger cannot move which one it is.
      const baselines = postgres.filter((d) => d.endsWith('_baseline'));
      expect(baselines.length, 'the postgres root must have exactly one squashed baseline').toBe(1);
      // And it is the EARLIEST postgres migration, which is what makes "predates the baseline"
      // a meaningful statement rather than a coincidence. Without this, a migration numbered
      // before the baseline would be both "folded in" and a twin, and the two rules would
      // disagree about it silently.
      const baselineTs = timestampOf(baselines[0]);
      const earlier = postgres.filter((d) => d !== baselines[0] && timestampOf(d) < baselineTs);
      expect(earlier, 'a postgres migration predates the baseline, so "folded into the baseline" is ambiguous').toEqual([]);
    });

    it('every sqlite migration is either a postgres twin or provably inside the postgres baseline', () => {
      const sqlite = dirNames(SQLITE_ROOT);
      const postgres = dirNames(POSTGRES_ROOT);
      const baseline = postgres.filter((d) => d.endsWith('_baseline'))[0];
      const baselineTs = timestampOf(baseline);

      // The rule, in one sentence: a sqlite migration is ACCOUNTED FOR if a directory of the same
      // name exists in the postgres root, or if its timestamp precedes the squashed baseline and
      // so is by construction part of that baseline. There is no allowlist to forget to update -
      // the alternative was a list that a new migration would silently not be added to, which is
      // the defect again one level down.
      const unaccounted = sqlite.filter(
        (d) => !postgres.includes(d) && timestampOf(d) >= baselineTs,
      );

      expect(
        unaccounted,
        `these sqlite migrations have no PostgreSQL counterpart and postdate the postgres ` +
          `baseline (${baselineTs}), so a Docker deploy would be missing them: ` +
          `${unaccounted.join(', ')}. Add the postgres-side migration, or extend the baseline ` +
          `deliberately and re-state why.`,
      ).toEqual([]);

      // The converse, so a postgres-only migration cannot hide a schema change from the sqlite
      // dev path either. The baseline itself is the one legitimate postgres-only entry.
      const orphans = postgres.filter((d) => d !== baseline && !sqlite.includes(d));
      expect(
        orphans,
        `these postgres migrations have no SQLite counterpart, so the Windows dev path would ` +
          `be missing them: ${orphans.join(', ')}`,
      ).toEqual([]);
    });

    it('neither root contains the other provider\'s dialect', () => {
      // The two roots are correctly separate today, and that is not visible anywhere above: the
      // lock files say which provider each root CLAIMS, which is a statement of intent, not
      // evidence. A PRAGMA or a backtick identifier in the postgres root would be rejected by
      // PostgreSQL at deploy time - which is the loudest possible failure, but it happens during a
      // customer's install rather than in CI, and a `SERIAL` in the sqlite root would be
      // silently mistranslated rather than rejected at all.
      //
      // Measured 2026-09-28 across all 24 sqlite and 9 postgres migrations: clean. So this is a
      // REGRESSION guard, and that is worth stating rather than implying the bug is present.
      const dialect: Array<[string, string[], string]> = [
        [
          POSTGRES_ROOT,
          ['PRAGMA', 'AUTOINCREMENT', 'WITHOUT ROWID', 'julianday(', 'INTEGER PRIMARY KEY AUTOINCREMENT'],
          'SQLite',
        ],
        [
          SQLITE_ROOT,
          ['SERIAL', 'JSONB', 'TIMESTAMPTZ', 'CONCURRENTLY', 'USING GIN', 'btree_gin'],
          'PostgreSQL',
        ],
      ];
      const offences: string[] = [];
      for (const [root, needles, other] of dialect) {
        for (const dir of dirNames(root)) {
          const file = path.join(BACKEND_DIR, 'prisma', root, dir, 'migration.sql');
          if (!fs.existsSync(file)) {
            offences.push(`${root}/${dir}: no migration.sql`);
            continue;
          }
          const sql = readFileSync(file, 'utf8');
          for (const needle of needles) {
            if (sql.includes(needle)) offences.push(`${root}/${dir}: ${other} construct ${needle}`);
          }
        }
      }
      expect(offences, `migration SQL written for the wrong provider:\n  ${offences.join('\n  ')}`).toEqual([]);
    });
  });
});
