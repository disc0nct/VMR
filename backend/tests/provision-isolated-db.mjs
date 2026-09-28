/**
 * Clean-checkout provisioner for every isolated test input.
 *
 * A vitest run used to depend on a hand-maintained backend/prisma/dev.db: the
 * global setup copied it, and when it was absent it fell back to `prisma db
 * push`, i.e. schema with NO rows. That is the environment-dependent flake
 * this module removes — the P0 live E2E run failed 4 assertions because dev.db
 * had never been migrated (no command-security tables) so every dispatch 503'd,
 * while the unit suite stayed green because vitest provisions its own copy.
 *
 * `provisionIsolatedTestDb()` provisions, from a clean checkout and with no
 * dev.db anywhere:
 *   1. test.db          — SQLite MIGRATION HISTORY applied to the throwaway
 *                         file (never `db push`, never a copy of dev.db) and
 *                         then VERIFIED against the schema (see step 1a)
 *   2. required rows    — tenant / user / policy / finding / audit via
 *                         tests/seed-isolated-db.mjs, read back and verified
 *   3. MSU test assets  — tracked fixtures from tests/fixtures/msu copied into
 *                         a per-run temporary mirror, re-hashed against
 *                         manifest.json, handed to the app through the
 *                         VMR_TEST_MSU_ROOT test-only seam
 *   4. isolation proof  — the live dev.db hash is captured before and after and
 *                         MUST be unchanged; a change aborts the run.
 *
 * 1a. SCHEMA PROOF (BE-054). Step 1 used to be "run `prisma migrate deploy`, and
 *     if the file exists, call it migrated" — a boolean derived from an exit
 *     code and a file existence check, i.e. the absence class. Prisma decides
 *     whether it has work to do by comparing the migrations DIRECTORY against
 *     its own bookkeeping table `_prisma_migrations`, and it never looks at a
 *     single table it was supposed to have created. So any database whose
 *     bookkeeping and whose actual schema disagree is reported by Prisma as
 *     "up to date", exits 0, and was accepted here: `[provision] OK — test.db
 *     migrated+seeded` over a database with 28 of 33 tables and no
 *     `EnrollmentClaim` at all. Every suite touching a recent table then failed
 *     for a FIXTURE reason while reading as a product defect, and the
 *     seeder's own `verifyRequiredRows` cannot see it because every row it
 *     requires is created by the earliest migrations.
 *
 *     The proof is now read back out of the database itself, and it fails
 *     closed: every migration on disk must be recorded as finished and not
 *     rolled back, nothing recorded may be absent from the directory, and every
 *     model the schema declares must exist as a table. The model list is PARSED
 *     from `schema.sqlite.prisma` rather than restated here, because a
 *     restated list is a list that silently stops being true.
 *
 * It also BOUNDS the temp mirrors it creates (step 3): before staging, it reaps
 * the abandoned ones via tests/msu-mirror-reaper.mjs — a directory is only
 * removed when its recorded owner pid is provably gone, never on an age rule.
 * That is a separate job from cleanup on the way out, because two of the three
 * leaks are not teardown's to fix at all: mirrors made inside vitest workers,
 * and mirrors from a run that was killed. 179 such directories / 1.57 GB is
 * what accumulated here, and then ENOSPC at 905 MB free.
 *
 * Hard rules:
 *   - NEVER opens dev.db for writing. It is only ever hashed (read).
 *   - NEVER touches live identities, trust material, or a live service. The
 *     only database written is the throwaway file this function is told to
 *     create, and VMR_TEST_DB is still refused when it names dev.db.
 *   - NEVER removes a temp mirror it cannot prove is abandoned. An unreadable
 *     or absent owner marker is RETAINED and reported, never guessed at.
 *   - NEVER reports a migrated database it has not read back. A throwaway that
 *     survived its own deletion (EPERM under a live reader on Windows) is the
 *     one way the schema and the bookkeeping drift apart, so the removal is
 *     verified rather than assumed and a survivor is a hard error.
 *   - Provider-explicit: every Prisma invocation names
 *     prisma/schema.sqlite.prisma. No command infers a provider from the
 *     default schema.
 *
 * CLI (what CI runs before the backend, T01-T10 and e2e jobs):
 *   node tests/provision-isolated-db.mjs [--root=<dir>] [--db=<name>]
 *                                        [--no-seed] [--no-msu] [--json]
 */
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { seedIsolatedTestDb, verifyRequiredRows, REQUIRED_ROWS } from './seed-isolated-db.mjs';
import { MIRROR_PREFIX, isMsuMirrorName, writeMirrorOwner, reapMsuMirrors, describeMirrorReap } from './msu-mirror-reaper.mjs';

const here = path.dirname(fileURLToPath(import.meta.url)); // backend/tests
export const BACKEND_DIR = path.dirname(here); // backend/
export const PRISMA_DIR = path.join(BACKEND_DIR, 'prisma');
/**
 * Provider-explicit, and ABSOLUTE: an absolute --schema keeps the invocation
 * provider-explicit while letting `migrationsRoot` point the same code path at
 * a disposable schema root (tests/migration-fixtures.ts already builds those).
 * Nothing infers a provider from the default schema.
 */
const SQLITE_SCHEMA_FILE = 'schema.sqlite.prisma';
const MIGRATIONS_SUBDIR = 'migrations';
const FIXTURES_DIR = path.join(here, 'fixtures', 'msu');
const MANIFEST_FILE = 'manifest.json';

export { REQUIRED_ROWS };

/* -------------------------------------------------------------------------- */
/* MSU fixtures                                                                */
/* -------------------------------------------------------------------------- */

/** Read + shape-check the tracked fixture manifest. Fails closed on drift. */
export function readMsuManifest(fixturesDir = FIXTURES_DIR) {
  const manifestPath = path.join(fixturesDir, MANIFEST_FILE);
  let raw;
  try {
    raw = fs.readFileSync(manifestPath, 'utf8');
  } catch {
    throw new Error(`provision: MSU fixture manifest missing at ${manifestPath} — a clean checkout cannot provision its test assets`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new Error(`provision: MSU fixture manifest is not valid JSON (${manifestPath}): ${String(e?.message || e)}`);
  }
  const files = Array.isArray(parsed?.files) ? parsed.files : [];
  if (!files.length) throw new Error(`provision: MSU fixture manifest lists no files (${manifestPath})`);
  for (const f of files) {
    if (!f?.name || f.name !== path.basename(f.name)) {
      throw new Error(`provision: MSU fixture entry has no bare filename: ${JSON.stringify(f)}`);
    }
    if (!/^[0-9a-f]{64}$/i.test(String(f?.sha256 || ''))) {
      throw new Error(`provision: MSU fixture ${f?.name} has no sha256 pin`);
    }
    if (!Number.isInteger(f?.bytes) || f.bytes <= 0) {
      throw new Error(`provision: MSU fixture ${f?.name} has no byte length`);
    }
  }
  return { ...parsed, files };
}

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

/** Re-hash every manifest file in `dir` (the mirror's msu/ subdir). */
export function verifyMsuFixtures(dir, fixturesDir = FIXTURES_DIR) {
  const manifest = readMsuManifest(fixturesDir);
  const out = [];
  for (const f of manifest.files) {
    const file = path.join(dir, f.name);
    if (!fs.existsSync(file)) { out.push({ ...f, path: file, ok: false, reason: 'missing from mirror' }); continue; }
    const bytes = fs.statSync(file).size;
    if (bytes !== f.bytes) { out.push({ ...f, path: file, ok: false, reason: `size ${bytes} != manifest ${f.bytes}` }); continue; }
    const digest = sha256File(file);
    if (digest !== f.sha256) { out.push({ ...f, path: file, ok: false, reason: `sha256 ${digest} != manifest ${f.sha256}` }); continue; }
    out.push({ ...f, path: file, ok: true });
  }
  return out;
}

/**
 * The catalog the mirror ships with: `<kb> -> { file, sha256 }`, written from
 * the SAME manifest entries that were just hash-verified, so the catalog can
 * never claim a file/hash pair the mirror does not actually hold. The KB
 * dispatch gate (checkKbInstallable) and the agent serve path read this file,
 * and the app's ingest gate enforces the same sha256 — one source of truth.
 */
function writeMirrorCatalog(dir, manifest) {
  const catalog = {};
  for (const f of manifest.files) catalog[String(f.kb)] = { file: f.name, sha256: f.sha256 };
  fs.writeFileSync(path.join(dir, 'msu-catalog.json'), `${JSON.stringify(catalog, null, 2)}\n`);
  return catalog;
}

/**
 * Copy the tracked MSU fixtures into a per-run mirror and verify each copy
 * against manifest.json. `destDir` defaults to a fresh temp directory; pass an
 * explicit dir to share one mirror across a run.
 *
 * The mirror plays the role of agent/dist FOR THE MSU STORE ONLY (msu/ +
 * msu-catalog.json + msu-urls.json) — see src/lib/msu-store.ts. This
 * provisioner never reads or writes agent/dist; suites that need managers /
 * packages / posture / trivy content stage it into their own per-run mirror
 * through the VMR_TEST_AGENT_MIRROR seam (src/lib/agent-mirror.ts).
 *
 * CREATES, CLAIMS, REAPS — in that order, and all three are load-bearing.
 * This function is the ONLY place in the repository that makes a mirror, so it
 * is also the only place that can bound how many of them exist. Each mirror is
 * 12.5 MB of hash-pinned bytes, and leaving that to the caller's teardown
 * produced 179 directories / 1.57 GB on this box and then an ENOSPC at 905 MB
 * free. Two of the three leaks are not teardown's to fix at all: five mirrors
 * per run are made here inside vitest WORKERS (provisioning.integration.test.ts
 * provisions five times), where the global setup's exit handler does not reach,
 * and a run that is killed never reaches any handler.
 *
 *   - REAP first, then create. Reaping after would mean the reaper has just
 *     seen a directory it created; it protects itself correctly (its own pid is
 *     alive) but there is no reason to ask. Reaping first also means the space
 *     this run needs is already free, and it bounds the whole temp root rather
 *     than only the runs that happen to use mkdtemp - a caller-supplied
 *     destDir is on the reaper's protected list, never a candidate for removal.
 *   - CLAIM the fresh directory the instant it exists, before any bytes are
 *     copied. An unmarked directory is one the reaper refuses to delete (it
 *     cannot prove ownership), so claiming late would turn a crash mid-copy into
 *     a permanent leak. See msu-mirror-reaper.mjs.
 *   - REAP is best-effort and logged. A cleanup that can fail a run turns
 *     garbage into a red gate, which is how a green run starts hiding real
 *     failures; a reaper that cannot read its root says so and returns.
 *
 * @param {{
 *   fixturesDir?: string,
 *   destDir?: string,
 *   tempRoot?: string,
 *   verify?: boolean,
 *   log?: (m: string) => void,
 * }} [opts]
 * @returns {{
 *   dir: string, msuDir: string, files: object[], hashes: string[],
 *   catalog: Record<string, {file: string, sha256: string}>,
 *   reap: import('./msu-mirror-reaper.mjs').ReapResult,
 * }}
 */
export function stageMsuFixtures({ fixturesDir = FIXTURES_DIR, destDir, tempRoot = os.tmpdir(), verify = true, log = (_m) => {} } = {}) {
  const reap = reapMsuMirrors({
    root: tempRoot,
    // A caller that reuses one directory across a run must never have it
    // reaped out from under the run that is using it.
    protect: destDir ? [destDir] : [],
    log: (m) => log(`[provision] ${m}`),
  });
  const manifest = readMsuManifest(fixturesDir);
  const dir = destDir || fs.mkdtempSync(path.join(tempRoot, MIRROR_PREFIX));
  // `mkdtempSync` created the directory; a caller-supplied `destDir` usually has
  // NOT been created yet, and a claim cannot be written into a directory that is
  // not there. (A test caught this: the claim silently failed, and an unclaimed
  // mirror-shaped directory is one the reaper declines for ever — a leak with a
  // permanent exemption, produced by the code meant to prevent exactly that.)
  fs.mkdirSync(dir, { recursive: true });
  // Claim a directory we just made, AND a caller-supplied `destDir` that happens
  // to carry the mirror convention. A directory under the temp root that looks
  // like a mirror but carries no claim is one this reaper will retain for ever,
  // so leaving one unclaimed is a leak with a permanent exemption. A `destDir`
  // under any OTHER name is the caller's own directory, is not this reaper's
  // business, and is deliberately left unclaimed. (It is on `protect` for this
  // run regardless, so the claim can never be used against the run using it.)
  if (isMsuMirrorName(path.basename(dir))) {
    const claim = writeMirrorOwner(dir);
    if (!claim.claimed) log(`[provision] MSU mirror ${dir} is UNCLAIMED — a future reap will retain it (${claim.reason})`);
  }
  const msuDir = path.join(dir, 'msu'); // same layout as agent/dist
  fs.mkdirSync(msuDir, { recursive: true });
  for (const f of manifest.files) {
    const src = path.join(fixturesDir, f.name);
    if (!fs.existsSync(src)) {
      throw new Error(`provision: tracked MSU fixture ${f.name} is missing from ${fixturesDir} — a clean checkout cannot provision its test assets`);
    }
    fs.copyFileSync(src, path.join(msuDir, f.name));
  }
  const verdicts = verify ? verifyMsuFixtures(msuDir, fixturesDir) : [];
  const bad = verdicts.filter((v) => !v.ok);
  if (bad.length) {
    throw new Error(`provision: staged MSU mirror failed its manifest hash gate: ${bad.map((b) => `${b.name} (${b.reason})`).join('; ')}`);
  }
  const catalog = writeMirrorCatalog(dir, manifest);
  log(`[provision] MSU mirror ready — ${verdicts.length} fixture(s) hash-verified under ${msuDir} (catalogued KBs: ${Object.keys(catalog).join(', ')})`);
  return { dir, msuDir, files: verdicts, hashes: verdicts.map((v) => v.sha256), catalog, reap };
}

/* -------------------------------------------------------------------------- */
/* Database                                                                    */
/* -------------------------------------------------------------------------- */

export const DEFAULT_TEST_DB = 'test.db';
export const LIVE_DEV_DB = 'dev.db';

/**
 * Resolve the throwaway database paths and refuse anything that would touch
 * dev.db. VMR_TEST_DB stays a bare filename (lane parameterisation: two runs
 * in one checkout get their own file) and is still refused when it names the
 * live snapshot.
 */
export function resolveTestDatabase({ root = PRISMA_DIR, databaseName = process.env.VMR_TEST_DB || DEFAULT_TEST_DB } = {}) {
  if (path.basename(String(databaseName)) !== String(databaseName)) {
    throw new Error(`VMR_TEST_DB must be a bare filename, got ${JSON.stringify(databaseName)}`);
  }
  const livePath = path.resolve(root, LIVE_DEV_DB);
  const dbPath = path.resolve(root, String(databaseName));
  if (dbPath === livePath) {
    throw new Error(
      `VMR_TEST_DB must not be the live snapshot ${JSON.stringify(databaseName)}; the throwaway database is deleted and rewritten on every run`,
    );
  }
  return { root: path.resolve(root), databaseName: String(databaseName), dbPath, livePath };
}

function hashIfExists(file) {
  if (!fs.existsSync(file)) return null;
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

/**
 * DATABASE_URL for the throwaway file. ALWAYS ABSOLUTE, and that is a correction rather than a
 * style choice.
 *
 * The previous version returned the relative form `file:./<name>.db` whenever the root was the
 * in-repo `backend/prisma`, on the stated reasoning that "Prisma resolves a RELATIVE file: URL
 * against the SCHEMA's directory". The resolution is right and the CONSEQUENCE was not: the schema
 * is found through the generated client, which bakes a `relativePath` computed from wherever
 * `prisma generate` last ran. That path is a RELATIVE path inside the generated client, so the
 * database lands next to WHOSEVER schema the client currently points at - not necessarily the
 * schema this function was called for.
 *
 * Measured 2026-09-28, and the failure is silent in the worst way. In a `git worktree` lane whose
 * `node_modules` is a junction to a shared checkout, one lane's `prisma generate` rewrote the
 * shared client's `relativePath` to a path relative to ITS worktree. Every other lane then
 * provisioned successfully - `migrate deploy` exited 0 and reported 24 migrations applied - against
 * a file in the OTHER worktree, while the verifier read the file it expected and found:
 *
 *   provision: the throwaway database has no readable _prisma_migrations table
 *   (no such table: _prisma_migrations) - nothing applied the migration history
 *
 * Reproduced deliberately to confirm the cause rather than assume it: with the baked path pointing
 * at this worktree the same command passes; re-pointing it at another worktree reproduces the
 * error exactly. So the two facts - "24 migrations applied" and "no _prisma_migrations table" -
 * were both true at once, about two different files.
 *
 * An absolute URL removes the ambiguity entirely: there is nothing left to resolve relative to
 * anything. It costs nothing in the normal single-checkout case, where the relative form was a
 * convenience for readability in `vitest.config.js` - and that readability is preserved there,
 * because the config publishes its own string and does not call this function.
 */
export function testDatabaseUrl({ dbPath, root = PRISMA_DIR }) {
  // `root` is accepted and deliberately UNUSED. It is part of the call shape that
  // `destructive-db.ts` and the e2e gate already pass, and dropping it from the signature broke
  // three call sites at compile time for no benefit. Ignoring a parameter is worse than removing
  // it, so this says so: there is no longer any root-conditional behaviour to configure.
  void root;
  return `file:${String(dbPath).replace(/\\/g, '/')}`;
}

/**
 * Resolve the Prisma CLI entry point from the installed package (never a
 * hard-coded node_modules path — npm workspaces hoist it to the repo root).
 */
function prismaCli() {
  const require = createRequire(path.join(BACKEND_DIR, 'noop.js'));
  const pkgPath = require.resolve('prisma/package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const binRel = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin?.prisma;
  if (!binRel) throw new Error('provision: could not resolve the prisma CLI entry from prisma/package.json');
  return path.join(path.dirname(pkgPath), binRel);
}

function runPrisma(args, { cwd = BACKEND_DIR, env = {} } = {}) {
  try {
    execFileSync(process.execPath, [prismaCli(), ...args], {
      cwd,
      env: { ...process.env, ...env },
      stdio: 'pipe',
      encoding: 'utf8',
    });
  } catch (e) {
    // Provider-explicit invocation failed: surface prisma's own output instead of
    // a bare exit code, or the cause is invisible from the suite that followed.
    const detail = [e?.stdout, e?.stderr].filter(Boolean).join('\n').trim();
    throw new Error(`provision: prisma ${args.join(' ')} failed (${e?.status ?? 'signal ' + e?.signal})\n${detail}`);
  }
}

function applyMigrations(databaseUrl, migrationsRoot = PRISMA_DIR) {
  // `migrate deploy` only ever APPLIES pending migrations against the URL it is
  // given; it never drops or rewrites, and it is pointed at the throwaway file.
  runPrisma(['migrate', 'deploy', `--schema=${sqliteSchemaPath(migrationsRoot)}`], { env: { DATABASE_URL: databaseUrl } });
}

function sqliteSchemaPath(migrationsRoot = PRISMA_DIR) {
  return path.join(migrationsRoot, SQLITE_SCHEMA_FILE);
}

function migrationsDir(migrationsRoot = PRISMA_DIR) {
  return path.join(migrationsRoot, MIGRATIONS_SUBDIR);
}

/**
 * Delete the throwaway and PROVE it is gone.
 *
 * The `catch { }` this replaces swallowed the delete error, and on Windows that
 * error is EPERM whenever anything still holds the file open — a vitest worker
 * from a killed run, a stray prisma process, an editor's SQLite viewer. The
 * stale file then survived into `migrate deploy`, which read ITS OWN
 * `_prisma_migrations` bookkeeping, saw all 24 migrations recorded, and exited
 * 0 without touching a table. That is how a 28-table database came to be
 * announced as `migrated+seeded`. A removal that cannot be completed is now an
 * error naming the file, not a shrug.
 *
 * @param {string} dbPath the throwaway file only; resolveTestDatabase has
 *   already refused anything that names dev.db
 * @returns {void}
 */
function removeThrowaway(dbPath) {
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const file = dbPath + suffix;
    try {
      fs.rmSync(file, { force: true, maxRetries: 3, retryDelay: 100 });
    } catch (e) {
      throw new Error(
        `provision: could not remove the previous throwaway database ${file} (${e?.code || e}). ` +
          'Refusing to provision over a file that may still hold another run\'s schema and migration ' +
          'bookkeeping. Close whatever is holding it (a leftover vitest worker, prisma, an SQLite viewer) and re-run.',
      );
    }
    if (fs.existsSync(file)) {
      throw new Error(
        `provision: ${file} still exists after removal was reported successful. ` +
          'Refusing to provision over a file that may still hold another run\'s schema and migration bookkeeping.',
      );
    }
  }
}

/* -------------------------------------------------------------------------- */
/* Schema proof                                                               */
/* -------------------------------------------------------------------------- */

/**
 * Every migration directory on disk that actually carries a `migration.sql`,
 * sorted. The file test matters: a directory that exists without its SQL is not
 * a migration, and counting it would make a healthy history look complete.
 *
 * @param {string} [migrationsRoot]
 * @returns {string[]}
 */
export function listMigrationsOnDisk(migrationsRoot = PRISMA_DIR) {
  const dir = migrationsDir(migrationsRoot);
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    throw new Error(`provision: cannot read the SQLite migration history at ${dir} (${String(e?.message || e)})`);
  }
  return entries
    .filter((e) => e.isDirectory() && fs.existsSync(path.join(dir, e.name, 'migration.sql')))
    .map((e) => e.name)
    .sort();
}

/**
 * The table name every model in the SQLite schema is expected to occupy, in
 * schema order.
 *
 * PARSED, never restated. A hand-kept list of table names in this file is a
 * list that stops being true the moment a model is added, and it fails in the
 * worst direction: silently passing a database that is missing the new table.
 *
 * `@@map` is honoured, so a legitimate rename cannot make this check report a
 * false failure. A guard that breaks on a valid schema change is a guard that
 * gets deleted instead of fixed, and there are no `@@map`/`@@ignore` in the
 * schema today — which means the mapping is unexercised, so a model whose
 * `@@map` could not be read is refused rather than assumed to be unrenamed.
 *
 * @param {string} [schemaFile]
 * @returns {string[]}
 */
export function listExpectedTables(schemaFile = sqliteSchemaPath()) {
  let src;
  try {
    src = fs.readFileSync(schemaFile, 'utf8');
  } catch (e) {
    throw new Error(`provision: cannot read the SQLite schema at ${schemaFile} (${String(e?.message || e)})`);
  }
  const tables = [];
  /** @type {string | null} */
  let model = null;
  let depth = 0;
  /** @type {string | null} */
  let map = null;
  let ignored = false;
  for (const raw of src.split(/\r?\n/)) {
    const line = raw.trim();
    if (model === null) {
      const open = /^model\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/.exec(line);
      if (open) { model = open[1]; depth = 1; map = null; ignored = false; }
      continue;
    }
    // Model blocks in a Prisma schema open and close at column 0, so a `}` in
    // column 0 at depth 1 ends the model. Anything indented is nested, and a
    // nested `}` must not be mistaken for the end of the model.
    if (/^}\s*$/.test(raw) && depth === 1) {
      if (!ignored) tables.push(map ?? model);
      model = null;
      map = null;
      ignored = false;
      depth = 0;
      continue;
    }
    // Only the model's OWN attributes count. Depth 1 is the model's body; a
    // `@@map` at a deeper level belongs to something else and is not this
    // model's table name.
    if (depth === 1) {
      const m2 = /@@map\s*\(\s*"([^"]+)"\s*\)/.exec(line);
      if (m2) map = m2[1];
      if (/@@ignore\b/.test(line)) ignored = true;
    }
    depth += (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
    if (depth < 1) depth = 1; // malformed input stays inside the block and is refused below
  }
  if (model !== null) throw new Error(`provision: unterminated model ${model} in ${schemaFile} — the schema is not parseable as written`);
  if (!tables.length) throw new Error(`provision: no models parsed from ${schemaFile} — a schema with no models cannot be proven migrated`);
  return tables;
}

/**
 * @typedef {object} ProvisionedSchemaProof
 * @property {string[]} onDisk every migration directory found
 * @property {string[]} applied every migration recorded finished and not rolled back
 * @property {string[]} missingMigrations on disk, never recorded as applied
 * @property {string[]} unfinishedMigrations recorded but with no `finished_at`
 * @property {string[]} rolledBackMigrations recorded and then rolled back
 * @property {string[]} untrackedMigrations recorded by the database but absent from the directory
 * @property {string[]} declaredModels every model the schema declares
 * @property {string[]} tables every table the database actually has
 * @property {string[]} missingTables declared by the schema, absent from the database
 */

/**
 * Prove the throwaway really is the schema this checkout declares, by reading
 * BOTH the migration bookkeeping and the actual table list out of the database.
 *
 * This is the check `migrate deploy`'s exit code cannot make. Prisma decides
 * whether it has work to do from `_prisma_migrations` alone; it never verifies
 * that the migration it recorded also produced the tables it promised. Reading
 * the tables is therefore the only assertion that distinguishes "migrated" from
 * "recorded as migrated", and the second is the one that was silently passing.
 *
 * `migrate status` is deliberately NOT consulted: it is derived from the same
 * bookkeeping table and reported "Database schema is up to date!" over the very
 * database this function rejects.
 *
 * Fails closed. Every shortfall is named in the error, because "provisioning
 * failed" three suites later is how a fixture problem becomes a product bug
 * report.
 *
 * @param {{ databaseUrl: string, migrationsRoot?: string, log?: (m: string) => void }} opts
 * @returns {Promise<ProvisionedSchemaProof>}
 */
export async function verifyProvisionedSchema({ databaseUrl, migrationsRoot = PRISMA_DIR, log = (_m) => {} } = {}) {
  if (!String(databaseUrl || '').startsWith('file:')) {
    throw new Error(`provision: refusing to verify a non-sqlite URL (${databaseUrl}) — schema proof reads sqlite_master`);
  }
  const onDisk = listMigrationsOnDisk(migrationsRoot);
  if (!onDisk.length) {
    throw new Error(
      `provision: no SQLite migrations found under ${migrationsDir(migrationsRoot)} — a database built from an empty history is not a provisioned database`,
    );
  }
  const declaredModels = listExpectedTables(sqliteSchemaPath(migrationsRoot));

  // Imported lazily so importing this module never constructs a client, and so
  // the provisioner keeps working as a plain bootstrap step.
  const { PrismaClient } = await import('@prisma/client');
  const prisma = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
  /** @type {{name: string, finishedAt: Date|null, rolledBackAt: Date|null}[]} */
  let rows = [];
  /** @type {string[]} */
  let tables = [];
  try {
    try {
      rows = await prisma.$queryRawUnsafe(
        'SELECT migration_name AS name, finished_at AS finishedAt, rolled_back_at AS rolledBackAt FROM _prisma_migrations',
      );
    } catch (e) {
      throw new Error(
        `provision: the throwaway database has no readable _prisma_migrations table (${String(e?.message || e)}) — ` +
          'nothing applied the migration history, so nothing can claim it was migrated',
      );
    }
    tables = (await prisma.$queryRawUnsafe("SELECT name FROM sqlite_master WHERE type='table'")).map((r) => r.name);
  } finally {
    await prisma.$disconnect().catch(() => {});
  }

  const live = new Set();
  const applied = [];
  const unfinishedMigrations = [];
  const rolledBackMigrations = [];
  for (const r of rows) {
    if (r.rolledBackAt) { rolledBackMigrations.push(r.name); continue; }
    if (!r.finishedAt) { unfinishedMigrations.push(r.name); continue; }
    live.add(r.name);
    applied.push(r.name);
  }
  const missingMigrations = onDisk.filter((n) => !live.has(n));
  const untrackedMigrations = applied.filter((n) => !onDisk.includes(n));
  const present = new Set(tables);
  const missingTables = declaredModels.filter((m) => !present.has(m));

  const proof = { onDisk, applied, missingMigrations, unfinishedMigrations, rolledBackMigrations, untrackedMigrations, declaredModels, tables, missingTables };

  const faults = [];
  if (missingMigrations.length) {
    faults.push(
      `${missingMigrations.length} migration(s) on disk are not recorded as applied: ${missingMigrations.join(', ')}` +
        `${unfinishedMigrations.length ? ` (recorded but never finished: ${unfinishedMigrations.join(', ')})` : ''}` +
        `${rolledBackMigrations.length ? ` (recorded then rolled back: ${rolledBackMigrations.join(', ')})` : ''}`,
    );
  } else if (unfinishedMigrations.length) {
    faults.push(`migration(s) recorded but never finished: ${unfinishedMigrations.join(', ')}`);
  }
  if (rolledBackMigrations.length && missingMigrations.length === 0) {
    faults.push(`migration(s) recorded then rolled back: ${rolledBackMigrations.join(', ')}`);
  }
  if (untrackedMigrations.length) {
    faults.push(
      `the database records ${untrackedMigrations.length} migration(s) this checkout no longer has on disk: ${untrackedMigrations.join(', ')} — ` +
        'this is a stale file from another checkout, not a fresh provision',
    );
  }
  if (missingTables.length) {
    faults.push(
      `${missingTables.length} of the ${declaredModels.length} table(s) the schema declares do not exist: ${missingTables.join(', ')}` +
        // Only claim the bookkeeping hid this when it actually did. When the
        // bookkeeping is short too, `missingMigrations` above already says so
        // and repeating it here would be a false statement about the state.
        (missingMigrations.length
          ? ''
          : ' — the migration bookkeeping records every migration as applied, so nothing above this line would ever have noticed'),
    );
  }
  if (faults.length) {
    throw new Error(
      `provision: REFUSING to report a migrated database — ${faults.join('; ')}. ` +
        `The throwaway is ${databaseUrl}. Every suite needing one of those tables would fail for a FIXTURE reason ` +
        'while reading as a product defect, which is the failure this check exists to stop.',
    );
  }
  log(`[provision] schema verified — ${applied.length}/${onDisk.length} migration(s) applied, ${declaredModels.length} declared model table(s) present`);
  return proof;
}

/* -------------------------------------------------------------------------- */
/* Provisioning                                                                */
/* -------------------------------------------------------------------------- */

/**
 * Provision every isolated test input under `root` and prove dev.db was not
 * touched. Never throws on a missing dev.db — that is the point: a clean
 * checkout has none.
 *
 * @returns {Promise<{
 *   mode: string, root: string, databaseName: string, databasePath: string,
 *   databaseUrl: string, databaseExists: boolean, requiredRows: string[],
 *   missingRows: string[], msuDir: string|null, msuBytesDir: string|null,
 *   msuHashes: string[], mirrorReap: object|null,
 *   schema: import('./provision-isolated-db.mjs').ProvisionedSchemaProof,
 *   liveDevDbPath: string, liveDevDbHash: string|null, liveDevDbUntouched: boolean,
 * }>}
 */
export async function provisionIsolatedTestDb({
  root = PRISMA_DIR,
  mode = process.env.VMR_PROVISION_MODE || 'local',
  databaseName = process.env.VMR_TEST_DB || DEFAULT_TEST_DB,
  seed = true,
  stageMsu = true,
  msuDestDir,
  msuTempRoot = os.tmpdir(),
  fixturesDir = FIXTURES_DIR,
  migrationsRoot = PRISMA_DIR,
  log = (_m) => {},
} = {}) {
  const paths = resolveTestDatabase({ root, databaseName });
  // Capture the live database fingerprint BEFORE anything runs. It is only
  // ever hashed — provisioning never opens it for writing.
  const liveHashBefore = hashIfExists(paths.livePath);
  const databaseUrl = testDatabaseUrl({ dbPath: paths.dbPath, root: paths.root });

  log(`[provision] mode=${mode} root=${paths.root} db=${paths.databaseName} url=${databaseUrl}`);

  // 1. Schema: full SQLite migration history into a brand-new throwaway file.
  removeThrowaway(paths.dbPath);
  fs.mkdirSync(paths.root, { recursive: true });
  applyMigrations(databaseUrl, migrationsRoot);
  if (!fs.existsSync(paths.dbPath)) {
    throw new Error(`provision: migration history applied but no database appeared at ${paths.dbPath}`);
  }

  // 1a. PROVE it. A file that exists and a `migrate deploy` that exited 0 are
  //     not a migrated schema: Prisma decides it has nothing to do by reading
  //     its own bookkeeping table, so a database whose tables were never
  //     created still answers "up to date" and exit 0. This is the only step
  //     that looks at the schema, and it runs before anything is seeded — a
  //     fixture that cannot support the suite must not get as far as looking
  //     like a product failure.
  const schema = await verifyProvisionedSchema({ databaseUrl, migrationsRoot, log });

  // 2. Required rows, then read them back.
  let requiredRows = [];
  if (seed) {
    await seedIsolatedTestDb({ databaseUrl, log });
    requiredRows = await verifyRequiredRows({ databaseUrl });
  }

  // 3. MSU test assets: tracked fixtures -> per-run mirror, hash-verified.
  //    The reap that ran inside stageMsuFixtures is returned rather than only
  //    logged, so a caller (and a test) can see what the harness reclaimed
  //    instead of taking a log line on trust.
  let msuDir = null;
  let msuBytesDir = null;
  let msuHashes = [];
  let mirrorReap = null;
  if (stageMsu) {
    const staged = stageMsuFixtures({ fixturesDir, destDir: msuDestDir, tempRoot: msuTempRoot, verify: true, log });
    msuDir = staged.dir;
    msuBytesDir = staged.msuDir;
    msuHashes = staged.hashes;
    mirrorReap = staged.reap;
  }

  // 4. Isolation proof: the live database must be byte-identical.
  const liveHashAfter = hashIfExists(paths.livePath);
  if (liveHashBefore !== liveHashAfter) {
    throw new Error(
      `provision: LIVE DATABASE MUTATED — ${paths.livePath} was ${liveHashBefore} before provisioning and ${liveHashAfter} after. Refusing to continue.`,
    );
  }

  return {
    mode,
    root: paths.root,
    databaseName: paths.databaseName,
    databasePath: paths.dbPath,
    databaseUrl,
    databaseExists: true,
    requiredRows,
    missingRows: REQUIRED_ROWS.filter((r) => !requiredRows.includes(r)),
    msuDir,
    msuBytesDir,
    msuHashes,
    mirrorReap,
    schema,
    liveDevDbPath: paths.livePath,
    liveDevDbHash: liveHashBefore,
    liveDevDbUntouched: liveHashBefore === liveHashAfter,
  };
}

/* -------------------------------------------------------------------------- */
/* CLI                                                                         */
/* -------------------------------------------------------------------------- */

function parseArgv(argv) {
  const out = {};
  for (const a of argv) {
    const m = /^--([^=]+)=(.*)$/.exec(a);
    if (m) { out[m[1]] = m[2]; continue; }
    if (a === '--no-seed') out.seed = false;
    else if (a === '--no-msu') out.msu = false;
    else if (a === '--json') out.json = true;
    else if (a === '--ci') out.mode = 'ci';
  }
  return out;
}

async function main() {
  const args = parseArgv(process.argv.slice(2));
  const result = await provisionIsolatedTestDb({
    root: args.root ? path.resolve(args.root) : PRISMA_DIR,
    mode: args.mode || 'cli',
    databaseName: args.db || process.env.VMR_TEST_DB || DEFAULT_TEST_DB,
    seed: args.seed !== false,
    stageMsu: args.msu !== false,
    msuDestDir: args['msu-dir'] ? path.resolve(args['msu-dir']) : undefined,
    log: (m) => console.log(m),
  });
  if (args.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    // "migrated" here is a claim about the schema, not about prisma's exit
    // code: the counts are the ones verifyProvisionedSchema read back out of
    // _prisma_migrations and sqlite_master, and they are printed so a reader of
    // a green log has the evidence rather than the word.
    console.log(
      `[provision] OK — ${result.databaseName} migrated+seeded (rows: ${result.requiredRows.join(', ')}), ` +
      `schema proven: ${result.schema.applied.length}/${result.schema.onDisk.length} migration(s) applied, ` +
      `${result.schema.tables.length} table(s) present, 0 missing; ` +
      `${result.msuHashes.length} MSU fixture(s) hash-verified, live dev.db ${result.liveDevDbHash ? 'unchanged (' + result.liveDevDbHash.slice(0, 12) + '…)' : 'absent'}.`,
    );
  }
  if (result.msuDir) console.log(`[provision] VMR_TEST_MSU_ROOT=${result.msuDir}`);
  if (result.mirrorReap) console.log(`[provision] ${describeMirrorReap(result.mirrorReap)}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((e) => {
    console.error(String(e?.stack || e));
    process.exit(1);
  });
}
