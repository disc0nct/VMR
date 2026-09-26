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
 *                         file (never `db push`, never a copy of dev.db)
 *   2. required rows    — tenant / user / policy / finding / audit via
 *                         tests/seed-isolated-db.mjs, read back and verified
 *   3. MSU test assets  — tracked fixtures from tests/fixtures/msu copied into
 *                         a per-run temporary mirror, re-hashed against
 *                         manifest.json, handed to the app through the
 *                         VMR_TEST_MSU_ROOT test-only seam
 *   4. isolation proof  — the live dev.db hash is captured before and after and
 *                         MUST be unchanged; a change aborts the run.
 *
 * Hard rules:
 *   - NEVER opens dev.db for writing. It is only ever hashed (read).
 *   - NEVER touches live identities, trust material, or a live service. The
 *     only database written is the throwaway file this function is told to
 *     create, and VMR_TEST_DB is still refused when it names dev.db.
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

const here = path.dirname(fileURLToPath(import.meta.url)); // backend/tests
export const BACKEND_DIR = path.dirname(here); // backend/
export const PRISMA_DIR = path.join(BACKEND_DIR, 'prisma');
const SQLITE_SCHEMA = 'prisma/schema.sqlite.prisma';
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
 */
export function stageMsuFixtures({ fixturesDir = FIXTURES_DIR, destDir, verify = true, log = (_m) => {} } = {}) {
  const manifest = readMsuManifest(fixturesDir);
  const dir = destDir || fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-msu-mirror-'));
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
  return { dir, msuDir, files: verdicts, hashes: verdicts.map((v) => v.sha256), catalog };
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
 * DATABASE_URL for the throwaway file. Prisma resolves a RELATIVE file: URL
 * against the SCHEMA's directory (backend/prisma/), so the in-repo case keeps
 * the relative form that vitest.config.js also publishes; a disposable root
 * (the provisioning regression's temp dir) needs an absolute path.
 */
export function testDatabaseUrl({ dbPath, root = PRISMA_DIR }) {
  if (path.resolve(root) === path.resolve(PRISMA_DIR)) {
    return `file:./${path.basename(dbPath)}`;
  }
  return `file:${dbPath.replace(/\\/g, '/')}`;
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

function applyMigrations(databaseUrl) {
  // `migrate deploy` only ever APPLIES pending migrations against the URL it is
  // given; it never drops or rewrites, and it is pointed at the throwaway file.
  runPrisma(['migrate', 'deploy', `--schema=${SQLITE_SCHEMA}`], { env: { DATABASE_URL: databaseUrl } });
}

function removeThrowaway(dbPath) {
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    try { fs.rmSync(dbPath + suffix, { force: true }); } catch { /* already gone */ }
  }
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
 *   msuHashes: string[],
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
  fixturesDir = FIXTURES_DIR,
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
  applyMigrations(databaseUrl);
  if (!fs.existsSync(paths.dbPath)) {
    throw new Error(`provision: migration history applied but no database appeared at ${paths.dbPath}`);
  }

  // 2. Required rows, then read them back.
  let requiredRows = [];
  if (seed) {
    await seedIsolatedTestDb({ databaseUrl, log });
    requiredRows = await verifyRequiredRows({ databaseUrl });
  }

  // 3. MSU test assets: tracked fixtures -> per-run mirror, hash-verified.
  let msuDir = null;
  let msuBytesDir = null;
  let msuHashes = [];
  if (stageMsu) {
    const staged = stageMsuFixtures({ fixturesDir, destDir: msuDestDir, verify: true, log });
    msuDir = staged.dir;
    msuBytesDir = staged.msuDir;
    msuHashes = staged.hashes;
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
    console.log(
      `[provision] OK — ${result.databaseName} migrated+seeded (rows: ${result.requiredRows.join(', ')}), ` +
      `${result.msuHashes.length} MSU fixture(s) hash-verified, live dev.db ${result.liveDevDbHash ? 'unchanged (' + result.liveDevDbHash.slice(0, 12) + '…)' : 'absent'}.`,
    );
  }
  if (result.msuDir) console.log(`[provision] VMR_TEST_MSU_ROOT=${result.msuDir}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((e) => {
    console.error(String(e?.stack || e));
    process.exit(1);
  });
}
