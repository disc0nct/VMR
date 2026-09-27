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
 *   msuHashes: string[], mirrorReap: object|null,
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
  if (result.mirrorReap) console.log(`[provision] ${describeMirrorReap(result.mirrorReap)}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((e) => {
    console.error(String(e?.stack || e));
    process.exit(1);
  });
}
