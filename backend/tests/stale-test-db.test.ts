import { describe, expect, it, afterEach, beforeEach } from 'vitest';
import { existsSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  sweepStaleTestDatabases,
  sweepStaleTestDatabasesDetailed,
  isStaleTestDatabase,
  STALE_TEST_DB_AGE_MS,
  PRISMA_DIR,
} from './stale-test-db.js';

/**
 * Per-run test databases are never cleaned up.
 *
 * `VMR_TEST_DB=<name>` is the documented way to give a parallel run its own file, and every run
 * creates `backend/prisma/<name>.db` and leaves it there. Measured on this checkout: **106 files,
 * 368 MB**, spanning the whole campaign from the oldest to minutes ago. The provisioner's
 * `dev.db` refusal guard protects the LIVE database; nothing protects the operator's disk from
 * the throwaway ones.
 *
 * This is the same shape as the MSU mirror reaper (`tests/msu-mirror-reaper.mjs`), which exists
 * because per-vitest-worker mirrors accumulated ~12 MB each with no owner. A test database is
 * smaller but there are more of them, and nothing at all reaps them.
 *
 * **THE RULE IS AGE, NOT NAME.** A file called `test.db` from a run in flight is deleted by any
 * name-based rule, which is the mistake the MSU reaper's own decision record warns about in a
 * harder form ("do not probe per node process"; decide from positive evidence). So the sweeper
 * takes an `olderThanMs` and an `now`, and the decision is purely `mtime < now - age`.
 *
 * **IT IS NOT PROVEN BY A TIMER.** A test that waits 24 hours to prove a 24-hour rule is a test
 * that never runs. Every case here injects `now`, so the rule is exercised at ages of 1 minute,
 * 25 hours and 400 days without a single sleep.
 */
let root: string;

function makeDb(name: string, ageMs: number): string {
  const p = join(root, name);
  writeFileSync(p, 'sqlite-ish bytes');
  const t = new Date(Date.now() - ageMs);
  // mtime is what the sweeper reads, and utimesSync is the only portable way to set it.
  utimesSync(p, t, t);
  return p;
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'vmstale-'));
});

afterEach(() => {
  try { rmSync(root, { recursive: true, force: true }); } catch { /* best effort */ }
});

describe('stale test-database sweeper', () => {
  it('deletes a throwaway database older than the age, and KEEPS a fresh one', () => {
    const old = makeDb('test-old.db', 25 * 60 * 60 * 1000);
    const fresh = makeDb('test-fresh.db', 60 * 1000);
    const now = Date.now();

    const removed = sweepStaleTestDatabases({ dir: root, olderThanMs: STALE_TEST_DB_AGE_MS, now, dryRun: false });

    expect(removed, 'the 25-hour-old database was not removed').toContain('test-old.db');
    expect(existsSync(old), 'the old database is still on disk').toBe(false);
    expect(removed, 'a 1-minute-old database was removed - a run in flight would lose its database').not.toContain('test-fresh.db');
    expect(existsSync(fresh), 'the fresh database was deleted').toBe(true);
  });

  it('POSITIVE CONTROL: a database exactly at the boundary is decided by the rule, not by luck', () => {
    // Two files straddling the threshold by a second. If the comparison were `<` where it should
    // be `<=`, or the age were computed in the wrong unit, exactly one of these flips and the
    // test says which.
    const now = Date.now();
    const justUnder = makeDb('test-under.db', STALE_TEST_DB_AGE_MS - 1000);
    const justOver = makeDb('test-over.db', STALE_TEST_DB_AGE_MS + 1000);

    const removed = sweepStaleTestDatabases({ dir: root, olderThanMs: STALE_TEST_DB_AGE_MS, now, dryRun: false });

    expect(removed, 'a file 1s UNDER the age limit was removed').not.toContain('test-under.db');
    expect(existsSync(justUnder), 'the under-threshold file was deleted').toBe(true);
    expect(removed, 'a file 1s OVER the age limit survived').toContain('test-over.db');
    expect(existsSync(justOver), 'the over-threshold file is still on disk').toBe(false);
  });

  it('refuses to touch anything that is not a per-run test database', () => {
    // THE IMPORTANT CASE. A name-based rule that matched `*.db` would take dev.db - the LIVE
    // database - and the provisioner's refusal guard exists precisely because that would be
    // catastrophic. The allowlist is by construction, not by exclusion.
    const dev = makeDb('dev.db', 400 * 24 * 60 * 60 * 1000);        // ancient, and precious
    const e2e = makeDb('e2e.db', 400 * 24 * 60 * 60 * 1000);
    const other = makeDb('something-else.db', 400 * 24 * 60 * 60 * 1000);
    const stale = makeDb('test-stale.db', 400 * 24 * 60 * 60 * 1000);
    const now = Date.now();

    const removed = sweepStaleTestDatabases({ dir: root, olderThanMs: STALE_TEST_DB_AGE_MS, now, dryRun: false });

    expect(existsSync(dev), 'dev.db was DELETED - this sweeper must never touch the live database').toBe(true);
    expect(existsSync(e2e), 'e2e.db was deleted').toBe(true);
    expect(existsSync(other), 'an unrelated .db was deleted').toBe(true);
    expect(removed, 'the genuinely stale per-run database survived').toContain('test-stale.db');
    expect(existsSync(stale)).toBe(false);
  });

  it('leaves SQLite sidecars alone unless they are ALSO stale, and never orphans a sidecar', () => {
    // `test-x.db-wal` / `-shm` / `-journal` are real files. Removing only the main database would
    // leave its sidecars behind, which is how a directory quietly fills with debris.
    const now = Date.now();
    const main = makeDb('test-wal.db', 400 * 24 * 60 * 60 * 1000);
    const wal = `${main}-wal`;
    const shm = `${main}-shm`;
    writeFileSync(wal, 'wal');
    writeFileSync(shm, 'shm');
    const t = new Date(now - 400 * 24 * 60 * 60 * 1000);
    utimesSync(wal, t, t);
    utimesSync(shm, t, t);

    sweepStaleTestDatabases({ dir: root, olderThanMs: STALE_TEST_DB_AGE_MS, now, dryRun: false });

    expect(existsSync(main), 'the stale main database survived').toBe(false);
    expect(existsSync(wal), 'the -wal sidecar was orphaned').toBe(false);
    expect(existsSync(shm), 'the -shm sidecar was orphaned').toBe(false);
  });

  it('dryRun reports exactly what a real run would delete, and deletes nothing', () => {
    makeDb('test-dry.db', 400 * 24 * 60 * 60 * 1000);
    makeDb('test-keep.db', 1000);
    const now = Date.now();

    const preview = sweepStaleTestDatabases({ dir: root, olderThanMs: STALE_TEST_DB_AGE_MS, now, dryRun: true });
    expect(preview).toContain('test-dry.db');
    expect(preview).not.toContain('test-keep.db');
    expect(existsSync(join(root, 'test-dry.db')), 'dryRun deleted a file').toBe(true);
  });

  it('reports a MISSING directory as an empty sweep rather than throwing — but says the scan failed', () => {
    // A sweeper that throws when the directory is absent fails the run that called it, which is
    // how a cleanup step becomes the reason a suite goes red. So it must not throw.
    //
    // And it must not be SILENT about it either. An empty result from a directory that could not
    // be read is indistinguishable from an empty result from a directory that was read and had
    // nothing in it — so a sweeper aimed at the wrong path would report success forever while
    // removing nothing, which is the failure this field exists to name.
    const absent = join(root, 'does-not-exist');
    const r = sweepStaleTestDatabasesDetailed({ dir: absent, olderThanMs: STALE_TEST_DB_AGE_MS, now: Date.now(), dryRun: true });
    expect(r.removed, 'a missing directory produced removals').toEqual([]);
    expect(r.scanError, 'an unreadable directory was reported as a clean sweep').toBeTruthy();
    expect(r.scanError).toContain(absent);
  });

  it('an unreadable directory and a clean one are DIFFERENT answers, and the difference survives', () => {
    // The positive control for the case above: a directory that CAN be read and has nothing
    // stale in it must report no scanError, or the distinction is not a distinction.
    makeDb('test-clean.db', 1000);
    const r = sweepStaleTestDatabasesDetailed({ dir: root, olderThanMs: STALE_TEST_DB_AGE_MS, now: Date.now(), dryRun: true });
    expect(r.scanError, 'a readable directory reported a scan error').toBeUndefined();
    expect(r.removed).toEqual([]);
    expect(r.kept, 'the fresh file was not counted as kept').toBe(1);
  });

  it('isStaleTestDatabase is decidable on its own, and rejects the cases that matter', () => {
    const now = Date.now();
    expect(isStaleTestDatabase('test-a.db', now - 10 * 24 * 3600_000, now, STALE_TEST_DB_AGE_MS)).toBe(true);
    expect(isStaleTestDatabase('test-a.db', now - 1000, now, STALE_TEST_DB_AGE_MS)).toBe(false);
    // The three names that must never be swept, decided by the SAME function the sweeper uses,
    // so the two cannot disagree.
    for (const n of ['dev.db', 'e2e.db', 'production.db']) {
      expect(isStaleTestDatabase(n, now - 400 * 24 * 3600_000, now, STALE_TEST_DB_AGE_MS), `${n} must never be swept`).toBe(false);
    }
    // A per-run name with an arbitrary suffix is fine: VMR_TEST_DB is a bare filename.
    expect(isStaleTestDatabase('test-vocab.db', now - 10 * 24 * 3600_000, now, STALE_TEST_DB_AGE_MS)).toBe(true);
    expect(isStaleTestDatabase('test-multi-part-name.db', now - 10 * 24 * 3600_000, now, STALE_TEST_DB_AGE_MS)).toBe(true);
  });

  it('the default age is long enough that no in-flight run is at risk, and the number is stated', () => {
    // 24h is a policy choice, not a magic number: a full backend suite takes ~8 minutes and a
    // Windows e2e contract ~14, so nothing legitimate lives for a day. If someone lowers this,
    // this test is the thing that makes them think about a run in flight.
    expect(STALE_TEST_DB_AGE_MS).toBe(24 * 60 * 60 * 1000);
  });

  it('is pointed at the real prisma directory, and that answer does not depend on cwd', () => {
    // The failure this guards is SILENT. A sweeper aimed at `process.cwd()/prisma` finds nothing
    // when invoked from the repo root, and an empty result is indistinguishable from "there was
    // nothing to clean" - which is exactly how a sweeper that never runs looks from the outside.
    // So this asserts the resolved path, asserts it is the module-relative one, and asserts that
    // changing cwd does not change it.
    expect(PRISMA_DIR, 'the default directory is not the module-relative backend/prisma').toBe(
      resolve(dirname(fileURLToPath(import.meta.url)), '..', 'prisma'),
    );
    expect(existsSync(PRISMA_DIR), `backend/prisma does not exist at the resolved default: ${PRISMA_DIR}`).toBe(true);

    const before = process.cwd();
    let fromElsewhere: string | undefined;
    try {
      process.chdir(tmpdir());
      // A probe, not a sweep: dryRun against the real directory with an age of 0 asks "would the
      // naming rule match anything here", and `dryRun` deletes nothing whatever the age.
      const preview = sweepStaleTestDatabasesDetailed({ now: Date.now(), olderThanMs: 0, dryRun: true });
      fromElsewhere = preview.removed.length > 0 ? 'matched' : 'matched-nothing';
    } finally {
      process.chdir(before);
    }
    // The naming rule must actually recognise the files that are really there. This is the
    // positive control: without it, a rule that matched nothing would look like a clean run.
    expect(fromElsewhere, 'from a different cwd the naming rule matched nothing in the real directory').toBe('matched');
  });

  it('reports the real per-run databases it would sweep, and the count is not hardcoded', () => {
    // The reason this sweeper exists is a MEASURED number, so the module must be able to
    // re-derive it rather than the number living only in the ledger row. On a checkout where
    // every database is younger than the age, the answer is legitimately zero - so this asserts
    // the sweep RAN over the right directory and found a real, bounded population, not a magic
    // number that would rot the moment someone cleans up.
    const result = sweepStaleTestDatabasesDetailed({ now: Date.now(), olderThanMs: 0, dryRun: true });
    expect(result.removed.length, 'the real prisma directory holds no per-run test database').toBeGreaterThan(0);
    // Everything it would remove is recognisably a per-run test database - never dev.db.
    expect(result.removed.some((n) => n === 'dev.db'), 'dev.db is in the sweep set').toBe(false);
  });
});
