/**
 * Behavioural tests for the destructive-test gate (tests/destructive-db.ts).
 *
 * WHAT THIS IS FOR
 * ----------------
 * Two failures, one cause. `src/modules/settings/reset.test.ts` recognised the
 * throwaway database by the literal filename `test.db`, so on any run that sets
 * `VMR_TEST_DB=test-<lane>.db` — which AGENTS.md tells every parallel lane to
 * do — `itDestructive` became `it.skip` and the destructive test vanished from
 * a green run. And the obvious half-fix (recognise the lane name, leave the
 * snapshot pointing at `test.db`) would enable a wipe whose rollback was a
 * no-op, which is how 118 MB of live data went away once already (BE-037).
 *
 * So these tests hold BOTH halves down:
 *   1. the gate recognises the isolated per-run database by derivation, for a
 *      default name AND a lane name (the regression itself);
 *   2. a wipe aimed at the live database is REFUSED, loudly, and the refused
 *      attempt leaves every file byte-identical — asserted, not asserted-about;
 *   3. the snapshot/restore actually round-trips the file the gate resolved,
 *      sidecars included, and a restore that did not reproduce the snapshot
 *      THROWS rather than passing as a rollback.
 *
 * No test here reads source text. Every assertion is an observation of
 * behaviour: a return value, a thrown error, or the bytes on disk.
 */
import { describe, it, expect, afterAll } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DestructiveDatabaseRefused,
  SNAPSHOT_DIR_PREFIX,
  createDestructiveRegistry,
  resolveDestructiveTarget,
  restoreDestructiveDatabase,
  snapshotDestructiveDatabase,
  unexecutedDestructiveTests,
  type DestructiveTarget,
} from './destructive-db.js';
import { LIVE_DEV_DB } from './provision-isolated-db.mjs';

const LIVE_BYTES = 'LIVE OPERATOR DATA — 3 devices, 3770 findings, 102 tasks, 107988 audit events';

const tempRoots: string[] = [];
const snapshots: Array<{ directory: string }> = [];

function tempRoot(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-gate-test-'));
  tempRoots.push(dir);
  return dir;
}

/** The absolute `file:` URL the provisioner publishes for an off-repo root. */
function absoluteFileUrl(file: string): string {
  return `file:${file.replace(/\\/g, '/')}`;
}

function sha256(file: string): string {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

/** Every path under `dir`, relative and slash-normalised, sorted. */
function tree(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string, prefix: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${e.name}` : e.name;
      if (e.isDirectory()) walk(path.join(d, e.name), rel);
      else out.push(rel);
    }
  };
  if (fs.existsSync(dir)) walk(dir, '');
  return out.sort();
}

/** A hand-built target, for the snapshot/restore mechanics (no gate involved). */
function targetFor(root: string, databaseName: string): DestructiveTarget {
  return {
    root,
    databaseName,
    databasePath: path.join(root, databaseName),
    livePath: path.join(root, LIVE_DEV_DB),
    expectedUrl: absoluteFileUrl(path.join(root, databaseName)),
    observedUrl: absoluteFileUrl(path.join(root, databaseName)),
  };
}

afterAll(() => {
  for (const s of snapshots.splice(0)) {
    try { fs.rmSync(s.directory, { recursive: true, force: true }); } catch { /* temp will do */ }
  }
  for (const r of tempRoots.splice(0)) {
    try { fs.rmSync(r, { recursive: true, force: true }); } catch { /* temp will do */ }
  }
});

describe('destructive gate: recognising the isolated per-run database', () => {
  it('resolves THIS run, and the answer follows VMR_TEST_DB rather than the spelling test.db', () => {
    // This is the regression in its own run. On a lane (`VMR_TEST_DB=test-x.db`)
    // the old gate said "not isolated" because the file was not called test.db,
    // the wipe became it.skip, and the suite stayed green. Here the gate either
    // resolves the lane file or throws — it never silently declines.
    const target = resolveDestructiveTarget();
    const name = process.env.VMR_TEST_DB || 'test.db';
    expect(target.databaseName).toBe(name);
    expect(path.basename(target.databasePath)).toBe(name);
    expect(target.databasePath).not.toBe(target.livePath);
    expect(target.observedUrl).toBe(target.expectedUrl);
    if (name !== 'test.db') {
      // A lane run must be allowed for a reason other than its name.
      expect(target.databaseName).not.toBe('test.db');
      expect(fs.existsSync(target.databasePath)).toBe(true);
    }
  });

  it('accepts a lane name in a disposable root', () => {
    const root = tempRoot();
    const name = 'test-gate-lane.db';
    fs.writeFileSync(path.join(root, name), 'lane');
    const target = resolveDestructiveTarget({
      env: { VMR_TEST_DB: name, DATABASE_URL: absoluteFileUrl(path.join(root, name)) },
      root,
    });
    expect(target.databasePath).toBe(path.join(root, name));
    expect(target.livePath).toBe(path.join(root, LIVE_DEV_DB));
  });

  it('refuses a DATABASE_URL that is not the database this lane provisioned, instead of skipping', () => {
    const root = tempRoot();
    fs.writeFileSync(path.join(root, 'test-x.db'), 'x');
    // The lane says test-x.db; the process is holding a different file. The old
    // shape answered this with it.skip — a green run with the wipe missing.
    expect(() =>
      resolveDestructiveTarget({ env: { VMR_TEST_DB: 'test-x.db', DATABASE_URL: 'file:./test.db' }, root }),
    ).toThrow(DestructiveDatabaseRefused);
    expect(() =>
      resolveDestructiveTarget({ env: { VMR_TEST_DB: 'test-x.db', DATABASE_URL: 'postgresql://localhost/vmr' }, root }),
    ).toThrow(DestructiveDatabaseRefused);
  });

  it('refuses when the derived database is not on disk (the old silent no-op)', () => {
    const root = tempRoot();
    const name = 'test-absent.db';
    expect(() =>
      resolveDestructiveTarget({
        env: { VMR_TEST_DB: name, DATABASE_URL: absoluteFileUrl(path.join(root, name)) },
        root,
      }),
    ).toThrow(/does not exist/);
  });
});

describe('destructive gate: a wipe against the live database is REFUSED', () => {
  it('refuses VMR_TEST_DB=dev.db and leaves the live file byte-identical', () => {
    const root = tempRoot();
    const live = path.join(root, LIVE_DEV_DB);
    fs.writeFileSync(live, LIVE_BYTES);
    const before = sha256(live);
    const beforeTree = tree(root);

    let refused: unknown = null;
    try {
      resolveDestructiveTarget({ env: { VMR_TEST_DB: LIVE_DEV_DB, DATABASE_URL: 'file:./dev.db' }, root });
    } catch (e) {
      refused = e;
    }

    expect(refused).toBeInstanceOf(DestructiveDatabaseRefused);
    expect(String((refused as Error).message)).toMatch(/refusing to wipe the LIVE database/);
    // The point of the whole exercise: nothing was opened, copied or deleted.
    expect(sha256(live)).toBe(before);
    expect(tree(root)).toEqual(beforeTree);
  });

  it('refuses a dev.db DATABASE_URL even when the lane names something else, and leaves BOTH files byte-identical', () => {
    const root = tempRoot();
    const live = path.join(root, LIVE_DEV_DB);
    const lane = path.join(root, 'test-x.db');
    fs.writeFileSync(live, LIVE_BYTES);
    fs.writeFileSync(lane, 'lane bytes');
    const beforeLive = sha256(live);
    const beforeLane = sha256(lane);
    const beforeTree = tree(root);

    let refused: unknown = null;
    try {
      resolveDestructiveTarget({ env: { VMR_TEST_DB: 'test-x.db', DATABASE_URL: 'file:./dev.db' }, root });
    } catch (e) {
      refused = e;
    }

    expect(refused).toBeInstanceOf(DestructiveDatabaseRefused);
    expect(String((refused as Error).message)).toContain(LIVE_DEV_DB);
    expect(sha256(live)).toBe(beforeLive);
    expect(sha256(lane)).toBe(beforeLane);
    // No snapshot directory anywhere: the refusal happened before any write.
    expect(tree(root)).toEqual(beforeTree);
    expect(tree(root).some((p) => p.includes(SNAPSHOT_DIR_PREFIX))).toBe(false);
  });

  it('refuses to snapshot a hand-built target that points at the live database', () => {
    const root = tempRoot();
    const live = path.join(root, LIVE_DEV_DB);
    fs.writeFileSync(live, LIVE_BYTES);
    const before = sha256(live);
    const beforeTree = tree(root);

    expect(() => snapshotDestructiveDatabase(targetFor(root, LIVE_DEV_DB))).toThrow(
      /refusing to snapshot the LIVE database/,
    );
    expect(sha256(live)).toBe(before);
    expect(tree(root)).toEqual(beforeTree);
  });

  it('restore with no snapshot does not delete the database (the BE-037 shape)', () => {
    // BE-037 destroyed 118 MB because a teardown removed a path it had been
    // handed. A null snapshot must therefore be inert, not a "tidy up".
    const root = tempRoot();
    const name = 'test-untouched.db';
    const db = path.join(root, name);
    fs.writeFileSync(db, LIVE_BYTES);
    const before = sha256(db);
    const beforeTree = tree(root);

    restoreDestructiveDatabase(targetFor(root, name), null);

    expect(fs.existsSync(db)).toBe(true);
    expect(sha256(db)).toBe(before);
    expect(tree(root)).toEqual(beforeTree);
  });
});

describe('destructive gate: snapshot and restore the file the gate resolved', () => {
  it('round-trips the database and every sidecar it captured, and drops the ones the wipe created', () => {
    const root = tempRoot();
    const name = 'test-round.db';
    const db = path.join(root, name);
    fs.writeFileSync(db, 'SEEDED-FLEET');
    fs.writeFileSync(db + '-wal', 'WAL-BYTES');
    fs.writeFileSync(db + '-shm', 'SHM-BYTES');
    const target = targetFor(root, name);

    const snap = snapshotDestructiveDatabase(target);
    snapshots.push(snap);
    expect(Object.keys(snap.files).sort()).toEqual([name, `${name}-shm`, `${name}-wal`].sort());

    // The wipe: clobber the database and leave a hot rollback journal behind.
    fs.writeFileSync(db, 'WIPED');
    fs.rmSync(db + '-wal');
    fs.rmSync(db + '-shm');
    fs.writeFileSync(db + '-journal', 'HOT JOURNAL FROM THE WIPE');

    restoreDestructiveDatabase(target, snap);

    expect(fs.readFileSync(db, 'utf8')).toBe('SEEDED-FLEET');
    expect(fs.readFileSync(db + '-wal', 'utf8')).toBe('WAL-BYTES');
    expect(fs.readFileSync(db + '-shm', 'utf8')).toBe('SHM-BYTES');
    // A sidecar the wipe created but the snapshot never captured must not be
    // replayed on top of the restored file.
    expect(fs.existsSync(db + '-journal')).toBe(false);
    expect(fs.existsSync(snap.directory)).toBe(false);
  });

  it('keeps the snapshot directory out of the developer tree', () => {
    // The old snapshot path was `<prisma>/test.db.r6snap`, a name only the
    // test.db ignore patterns cover: on a lane it would leave an untracked
    // directory behind in backend/prisma on every run.
    const root = tempRoot();
    const name = 'test-tmpsnap.db';
    fs.writeFileSync(path.join(root, name), 'x');
    const snap = snapshotDestructiveDatabase(targetFor(root, name));
    snapshots.push(snap);
    expect(path.resolve(snap.directory).startsWith(path.resolve(os.tmpdir()) + path.sep)).toBe(true);
    expect(path.basename(snap.directory).startsWith(SNAPSHOT_DIR_PREFIX)).toBe(true);
    expect(tree(root)).toEqual([name]);
  });

  it('THROWS when the restore did not reproduce the snapshot, instead of passing as a rollback', () => {
    const root = tempRoot();
    const name = 'test-mismatch.db';
    const db = path.join(root, name);
    fs.writeFileSync(db, 'SEEDED-FLEET');
    const target = targetFor(root, name);
    const snap = snapshotDestructiveDatabase(target);
    snapshots.push(snap);

    fs.writeFileSync(db, 'WIPED');
    // Corrupt the snapshot: a rollback that restores the wrong bytes must be
    // reported, not swallowed.
    fs.writeFileSync(path.join(snap.directory, name), 'SOMETHING ELSE ENTIRELY');

    expect(() => restoreDestructiveDatabase(target, snap)).toThrow(/destructive restore MISMATCH/);
  });

  it('THROWS when the snapshot directory is gone, so a missing rollback cannot pass', () => {
    const root = tempRoot();
    const name = 'test-nosnap.db';
    fs.writeFileSync(path.join(root, name), 'SEEDED-FLEET');
    const target = targetFor(root, name);
    const snap = snapshotDestructiveDatabase(target);
    fs.rmSync(snap.directory, { recursive: true, force: true });
    fs.writeFileSync(path.join(root, name), 'WIPED');

    expect(() => restoreDestructiveDatabase(target, snap)).toThrow(/cannot be rolled back/);
  });
});

describe('destructive gate: the executed-count registry', () => {
  it('reports a destructive test that was declared but never executed — i.e. a re-introduced skip', () => {
    const registry = createDestructiveRegistry();
    registry.declared.push('wipes the fleet');
    // executed stays empty: this is precisely the shape a skip produces.
    expect(unexecutedDestructiveTests(registry)).toEqual(['wipes the fleet']);
  });

  it('reports nothing once the declared test has executed', () => {
    const registry = createDestructiveRegistry();
    registry.declared.push('wipes the fleet');
    registry.executed.push('wipes the fleet');
    expect(unexecutedDestructiveTests(registry)).toEqual([]);
  });

  it('treats a duplicate execution as not-a-skip (set membership, not counting)', () => {
    const registry = createDestructiveRegistry();
    registry.declared.push('a');
    registry.executed.push('a', 'a');
    expect(unexecutedDestructiveTests(registry)).toEqual([]);
  });
});
