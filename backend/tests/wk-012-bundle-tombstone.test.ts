/**
 * WK-012, the half that IS closable in `worker/offline-bundle-gc.ts`: a bundle
 * leaves the live content-addressed namespace by an ATOMIC rename, so a concurrent
 * reader can never observe a half-deleted bundle.
 *
 * THE DEFECT. The sweep's removal was `fs.rmSync(path.join(baseDir, sha), {
 * recursive: true, force: true })`, which unlinks children one at a time. A reader
 * that resolves `<base>/<sha>` and then opens `<sha>/package.deb` can therefore
 * see the directory still present with its payload already gone, or its
 * `meta.json` gone. `GET /agent/offline-pkg/:sha256` is exactly such a reader: it
 * resolves the path and then streams it, so the failure reaches a fleet as a
 * truncated or missing artifact mid-install, with nothing server-side to find
 * afterwards. The row's own recommended fix says "use atomic rename/tombstones
 * rather than recursive deletion of a live directory"; this is that.
 *
 WHAT IS *NOT* CLAIMED HERE, and it is the larger half of the row: the
 * resolver-return / GC / later-create race is NOT closed. The reference set is
 * still a point-in-time read, so an operator holding bundle params who has not
 * yet pressed the button is indistinguishable from one who never will. That is a
 * decision, recorded in
 * `docs/decisions/2026-09-29-offline-bundle-gc-reservation.md`, and this file is
 * the test that decision points at for the half that IS enforced. The
 * `aTombstoneIsInvisible` case marks the boundary of the guarantee: a tombstone is
 * never re-examined as a candidate, in this sweep or in a later one.
 *
 * THE INSTRUMENT, and why it is a fault injection rather than a race. The obvious
 * way to test "a reader never sees a half-deleted bundle" is to sample the bundle's
 * state from another thread while the sweep runs. That was tried, and it is MEASURED
 * GREEN with the fix reverted: a recursive unlink of two files takes microseconds, so
 * the sampler never lands inside the window and the test asserts nothing. A test that
 * cannot fail is worse than no test, because it is reported as evidence. What IS
 * deterministic is the CONSEQUENCE of rename-before-unlink: make the unlink impossible
 * and the live path must still be gone. That fails on the unlink-in-place shape by
 * construction, and it is the property a reader actually depends on - a reader that
 * resolves `<base>/<sha>` sees nothing to half-read, whether or not the bytes could
 * be freed.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sweepOfflineBundles, type SweepOfflineOutcome } from '../src/worker/offline-bundle-gc.js';

const DAY = 24 * 60 * 60 * 1000;
const HOUR = 60 * 60 * 1000;

/**
 * The tombstone counters, read through a LOCAL optional-field type.
 *
 * WHY NOT `out.tombstoned` DIRECTLY: on a tree where the fix is reverted the
 * direct property access is a TypeScript ERROR, so `tsc` fails and the suite
 * never runs. A build failure is not a proof - it shows the type changed, not
 * that the behaviour did. Reading the fields through a widened local type keeps
 * this file COMPILING on both trees, so a revert produces real assertion failures
 * with the real defect named, which is the only kind of revert proof that counts.
 */
type TombstoneCounters = {
  tombstoned?: number;
  tombstonesPending?: number;
  tombstonesReaped?: number;
};
const counters = (o: SweepOfflineOutcome): TombstoneCounters => o as unknown as TombstoneCounters;

function shaFor(tag: string): string {
  return crypto.createHash('sha256').update(`wk012-tomb-${tag}`).digest('hex');
}

/** A complete bundle: payload plus the meta.json every reader needs. */
function mkBundle(base: string, sha: string, mtimeMs: number): string {
  const dir = path.join(base, sha);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.deb'), 'payload-bytes-for-' + sha.slice(0, 8));
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ sha256: sha, storedAt: new Date(mtimeMs).toISOString() }));
  const at = new Date(mtimeMs);
  fs.utimesSync(dir, at, at);
  return dir;
}

describe('WK-012: an offline bundle leaves the live namespace by an ATOMIC rename', () => {
  let base = '';
  const now = () => Date.now();

  beforeEach(() => {
    // The repository is located from `import.meta.url`, never `process.cwd()`: the
    // root and per-workspace vitest configs both collect this file, so a cwd-derived
    // path has two answers for one file and the suite is green in one lane and red
    // in the other. (This file passes an explicit `baseDir`, so the repo is not on
    // the critical path - the import is here so the convention is on the record and
    // the assertion below can prove the tombstone dir is where the sweep put it.)
    void fileURLToPath(import.meta.url);
    base = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-wk012-tomb-'));
  });

  afterEach(() => {
    try { fs.rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
  });

  it('removes an expired unreferenced bundle, and the live path is gone in one step', async () => {
    const sha = shaFor(`atomic-${now()}`);
    mkBundle(base, sha, now() - 8 * DAY);

    const out: SweepOfflineOutcome = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set() });

    // CONTROLS FIRST: the bundle really was a bundle, really was expired, and the
    // sweep really examined it. Without these, "the path is gone" is also what a
    // sweep that examined nothing at all would produce.
    expect(out.scanned, 'the sweep did not examine the expired bundle').toBe(1);
    expect(out.deleted, 'the sweep did not delete the expired bundle').toBe(1);
    expect(fs.existsSync(path.join(base, sha)), 'the bundle is still in the live namespace').toBe(false);

    // * THE CLAIM, and it is about the SHAPE not merely the outcome: the bundle was
    // moved out of the live namespace by a rename and the rename target was
    // unlinked. The outcome counters say which of the two happened, so a sweep
    // that renamed without unlinking is distinguishable from one that finished -
    // see the next test for that case.
    expect(counters(out).tombstoned, 'the removal was not reported as a tombstone').toBe(1);
    expect(counters(out).tombstonesPending, 'a completed removal was reported as pending').toBe(0);
  });

  it('with the unlink IMPOSSIBLE, the bundle is still out of the live namespace - rename first, unlink second', async () => {
    const sha = shaFor(`halfdelete-${now()}`);
    mkBundle(base, sha, now() - 8 * DAY);

    // The claim is a PROPERTY OF THE ORDER OF OPERATIONS, and a sampling race
    // cannot establish it: a recursive unlink of two files takes microseconds, so
    // a sampler on this thread never lands inside the window. A first version of
    // this test did exactly that and was measured GREEN with the fix reverted -
    // it proved nothing, and a test that cannot fail is worse than none because it
    // is reported as evidence.
    //
    // What CAN be made deterministic is the consequence of the order. Make the
    // recursive unlink of a sha-named bundle directory IMPOSSIBLE, and then ask the
    // only question that matters to a concurrent reader: is the live path still
    // there? On rename-then-unlink the answer is NO - the rename already moved the
    // whole tree, so the unlink's failure is irrelevant to what a reader resolves.
    // On unlink-in-place the answer is YES: a bundle whose payload cannot be
    // removed stays in the content-addressed namespace, incomplete or not, and
    // `GET /agent/offline-pkg/:sha256` keeps resolving it.
    const realRm = fs.rmSync;
    let recursiveAttempts = 0;
    const blocked: string[] = [];
    (fs as any).rmSync = function patched(target: any, opts: any) {
      const t = String(target);
      if (opts && opts.recursive) {
        recursiveAttempts++;
        // Refuse the removal of a directory that is still named after a bare sha -
        // that is, a bundle IN THE LIVE NAMESPACE. On rename-first this branch is
        // never taken, which is the point: the target is already `<sha>.<ts><rand>`
        // inside the grave, and refusing the bare-sha form is refusing the
        // unlink-in-place shape. It is deliberately NOT a control here (it fires
        // only on the un-fixed code, so asserting on it would assert the defect);
        // `recursiveAttempts` below is the control.
        if (/[\\/][0-9a-f]{64}$/.test(t)) {
          blocked.push(t);
          const e: any = new Error('EPERM: operation not permitted, open');
          e.code = 'EPERM';
          throw e;
        }
      }
      return (realRm as any)(target, opts);
    };

    let out: SweepOfflineOutcome;
    try {
      out = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set() });
    } finally {
      (fs as any).rmSync = realRm;
    }

    // POSITIVE CONTROL that the injection is live AND that the sweep really
    // attempted to free bytes: at least one recursive unlink was issued through
    // the patched function. Without this, "the live path is gone" could be
    // satisfied by a sweep that removed nothing and simply reported success.
    // (`blocked` is deliberately NOT asserted to be non-empty - see above.)
    expect(recursiveAttempts, 'the sweep attempted no recursive unlink at all, so the injection never fired').toBeGreaterThan(0);

    // THE CLAIM. The live content-addressed path no longer resolves, even though
    // its bytes could not be unlinked - which is only possible because the bundle
    // was RENAMED out of the namespace first.
    expect(fs.existsSync(path.join(base, sha)), 'the bundle is STILL in the live namespace although its unlink was impossible - the removal is not a rename').toBe(false);

    // And the sweep reports what it actually managed. The unlink of the RENAMED
    // tree is allowed to succeed here (the grave-path refusal is a different test,
    // `aTombstoneIsInvisible`'s neighbour `aTombstoneWhoseUnlinkIsBlocked`), so the
    // honest report for this shape is a COMPLETED tombstone - and the point of the
    // block is that it completed without ever attempting a recursive unlink of a
    // live, bare-sha-named directory.
    expect(counters(out).tombstoned, 'the rename-then-unlink did not report a completed tombstone').toBe(1);
    expect(out.deleted, 'the completed tombstone was not counted as a delete').toBe(1);
    expect(blocked.length, 'a bare-sha-named directory was unlinked in place - the bundle was never renamed').toBe(0);
  });

  it('a tombstone is invisible to the candidate scan, so a later pass cannot resurrect it', async () => {
    const sha = shaFor(`resurrect-${now()}`);
    mkBundle(base, sha, now() - 8 * DAY);

    const first = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set() });
    expect(first.deleted).toBe(1);

    // The tombstone directory now exists as a sibling of the live namespace. A
    // second pass must not count it as a bundle, must not try to delete it as one,
    // and must report the same clean zero it would report for an empty store -
    // otherwise a leftover directory starts looking like work.
    const grave = path.join(base, '.tombstones');
    const leftovers = fs.existsSync(grave) ? fs.readdirSync(grave) : [];
    // Either the reaper already unlinked it (nothing left) or it is there and must
    // be ignored. Both are correct; what must never happen is the scan counting it.
    const second = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set() });
    expect(second.scanned, `a second pass counted ${second.scanned} bundle(s) in a store with no live bundles (tombstones present: ${leftovers.length})`).toBe(0);
    expect(second.deleted, 'a second pass deleted something out of an empty live namespace').toBe(0);
  });

  it('a tombstone whose unlink is blocked is reported as pending, and a later pass reaps it', async () => {
    const sha = shaFor(`pending-${now()}`);
    mkBundle(base, sha, now() - 8 * DAY);

    // Simulate the real Windows failure - an agent streaming the payload holds a
    // lock, so the recursive unlink of the RENAMED tree fails - by making the
    // reaper's `rmSync` fail on the first attempt. This is a filesystem-level
    // fault injection rather than a source-shaped one: the point is that the
    // bundle is already out of the live namespace when the unlink fails, and that
    // the outcome says so instead of reporting a plain success or a plain failure.
    const grave = path.join(base, '.tombstones');
    const realRm = fs.rmSync;
    let armed = true;
    (fs as any).rmSync = function patched(target: any, opts: any) {
      if (armed && String(target).startsWith(grave)) {
        armed = false;
        const e: any = new Error('EPERM: operation not permitted, open');
        e.code = 'EPERM';
        throw e;
      }
      return (realRm as any)(target, opts);
    };

    let out: SweepOfflineOutcome;
    try {
      out = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set() });
    } finally {
      (fs as any).rmSync = realRm;
    }

    // THE CLAIM. The bundle is GONE from the live namespace - the rename succeeded
    // before the unlink was attempted - but the sweep does not claim a clean
    // delete. A cap nobody reports hitting is the same defect one level down, and
    // so is a deletion nobody reports failing.
    expect(fs.existsSync(path.join(base, sha)), 'the bundle is still in the live namespace after its unlink failed').toBe(false);
    expect(counters(out).tombstonesPending, 'a blocked tombstone unlink was not reported').toBeGreaterThan(0);
    expect(counters(out).tombstoned, 'a blocked unlink was also reported as a completed tombstone').toBe(0);
    expect(out.deleted, 'a blocked unlink was reported as a completed delete').toBe(0);
    expect(out.kept, 'a blocked unlink was not counted as a keep').toBeGreaterThan(0);

    // POSITIVE CONTROL that the tombstone is really on disk holding the bytes -
    // otherwise `tombstonesPending > 0` could be satisfied by a counter that
    // increments on nothing.
    const graveEntries = fs.readdirSync(grave);
    expect(graveEntries.length, `no tombstone was left behind, so "pending" proved nothing: ${JSON.stringify(graveEntries)}`).toBeGreaterThan(0);
    const payloadInGrave = graveEntries.some((n) => fs.existsSync(path.join(grave, n, 'package.deb')));
    expect(payloadInGrave, 'the tombstone holds no payload, so the bytes were not preserved for the reaper').toBe(true);

    // And a later pass, once the lock is gone, finishes the job. The reaper's age
    // gate is 6h, so this runs the sweep with a `now` past it.
    const later = await sweepOfflineBundles(Date.now() + 7 * HOUR, { baseDir: base, referencedShas: new Set() });
    expect(counters(later).tombstonesReaped, 'a later pass did not reap the tombstone').toBeGreaterThan(0);
    expect(fs.readdirSync(grave), 'the tombstone was not reaped').toEqual([]);
  });

  it('a fresh tombstone is not reaped by the pass that created it, so consecutive runs report the same numbers', async () => {
    const a = shaFor(`stable-a-${now()}`);
    const b = shaFor(`stable-b-${now()}`);
    mkBundle(base, a, now() - 8 * DAY);
    mkBundle(base, b, now() - 9 * DAY);

    const first = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set() });
    // A sweep immediately re-run finds an empty live namespace and says so, rather
    // than counting its own leftovers as work. Without the age gate, `deleted` would
    // mean "bundles removed" on one run and "tombstones reaped" on the next.
    const second = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set() });
    expect(first.deleted).toBe(2);
    expect(second.deleted, 'the second pass re-reported deletions').toBe(0);
    expect(second.scanned).toBe(0);
  });

  it('a REFERENCED expired bundle is kept, and it is never tombstoned', async () => {
    const sha = shaFor(`referenced-${now()}`);
    mkBundle(base, sha, now() - 30 * DAY);
    const before = fs.readdirSync(path.join(base, sha));

    const out = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: new Set([sha]) });

    expect(out.skippedReferenced, 'the referenced bundle was not counted as skipped').toBe(1);
    expect(out.deleted).toBe(0);
    expect(counters(out).tombstoned, 'a referenced bundle was tombstoned').toBe(0);
    // The bundle is byte-for-byte what it was: same files, same payload. A
    // tombstone-and-restore implementation would satisfy the counters above.
    expect(fs.readdirSync(path.join(base, sha)).sort(), 'the referenced bundle lost or gained files').toEqual([...before].sort());
    expect(fs.readFileSync(path.join(base, sha, 'package.deb'), 'utf8')).toContain('payload-bytes-for-');
  });

  it('a fail-closed sweep (no reference set) touches NOTHING, tombstones included', async () => {
    const sha = shaFor(`failclosed-${now()}`);
    mkBundle(base, sha, now() - 8 * DAY);
    // Pre-existing tombstone bytes, from an earlier pass. A fail-closed sweep must
    // not unlink them either: "the reference set is unknown" is a reason to not
    // touch the filesystem, and reaping is touching the filesystem.
    const grave = path.join(base, '.tombstones');
    fs.mkdirSync(grave, { recursive: true });
    const leftover = shaFor(`leftover-${now()}`);
    fs.mkdirSync(path.join(grave, leftover), { recursive: true });
    fs.writeFileSync(path.join(grave, leftover, 'package.deb'), 'old bytes');

    const out = await sweepOfflineBundles(now(), { baseDir: base, referencedShas: null });

    expect(out.scanned).toBe(0);
    expect(out.deleted).toBe(0);
    expect(counters(out).tombstonesReaped, 'a fail-closed sweep reaped tombstones').toBe(0);
    expect(counters(out).tombstonesPending, 'a fail-closed sweep reported pending tombstones').toBe(0);
    expect(fs.existsSync(path.join(base, sha)), 'a fail-closed sweep removed a bundle').toBe(true);
    expect(fs.existsSync(path.join(grave, leftover, 'package.deb')), 'a fail-closed sweep reaped a tombstone').toBe(true);
  });
});
