/**
 * WK-012, wave 7: the reference set is re-read immediately before the pass's
 * FIRST removal, so a task created WHILE the directory walk is running is seen
 * before the walk acts on it.
 *
 * THE WINDOW THIS IS, precisely, because it is NOT the window the row is filed
 * against and conflating the two is how a narrower race gets reported as a
 * closed row.
 *
 * `sweepOfflineBundles` read its reference set ONCE, at the top of the sweep
 * (`referencedBundleShas()`), and then walked the directory. A walk over a
 * content-addressed store is not instantaneous, so for the whole duration of the
 * walk the set is a snapshot. A task created by `POST /remediations` during that
 * walk names a sha the pass has already decided is unreferenced, and the pass
 * removes it anyway.
 *
 * Why wave 4's `BUNDLE_NOT_MIRRORED` does not cover it: at the moment of the
 * create the bytes ARE on disk, so `mirroredBundleOnDisk` returns present and the
 * create answers 201. The task now points at bytes that the SAME sweep then
 * removes. That is the row's own filed blast radius - "causing agent fetch
 * failure or a partial install attempt" - reached by a path no previous cell
 * named. It is a real defect and it is closable in the sweeper's own file.
 *
 * WHAT IS **NOT** CLAIMED HERE, and it is the larger half of the row: the
 * think-time window is NOT closed. Between `fallback-resolve` returning and the
 * operator pressing the button, no row anywhere names the sha, so a re-read sees
 * nothing to see. At re-read time a task the operator has not yet created still
 * does not exist. A re-read narrows the window from "one sweep" to "one
 * directory walk"; it does not close it, and `WK-012` stays open. See
 * `docs/decisions/2026-09-29-wk012-no-output-inside-the-window.md`.
 *
 * THE INSTRUMENT, and why this is a sequenced read rather than a race.
 *
 * The obvious way to test "a task created during the sweep is not deleted" is to
 * create one from a timer while the sweep runs. That proves nothing: the sweep is
 * synchronous filesystem work between `await`s, and on a temp directory with two
 * bundles it finishes before any concurrent writer can be scheduled into the
 * window. A test that cannot fail is worse than no test, because it is reported
 * as evidence.
 *
 * What IS deterministic is the CONSEQUENCE: drive the real `sweepOfflineBundles`
 * with a `referencedShas` value that is correct for the first read and a
 * `referencedLoader` that returns a set naming the sha, exactly as a task created
 * mid-walk would. Assert the bundle SURVIVES and that the outcome says the
 * re-read is what saved it. On a tree without the re-read, that same input
 * deletes the bundle, and the assertion fails by construction.
 *
 * The seam is a FUNCTION (`referencedLoader`) rather than a static set for
 * precisely this reason: a static set cannot express "the first read did not know
 * about this task and the second one did", which is the entire content of the
 * window. Patching the `node:fs` CJS exports object would not reach the ESM
 * namespace at all - that mistake has been made twice in this campaign - and
 * `vi.spyOn` does not reach a static ESM import, so the loader is a parameter.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sweepOfflineBundles } from '../src/worker/offline-bundle-gc.js';

const DAY = 24 * 60 * 60 * 1000;
const shaFor = (tag: string) => crypto.createHash('sha256').update(`wk012-reread-${tag}`).digest('hex');

/**
 * The wave-7 counters, read through a LOCAL optional-field type.
 *
 * WHY NOT DIRECT PROPERTY ACCESS: on a tree where the re-read is reverted, direct
 * access is a TypeScript error, so `tsc` fails and the suite never runs. A build
 * failure is not a proof - it shows the type changed, not that the behaviour did.
 * Reading through a widened local type keeps this file COMPILING on both trees,
 * so a revert produces real assertion failures with the real defect named. This is
 * the same instrument `wk-012-bundle-tombstone.test.ts` already uses for the
 * tombstone counters, for the same reason.
 */
type ReReadCounters = {
  rereads?: number;
  rereadsKept?: number;
  rereadFailed?: boolean;
  deleted?: number;
  skippedReferenced?: number;
  kept?: number;
  scanned?: number;
  tombstoned?: number;
};

/**
 * The sweep options, passed through a WIDENED parameter type.
 *
 * This is the same reason the counters above are read through a local type, and
 * it is load-bearing rather than defensive. Passing `referencedLoader` as a
 * literal against the real signature is a TypeScript error on a tree where the
 * re-read does not exist, so `tsc` fails and this suite never runs - which is
 * NOT a revert proof, it is a build failure, and it shows only that a type
 * changed. Widening the parameter to a structural type that includes the loader
 * and casting at the call site keeps this file COMPILING on both trees, so a
 * revert produces real assertion failures with the real defect named.
 */
type SweepOpts = {
  baseDir: string;
  referencedShas: Set<string>;
  referencedLoader: () => Promise<Set<string> | null>;
};

async function sweep(baseDir: string, loader: () => Promise<Set<string> | null>, referencedShas: Set<string> = new Set<string>()) {
  const opts: SweepOpts = { baseDir, referencedShas, referencedLoader: loader };
  // The cast is what lets this compile on a tree without the loader option.
  return (await sweepOfflineBundles(now(), opts as unknown as Parameters<typeof sweepOfflineBundles>[1])) as ReReadCounters;
}

let base: string;
const now = () => Date.now();

function mkBundleDir(baseDir: string, sha: string, mtimeMs: number) {
  const dir = path.join(baseDir, sha);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.deb'), 'bytes that an agent would install');
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ sha256: sha, storedAt: new Date(mtimeMs).toISOString() }));
  const at = new Date(mtimeMs);
  fs.utimesSync(dir, at, at);
  try { fs.utimesSync(path.join(dir, 'package.deb'), at, at); } catch { /* best effort */ }
  return dir;
}

beforeEach(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-wk012-reread-'));
});

afterEach(() => {
  try { fs.rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
});

describe('WK-012 wave 7: the reference set is re-read before the first removal', () => {
  it('KEEPS a bundle whose task appeared after the sweep read its reference set', async () => {
    // Expired 8 days ago, so TTL selection is not what protects it.
    const sha = shaFor(`midwalk-${Date.now()}`);
    mkBundleDir(base, sha, now() - 8 * DAY);

    // The first read does NOT know about the task. The loader - what a task
    // created while the directory walk is running looks like - DOES.
    const referencedLoader = async () => new Set([sha]);

    const out = await sweep(base, referencedLoader);

    expect(
      fs.existsSync(path.join(base, sha)),
      'the sweep deleted a bundle a task had started referencing - the re-read did not happen, or happened after the decision',
    ).toBe(true);
    expect(out.rereads, 'the reference set was never re-read, so the keep is not attributable to the re-read').toBe(1);
    expect(out.rereadsKept, 'the bundle survived but the outcome does not say the re-read is what saved it').toBe(1);
    expect(out.deleted, 'a kept bundle was still counted as deleted').toBe(0);
    expect(out.rereadFailed).toBe(false);

    // --- POSITIVE CONTROL, IN THE SAME CASE. Without it, "the bundle survived"
    // is satisfied by a sweep that deletes nothing at all - which is the exact
    // shape of a test that cannot fail. The same driver, the same bundle age and
    // the same injected set, with a loader that names nothing: the bundle is
    // unreferenced by anything, so it MUST be removed. If this control does not
    // delete, the case above proves nothing.
    //
    // ITS OWN BASE DIRECTORY, and that is load-bearing rather than tidiness. The
    // first half of this case leaves the kept bundle on disk ON PURPOSE - it is
    // the evidence that the keep happened. Sharing the directory made the control
    // delete that leftover as well, so `deleted` came back 2 and the control was
    // measuring a number that had nothing to do with the bundle it claimed to be
    // exercising. A control that measures the wrong quantity is worse than no
    // control: it fails for a reason unrelated to the defect, and the next lane
    // "fixes" it by loosening the assertion.
    const ctlBase = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-wk012-reread-ctl-'));
    try {
      const free = shaFor(`freectrl-${Date.now()}`);
      mkBundleDir(ctlBase, free, now() - 8 * DAY);
      const ctl = await sweep(ctlBase, async () => new Set<string>());
      expect(ctl.deleted, 'the control sweep deleted nothing - the sweep under test is inert and proves nothing').toBe(1);
      expect(fs.existsSync(path.join(ctlBase, free)), 'an unreferenced expired bundle was NOT removed - the control is not exercising deletion').toBe(false);
    } finally {
      try { fs.rmSync(ctlBase, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  it('re-reads ONCE per pass, not once per candidate bundle', async () => {
    // Three expired unreferenced bundles and a loader naming none of them. If the
    // re-read ran per candidate this would be 3; it is a database query, and a
    // sweep that turned one query into N is a throughput regression, not a fix.
    const shas = [0, 1, 2].map((i) => shaFor(`once-${Date.now()}-${i}`));
    for (const s of shas) mkBundleDir(base, s, now() - 8 * DAY);

    const out = await sweep(base, async () => new Set<string>());

    expect(out.scanned, 'the fixtures did not all reach TTL selection').toBe(3);
    expect(out.deleted, 'not every unreferenced expired bundle was removed').toBe(3);
    expect(out.rereads, 'the reference set was re-read more than once in a single pass - one sweep must not become N queries').toBe(1);
  });

  it('pays NO re-read when the pass deletes nothing', async () => {
    // A bundle inside the TTL is never a removal candidate, so the last moment a
    // stale decision can be corrected is never reached. One database query per
    // daily tick for a pass that had no work to do is a cost with no benefit.
    const fresh = shaFor(`fresh-${Date.now()}`);
    mkBundleDir(base, fresh, now() - 1 * DAY);
    let loaderCalls = 0;

    const out = await sweep(base, async () => { loaderCalls++; return new Set<string>(); });

    expect(out.deleted, 'a fresh bundle was deleted').toBe(0);
    expect(loaderCalls, 'the reference set was re-read for a pass that deleted nothing').toBe(0);
    expect(out.rereads, 'a pass that deleted nothing still reports a re-read').toBe(0);
  });

  it('FAILS CLOSED and says so when the re-read cannot load the reference set', async () => {
    // The re-read is the correction of a stale set; falling back to the stale set
    // when the correction fails is not a degraded mode, it is the defect. A DB
    // that has gone away must stop the pass, and must be REPORTED as having
    // stopped it - a pass that deleted nothing because the database was down is
    // indistinguishable from a pass that had nothing to delete unless the outcome
    // says which one it was.
    const sha = shaFor(`failclosed-${Date.now()}`);
    mkBundleDir(base, sha, now() - 8 * DAY);

    const out = await sweep(base, async () => null);

    expect(fs.existsSync(path.join(base, sha)), 'the pass deleted a bundle after the re-read failed - it fell back to the stale set').toBe(true);
    expect(out.rereadFailed, 'the pass failed closed but did not report that it did').toBe(true);
    expect(out.rereads, 'the failing re-read was not counted').toBe(1);
    expect(out.deleted, 'a fail-closed pass reported deletions').toBe(0);
    expect(out.rereadsKept, 'a fail-closed pass reported a keep that never happened - nothing was evaluated after the failure').toBe(0);
  });

  it('a bundle already referenced at the FIRST read is still kept, and is not double-counted as a re-read keep', async () => {
    // The pre-existing guarantee must survive the change, and the two keeps must
    // stay distinguishable: a keep the first read produced is not a keep the
    // re-read produced, and folding them together would make a sweep that saved
    // a bundle mid-walk look identical to a quiet one.
    const known = shaFor(`known-${Date.now()}`);
    mkBundleDir(base, known, now() - 8 * DAY);

    const out = await sweep(base, async () => new Set<string>(), new Set([known]));

    expect(fs.existsSync(path.join(base, known)), 'a bundle referenced at the first read was deleted').toBe(true);
    expect(out.skippedReferenced, 'the pre-existing keep was not counted').toBe(1);
    expect(out.rereadsKept, 'a keep the FIRST read produced was attributed to the re-read').toBe(0);
    expect(out.rereads, 'the re-read ran even though the only candidate was already known to be referenced').toBe(0);
  });
});
