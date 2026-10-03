/**
 * BE-068 - "a store that cannot be read is not an empty store".
 *
 * THE CLASSIFICATION LANE. Waves 16-19 closed roughly twenty of the 180
 * value-substituting catch-arms the read-silence census found, every one of them
 * NAMED by a lane working from its own vantage point. This file is the part of
 * that lane that closes a FAMILY rather than an instance, and it is deliberately
 * the family that CAN be decided mechanically.
 *
 * THE RULE, and why this one and not the whole class. The general discriminator
 * - "is this substituted value rendered to an operator as a fact about the
 * platform's state" - is a judgement, and a guard built on a judgement is not a
 * guard. This one is decidable on the AST: a catch arm that answers an EMPTY
 * COLLECTION because a DIRECTORY LISTING threw is reporting a store it did not
 * see. "There is nothing there" and "I could not look" are different facts, and
 * only one of them is a fact about the queue. The repo had already written the
 * rule down for WK-003's journal rotation ("a failure is REPORTED
 * (`rotationError`) rather than dropped"); this applies it one layer down, to the
 * listings, and to the one store read that answers an empty object.
 *
 * WHAT EACH CASE PROVES, and the shape that matters:
 *   - a POSITIVE CONTROL in the SAME test establishes the arm really ran and
 *     really produced its answer on a READABLE directory. Without it, "nothing
 *     was logged" would pass on a code path that never executed - the
 *     unfailable-test shape this repo has been repeatedly bitten by.
 *   - the claim under test is about the WARNING, and it is a behavioural claim
 *     on `console.warn`, which is what production calls. No source-text
 *     assertion anywhere in this file's behavioural half.
 *   - the three boundaries whose RESULT SHAPE this row changed
 *     (`sweepOrphanLeases`, `gcIngestQueue`, `mirroredBundleOnDisk`) are read
 *     through `as any`. That is not sloppiness: with the typed shape in place, a
 *     revert of the production file is a COMPILE error, and this repo's rule is
 *     that a build failure is not a proof. The cast makes a revert an ASSERTION
 *     failure - "expected undefined to be 1", "expected 0 to have length 1" -
 *     which is the evidence the revert proof is for.
 *   - BOTH directions: an empty-but-readable directory must stay QUIET, and so
 *     must an absent store file. A fix that simply made every listing noisy
 *     would pass every negative case here and would be a defect of its own, so
 *     that is pinned too.
 *
 * NOT PROVEN HERE, AND SAID SO RATHER THAN PAPERED OVER:
 *   - `ingest-queue.ts`'s `replayJournal` listing arm cannot be reached by this
 *     file. `replayJournal` calls `ensureDir()` first, and `mkdirSync` CREATES a
 *     missing directory, so the only way to make the subsequent `readdirSync`
 *     throw is a race between the two statements. The arm is covered
 *     STRUCTURALLY by the AST guard in the third describe instead, and this file
 *     makes no behavioural claim about it beyond the trap in the direction that
 *     IS reachable.
 *   - `msu-job.ts`'s store is written by `saveMsuJobStore` too, so a later save
 *     would overwrite a corrupt store with the empty view. This row reports the
 *     READ; it does not change the write path, and the header says so.
 *
 * SEAMS. `VMR_INGEST_QUEUE_DIR` (the queue root, resolved lazily per call -
 * `ingest-queue.ts:75`) and `VMR_TEST_MSU_ROOT` (published by the provisioner,
 * honoured only under NODE_ENV=test by `lib/msu-store.ts:23`). Both are read PER
 * CALL, never captured at module scope, and both are pointed at this file's own
 * `mkdtemp` scratch directory so the provisioner's staged mirror is never
 * written to. The repository is located from `import.meta.url`, never
 * `process.cwd()`. No database is touched by any case here.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const BACKEND = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NUL = String.fromCharCode(0);

// Imported statically. Both modules resolve their root lazily PER CALL
// (ingest-queue.ts:75, msu-store.ts:23), which is the property this file depends
// on; the positive controls below fail loudly if that ever stops being true.
import { journalFilesOldestFirst, readJournalEntries, replayJournal, gcIngestQueue, runIngestTick } from '../src/worker/ingest-queue.js';
import { sweepOrphanLeases } from '../src/worker/ingest-lease.js';
import { loadMsuJobStore, msuJobStorePath } from '../src/lib/msu-job.js';
import { listPlaybooks } from '../src/lib/playbooks.js';
import { mirroredBundleOnDisk } from '../src/modules/remediation/routes.js';

let scratch: string;
let missingDir: string;
let msuRoot: string;
const prevQueueDir = process.env.VMR_INGEST_QUEUE_DIR;
const prevMsuRoot = process.env.VMR_TEST_MSU_ROOT;
const prevOfflinePkgDir = process.env.VMR_OFFLINE_PKG_DIR;

/** console.warn first-arguments captured during one block. */
let warns: any[][] = [];
function warningsMatching(needle: string): string[] {
  return warns.map((a) => String(a[0] ?? '')).filter((m) => m.includes(needle));
}

beforeAll(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-be068-')));
  // A path that does not exist: `readdirSync` throws ENOENT on every platform this
  // project runs on, which is the failure mode under test (the directory is not
  // readable) without depending on POSIX permission bits that Windows ignores.
  missingDir = path.join(scratch, 'no-such-directory');
  expect(fs.existsSync(missingDir)).toBe(false);
  msuRoot = path.join(scratch, 'msu-root');
  fs.mkdirSync(msuRoot, { recursive: true });
});

afterAll(() => {
  if (prevQueueDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
  else process.env.VMR_INGEST_QUEUE_DIR = prevQueueDir;
  if (prevMsuRoot === undefined) delete process.env.VMR_TEST_MSU_ROOT;
  else process.env.VMR_TEST_MSU_ROOT = prevMsuRoot;
  if (prevOfflinePkgDir === undefined) delete process.env.VMR_OFFLINE_PKG_DIR;
  else process.env.VMR_OFFLINE_PKG_DIR = prevOfflinePkgDir;
  try { fs.rmSync(scratch, { recursive: true, force: true }); } catch { /* best effort */ }
});

beforeEach(() => {
  warns = [];
  vi.spyOn(console, 'warn').mockImplementation((...a: any[]) => { warns.push(a); });
  // Both roots point at this file's own scratch tree unless a case says otherwise,
  // so no case inherits a broken path from a sibling and no case writes into the
  // provisioner's staged mirror.
  process.env.VMR_INGEST_QUEUE_DIR = scratch;
  process.env.VMR_TEST_MSU_ROOT = msuRoot;
  fs.mkdirSync(scratch, { recursive: true });
  for (const name of fs.readdirSync(scratch)) {
    fs.rmSync(path.join(scratch, name), { recursive: true, force: true });
  }
  fs.mkdirSync(msuRoot, { recursive: true });
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------

describe('BE-068: an unreadable directory is not an empty directory', () => {
  it('sweepOrphanLeases reports WHY it removed nothing, and a readable dir reports nothing', () => {
    // ---- positive control FIRST: a real, readable directory with an orphan ----
    // No sibling `<jobId>.json`, so the sweep's `gone` test is true and the lease
    // is genuinely removable. If this control removed nothing the whole case
    // would be measuring a path that never ran.
    fs.writeFileSync(path.join(scratch, 'be068-orphan.lease'), JSON.stringify({
      jobId: 'be068-orphan', owner: 'be068-dead-owner', pid: 1, acquiredAt: Date.now(), expiresAt: Date.now() + 3_600_000,
    }));
    const control = sweepOrphanLeases(scratch, Date.now()) as any;
    expect(control.error, 'a readable directory reports no error').toBeNull();
    expect(control.removed, 'the control really removed the planted orphan lease').toBe(1);
    expect(
      warningsMatching('orphan lease sweep'),
      'a sweep that ran must not log a failure',
    ).toEqual([]);

    // ---- the defect: the directory cannot be listed at all ----
    const unreadable = sweepOrphanLeases(missingDir, Date.now()) as any;
    expect(unreadable.removed).toBe(0);
    expect(unreadable.error, 'an unlistable directory must carry a reason, not a bare zero').toEqual(expect.any(String));
    expect(unreadable.error).toContain(missingDir);
    const logged = warningsMatching('orphan lease sweep SKIPPED');
    expect(logged, 'the failure is observable in the log, which is what the campaign accepts').toHaveLength(1);
    expect(logged[0]).toContain(missingDir);
  }, 20_000);

  it('journalFilesOldestFirst is quiet on a readable directory and loud on an unlistable one', () => {
    // ---- positive control: the real listing, and the real answer ----
    fs.writeFileSync(path.join(scratch, 'journal.jsonl'), '{"event":"done","jobId":"be068-j1"}\n');
    fs.writeFileSync(path.join(scratch, 'journal.jsonl.2026-10-01.bak'), '{"event":"enqueued","jobId":"be068-j1"}\n');
    const control = journalFilesOldestFirst();
    expect(control.length, 'the control really found the live and rotated journals').toBeGreaterThanOrEqual(2);
    expect(control[control.length - 1], 'oldest-first puts the live journal last').toBe(path.join(scratch, 'journal.jsonl'));
    expect(warningsMatching('journal listing'), 'a listing that worked must not warn').toEqual([]);
    // ...and the reader really reads them, so the empty case below is meaningful.
    expect(readJournalEntries('be068-j1').length, 'the control really parsed the journal').toBe(2);

    // ---- the defect: an unlistable directory made every journal vanish ----
    process.env.VMR_INGEST_QUEUE_DIR = missingDir;
    expect(journalFilesOldestFirst(), 'nothing can be listed, so nothing is returned').toEqual([]);
    const logged = warningsMatching('journal listing FAILED');
    expect(logged, 'the disappearance of the whole journal is reported').toHaveLength(1);
    expect(logged[0]).toContain(missingDir);

    // The READER is the surface an operator actually reaches: this is the exact
    // shape that made a completed ingest job read back as one that never existed.
    fs.writeFileSync(path.join(scratch, 'journal.jsonl'), '{"event":"done","jobId":"be068-j2"}\n');
    expect(readJournalEntries('be068-j2'), 'still empty while unlistable').toEqual([]);
    expect(warningsMatching('journal listing FAILED').length, 'and it says so on every call, not once').toBeGreaterThanOrEqual(2);
  }, 20_000);

  it('gcIngestQueue publishes the lease sweep it used to discard, and reports a failed sweep', () => {
    fs.writeFileSync(path.join(scratch, 'journal.jsonl'), '');
    // No sibling .json, so the sweep's `gone` test is true.
    fs.writeFileSync(path.join(scratch, 'be068-gc.lease'), JSON.stringify({
      jobId: 'be068-gc', owner: 'be068-dead-owner', pid: 1, acquiredAt: Date.now(), expiresAt: Date.now() + 3_600_000,
    }));

    // ---- positive control: the sweep's number REACHES the outcome ----
    // This is what proves the discard is gone. Before the change the call was a
    // bare expression statement and `leasesRemoved` did not exist.
    const control = gcIngestQueue(Date.now()) as any;
    expect(control.leasesRemoved, 'the GC really reports the lease count it produced').toBe(1);
    expect(control.rotationError, 'a healthy sweep reports no rotation failure either').toBeNull();
    expect(warningsMatching('orphan lease sweep'), 'a sweep that ran logs nothing').toEqual([]);

    // ---- the defect: an unlistable queue root ----
    process.env.VMR_INGEST_QUEUE_DIR = missingDir;
    const unreadable = gcIngestQueue(Date.now()) as any;
    expect(unreadable.leasesRemoved).toBe(0);
    expect(
      unreadable.rotationError,
      'a GC that could not sweep must say so in the one field its callers already read',
    ).toEqual(expect.any(String));
    expect(unreadable.rotationError).toContain(missingDir);
  }, 20_000);

  it('replayJournal on a readable queue with nothing stranded requeues nothing and logs nothing', () => {
    // The arm this row fixed in `replayJournal` is NOT reachable by injection -
    // `ensureDir()` creates the directory first - so this case asserts only the
    // trap in the direction that IS reachable, and the structural guard below
    // carries the arm itself. Claiming otherwise would be the unfailable shape.
    fs.writeFileSync(path.join(scratch, 'journal.jsonl'), '');
    const control = replayJournal(Date.now());
    expect(control, 'a queue with nothing stranded really requeues nothing').toBe(0);
    expect(warningsMatching('journal replay SKIPPED')).toEqual([]);
    expect(warningsMatching('journal listing'), 'and a readable queue logs nothing at all').toEqual([]);
  }, 20_000);

  it('the ingest worker poll reports a queue it could not list instead of reporting no work', async () => {
    // `scanQueue` is not exported, so it is driven through `runIngestTick`, the
    // worker poll that calls it. The planted job is a real job FILE in `dead`
    // state: a listing genuinely finds it, and a DEAD job is not pending, so the
    // tick does not try to ingest it. This case therefore stays a pure
    // filesystem test - no database round trip, and no floating promise, which
    // the first attempt at this case produced by planting a `pending` job.
    //
    // It is the worst member of the family, which is why it is asserted
    // behaviourally as well as structurally: `{ jobs: [], pending: [] }` is the
    // shape of "there is no work", so an unreadable queue root made the ingest
    // worker report an idle pipeline.
    fs.writeFileSync(path.join(scratch, 'journal.jsonl'), '');
    fs.writeFileSync(path.join(scratch, 'be068-tick.json'), JSON.stringify({
      jobId: 'be068-tick', deviceId: 'be068-device', status: 'dead', attempts: 0,
      payloadPath: path.join(scratch, 'be068-payload.json'), lastError: 'be068 fixture',
      createdAt: new Date(0).toISOString(), updatedAt: new Date(0).toISOString(),
    }));

    // ---- positive control: a readable queue ----
    const control = await runIngestTick({ now: Date.now() });
    expect(control, 'the poll really ran').toBeTruthy();
    expect(
      warningsMatching('queue scan SKIPPED'),
      'a readable queue must not report that its own listing failed',
    ).toEqual([]);

    // ---- the defect ----
    warns = [];
    process.env.VMR_INGEST_QUEUE_DIR = missingDir;
    await runIngestTick({ now: Date.now() });
    const logged = warningsMatching('queue scan SKIPPED');
    expect(logged, 'an unlistable queue root is reported rather than read as an idle queue').toHaveLength(1);
    expect(logged[0]).toContain(missingDir);
  }, 20_000);

  it('listPlaybooks is quiet on a readable directory and loud on an unlistable one', () => {
    const dir = path.join(scratch, 'playbooks');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'be068-good.yml'), [
      '- name: be068 good', '# trigger: kev_added', 'check_mode: yes', 'dry_run: yes', '',
    ].join('\n'));

    // ---- positive control: the real scan finds the real file ----
    const control = listPlaybooks(dir);
    expect(control.map((d) => d.name), 'the control really parsed the planted playbook').toContain('be068 good');
    expect(control.map((d) => d.trigger), 'and read its trigger').toContain('kev_added');
    expect(warningsMatching('playbook listing'), 'a scan that worked must not warn').toEqual([]);

    // ---- the defect ----
    const unreadable = listPlaybooks(missingDir);
    expect(unreadable, 'an unlistable directory yields nothing to list').toEqual([]);
    const logged = warningsMatching('playbook listing FAILED');
    expect(logged, 'the empty list is reported rather than presented as "no playbooks"').toHaveLength(1);
    expect(logged[0]).toContain(missingDir);
  }, 20_000);
});

// ---------------------------------------------------------------------------

describe('BE-068: an unreadable job store is not an empty job store', () => {
  it('loadMsuJobStore reports a corrupt store, and an absent store stays quiet', () => {
    const store = msuJobStorePath();
    expect(store.startsWith(msuRoot), "the store is read from THIS file's scratch mirror, never the provisioner's");

    // ---- positive control: a real store reads back what it holds ----
    const real = { 'be068-job-1': { kb: '9999999', status: 'downloading', percent: 40, bytes: 512, totalBytes: 1280 } };
    fs.writeFileSync(store, JSON.stringify(real));
    const control = loadMsuJobStore();
    expect(Object.keys(control), 'the control really read the store off disk').toEqual(['be068-job-1']);
    expect(control['be068-job-1'].status).toBe('downloading');
    expect(warningsMatching('job store UNREADABLE'), 'a store that parsed must not warn').toEqual([]);

    // ---- the defect: the file is there and it is not JSON ----
    fs.writeFileSync(store, '{"be068-job-1": {"kb": "9999999", "stat');
    const corrupt = loadMsuJobStore();
    expect(corrupt, 'the console download panel would otherwise show "nothing has ever been downloaded"').toEqual({});
    const logged = warningsMatching('job store UNREADABLE');
    expect(logged, 'the truncated store is reported, naming the file so an operator can find it').toHaveLength(1);
    expect(logged[0]).toContain(store);

    // A MISSING store is a different fact and must stay quiet: a first boot has
    // no store file, and warning there would be noise on every clean start.
    // `warns` is reset first so this measures the absent read ALONE rather than
    // re-reading the corrupt-read warning that came before it.
    warns = [];
    fs.unlinkSync(store);
    expect(loadMsuJobStore(), 'an absent store is genuinely empty').toEqual({});
    expect(warningsMatching('job store UNREADABLE'), 'an absent store is not a failure').toEqual([]);
  }, 20_000);
});

// ---------------------------------------------------------------------------

describe('BE-068: an unreadable bundle store is not a bundle that is gone', () => {
  it('mirroredBundleOnDisk keeps "absent" and "unreadable" distinguishable', async () => {
    const prev = process.env.VMR_OFFLINE_PKG_DIR;
    const store = path.join(scratch, 'offline-pkg');
    fs.mkdirSync(store, { recursive: true });
    const SHA = 'a'.repeat(64);

    // ---- positive control: a real bundle on disk ----
    const bundleDir = path.join(store, SHA);
    fs.mkdirSync(bundleDir, { recursive: true });
    fs.writeFileSync(path.join(bundleDir, 'package.deb'), Buffer.alloc(1024));
    process.env.VMR_OFFLINE_PKG_DIR = store;
    const control = (await mirroredBundleOnDisk(SHA)) as any;
    expect(control, 'the control really found the bundle it planted').toMatchObject({ present: true, sizeBytes: 1024 });
    expect(control.unreadable, 'a store that answered is never marked unreadable').toBeUndefined();
    expect(warningsMatching('offline bundle store UNREADABLE'), 'a readable store must not warn').toEqual([]);

    // ---- the trap, asserted BEFORE the injection in the same test ----
    // A DIFFERENT sha, on the same readable store, with no directory of its own:
    // genuinely absent. This must stay `present:false` with NO `unreadable` key,
    // and the FIRST version of the fix failed exactly here - it reported the
    // unreadable store for a plain ENOENT, which would have turned every
    // legitimate BUNDLE_NOT_MIRRORED into a 503 telling the operator to retry and
    // NOT to re-run fallback-resolve. The trap arm is what caught it.
    const absent = (await mirroredBundleOnDisk('b'.repeat(64))) as any;
    expect(absent, 'a bundle that is genuinely not there is absent, and says only that').toEqual({ present: false });

    // An EMPTY store - a base directory that does not exist at all, which is a
    // first boot with no bundles yet - is also genuinely absent, not an outage.
    process.env.VMR_OFFLINE_PKG_DIR = path.join(scratch, 'no-such-store');
    expect(
      await mirroredBundleOnDisk(SHA),
      'a first boot with no bundle store is an empty store, not an unreadable one',
    ).toEqual({ present: false });

    // ---- the defect: the store EXISTS and cannot be listed ----
    // The path is a FILE, so `existsSync` is true and `readdirSync` throws
    // ENOTDIR. A missing path would not do: it is the empty store, proven above.
    const notADir = path.join(scratch, 'store-is-a-file');
    fs.writeFileSync(notADir, 'not a directory');
    warns = [];
    process.env.VMR_OFFLINE_PKG_DIR = notADir;
    const unreadable = (await mirroredBundleOnDisk(SHA)) as any;
    expect(unreadable.present).toBe(false);
    expect(
      unreadable.unreadable,
      'a store that exists and could not be read is a THIRD answer, not the same as absent',
    ).toBe(true);
    const logged = warningsMatching('offline bundle store UNREADABLE');
    expect(logged, 'and it is reported').toHaveLength(1);
    expect(logged[0]).toContain(notADir);

    // A malformed sha is refused before any filesystem call, so it must not be
    // dressed up as an unreadable store either.
    process.env.VMR_OFFLINE_PKG_DIR = store;
    expect(await mirroredBundleOnDisk('not-a-sha'), 'a malformed sha is not an outage').toEqual({ present: false });

    if (prev === undefined) delete process.env.VMR_OFFLINE_PKG_DIR;
    else process.env.VMR_OFFLINE_PKG_DIR = prev;
  }, 20_000);
});

// ---------------------------------------------------------------------------

/**
 * THE STRUCTURAL HALF. The behavioural cases above cannot reach every arm in the
 * family, so the family rule itself is pinned over the production tree: no catch
 * arm may answer an empty collection because a directory LISTING threw, without
 * either reporting it or refusing.
 *
 * This is an AST property of the shipped source, not a substring search: `try`
 * blocks are located by structure, the listing call is identified by its callee,
 * and the arm is required to contain a throw or a warn-shaped call. It CAN fail -
 * deleting one `console.warn` from `ingest-lease.ts` turns it red - and it cannot
 * pass vacuously, because the extractor is handed a deliberately silent sample, a
 * deliberately noisy one, a refusing one and an unrelated one, and must classify
 * all four correctly before the production walk is trusted, and because the walk
 * must find the arms this row fixed BY NAME.
 */
describe('BE-068 guard: no silent empty-collection substitution for a failed directory listing', () => {
  const LISTING_CALLEES = new Set(['readdirSync', 'readdir', 'opendirSync']);

  function isListingCall(node: ts.Node): boolean {
    return ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
      && LISTING_CALLEES.has(node.expression.name.text);
  }

  /**
   * A listing call ANYWHERE inside the guarded block, not only as a top-level
   * statement. `entries = fs.readdirSync(dir)` is an ExpressionStatement wrapping
   * the call, so a statements-only scan matched nothing at all - which the first
   * run of this guard proved, by finding zero arms and failing its own
   * non-vacuity assertion. A vacuous guard is worse than no guard, so the
   * non-vacuity assertion stays and the extractor was fixed instead.
   */
  function containsListingCall(node: ts.Node): boolean {
    if (isListingCall(node)) return true;
    let found = false;
    const visit = (child: ts.Node) => {
      if (found) return;
      if (isListingCall(child)) { found = true; return; }
      ts.forEachChild(child, visit);
    };
    ts.forEachChild(node, visit);
    return found;
  }

  function armsIn(text: string, fileName: string): Array<{ line: number; reports: boolean; substitutes: boolean }> {
    const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true);
    const out: Array<{ line: number; reports: boolean; substitutes: boolean }> = [];
    const visit = (node: ts.Node) => {
      // A CatchClause's PARENT is its TryStatement, and that is where the guarded
      // block lives. `catchClause.tryBlock` is not on the published type.
      if (ts.isCatchClause(node) && ts.isTryStatement(node.parent) && containsListingCall(node.parent.tryBlock)) {
        const body = node.block.getText(sf);
        out.push({
          line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
          // Reports = refuses, or says so. `throw` anywhere in the arm counts.
          reports: /(^|[^\w.])throw[\s(]/.test(body)
            || /console\.(warn|error)/.test(body)
            || /logger\.(warn|error)/.test(body),
          // Substitutes = answers an empty collection rather than the truth. This
          // is RECORDED, not enforced: the rule below does not depend on the
          // return shape, because a fix that returns a richer object (as
          // `sweepOrphanLeases` now does) must not thereby escape the guard.
          substitutes: /return\s+(\[\]|''|""|0)\s*;/.test(body) || /=\s*\[\]\s*;/.test(body),
        });
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    return out;
  }

  function productionFiles(): string[] {
    const out: string[] = [];
    const walk = (dir: string) => {
      for (const name of fs.readdirSync(dir)) {
        if (['node_modules', 'dist', '.next', 'coverage', 'data'].includes(name)) continue;
        const full = path.join(dir, name);
        if (fs.statSync(full).isDirectory()) walk(full);
        else if (name.endsWith('.ts') && !name.endsWith('.test.ts') && !name.endsWith('.d.ts')) out.push(full);
      }
    };
    walk(path.join(BACKEND, 'src'));
    return out;
  }

  it('the extractor classifies silent, reporting, refusing and unrelated arms correctly', () => {
    const silent = armsIn(`
      export function f(dir: string): string[] {
        let names: string[] = [];
        try { names = fs.readdirSync(dir); } catch { return []; }
        return names;
      }
    `, 'sample-silent.ts');
    expect(silent, 'the extractor must FIND a silent directory-listing arm').toHaveLength(1);
    expect(silent[0].substitutes).toBe(true);
    expect(silent[0].reports, 'the sample must be classified as reporting nothing').toBe(false);

    const reported = armsIn(`
      export function g(dir: string): string[] {
        let names: string[] = [];
        try { names = fs.readdirSync(dir); } catch (e) { console.warn('x ' + dir); return []; }
        return names;
      }
    `, 'sample-reported.ts');
    expect(reported).toHaveLength(1);
    expect(reported[0].reports, 'the sample must be classified as reporting').toBe(true);

    const refusing = armsIn(`
      export async function h(dir: string): Promise<string[]> {
        try { return await fs.promises.readdir(dir); } catch (e) { throw new Error('nope'); }
      }
    `, 'sample-refusing.ts');
    expect(refusing[0].reports, 'an arm that throws reports by refusing').toBe(true);

    const unrelated = armsIn(`
      export function i(x: unknown): any {
        try { return JSON.parse(String(x)); } catch { return null; }
      }
    `, 'sample-unrelated.ts');
    expect(unrelated, 'a JSON.parse catch is not a directory listing and must not be collected').toEqual([]);
  }, 20_000);

  it('every production directory-listing catch reports or refuses', () => {
    const offenders: string[] = [];
    const found: string[] = [];
    for (const file of productionFiles()) {
      const rel = path.relative(BACKEND, file).split(path.sep).join('/');
      const text = fs.readFileSync(file).toString('utf8');
      // A NUL byte in a source file once made ripgrep report 17 `catch {}` in a
      // file where a NUL-aware read finds 50 - a 66% under-count with nothing in
      // the output signalling it. This guard reads text, so it checks first.
      expect(text.indexOf(NUL), `${rel} contains a NUL byte; a text-derived read of it is not trustworthy here`).toBe(-1);
      const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true);
      // `parseDiagnostics` exists on SourceFile at runtime and is absent from the
      // published .d.ts, which is why the census that reads it is a .mjs.
      const diags = (sf as unknown as { parseDiagnostics?: readonly unknown[] }).parseDiagnostics || [];
      expect(diags.length, `${rel} has parse diagnostics and cannot be judged structurally`).toBe(0);
      for (const arm of armsIn(text, rel)) {
        found.push(`${rel}:${arm.line}${arm.substitutes ? ' (empty-substitute)' : ''}`);
        if (!arm.reports) offenders.push(`${rel}:${arm.line}${arm.substitutes ? ' (empty-substitute)' : ''}`);
      }
    }

    // The walk must find the arms this row closed, BY NAME. An empty `found`
    // would mean the extractor had stopped matching anything and every assertion
    // below would then be passing over an empty set - the vacuous-pass shape this
    // repo has been bitten by repeatedly. The rule deliberately does NOT depend
    // on the return shape: `sweepOrphanLeases` now returns an object rather than
    // a bare number, and a guard keyed on the old shape would have stopped
    // watching the very arm it had just changed.
    expect(
      found,
      'the extractor found no directory-listing arms at all, so this assertion cannot be trusted',
    ).not.toEqual([]);
    for (const required of [
      'src/worker/ingest-lease.ts',
      'src/worker/ingest-queue.ts',
      'src/lib/playbooks.ts',
    ]) {
      expect(
        found.some((f) => f.startsWith(required)),
        `${required} must appear among the arms under judgment (found: ${found.join(', ')})`,
      ).toBe(true);
    }

    expect(
      offenders,
      'these arms swallow a failed directory listing with no warning and no refusal',
    ).toEqual([]);
  }, 60_000);
});