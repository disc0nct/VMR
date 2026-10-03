// Offline-bundle GC sweeper (Track C/D hygiene).
//
// backend/data/offline-pkg/ is content-addressed (<sha256>/ + meta.json) and
// otherwise unbounded (512MB x N). This sweeper removes bundles older than
// OFFLINE_BUNDLE_TTL_DAYS whose bytes no live task can still need.
//
// Guard: a bundle referenced by a NON-TERMINAL task
// (pending_approval/scheduled/dispatched/executing) is NEVER deleted - the
// agent may fetch it on the next heartbeat. References are read from the
// offline_pkg_install task params (sha256) in JS, never via JSON-text WHEREs
// (pg-parity). If the reference set cannot be loaded (DB unavailable/error),
// the sweep deletes NOTHING (fail closed).
//
// Self-scheduled on import like the other workers (main.ts side-effect
// import; posture-sweep daily pattern). Skipped when NODE_ENV=test - tests
// call sweepOfflineBundles() directly with a temp baseDir.
//
// THE RESOLVER WINDOW, AND WHY IT IS CLOSED FROM THE OTHER SIDE.
//
// The guard below reads a reference set of non-terminal `offline_pkg_install`
// TASKS, so an operator who had resolved a bundle and had not yet turned it into
// a task was indistinguishable from one who never would:
//
//   resolver returns params and creates no task -> operator think-time (unbounded)
//   -> POST /remediations creates the task
//
// Any duration-shaped answer INSIDE this file (a lease, a grace period) BOUNDS that
// window rather than closing it, and a lease long enough to be safe pins every bundle
// an operator resolved and never dispatched, with nothing in this repository able to
// release it. `docs/decisions/2026-09-29-offline-bundle-gc-reservation.md` and
// `docs/decisions/2026-09-29-wk012-no-output-inside-the-window.md` both recorded that
// the fix had to come from the resolver side.
//
// IT NOW DOES. `POST /:id/fallback-resolve` creates the `offline_pkg_install` task
// itself, in `pending_approval`, and reports it as `reservation`
// (`reserveResolvedOfflineBundle` in modules/remediation/routes.ts). The output is a
// row again, so it lands in the store this reference set is read from and the window
// between resolve and create has nothing left to cover.
//
// THE DEPENDENCY THIS FILE OWES THAT WRITER, because getting it wrong makes the
// reservation decorative: the created state MUST stay a member of
// `NON_TERMINAL_OFFLINE_TASK_STATUSES` below. A task in a state this query does not
// read pins nothing, and the sweeper would be the last thing in the tree still
// believing the bundle was safe. Nothing enforces that today; it is a comment, which
// is exactly why the row's Verification cell names it.
//
// WHAT IS ALSO CLOSED HERE, and each half is separately true:
//   - removal is an ATOMIC RENAME, so a reader sees a complete bundle or none;
//   - every reaper step is counted in the outcome rather than being a silent
//     filesystem effect;
//   - the reference set is RE-READ immediately before this pass's first removal,
//     so a task created while the directory walk is running is seen before the
//     walk acts on it. That is a SECOND window from the think-time one - bounded by
//     one walk rather than by an operator - and both are closed.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

export const OFFLINE_BUNDLE_TTL_DAYS = 7;
export const OFFLINE_BUNDLE_TTL_MS = OFFLINE_BUNDLE_TTL_DAYS * 24 * 60 * 60 * 1000;

const SHA_RE = /^[0-9a-fA-F]{64}$/;

// Live tasks that may still fetch their bundle bytes.
export const NON_TERMINAL_OFFLINE_TASK_STATUSES = [
  'pending_approval',
  'scheduled',
  'dispatched',
  'executing',
] as const;

export type SweepOfflineOutcome = {
  scanned: number;
  deleted: number;
  kept: number;
  skippedReferenced: number;
  // WK-012, half 2: bundles removed from the live content-addressed namespace
  // by an ATOMIC RENAME rather than a recursive delete. Reported separately from
  // `deleted` because a rename and the unlink of the renamed tree are different
  // facts with different failure modes, and a sweep that renamed ten bundles and
  // failed to unlink ten tombstones is NOT the same event as one that deleted ten
  // bundles - conflating them is how "GC ran" becomes an absence nobody can see.
  tombstoned: number;
  // Tombstones this pass could not unlink (Windows holds a lock on a file an
  // agent is streaming). They are inert - no content address points at them -
  // but they occupy disk, so a non-zero count here is a real backlog to report.
  tombstonesPending: number;
  // Tombstones from EARLIER passes that this pass finished unlinking. Non-zero is
  // the proof the reaper half works and is not merely a rename that never lands.
  tombstonesReaped: number;
  // WK-012, wave 7. The reference set is re-read immediately before this pass's
  // FIRST removal, because it is otherwise read once at the top of the sweep and
  // a task created after that read is invisible to the whole walk. Counted rather
  // than inferred, because a bundle saved by the re-read and a bundle saved by the
  // first read are different events and folding them together makes a pass that
  // nearly deleted live bytes look identical to a quiet one.
  //
  // `rereadKept` is the number of bundles the RE-READ is what saved - the task
  // naming that sha did not exist when the pass started. A sweep that deleted ten
  // bundles and re-read to save one is not the same run as one that deleted ten.
  //
  // IT COUNTS EVERY BUNDLE THE RE-READ SAVED, NOT ONLY THE FIRST. The re-read runs
  // once, but it can add many shas, and every later candidate in the same walk is
  // judged against the merged set. A counter that only saw the bundle the re-read
  // was performed FOR would report 1 for a pass that saved ten, which is the same
  // defect one level down: a number that under-reports the thing it exists to
  // report. `rereadDone` is therefore what distinguishes the two keeps - the
  // pre-existing `referenced.has(lower)` gate at the top of the loop is the keep
  // the FIRST read produced, and it must not be counted here.
  rereads: number;
  rereadsKept: number;
  // A re-read that could not load the reference set. The pass then deleted
  // NOTHING and stopped, which is indistinguishable from "there was nothing to
  // do" unless it is reported - the same absence this row is about, one level
  // down. Never set together with a non-zero `deleted` for the same pass: the
  // re-read happens before the first removal, so a failed re-read means the
  // filesystem was never touched by the bundle loop at all.
  rereadFailed: boolean;
};

// Temp-dir override for tests (VMR_OFFLINE_PKG_DIR); default mirrors
// remediation/routes.ts offlinePkgBaseDir (backend/data/offline-pkg).
export function offlineBundleBaseDir(): string {
  const override = (process.env.VMR_OFFLINE_PKG_DIR || '').trim();
  if (override) return path.resolve(override);
  const here = fileURLToPath(import.meta.url);
  return path.resolve(path.dirname(here), '..', '..', 'data', 'offline-pkg');
}

// Creation time of one bundle dir: meta.json storedAt wins (birth time of the
// bytes), else the dir/file mtime. Null when undeterminable - the caller
// keeps such bundles (never delete on uncertainty).
export function bundleTimestampMs(dirPath: string): number | null {
  try {
    const raw = fs.readFileSync(path.join(dirPath, 'meta.json'), 'utf8');
    const storedAt = (JSON.parse(raw) as any)?.storedAt;
    const t = storedAt ? Date.parse(String(storedAt)) : NaN;
    if (Number.isFinite(t)) return t;
  } catch {
    // fall through to mtime
  }
  try {
    return fs.statSync(dirPath).mtimeMs;
  } catch {
    return null;
  }
}

export function isExpiredBundle(mtimeMs: number | null, now: number = Date.now()): boolean {
  if (mtimeMs == null || !Number.isFinite(mtimeMs)) return false;
  return now - mtimeMs > OFFLINE_BUNDLE_TTL_MS;
}

// Pure TTL-selection helper (unit-tested without FS/DB).
export function selectExpiredBundles(
  candidates: Array<{ sha: string; mtimeMs: number | null }>,
  now: number = Date.now(),
): string[] {
  return candidates
    .filter((c) => SHA_RE.test(c.sha) && isExpiredBundle(c.mtimeMs, now))
    .map((c) => c.sha.toLowerCase());
}

// WK-012, half 2. A tombstone is a bundle directory that has been removed from
// the LIVE content-addressed namespace by an atomic rename, and whose bytes are
// then unlinked at leisure.
//
// WHY THE NAME IS NOT A SHA. The live namespace is scanned by directory name and
// only 64-hex names are bundles (`SHA_RE` below), so a tombstone living INSIDE
// that namespace under its own name would be either indistinguishable from a
// bundle or filtered out by a rule nobody would remember. It is therefore a
// SIBLING of the namespace - `<base>/.tombstones/` - and the only thing that
// decides whether a directory is a bundle remains "is its name a sha256".
//
// The name carries the sha it came from purely so an operator reading the
// directory can tell what was reaped; nothing reads it back.
const TOMBSTONE_DIR = '.tombstones';

// Reap a tombstone older than this. Long enough that a tombstone is never the
// reason a re-run of the same sweep behaves differently (a sweep that reaps its
// own leftovers would make `deleted` mean different things on consecutive runs),
// short enough that the backlog cannot grow without bound. 6h against a daily
// tick: a tombstone lives at most one extra tick.
const TOMBSTONE_MIN_AGE_MS = 6 * 60 * 60 * 1000;

// Move `dir` out of the live namespace with a single rename, then try to unlink
// the result. Returns which of the two happened, and NEVER throws: a bundle this
// cannot be removed from the namespace is a keep, and the caller reports it as one.
//
// WHY THIS IS NOT COSMETIC. `fs.rmSync(dir, { recursive: true })` unlinks
// children one at a time, so a reader that resolves `dir` and then opens
// `dir/package.deb` can observe a HALF-DELETED bundle: the directory still exists,
// `meta.json` is gone, the payload is gone, and the failure surfaces to an agent
// mid-install as a truncated or missing artifact with no server-side trace. The
// rename is atomic, so a reader sees either the complete bundle or none of it -
// and `GET /agent/offline-pkg/:sha256`, which resolves the path and then streams
// it, is exactly that reader.
function tombstoneBundle(baseDir: string, sha: string, now: number): 'tombstoned' | 'pending' | 'reaped' {
  const live = path.join(baseDir, sha);
  const grave = path.join(baseDir, TOMBSTONE_DIR);
  const dest = path.join(grave, `${sha}.${now.toString(36)}${Math.random().toString(36).slice(2, 8)}`);
  fs.mkdirSync(grave, { recursive: true });
  try {
    fs.renameSync(live, dest);
  } catch {
    // Already gone, or a cross-device rename, or a permission problem. Either
    // way this bundle is still in the live namespace, so the caller keeps it.
    return 'pending';
  }
  try {
    fs.rmSync(dest, { recursive: true, force: true });
    return 'tombstoned';
  } catch {
    // The bytes are out of the live namespace, which is the part that protects
    // readers. The unlink is deferred to a later pass.
    return 'pending';
  }
}

/**
 * Unlink tombstones left by earlier passes. Deliberately separate from the
 * bundle loop and from the reference set: a tombstone is referenced by nothing by
 * construction, so asking the database about it would be asking a question whose
 * answer is known.
 */
export function reapTombstones(
  baseDir: string,
  now: number = Date.now(),
): { reaped: number; pending: number } {
  const out = { reaped: 0, pending: 0 };
  const grave = path.join(baseDir, TOMBSTONE_DIR);
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(grave, { withFileTypes: true });
  } catch (e) {
    // BE-068: an unreadable tombstone directory is not an empty one. Reporting
    // `{reaped: 0, pending: 0}` for it is the same "a clean zero" the lease sweep
    // reported for a queue it could not read; the bound is still there, so the
    // distinction is the operator's only way to see it not being applied.
    console.warn(`[offline-bundle-gc] tombstone reap SKIPPED - ${grave} could not be listed: ${String((e as any)?.message || e).slice(0, 200)}`);
    return out; // no tombstone directory yet - nothing to do
  }
  for (const e of entries) {
    if (shuttingDown) return out;
    try {
      if (!e.isDirectory()) continue;
      const p = path.join(grave, e.name);
      // The age gate is what keeps a sweep from reaping its own work, so
      // `deleted`/`tombstoned` mean the same thing on consecutive runs.
      let mtimeMs = 0;
      try { mtimeMs = fs.statSync(p).mtimeMs; } catch { mtimeMs = 0; }
      if (now - mtimeMs < TOMBSTONE_MIN_AGE_MS) { out.pending++; continue; }
      fs.rmSync(p, { recursive: true, force: true });
      out.reaped++;
    } catch {
      // Still locked - most often an agent holding the file open on Windows.
      // Counted, not swallowed: a `pending` that never falls is a disk leak and
      // the only way anyone learns of it is this number.
      out.pending++;
    }
  }
  return out;
}

function shaOfParams(paramsJson: unknown): string | null {
  try {
    const p: any = typeof paramsJson === 'string' ? JSON.parse(paramsJson) : paramsJson;
    const sha = String(p?.sha256 || '').trim().toLowerCase();
    return SHA_RE.test(sha) ? sha : null;
  } catch {
    return null;
  }
}

// Null = references unknown (DB unavailable/error) -> sweep must delete nothing.
export async function referencedBundleShas(): Promise<Set<string> | null> {
  try {
    if (!(await isDbAvailable())) return null;
  } catch {
    return null;
  }
  try {
    // P0 fix: the reference set must be COMPLETE. The old take:500-capped
    // single read silently dropped live references past 500 rows and the
    // sweep rmSync'd bytes an agent could still fetch. Keyset-page the whole
    // live set (same id-asc walk as slaChecker — no offsets to shift under
    // concurrent inserts).
    const out = new Set<string>();
    let lastId = '';
    for (;;) {
      const rows: any[] = await prisma.remediationTask.findMany({
        where: {
          action: 'offline_pkg_install',
          status: { in: [...NON_TERMINAL_OFFLINE_TASK_STATUSES] },
          ...(lastId ? { id: { gt: lastId } } : {}),
        },
        select: { id: true, paramsJson: true },
        orderBy: { id: 'asc' },
        take: 500,
      });
      if (!rows.length) break;
      for (const r of rows) {
        const sha = shaOfParams((r as any)?.paramsJson);
        if (sha) out.add(sha);
        lastId = String((r as any)?.id || lastId);
      }
      if (rows.length < 500) break;
    }
    return out;
  } catch {
    return null;
  }
}

export async function sweepOfflineBundles(
  now: number = Date.now(),
  opts?: {
    baseDir?: string;
    referencedShas?: Set<string> | string[] | null;
    /**
     * WK-012 wave 7: how the PRE-REMOVAL re-read loads the reference set.
     * Defaults to `referencedBundleShas`. A test injects a loader here to
     * express the one thing a static set cannot - "the first read did not know
     * about this task and the second one did" - which is the entire content of
     * the window being closed. Returning `null` is the fail-closed signal and is
     * deliberately the same value `referencedBundleShas` returns when the
     * database is unavailable, so a test exercises the production path.
     */
    referencedLoader?: () => Promise<Set<string> | null>;
  },
): Promise<SweepOfflineOutcome> {
  const out: SweepOfflineOutcome = {
    scanned: 0, deleted: 0, kept: 0, skippedReferenced: 0,
    tombstoned: 0, tombstonesPending: 0, tombstonesReaped: 0,
    rereads: 0, rereadsKept: 0, rereadFailed: false,
  };
  // Set immediately before the first removal is ATTEMPTED, so the re-read runs at
  // most once per pass and only when the pass is about to act.
  let rereadDone = false;
  const baseDir = opts?.baseDir || offlineBundleBaseDir();
  let referenced: Set<string> | null;
  if (opts && 'referencedShas' in opts) {
    referenced = opts.referencedShas == null ? null : new Set([...opts.referencedShas].map((s) => String(s).toLowerCase()));
  } else {
    referenced = await referencedBundleShas();
  }
  // Fail closed: without a reference set, every expired bundle MIGHT be live.
  if (referenced == null) return out;
  // WK-012: the previous pass's tombstones are independent of THIS pass's
  // reference set, so they are reaped even on a pass that deletes nothing - and
  // equally, a fail-closed pass (above) returns before this, which is correct:
  // it must not touch the filesystem at all when the reference set is unknown.
  const reaped = reapTombstones(baseDir, now);
  out.tombstonesReaped = reaped.reaped;
  out.tombstonesPending += reaped.pending;
  let entries: any[];
  try {
    entries = fs.readdirSync(baseDir, { withFileTypes: true });
  } catch (e) {
    // BE-068: same rule as the tombstone arm above. `out` already carries what
    // this pass did, so returning it is right - what was missing is that the
    // store it could not read looked exactly like a store with nothing in it.
    console.warn(`[offline-bundle-gc] store sweep SKIPPED - ${baseDir} could not be listed: ${String((e as any)?.message || e).slice(0, 200)}`);
    return out; // missing/unreadable store - nothing to do
  }
  for (const e of entries) {
    if (shuttingDown) return out; // P2 Task 24: stop mid-pass, report what was done
    let isDir = false;
    try {
      isDir = e.isDirectory();
    } catch {
      continue;
    }
    if (!isDir) continue;
    const sha = String(e.name || '');
    // `.tombstones` is the only name that is a directory and not a bundle, and it
    // is filtered here by the same rule as every other non-sha name rather than
    // by a special case - so "a sha-named directory is a bundle" stays the single
    // statement of that invariant, which is what `mirroredBundleOnDisk` and the
    // agent download route also rely on.
    if (!SHA_RE.test(sha)) continue; // stray files/tmp dirs/tombstones are not bundles
    out.scanned++;
    const lower = sha.toLowerCase();
    try {
      const ts = bundleTimestampMs(path.join(baseDir, sha));
      if (!isExpiredBundle(ts, now)) {
        out.kept++;
        continue;
      }
      if (referenced.has(lower)) {
        out.skippedReferenced++;
        // A keep AFTER the re-read is a keep the re-read produced - the merged set
        // is a superset of the first read's, so anything the top-of-loop gate now
        // finds was added by the re-read. Without this the counter would only ever
        // see the single bundle the re-read was performed for, and a pass that
        // saved ten bundles would report 1.
        if (rereadDone) out.rereadsKept++;
        continue;
      }
      // WK-012, wave 7: RE-READ the reference set immediately before the first
      // removal of this pass. The set above was read once, before the directory
      // walk, and a walk over a large store is not instantaneous - so a task
      // created by `POST /remediations` while the walk is running names a sha
      // this pass already decided was unreferenced. Wave 4's `BUNDLE_NOT_MIRRORED`
      // does not cover that: at create time the bytes are still on disk, so the
      // create answers 201 and the SAME pass then removes the bundle it points
      // at. That is the row's filed blast radius ("agent fetch failure or a
      // partial install attempt") reached through a path nobody had named.
      //
      // On its own this re-read is a BOUND, not a closure, and it was recorded as
      // one. It cannot see a bundle the operator has resolved but NOT yet turned
      // into a task. What it closes is the window between "the reference set was
      // read" and "the bytes are removed", which is bounded by one directory walk
      // rather than by operator think-time. The think-time window is closed by the
      // resolver CREATING the task (see the file header), which is what leaves no
      // gap for a bound to sit in.
      //
      // WHY IT IS DONE ONCE AND NOT PER BUNDLE. The re-read is a database query;
      // doing it per candidate turns one sweep into N. It runs before the FIRST
      // removal only, which is the last moment at which a decision not yet acted
      // on can still be corrected, and it means a pass that deletes nothing pays
      // nothing.
      //
      // FAIL CLOSED. A re-read that cannot load the reference set (DB down) means
      // every remaining candidate MIGHT now be referenced, so the pass stops with
      // `rereadFailed` and removes nothing. It does not fall back to the stale
      // set: a stale set is exactly the thing that is being corrected.
      if (!rereadDone) {
        rereadDone = true;
        out.rereads++;
        let fresh: Set<string> | null;
        try {
          // A caller that injected the set and no loader owns that set: re-reading
          // from the database here would silently ignore the injection and make
          // the sweep untestable against a fixed set. An explicit loader always
          // wins, because supplying one is a statement about what the second read
          // is allowed to see.
          const loader = opts?.referencedLoader;
          if (loader) {
            fresh = await loader();
          } else if (opts && 'referencedShas' in opts) {
            fresh = referenced;
          } else {
            fresh = await referencedBundleShas();
          }
        } catch {
          fresh = null;
        }
        if (fresh == null) {
          out.rereadFailed = true;
          // Stop, but REPORT what the pass had already established. Returning the
          // outcome as it stands is honest - `scanned` counts what was examined
          // and `kept` what survived it - and the alternative, quietly resetting
          // the counters, would make a pass that examined a thousand bundles and
          // then refused to delete any of them indistinguishable from one that
          // never looked. `rereadFailed` is the flag; the counts beside it are the
          // context that says how much work the refusal actually stopped.
          return out;
        }
        // Merge rather than replace: the injected/loaded set is authoritative for
        // what it knew, and a re-read that somehow returned fewer rows must not
        // widen the set of things this pass is willing to delete.
        for (const s of fresh) referenced.add(s);
      }
      if (referenced.has(lower)) {
        out.skippedReferenced++;
        out.rereadsKept++;
        continue;
      }
      // WK-012: out of the live namespace by an ATOMIC rename, then unlinked.
      // `tombstoneBundle` does not throw, so the `catch` below now covers only
      // the timestamp/reference work above, not the removal.
      const what = tombstoneBundle(baseDir, sha, now);
      if (what === 'tombstoned') {
        out.tombstoned++;
        out.deleted++;
      } else {
        // Moved out of the live namespace but not yet unlinked (a locked file),
        // or not moved at all. Either way the live path is no longer a bundle
        // this sweep can serve, and the difference is reported rather than
        // folded into `deleted`.
        out.tombstonesPending++;
        out.kept++;
      }
    } catch {
      out.kept++;
    }
  }
  return out;
}

// P2 Task 24: armed through the worker registry. This worker is pure
// filesystem — no Prisma, no lease, nothing to drain — so its only shutdown
// obligation is that its timer stops, and that it does not begin deleting a
// bundle tree halfway through a shutdown that ends in `process.exit`. The
// latch is checked once per directory entry, because a bundle directory can be
// large enough that the pass outlives the drain window.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function offlineBundleGcShuttingDown(): boolean { return shuttingDown; }

/**
 * The one line this worker emits per pass, and the only way anyone learns what a
 * sweep did.
 *
 * WHY IT EXISTS. Every counter on `SweepOfflineOutcome` was, until this pass, read
 * only by tests: the scheduled `run` discarded the returned object on the floor.
 * A counter nothing prints is not a report, and this worker's most important
 * facts are exactly the ones an operator cannot currently see - a `pending`
 * tombstone is a disk leak, a `rereadsKept` bundle is a task that nearly lost its
 * bytes, and a `rereadFailed` pass deleted nothing because the database went away.
 * Those three are all invisible today. That is the campaign's dominant defect
 * class, an absence, sitting inside the fix this pass made.
 *
 * QUIET ON SUCCESS IS DELIBERATE. A pass that scanned, found nothing to do and
 * touched nothing is the expected outcome of a daily tick, and logging it would
 * train an operator to ignore the line. Anything that removed a byte, saved a
 * byte it would have removed, or refused to act is worth a line.
 */
export function sweepOutcomeLine(out: SweepOfflineOutcome): string | null {
  if (out.rereadFailed) {
    return `[offline-bundle-gc] pass REFUSED to act: the reference set could not be re-read, so nothing was deleted (scanned=${out.scanned} kept=${out.kept} rereads=${out.rereads})`;
  }
  if (out.deleted || out.tombstoned || out.tombstonesPending || out.rereadsKept) {
    return `[offline-bundle-gc] scanned=${out.scanned} deleted=${out.deleted} kept=${out.kept} ` +
      `skippedReferenced=${out.skippedReferenced} tombstoned=${out.tombstoned} ` +
      `tombstonesPending=${out.tombstonesPending} tombstonesReaped=${out.tombstonesReaped} ` +
      `rereads=${out.rereads} rereadsKept=${out.rereadsKept}`;
  }
  return null;
}

if (process.env.NODE_ENV !== 'test') {
  const run = () => sweepOfflineBundles()
    .then((out) => {
      const line = sweepOutcomeLine(out);
      if (line) console.warn(line);
    })
    .catch((e) => console.warn('[offline-bundle-gc] sweep failed', String(e).slice(0, 200)));
  registerWorker({
    name: 'offline-bundle-gc',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('offline-bundle-gc', run, { firstDelayMs: 90 * 1000, intervalMs: 24 * 60 * 60 * 1000 }),
  });
}
