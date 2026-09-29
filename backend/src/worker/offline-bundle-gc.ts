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
// THE RACE THIS SWEEPER CANNOT CLOSE, STATED HERE BECAUSE THE HALF THAT IS NOT
// FIXED IS EASIER TO MISREAD AS FIXED. The guard below reads a POINT-IN-TIME
// reference set: non-terminal `offline_pkg_install` tasks. `fallback-resolve`
// returns bundle params and creates NO task, so between that response and the
// operator's later `POST /remediations` no row anywhere names the sha - and the
// reference set cannot tell "not yet pressed the button" from "never will". Any
// duration-shaped answer (a lease, a grace period) bounds that window rather than
// closing it, and a lease long enough to be safe pins every bundle an operator
// resolved and never dispatched, with nothing in this repository able to release
// it. The decision is recorded in
// `docs/decisions/2026-09-29-offline-bundle-gc-reservation.md`. What IS closed
// here is the half that is closable in this file: removal is an atomic rename
// (below), so a reader sees a complete bundle or none, and every reaper step is
// counted in the outcome rather than being a silent filesystem effect.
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
  } catch {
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
  opts?: { baseDir?: string; referencedShas?: Set<string> | string[] | null },
): Promise<SweepOfflineOutcome> {
  const out: SweepOfflineOutcome = {
    scanned: 0, deleted: 0, kept: 0, skippedReferenced: 0,
    tombstoned: 0, tombstonesPending: 0, tombstonesReaped: 0,
  };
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
  } catch {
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

if (process.env.NODE_ENV !== 'test') {
  const run = () => sweepOfflineBundles().catch((e) => console.warn('[offline-bundle-gc] sweep failed', String(e).slice(0, 200)));
  registerWorker({
    name: 'offline-bundle-gc',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('offline-bundle-gc', run, { firstDelayMs: 90 * 1000, intervalMs: 24 * 60 * 60 * 1000 }),
  });
}
