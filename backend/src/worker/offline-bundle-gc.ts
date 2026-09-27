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
  const out: SweepOfflineOutcome = { scanned: 0, deleted: 0, kept: 0, skippedReferenced: 0 };
  const baseDir = opts?.baseDir || offlineBundleBaseDir();
  let referenced: Set<string> | null;
  if (opts && 'referencedShas' in opts) {
    referenced = opts.referencedShas == null ? null : new Set([...opts.referencedShas].map((s) => String(s).toLowerCase()));
  } else {
    referenced = await referencedBundleShas();
  }
  // Fail closed: without a reference set, every expired bundle MIGHT be live.
  if (referenced == null) return out;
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
    if (!SHA_RE.test(sha)) continue; // stray files/tmp dirs are not bundles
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
      fs.rmSync(path.join(baseDir, sha), { recursive: true, force: true });
      out.deleted++;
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
