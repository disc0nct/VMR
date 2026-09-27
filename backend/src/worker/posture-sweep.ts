// Posture stuck-dispatch sweeper + audit retention. Self-scheduled on import
// like the other workers (main.ts side-effect import; another agent wires it).
//
//  1. Stuck dispatch: sweepPostureStuck() (posture module) re-arms
//     'dispatched' remediations older than 24h to 'approved' (fails them at
//     5 unanswered attempts) and expires never-collected audit requests.
//  2. Retention: PostureAudit rows older than 90 days are deleted EXCEPT the
//     latest audit per device and audits referenced by
//     PostureRemediation.verifiedAuditId (verification evidence). Findings
//     cascade via FK (PostureFinding.audit onDelete Cascade); findings are
//     still deleted explicitly first so retention holds on stores without
//     cascade enforcement.
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { sweepPostureStuck } from '../modules/posture/routes.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

export const POSTURE_RETENTION_DAYS = 90;

export async function sweepPostureRetention(now: number = Date.now()): Promise<{ auditsDeleted: number }> {
  const out = { auditsDeleted: 0 };
  try {
    if (!(await isDbAvailable())) return out;
  } catch { return out; }
  try {
    const cutoff = new Date(now - POSTURE_RETENTION_DAYS * 24 * 60 * 60 * 1000);
    // W4: keyset-paged walk ((createdAt, id) strictly increasing) with
    // per-page deletes. The old code accumulated the ENTIRE >90d audit table
    // in RAM before deleting anything (OOM on large fleets); deletes here
    // only remove rows behind the cursor while concurrent inserts land at
    // now() — outside the window — so pages neither skip nor repeat.
    // Exact latest-per-device via ONE grouped max (no 5k newest-window that
    // can miss a device's latest, no per-device fallback N+1): an old row
    // dies only if a STRICTLY newer audit exists for its device. Ties at the
    // max and unknown maxima are kept — never delete a latest.
    // (groupBy overloads reject the narrowed tuple on this generated client;
    // any-cast matches the repo's warn-by-design convention.)
    let referenced = new Set<string>();
    try {
      let lastRefId = '';
      for (;;) {
        const refs: any[] = await prisma.postureRemediation.findMany({
          where: { verifiedAuditId: { not: null }, ...(lastRefId ? { id: { gt: lastRefId } } : {}) },
          orderBy: { id: 'asc' },
          take: 1000,
          select: { id: true, verifiedAuditId: true },
        });
        if (!refs.length) break;
        for (const r of refs) {
          if ((r as any)?.verifiedAuditId != null) referenced.add(String((r as any).verifiedAuditId));
          lastRefId = String((r as any)?.id || lastRefId);
        }
        if (refs.length < 1000) break;
      }
    } catch {}
    const maxByDevice = new Map<string, number>();
    try {
      const groups: any[] = await (prisma.postureAudit.groupBy as any)({ by: ['deviceId'], _max: { createdAt: true } });
      for (const g of groups) {
        const t = new Date(g?._max?.createdAt).getTime();
        if (Number.isFinite(t)) maxByDevice.set(String(g?.deviceId), t);
      }
    } catch {}
    let scanned = 0;
    let lastCreatedAt: Date | null = null;
    let lastId = '';
    for (;;) {
      const page: any[] = await prisma.postureAudit.findMany({
        where: {
          createdAt: { lt: cutoff },
          ...(lastCreatedAt
            ? { OR: [{ createdAt: { gt: lastCreatedAt } }, { createdAt: lastCreatedAt, id: { gt: lastId } }] }
            : {}),
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        take: 200,
        select: { id: true, deviceId: true, createdAt: true },
      });
      if (!page.length) break;
      scanned += page.length;
      for (const a of page) {
        try {
          if (referenced.has(String(a.id))) continue;
          const maxT = maxByDevice.get(String(a.deviceId));
          const rowT = new Date(a.createdAt).getTime();
          if (!(Number.isFinite(maxT) && Number.isFinite(rowT)) || rowT >= (maxT as number)) continue; // latest/tie/unknown — keep
          try { await prisma.postureFinding.deleteMany({ where: { auditId: a.id } }); } catch {}
          await prisma.postureAudit.delete({ where: { id: a.id } });
          out.auditsDeleted += 1;
        } catch {}
      }
      const last = page[page.length - 1];
      lastCreatedAt = new Date(last.createdAt);
      lastId = String(last.id);
      if (page.length < 200) break;
    }
    console.log(`[posture-sweep] retention scanned=${scanned} deleted=${out.auditsDeleted}`);
  } catch {}
  return out;
}

export async function sweepPostureDaily(now: number = Date.now()): Promise<{ redelivered: number; exhausted: number; expired: number; auditsDeleted: number }> {
  const out = { redelivered: 0, exhausted: 0, expired: 0, auditsDeleted: 0 };
  if (shuttingDown) return out;
  try {
    const s = await sweepPostureStuck(now);
    out.redelivered = s.redelivered;
    out.exhausted = s.exhausted;
    out.expired = s.expired;
  } catch {}
  if (shuttingDown) return out;
  try {
    const r = await sweepPostureRetention(now);
    out.auditsDeleted = r.auditsDeleted;
  } catch {}
  return out;
}

// P2 Task 24: armed through the worker registry. `auditsDeleted` and
// `redelivered` are counts of COMMITTED work here (the counters sit after the
// awaited delete / re-arm, so a torn client leaves them at zero rather than
// inflated) — the latch is what stops the sweep from starting a new retention
// pass at all once the drain has begun, so a shutdown cannot half-delete a
// page of audits and then report nothing.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function postureSweepShuttingDown(): boolean { return shuttingDown; }

if (process.env.NODE_ENV !== 'test') {
  const run = () => sweepPostureDaily().catch((e) => console.warn('[posture-sweep] sweep failed', String(e).slice(0, 200)));
  registerWorker({
    name: 'posture-sweep',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('posture-sweep', run, { firstDelayMs: 90 * 1000, intervalMs: 24 * 60 * 60 * 1000 }),
  });
}
