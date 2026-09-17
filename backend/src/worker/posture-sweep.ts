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

export const POSTURE_RETENTION_DAYS = 90;

export async function sweepPostureRetention(now: number = Date.now()): Promise<{ auditsDeleted: number }> {
  const out = { auditsDeleted: 0 };
  try {
    if (!(await isDbAvailable())) return out;
  } catch { return out; }
  try {
    const cutoff = new Date(now - POSTURE_RETENTION_DAYS * 24 * 60 * 60 * 1000);
    // Oldest-first paging with skip until a short page, so large audit
    // tables are fully swept. Ids are collected before any delete, so the
    // deletes below cannot shift later pages (only rows older than the cutoff
    // qualify, and concurrent inserts land at now() — outside the window).
    const old: any[] = [];
    let skip = 0;
    for (;;) {
      const page: any[] = await prisma.postureAudit.findMany({
        where: { createdAt: { lt: cutoff } },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        skip,
        take: 200,
        select: { id: true, deviceId: true, createdAt: true },
      });
      for (const a of page) old.push(a);
      if (page.length < 200) break;
      skip += page.length;
    }
    console.log(`[posture-sweep] retention candidates=${old.length}`);
    if (!old.length) return out;
    let referenced = new Set<string>();
    try {
      const refs = await prisma.postureRemediation.findMany({
        where: { verifiedAuditId: { not: null } },
        select: { verifiedAuditId: true },
      });
      referenced = new Set(refs.map((r: any) => String(r.verifiedAuditId)));
    } catch {}
    // Exact latest-per-device via ONE grouped max (no 5k newest-window that
    // can miss a device's latest, no per-device fallback N+1): an old row
    // dies only if a STRICTLY newer audit exists for its device. Ties at the
    // max and unknown maxima are kept — never delete a latest.
    // (groupBy overloads reject the narrowed tuple on this generated client;
    // any-cast matches the repo's warn-by-design convention.)
    const maxByDevice = new Map<string, number>();
    try {
      const groups: any[] = await (prisma.postureAudit.groupBy as any)({ by: ['deviceId'], _max: { createdAt: true } });
      for (const g of groups) {
        const t = new Date(g?._max?.createdAt).getTime();
        if (Number.isFinite(t)) maxByDevice.set(String(g?.deviceId), t);
      }
    } catch {}
    for (const a of old) {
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
  } catch {}
  return out;
}

export async function sweepPostureDaily(now: number = Date.now()): Promise<{ redelivered: number; exhausted: number; expired: number; auditsDeleted: number }> {
  const out = { redelivered: 0, exhausted: 0, expired: 0, auditsDeleted: 0 };
  try {
    const s = await sweepPostureStuck(now);
    out.redelivered = s.redelivered;
    out.exhausted = s.exhausted;
    out.expired = s.expired;
  } catch {}
  try {
    const r = await sweepPostureRetention(now);
    out.auditsDeleted = r.auditsDeleted;
  } catch {}
  return out;
}

if (process.env.NODE_ENV !== 'test') {
  const run = () => sweepPostureDaily().catch((e) => console.warn('[posture-sweep] sweep failed', String(e).slice(0, 200)));
  setTimeout(run, 90 * 1000);
  setInterval(run, 24 * 60 * 60 * 1000);
}
