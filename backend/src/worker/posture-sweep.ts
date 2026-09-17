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
    // deletes below cannot shift later pages.
    const old: any[] = [];
    let skip = 0;
    for (;;) {
      const page: any[] = await prisma.postureAudit.findMany({
        where: { createdAt: { lt: cutoff } },
        orderBy: { createdAt: 'asc' },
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
    // Batch latest-per-device once (no N+1 findFirst per audit): fetch the
    // newest audit id per device among ALL audits, then delete only rows
    // that are not the latest.
    const latestByDevice = new Map<string, string>();
    try {
      const deviceIds = [...new Set(old.map((a: any) => String(a.deviceId)))];
      for (let i = 0; i < deviceIds.length; i += 500) {
        const chunk = deviceIds.slice(i, i + 500);
        const newest: any[] = await prisma.postureAudit.findMany({
          where: { deviceId: { in: chunk } },
          orderBy: { createdAt: 'desc' },
          select: { id: true, deviceId: true },
          take: 5000,
        });
        for (const n of newest) {
          const did = String(n.deviceId);
          if (!latestByDevice.has(did)) latestByDevice.set(did, String(n.id));
        }
        // findMany without distinct returns newest-first globally, not per
        // device — the first-seen per device above IS the latest only if the
        // order holds per device. It does (createdAt desc), but to be exact
        // for devices whose latest is beyond the 5k window, fall back per
        // device below when missing.
      }
    } catch {}
    for (const a of old) {
      try {
        if (referenced.has(String(a.id))) continue;
        let latestId = latestByDevice.get(String(a.deviceId));
        if (!latestId) {
          const newer = await prisma.postureAudit.findFirst({
            where: { deviceId: a.deviceId, createdAt: { gt: a.createdAt } },
            select: { id: true },
          });
          if (!newer) continue; // this IS the latest audit for the device
        } else if (latestId === String(a.id)) continue; // this IS the latest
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
