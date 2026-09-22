/**
 * Round-6: MSRC CVE->KB mapping worker.
 *
 * Persists CVE->fix-KB rows into the Patch table (os 'windows', pkg = the
 * catalog CPE family, fixedVersion 'KB<digits>', source 'msrc') by querying
 * the Security Update Guide (kb-lookup.lookupKbsCached). evaluateWindowsOs
 * consults those rows against the agent-reported installed-KB inventory and
 * auto-closes '*'-rule findings the host already has fixed as false_positive.
 *
 * Paced (never a fleet-wide flood against MSRC) and negative-cached: CVEs the
 * guide has no articles for get a 'msrc-none' marker row so we stop refetching
 * them. Batch + env gate: MSRC_DISABLED=1 to stop egress entirely;
 * MSRC_REFRESH_BATCH to size a run (default 20 CVEs / 10-minute tick).
 */
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { lookupKbsCached } from '../modules/intel/kb-lookup.js';
import { msrcFamilyForProduct } from '../lib/msrc-kb.js';

const PACE_MS = 260; // stay well under anonymous SUG rate limits
let running = false;

export async function refreshMsrcKbMap(opts?: { limit?: number; only?: string[] }): Promise<{ checked: number; kbRows: number; noneRows: number; failed: number; pending: number }> {
  const out = { checked: 0, kbRows: 0, noneRows: 0, failed: 0, pending: 0 };
  if (!(await isDbAvailable())) return out;
  const limit = Math.max(1, Math.min(200, Number(opts?.limit ?? process.env.MSRC_REFRESH_BATCH ?? 20) || 20));
  // Pending = windows '*' rules whose CVE has neither an msrc row nor a none marker.
  // Paged (no 10k silent truncation): keyset walk over the distinct star
  // vulnerabilityIds (`vulnerabilityId > last`, no skip/take offsets for
  // concurrent patch inserts to shift).
  const starPatches: any[] = [];
  {
    let last = '';
    for (;;) {
      const page: any[] = await prisma.patch.findMany({ where: { os: 'windows', fixedVersion: '*', ...(last ? { vulnerabilityId: { gt: last } } : {}) }, select: { vulnerabilityId: true }, take: 2000, distinct: ['vulnerabilityId'], orderBy: { vulnerabilityId: 'asc' } } as any);
      if (!page.length) break;
      starPatches.push(...page);
      last = String(page[page.length - 1]?.vulnerabilityId || '');
      if (!last) break; // empty id would re-walk the same page forever
      if (page.length < 2000) break;
    }
  }
  const starIds = [...new Set(starPatches.map((s) => String(s?.vulnerabilityId || '')).filter(Boolean))];
  // Already-mapped computed with an IN over the star set - a full findMany with
  // a take-cap silently DROPS mapped rows once the KB table outgrows it (live
  // drain 2026-09-15: 22.3k msrc rows > 20k take => 820 CVEs re-checked forever).
  let have = new Set<string>();
  for (let i = 0; i < starIds.length; i += 900) {
    const chunk = starIds.slice(i, i + 900);
    const mapped: any[] = await prisma.patch.findMany({ where: { source: { in: ['msrc', 'msrc-none'] }, vulnerabilityId: { in: chunk } }, select: { vulnerabilityId: true }, distinct: ['vulnerabilityId'] } as any);
    for (const m of mapped) have.add(String(m.vulnerabilityId));
  }
  const onlySet = opts?.only?.length ? new Set(opts.only) : null;
  const pending = starPatches
    .filter((s) => s?.vulnerabilityId && !have.has(s.vulnerabilityId) && (!onlySet || onlySet.has(s.vulnerabilityId)))
    .map((s) => String(s.vulnerabilityId));
  out.pending = pending.length;
  for (const vid of pending.slice(0, limit)) {
    const vuln: any = await prisma.vulnerability.findUnique({ where: { id: vid }, select: { cveId: true } });
    if (!vuln?.cveId || !/^CVE-\d{4}-\d{4,7}$/.test(vuln.cveId)) continue;
    out.checked++;
    try {
      const res = await lookupKbsCached(vuln.cveId);
      const rows = new Map<string, { pkg: string; kb: string }>();
      for (const a of res.articles || []) {
        const kb = String(a?.kb || '').replace(/^KB/i, '');
        if (!/^\d{5,8}$/.test(kb)) continue;
        const fam = msrcFamilyForProduct(String(a?.product || ''));
        if (!fam) continue;
        rows.set(`${fam}|${kb}`, { pkg: fam, kb: `KB${kb}` });
      }
      if (rows.size) {
        for (const r of rows.values()) {
          const dup = await prisma.patch.findFirst({ where: { vulnerabilityId: vid, source: 'msrc', pkg: r.pkg, fixedVersion: r.kb } });
          if (dup) continue;
          try {
            await prisma.patch.create({ data: { vulnerabilityId: vid, os: 'windows', pkg: r.pkg, fixedVersion: r.kb, source: 'msrc' } as any });
            out.kbRows++;
          } catch (e: any) {
            // Overlapping tick (or multi-process) inserted the same row
            // between our check and create: re-check — a now-present row is
            // a benign duplicate (reads use distinct), not a failure.
            try {
              const again = await prisma.patch.findFirst({ where: { vulnerabilityId: vid, source: 'msrc', pkg: r.pkg, fixedVersion: r.kb } });
              if (!again) out.failed++;
            } catch { out.failed++; }
          }
        }
      } else {
        const dup = await prisma.patch.findFirst({ where: { vulnerabilityId: vid, source: 'msrc-none' } });
        if (!dup) {
          try {
            await prisma.patch.create({ data: { vulnerabilityId: vid, os: 'windows', pkg: '-', fixedVersion: 'none', source: 'msrc-none' } as any });
            out.noneRows++;
          } catch (e: any) {
            try {
              const again = await prisma.patch.findFirst({ where: { vulnerabilityId: vid, source: 'msrc-none' } });
              if (!again) out.failed++;
            } catch { out.failed++; }
          }
        }
      }
    } catch { out.failed++; }
    await new Promise((r) => setTimeout(r, PACE_MS));
  }
  if (out.checked) {
    try {
      const { appendAudit } = await import('../modules/audit/routes.js');
      await appendAudit({ action: 'msrc.map_refresh', targetType: 'system', targetId: 'msrc', afterJson: { ...out } });
    } catch {}
  }
  return out;
}

let scheduled = false;
export function startMsrcRefresh() {
  if (scheduled) return;
  scheduled = true;
  if (process.env.NODE_ENV === 'test') return; // QA F2.4: never egress/write from test workers
  if (process.env.MSRC_DISABLED === '1') return;
  const tick = async () => {
    if (running) return;
    running = true;
    try { await refreshMsrcKbMap(); } catch {} finally { running = false; }
  };
  // First pass shortly after boot (let ingest/health settle), then a slow drip.
  setTimeout(() => { tick().catch(() => {}); }, 90_000).unref?.();
  setInterval(() => { tick().catch(() => {}); }, 10 * 60_000).unref?.();
}

startMsrcRefresh();
