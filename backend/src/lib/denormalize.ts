/**
 * Round-6 denormalization sweep as a LIBRARY: populates the dialect-safe
 * index columns (Finding.evidenceKind/evidencePkg/evidenceKb,
 * RemediationTask.targetCve/targetPkg) from the JSON payload columns.
 * Called at boot (once, after DB init) and available via
 * scripts/round6-denormalize.ts. Idempotent: rows already matching are
 * skipped; cheap enough for a few-thousand-row on-prem fleet on startup.
 */
import { prisma, isDbAvailable } from './prisma.js';
import { findingIndexFields, taskIndexFields } from './finding-index.js';

export interface DenormalizeReport { findingsSeen: number; findingsUpdated: number; tasksSeen: number; tasksUpdated: number; failed: number }

export async function denormalizeJsonIndexes(opts: { batchSize?: number; maxRows?: number } = {}): Promise<DenormalizeReport> {
  const rep: DenormalizeReport = { findingsSeen: 0, findingsUpdated: 0, tasksSeen: 0, tasksUpdated: 0, failed: 0 };
  if (!(await isDbAvailable())) return rep;
  const size = opts.batchSize ?? 500;
  const max = opts.maxRows ?? 25_000;
  // Keyset pagination (no skip/take races on concurrent writes): walk id-asc
  // with `id > lastId`. Full-scan+compare (mirror of
  // scripts/round6-denormalize.ts): heals stale non-null mismatches too, not
  // just NULLs.
  let lastId = '';
  for (;;) {
    if (rep.findingsSeen >= max) { console.warn(`[denormalize] findings truncation: hit maxRows=${max} (keyset walk stopped; re-run with higher maxRows)`); break; }
    let rows: any[] = [];
    try {
      rows = await prisma.finding.findMany({
        ...(lastId ? { where: { id: { gt: lastId } } } : {}),
        select: { id: true, evidenceJson: true, evidenceKind: true, evidencePkg: true, evidenceKb: true },
        take: size, orderBy: { id: 'asc' },
      });
    } catch { break; }
    if (!rows.length) break;
    for (const r of rows) {
      if (rep.findingsSeen >= max) break;
      rep.findingsSeen++;
      lastId = r.id;
      const want = findingIndexFields(r.evidenceJson);
      if ((r.evidenceKind || null) === want.evidenceKind && (r.evidencePkg || null) === want.evidencePkg && (r.evidenceKb || null) === want.evidenceKb) continue;
      try { await prisma.finding.update({ where: { id: r.id }, data: want }); rep.findingsUpdated++; } catch { rep.failed++; }
    }
    if (rows.length < size) break;
  }
  let lastTaskId = '';
  for (;;) {
    if (rep.tasksSeen >= max) { console.warn(`[denormalize] tasks truncation: hit maxRows=${max} (keyset walk stopped; re-run with higher maxRows)`); break; }
    let rows: any[] = [];
    try {
      rows = await prisma.remediationTask.findMany({
        ...(lastTaskId ? { where: { id: { gt: lastTaskId } } } : {}),
        select: { id: true, paramsJson: true, targetCve: true, targetPkg: true },
        take: size, orderBy: { id: 'asc' },
      });
    } catch { break; }
    if (!rows.length) break;
    for (const r of rows) {
      if (rep.tasksSeen >= max) break;
      rep.tasksSeen++;
      lastTaskId = r.id;
      const want = taskIndexFields(r.paramsJson);
      // OR semantics: heal when EITHER column mismatches (pkg-only tasks
      // have null targetCve by design — compare both, skip only when both match).
      if ((r.targetCve || null) === want.targetCve && (r.targetPkg || null) === want.targetPkg) continue;
      if (!want.targetCve && !want.targetPkg) continue; // nothing to index; skip without writing
      try { await prisma.remediationTask.update({ where: { id: r.id }, data: want }); rep.tasksUpdated++; } catch { rep.failed++; }
    }
    if (rows.length < size) break;
  }
  return rep;
}
