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
  for (let skip = 0; skip < max; skip += size) {
    let rows: any[] = [];
    try {
      rows = await prisma.finding.findMany({
        where: { OR: [{ evidenceKind: null }, { evidencePkg: null }, { evidenceKb: null }] },
        select: { id: true, evidenceJson: true, evidenceKind: true, evidencePkg: true, evidenceKb: true },
        take: size, skip, orderBy: { id: 'asc' },
      });
    } catch { break; }
    if (!rows.length) break;
    for (const r of rows) {
      rep.findingsSeen++;
      const want = findingIndexFields(r.evidenceJson);
      if ((r.evidenceKind || null) === want.evidenceKind && (r.evidencePkg || null) === want.evidencePkg && (r.evidenceKb || null) === want.evidenceKb) continue;
      try { await prisma.finding.update({ where: { id: r.id }, data: want }); rep.findingsUpdated++; } catch { rep.failed++; }
    }
  }
  for (let skip = 0; skip < max; skip += size) {
    let rows: any[] = [];
    try {
      rows = await prisma.remediationTask.findMany({
        where: { targetCve: null }, // pkg-only tasks re-derived cheaply below
        select: { id: true, paramsJson: true, targetCve: true, targetPkg: true },
        take: size, skip, orderBy: { id: 'asc' },
      });
    } catch { break; }
    if (!rows.length) break;
    for (const r of rows) {
      rep.tasksSeen++;
      const want = taskIndexFields(r.paramsJson);
      if (!want.targetCve && !want.targetPkg) continue; // nothing to index; skip without writing (avoids rescanning forever)
      if ((r.targetCve || null) === want.targetCve && (r.targetPkg || null) === want.targetPkg) continue;
      try { await prisma.remediationTask.update({ where: { id: r.id }, data: want }); rep.tasksUpdated++; } catch { rep.failed++; }
    }
  }
  return rep;
}
