/**
 * Round-6 denormalization backfill (CLI wrapper; library logic in
 * src/lib/denormalize.ts which also self-heals at boot). Idempotent.
 * Run: npx tsx scripts/round6-denormalize.ts [--dry]
 */
import { PrismaClient } from '@prisma/client';
import { findingIndexFields, taskIndexFields } from '../src/lib/finding-index.js';

const prisma = new PrismaClient();
const DRY = process.argv.includes('--dry');

async function main() {
  // P3: mirror the library's keyset walk + null skip (lib/denormalize.ts).
  // The old skip/take paging shifted windows under concurrent inserts, and
  // rows with no indexable targets were rewritten pointlessly.
  let fSeen = 0, fFix = 0, lastId = '';
  for (;;) {
    const rows: any[] = await prisma.finding.findMany({
      ...(lastId ? { where: { id: { gt: lastId } } } : {}),
      select: { id: true, evidenceJson: true, evidenceKind: true, evidencePkg: true, evidenceKb: true },
      take: 500, orderBy: { id: 'asc' },
    });
    if (!rows.length) break;
    for (const r of rows) {
      fSeen++;
      lastId = r.id;
      const want = findingIndexFields(r.evidenceJson);
      if ((r.evidenceKind || null) === want.evidenceKind && (r.evidencePkg || null) === want.evidencePkg && (r.evidenceKb || null) === want.evidenceKb) continue;
      if (!DRY) await prisma.finding.update({ where: { id: r.id }, data: want });
      fFix++;
    }
    if (rows.length < 500) break;
  }
  let tSeen = 0, tFix = 0, lastTaskId = '';
  for (;;) {
    const rows: any[] = await prisma.remediationTask.findMany({
      ...(lastTaskId ? { where: { id: { gt: lastTaskId } } } : {}),
      select: { id: true, paramsJson: true, targetCve: true, targetPkg: true },
      take: 500, orderBy: { id: 'asc' },
    });
    if (!rows.length) break;
    for (const r of rows) {
      tSeen++;
      lastTaskId = r.id;
      const want = taskIndexFields(r.paramsJson);
      if ((r.targetCve || null) === want.targetCve && (r.targetPkg || null) === want.targetPkg) continue;
      if (!want.targetCve && !want.targetPkg) continue; // nothing to index; skip without writing
      if (!DRY) await prisma.remediationTask.update({ where: { id: r.id }, data: want });
      tFix++;
    }
    if (rows.length < 500) break;
  }
  console.log(JSON.stringify({ dryRun: DRY, findings: { seen: fSeen, updated: fFix }, tasks: { seen: tSeen, updated: tFix } }));
}
main().then(() => prisma.$disconnect()).catch((e) => { console.error(e); process.exitCode = 1; prisma.$disconnect(); });
