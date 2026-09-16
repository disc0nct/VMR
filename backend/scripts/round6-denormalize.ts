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
  let fSeen = 0, fFix = 0;
  for (let skip = 0; ; skip += 500) {
    const rows: any[] = await prisma.finding.findMany({
      select: { id: true, evidenceJson: true, evidenceKind: true, evidencePkg: true, evidenceKb: true },
      take: 500, skip, orderBy: { id: 'asc' },
    });
    if (!rows.length) break;
    for (const r of rows) {
      fSeen++;
      const want = findingIndexFields(r.evidenceJson);
      if ((r.evidenceKind || null) === want.evidenceKind && (r.evidencePkg || null) === want.evidencePkg && (r.evidenceKb || null) === want.evidenceKb) continue;
      if (!DRY) await prisma.finding.update({ where: { id: r.id }, data: want });
      fFix++;
    }
  }
  let tSeen = 0, tFix = 0;
  for (let skip = 0; ; skip += 500) {
    const rows: any[] = await prisma.remediationTask.findMany({
      select: { id: true, paramsJson: true, targetCve: true, targetPkg: true },
      take: 500, skip, orderBy: { id: 'asc' },
    });
    if (!rows.length) break;
    for (const r of rows) {
      tSeen++;
      const want = taskIndexFields(r.paramsJson);
      if ((r.targetCve || null) === want.targetCve && (r.targetPkg || null) === want.targetPkg) continue;
      if (!DRY) await prisma.remediationTask.update({ where: { id: r.id }, data: want });
      tFix++;
    }
  }
  console.log(JSON.stringify({ dryRun: DRY, findings: { seen: fSeen, updated: fFix }, tasks: { seen: tSeen, updated: tFix } }));
}
main().then(() => prisma.$disconnect()).catch((e) => { console.error(e); process.exitCode = 1; prisma.$disconnect(); });
