/**
 * Round-5 reconciliation (idempotent):
 *  1. delete the leaked test-fixture catalog row CVE-2024-9999 (a test constant
 *     imported into the catalog by an old run against dev.db; unreachable by
 *     correlation, KEV-flagged 9.8 noise that would seed doomed work if a real
 *     system ever carried the package).
 *  2. recompute riskScore/slaDue for every automation-mutable finding through
 *     the canonical findingRiskFor (fixes the ±1 ingestor/epss/lifecycle drift
 *     classes; pinned detectors and operator terminal rows untouched).
 * Run: npx tsx scripts/round5-reconcile.ts [--dry]
 */
import { PrismaClient } from '@prisma/client';
import { findingRiskFor, nextSlaDue, isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } from '../src/lib/finding-risk.js';

const prisma = new PrismaClient();
const DRY = process.argv.includes('--dry');

async function main() {
  const dead: any[] = await prisma.vulnerability.findMany({ where: { cveId: 'CVE-2024-9999' } });
  let deadDeleted = 0;
  for (const d of dead) {
    const n = await prisma.finding.count({ where: { vulnerabilityId: d.id } });
    if (n === 0) {
      if (!DRY) await prisma.vulnerability.delete({ where: { id: d.id } });
      deadDeleted++;
    } else console.log(`skip ${d.id}: ${n} findings reference it`);
  }
  let scanned = 0, updated = 0, lastId = '';
  for (;;) {
    const rows: any[] = await prisma.finding.findMany({
      where: { status: { in: [...RISK_RECOMPUTABLE_STATUSES] }, ...(lastId ? { id: { gt: lastId } } : {}) },
      include: { vulnerability: true, device: true },
      take: 500,
      orderBy: { id: 'asc' },
    });
    if (!rows.length) break;
    for (const f of rows) {
      lastId = String(f.id);
      scanned++;
      if (isDetectorVuln(f.vulnerability)) continue;
      const { riskScore, slaDue: computedDue } = findingRiskFor(f.vulnerability, f.device);
      const slaDue = nextSlaDue(f.slaDue, computedDue);
      if (f.riskScore === riskScore && f.slaDue && new Date(f.slaDue).getTime() === slaDue.getTime()) continue;
      if (!DRY) await prisma.finding.update({ where: { id: f.id }, data: { riskScore, slaDue } });
      updated++;
    }
    if (rows.length < 500) break;
  }
  console.log(JSON.stringify({ dryRun: DRY, deadFixtureRowsDeleted: deadDeleted, scanned, riskDriftCorrected: updated }));
  if (!DRY && updated) {
    try {
      const { appendAudit } = await import('../src/modules/audit/routes.js');
      await appendAudit({ action: 'finding.risk_reconciled', targetType: 'system', targetId: 'findings', afterJson: { scanned, updated } });
    } catch {}
  }
}
main().then(() => prisma.$disconnect()).catch((e) => { console.error(e); process.exitCode = 1; });
