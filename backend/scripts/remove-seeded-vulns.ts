// One-off cleanup: remove manually-created Vulnerability rows (seeded or
// test-fixture-clobbered). Findings referencing them are deleted first (FK is
// RESTRICT). Scanner ingest (trivy) recreates CVE rows from real scan data on
// the next scan. Pass CVE IDs as args; defaults to the original 4 seeded CVEs.
import 'dotenv/config';
import { prisma } from '../src/lib/prisma.js';

const DEFAULT_CVES = ['CVE-2024-38193', 'CVE-2023-44487', 'CVE-2024-21412', 'CVE-2024-3094'];
const SEEDED_CVES = process.argv.slice(2).length ? process.argv.slice(2) : DEFAULT_CVES;

async function main() {
  const vulns = await prisma.vulnerability.findMany({ where: { cveId: { in: SEEDED_CVES } } });
  console.log(`seeded vulns present: ${vulns.length}`);
  for (const v of vulns) {
    const fCount = await prisma.finding.count({ where: { vulnerabilityId: v.id } });
    const pCount = await prisma.patch.count({ where: { vulnerabilityId: v.id } });
    console.log(`  ${v.cveId}: ${fCount} finding(s), ${pCount} patch(es)`);
  }
  // delete referencing rows first
  const ids = vulns.map(v => v.id);
  if (ids.length) {
    const fd = await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: ids } } });
    const pd = await prisma.patch.deleteMany({ where: { vulnerabilityId: { in: ids } } });
    const vd = await prisma.vulnerability.deleteMany({ where: { id: { in: ids } } });
    console.log(`deleted: ${fd.count} findings, ${pd.count} patches, ${vd.count} vulnerabilities`);
  }
  const remaining = await prisma.vulnerability.count();
  const remFindings = await prisma.finding.count();
  console.log(`remaining catalog: ${remaining} vulnerabilities, ${remFindings} findings`);
}
main().catch(e => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
