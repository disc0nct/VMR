// Post-run pollution check: reserved fixture IDs + shared test devices must be
// gone; reports KEV rows and the xz-utils CVE state (scanner-recreated or not).
import 'dotenv/config';
import { prisma } from '../src/lib/prisma.js';

async function main() {
  const cve2099 = await prisma.vulnerability.count({ where: { cveId: { startsWith: 'CVE-2099' } } });
  const dev001 = await prisma.device.count({ where: { id: 'dev_001' } });
  const kevRows = await prisma.vulnerability.count({ where: { kev: true } });
  const xzv = await prisma.vulnerability.findUnique({ where: { cveId: 'CVE-2024-3094' } });
  const xzf = await prisma.finding.findFirst({ where: { vulnerability: { cveId: 'CVE-2024-3094' } } });
  const findings = await prisma.finding.count();
  const devices = await prisma.device.count();
  console.log(JSON.stringify({
    cve2099, dev001, kevRows, devices, findings,
    xzRow: !!xzv, xzKev: xzv?.kev ?? null, xzFixed: xzv?.fixedVersion ?? null, xzFinding: !!xzf,
  }));
}
main().catch(e => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
