import { prisma } from '../src/lib/prisma.js';
async function main() {
  // Restore aliases clobbered by the trivy-upsert bug (now fixed in code)
  const restore: Record<string, string> = {
    'CVE-2024-3094': 'xz,xz-utils,trivy',
    'CVE-2023-44487': 'nginx,httpd,envoy,h2o,trivy',
    'CVE-2024-38193': 'windows,win32k,trivy',
    'CVE-2024-21412': 'smartscreen,defender,trivy',
  };
  for (const [cveId, aliases] of Object.entries(restore)) {
    const exists = await prisma.vulnerability.findUnique({ where: { cveId } });
    if (exists) await prisma.vulnerability.update({ where: { cveId }, data: { aliases } });
  }
  const all = await prisma.vulnerability.findMany({ select: { cveId: true, aliases: true } });
  for (const v of all) console.log(`${v.cveId} → ${v.aliases}`);
  await prisma.$disconnect();
}
main();
