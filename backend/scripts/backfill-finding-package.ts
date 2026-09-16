/**
 * One-time repair (idempotent): stamp a top-level `pkg` onto every Finding's
 * evidenceJson whose package identity currently renders blank.
 *
 *   windows-os rows      -> pkg = OS label from evidence.os (the "package" is the OS build)
 *   EOL detector rows    -> pkg = lifecycle label from evidence.lifecycle / device OS
 *   trivy rows w/ blank  -> pkg = installed-software name matched via the CVE's
 *                           Vulnerability aliases, else the scan target file
 *
 * Run: npx tsx scripts/backfill-finding-package.ts [--dry]
 * Safe to re-run: rows that already derive a package are skipped.
 */
import { PrismaClient } from '@prisma/client';
import { isSqliteUrl } from '../src/lib/db.js';
import { osPackageLabel, eolPackageLabel } from '../src/lib/finding-package.js';

const prisma = new PrismaClient();
const DRY = process.argv.includes('--dry');
const NON_NAME_ALIASES = new Set(['trivy', 'lifecycle-detector', 'nvd', 'osv', 'github', 'cisa-kev', 'epss']);

function parse(v: any): any {
  if (v == null) return {};
  if (typeof v === 'object') return v || {};
  try { const p = JSON.parse(String(v)); return p && typeof p === 'object' ? p : {}; } catch { return {}; }
}
const s = (v: any) => String(v ?? '').trim();
const cleanAlias = (a: string) => a.trim().toLowerCase();

async function main() {
  const isSqlite = isSqliteUrl();
  const devices: any[] = await prisma.device.findMany({ select: { id: true, hostname: true, os: true, osBuild: true } });
  const devById = new Map(devices.map((d: any) => [d.id, d]));
  const software = await prisma.software.findMany({ select: { deviceId: true, name: true } });
  const swByDevice = new Map<string, string[]>();
  for (const sw of software) {
    const arr = swByDevice.get(sw.deviceId) || [];
    arr.push(sw.name);
    swByDevice.set(sw.deviceId, arr);
  }
  const findings: any[] = await prisma.finding.findMany({
    include: { vulnerability: { select: { cveId: true, aliases: true } } },
  });
  let stampedOs = 0, stampedEol = 0, stampedTrivy = 0, unfixable = 0, skipped = 0;
  const unfixableSamples: string[] = [];
  for (const f of findings) {
    const ev = parse(f.evidenceJson);
    if (s(ev.software?.name) || s(ev.pkg) || s(ev.package)) { skipped++; continue; }
    const dev = devById.get(f.deviceId) as any;
    let pkg = '';
    let kind = '';
    if (ev.os && typeof ev.os === 'object') { pkg = osPackageLabel(ev.os); kind = 'os'; }
    else if (ev.lifecycle && typeof ev.lifecycle === 'object') { pkg = eolPackageLabel(ev.lifecycle.product, ev.lifecycle.cycle, dev); kind = 'eol'; }
    else {
      // trivy/other: try to recover the real package name from the device
      // inventory via the CVE's alias set (name-carrying aliases only).
      const aliases = s((f as any).vulnerability?.aliases).split(',').map(cleanAlias).filter((a: string) => a && !NON_NAME_ALIASES.has(a) && !/^\d+[.\d]*$/.test(a));
      const names = swByDevice.get(f.deviceId) || [];
      const nameSet = new Set(names.map((n: string) => n.toLowerCase()));
      const hit = aliases.find((a: string) => nameSet.has(a));
      if (hit) { pkg = hit; kind = 'trivy'; }
      else if (s(ev.target)) { pkg = s(ev.target); kind = 'trivy'; }
    }
    if (!pkg) {
      unfixable++;
      if (unfixableSamples.length < 10) unfixableSamples.push(`${(f as any).vulnerability?.cveId} @ ${dev?.hostname || f.deviceId} evkeys=${Object.keys(ev).join(',')}`);
      continue;
    }
    ev.pkg = pkg;
    const stored = isSqlite ? JSON.stringify(ev) : ev;
    if (kind === 'os') stampedOs++; else if (kind === 'eol') stampedEol++; else stampedTrivy++;
    if (!DRY) await prisma.finding.update({ where: { id: f.id }, data: { evidenceJson: stored as any } });
  }
  console.log(JSON.stringify({ dryRun: DRY, total: findings.length, skippedAlreadyFilled: skipped, stampedOs, stampedEol, stampedTrivy, unfixable, unfixableSamples }, null, 1));
  if (!DRY) {
    try {
      const { appendAudit } = await import('../src/modules/audit/routes.js');
      await appendAudit({ action: 'finding.package_backfill', targetType: 'system', targetId: 'findings', afterJson: { stampedOs, stampedEol, stampedTrivy, unfixable, dryRun: false } });
    } catch { /* audit module may not self-init standalone; non-fatal */ }
  }
}
main().finally(() => prisma.$disconnect());
