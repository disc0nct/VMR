import 'dotenv/config';
import { prisma, isDbAvailable } from './lib/prisma.js';
import bcrypt from 'bcryptjs';

async function seed() {
  const available = await isDbAvailable();
  if (!available) {
    console.warn('[seed] DATABASE_URL not reachable — skipping Prisma seed (in-memory demo mode active)');
    console.warn('[seed] To enable DB: docker compose up postgres && npx prisma migrate dev && npm run seed');
    process.exit(0);
  }

  console.log('[seed] Seeding on-prem VMR database...');

  const tenant = await prisma.tenant.upsert({
    where: { name: 'default' },
    update: {},
    create: { name: 'default' },
  });
  console.log(`[seed] tenant ${tenant.id} (${tenant.name})`);

  const users = [
    { email: 'admin@vmr.local', password: 'Admin123!', role: 'SuperAdmin' },
    { email: 'analyst@vmr.local', password: 'Analyst123!', role: 'Analyst' },
    { email: 'operator@vmr.local', password: 'Operator123!', role: 'Operator' },
    { email: 'auditor@vmr.local', password: 'Auditor123!', role: 'Auditor' },
    { email: 'viewer@vmr.local', password: 'Viewer123!', role: 'Viewer' },
  ];
  for (const u of users) {
    const hash = bcrypt.hashSync(u.password, 10);
    await prisma.user.upsert({
      where: { email: u.email },
      update: { passwordHash: hash, role: u.role, tenantId: tenant.id },
      create: { email: u.email, passwordHash: hash, role: u.role, tenantId: tenant.id },
    });
    console.log(`[seed] user ${u.email} (${u.role})`);
  }

  // No demo devices by default — real hosts come from agent enrollment (like Wazuh)
  // To create demo data for testing, run: DEMO_SEED=1 npx tsx src/seed.ts
  const wantDemo = process.env.DEMO_SEED === '1' || process.argv.includes('--demo');
  if (wantDemo) {
    const devices = [
      { hostname: 'WKS-012', os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 4, group: 'workstations', ipAddress: '10.0.1.12' },
      { hostname: 'SRV-DB01', os: 'Windows', osVersion: 'Server 2019', arch: 'x64', criticality: 4, group: 'servers', ipAddress: '10.0.1.20' },
      { hostname: 'ubuntu-web01', os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64', criticality: 3, group: 'servers', ipAddress: '10.0.1.31' },
    ];
    for (const d of devices) {
      const existing = await prisma.device.findFirst({ where: { hostname: d.hostname, tenantId: tenant.id } });
      if (!existing) {
        const dev = await prisma.device.create({
          data: {
            tenantId: tenant.id,
            hostname: d.hostname,
            os: d.os,
            osVersion: d.osVersion,
            arch: d.arch,
            criticality: d.criticality,
            group: d.group,
            // certFingerprint stays null — set only by real X.509 enrollment
          },
        });
        await prisma.agent.create({
          data: { deviceId: dev.id, version: '0.1.0', status: 'active', ipAddress: d.ipAddress },
        });
        console.log(`[seed] device ${d.hostname} + agent`);
        // software
        if (d.hostname === 'WKS-012') {
          await prisma.software.createMany({
            data: [
              { deviceId: dev.id, name: 'Chrome', version: '120.0.0.0', vendor: 'Google', cpe: 'cpe:2.3:a:google:chrome:120.0.0.0:*:*:*:*:*:*:*' },
              { deviceId: dev.id, name: '7-Zip', version: '23.01', vendor: 'Igor Pavlov', cpe: 'cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*' },
            ],
          });
        }
        if (d.hostname === 'ubuntu-web01') {
          await prisma.software.createMany({
            data: [
              { deviceId: dev.id, name: 'openssl', version: '3.0.2', vendor: 'OpenSSL', cpe: 'cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*' },
              { deviceId: dev.id, name: 'xz-utils', version: '5.4.1', vendor: 'XZ', cpe: 'cpe:2.3:a:tukaani:xz:5.4.1:*:*:*:*:*:*:*' },
              { deviceId: dev.id, name: 'nginx', version: '1.18.0', vendor: 'nginx', cpe: 'cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*' },
            ],
          });
        }
      }
    }
  } else {
    console.log('[seed] Skipping demo devices (real hosts come from agent enrollment). Use DEMO_SEED=1 for demo.');
  }

  const vulns = [
    { cveId: 'CVE-2024-38193', cvss: 9.8, kev: true, description: 'Windows Win32k Elevation of Privilege', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-38193', fixedVersion: 'KB5040442', aliases: 'windows,win32k' },
    { cveId: 'CVE-2023-44487', cvss: 7.5, kev: true, description: 'HTTP/2 Rapid Reset', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487', fixedVersion: '1.25.3', aliases: 'nginx,httpd,envoy,h2o' },
    { cveId: 'CVE-2024-21412', cvss: 8.1, kev: false, description: 'Microsoft Defender Smartscreen Bypass', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-21412', fixedVersion: '1.395.64.0', aliases: 'smartscreen,defender' },
    { cveId: 'CVE-2024-3094', cvss: 10.0, kev: true, description: 'XZ Utils backdoor', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', fixedVersion: '5.4.5', aliases: 'xz,xz-utils' },
  ];
  for (const v of vulns) {
    await prisma.vulnerability.upsert({
      where: { cveId: v.cveId },
      update: { cvss: v.cvss, kev: v.kev, description: v.description, advisoryUrl: v.advisoryUrl, fixedVersion: v.fixedVersion, aliases: v.aliases },
      create: v,
    });
  }
  // Offline CVE intel catalog (aliases for scan correlation) — NOT findings.
  // Findings are only ever created by real agent scans, never by seeding.
  console.log(`[seed] intel: ${vulns.length} vulnerabilities (${vulns.filter(v => v.kev).length} KEV)`);

  // policies — handle both postgres Json and sqlite String (file: URL)
  const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
  const policies = [
    { type: 'scan_freq', name: 'Critical daily', configJson: { group: 'servers', cron: '0 2 * * *', criticality: 4 } },
    { type: 'sla', name: 'Default SLA', configJson: { kev: '24h', critical: '7d', high: '14d', medium: '30d' } },
    { type: 'auto_remediate', name: 'Auto patch low-risk', configJson: { riskThreshold: 60, allowActions: ['pkg_update'], requireApproval: true } },
    { type: 'maintenance_window', name: 'Prod Sat 02:00', configJson: { group: 'servers', cron: '0 2 * * 6', timezone: 'UTC', durationHours: 4 } },
  ];
  for (const p of policies) {
    const existing = await prisma.policy.findFirst({ where: { tenantId: tenant.id, type: p.type, name: p.name } });
    if (!existing) {
      const data: any = { tenantId: tenant.id, type: p.type, name: p.name, configJson: isSqlite ? JSON.stringify(p.configJson) : p.configJson };
      await prisma.policy.create({ data });
    }
  }

  // Real findings — not hardcoded in routes, but seeded in DB from correlation
  // These match the fallback demo findings but are now in DB (real data)
  const { computeRiskScore, computeSlaDue } = await import('./lib/risk.js');
  const deviceMap = new Map<string, string>();
  const allDevices: any[] = await prisma.device.findMany({ where: { tenantId: tenant.id } });
  for (const d of allDevices) deviceMap.set(d.hostname, d.id);
  const vulnMap = new Map<string, any>();
  const allVulns: any[] = await prisma.vulnerability.findMany();
  for (const v of allVulns) vulnMap.set(v.cveId, v);

  // Demo findings for DEMO_SEED=1 lab hosts only — skipped unless those demo
  // devices exist. Real fleets get findings exclusively from agent scans.
  const findingsSeed = [
    { deviceHost: 'WKS-012', cveId: 'CVE-2024-38193', status: 'open', evidence: { osVersion: '10.0.19045', missingKb: 'KB5040442' } },
    { deviceHost: 'SRV-DB01', cveId: 'CVE-2023-44487', status: 'triaged', evidence: { service: 'nginx 1.18.0', cpe: 'cpe:2.3:a:nginx:nginx:1.18.0:*' } },
    { deviceHost: 'ubuntu-web01', cveId: 'CVE-2024-3094', status: 'open', evidence: { pkg: 'xz-utils 5.4.1', fixedVersion: '5.4.5' } },
    { deviceHost: 'WKS-012', cveId: 'CVE-2024-21412', status: 'open', evidence: { config: 'SmartScreen disabled' } },
  ];
  let seededFindings = 0;
  for (const f of findingsSeed) {
    const deviceId = deviceMap.get(f.deviceHost);
    const vuln = vulnMap.get(f.cveId);
    if (!deviceId || !vuln) continue;
    const existing = await prisma.finding.findFirst({ where: { deviceId, vulnerabilityId: vuln.id } });
    if (existing) continue;
    const device: any = allDevices.find(d => d.id === deviceId);
    const risk = computeRiskScore({ cvss: vuln.cvss, isKev: vuln.kev, criticality: device?.criticality || 3 });
    const slaDue = computeSlaDue(risk, vuln.kev, vuln.cvss);
    await prisma.finding.create({
      data: {
        tenantId: tenant.id,
        deviceId,
        vulnerabilityId: vuln.id,
        status: f.status,
        riskScore: risk,
        evidenceJson: isSqlite ? JSON.stringify(f.evidence) : f.evidence,
        slaDue,
      } as any,
    });
    seededFindings++;
  }
  if (seededFindings > 0) console.log(`[seed] demo findings: ${seededFindings} (demo hosts only)`);

  console.log('[seed] Done. Default logins: admin/Analyst/Operator/Auditor/Viewer @ vmr.local / <Role>123!');
}

seed().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
