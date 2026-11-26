import 'dotenv/config';
import { prisma, isDbAvailable } from './lib/prisma.js';
import { findingIndexFields } from './lib/finding-index.js';
import { deriveHostId } from './lib/host-id.js';
import { bootstrapCredentials, formatBootstrapCredentials } from './lib/bootstrap-credentials.js';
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
  try { const { invalidateTenantCache } = await import('./lib/tenant.js'); invalidateTenantCache(); } catch {}
  console.log(`[seed] tenant ${tenant.id} (${tenant.name})`);

  // P1 Task 34: the credentials come from ONE derivation, and in a production
  // deployment they are unique per run (or the operator's own strong
  // VMR_BOOTSTRAP_PASSWORD) — never a value printed in this repository. See
  // lib/bootstrap-credentials.ts. A weak supplied value throws here rather than
  // seeding a SuperAdmin an attacker can guess.
  const credentials = bootstrapCredentials();
  for (const u of credentials.users) {
    // Create-only credentials: an unconditional upsert would silently revert
    // every operator password/role change to the weak defaults on each boot
    // (run-windows.ps1 seeds on every start). Existing rows are left untouched
    // unless the operator explicitly opts in with RESET_DEFAULT_USERS=1.
    const existing = await prisma.user.findUnique({ where: { email: u.email } });
    if (!existing) {
      const hash = bcrypt.hashSync(u.password, 10);
      try {
        await prisma.user.create({
          data: { email: u.email, passwordHash: hash, role: u.role, tenantId: tenant.id },
        });
        console.log(`[seed] user ${u.email} (${u.role}) created`);
      } catch (e: any) {
        // Concurrent double-boot race (two servers seeding at once): the loser
        // hits the email unique constraint — the row exists, nothing to do.
        if (String((e as any)?.code || '') === 'P2002') console.log(`[seed] user ${u.email} exists (concurrent seed) — credentials preserved`);
        else throw e;
      }
    } else if (process.env.RESET_DEFAULT_USERS === '1') {
      // A reset restores the CREDENTIAL FOR THIS DEPLOYMENT MODE, never the
      // published development values: in production that means fresh unique
      // passwords (printed once below), in development the documented dev ones.
      const hash = bcrypt.hashSync(u.password, 10);
      await prisma.user.update({
        where: { email: u.email },
        data: { passwordHash: hash, role: u.role, tenantId: tenant.id },
      });
      console.log(`[seed] user ${u.email} (${u.role}) RESET (RESET_DEFAULT_USERS=1)`);
    } else {
      console.log(`[seed] user ${u.email} exists — credentials preserved (set RESET_DEFAULT_USERS=1 to reset)`);
    }
  }
  // Printed once, and only for the credentials this run actually created. An
  // existing account whose password the operator has since changed is never
  // echoed back here.
  if (credentials.production) console.log(formatBootstrapCredentials(credentials));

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
        await prisma.device.update({ where: { id: dev.id }, data: { hostId: deriveHostId(dev.hostname, dev.id) } });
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

  // No vulnerability seeding — ever. CVE rows are created exclusively by real
  // scanner ingest (trivy auto-upsert in POST /devices|agents/:id/inventory)
  // or by explicit offline intel-bundle import. The scanners do the job.
  console.log('[seed] intel: 0 vulnerabilities seeded (scanner-driven catalog)');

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

  // Demo findings for DEMO_SEED=1 lab hosts ONLY (and only if those demo devices
  // exist). Real fleets get findings exclusively from agent scans — never seeded.
  if (wantDemo) {
    // P3: demo rows go through the canonical derivation too (findingRiskFor),
    // not raw computeRiskScore — same EPSS/exposure defaults as every writer.
    const { findingRiskFor } = await import('./lib/finding-risk.js');
    const deviceMap = new Map<string, string>();
    const allDevices: any[] = await prisma.device.findMany({ where: { tenantId: tenant.id } });
    for (const d of allDevices) deviceMap.set(d.hostname, d.id);
    const vulnMap = new Map<string, any>();
    const allVulns: any[] = await prisma.vulnerability.findMany();
    for (const v of allVulns) vulnMap.set(v.cveId, v);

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
      const { riskScore: risk, slaDue } = findingRiskFor(vuln, device || { criticality: 3 });
      await prisma.finding.create({
        data: {
          tenantId: tenant.id,
          deviceId,
          vulnerabilityId: vuln.id,
          status: f.status,
          riskScore: risk,
          evidenceJson: isSqlite ? JSON.stringify(f.evidence) : f.evidence,
          ...findingIndexFields(f.evidence),
          slaDue,
        } as any,
      });
      seededFindings++;
    }
    if (seededFindings > 0) console.log(`[seed] demo findings: ${seededFindings} (demo hosts only)`);
  }

  console.log(
    credentials.production
      ? '[seed] Done. No default logins exist in a production deployment: use the one-time bootstrap credentials printed above, then change them.'
      : "[seed] Done. Development logins: admin/Analyst/Operator/Auditor/Viewer @ vmr.local / <Role>123! (development only).",
  );
}

seed().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
