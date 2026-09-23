import { describe, it, expect } from 'vitest';
import { prisma, isDbAvailable } from './prisma.js';
import { verifyPackageFindings } from './auto-verify.js';

/**
 * Single-pass batch verification: one package update evaluates every active
 * finding for that package against its own fix threshold, flips satisfied
 * rows atomically, and leaves higher-threshold CVEs open — no worker queues,
 * no naive resolve-all, no false positives.
 */
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_pbv_${tag}`, tenantId: tenant.id, hostname: `pbv-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  return { tenant, dev };
}

async function mkFinding(tenantId: string, deviceId: string, cve: string, fixed: string | null, pkg: string, status = 'open') {
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 7.5, fixedVersion: fixed } as any });
  const ev = { software: { name: pkg, version: '1.0' } };
  const f: any = await prisma.finding.create({
    data: {
      tenantId, deviceId, vulnerabilityId: vuln.id, status, riskScore: 70,
      evidenceJson: (isSqlite() ? JSON.stringify(ev) : ev) as any,
    } as any,
  });
  return { vuln, finding: f };
}

async function cleanup(devId: string, cves: string[]) {
  try {
    const vulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: cves } }, select: { id: true } });
    if (vulns.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
    }
  } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.delete({ where: { id: devId } }); } catch {}
}

describe('verifyPackageFindings (single-pass batch)', () => {
  it('verifies only thresholds the installed version meets; higher CVEs stay open', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    const cves = [`CVE-2099-PBV1${uid().toUpperCase()}`, `CVE-2099-PBV2${uid().toUpperCase()}`, `CVE-2099-PBV3${uid().toUpperCase()}`];
    const pkg = 'pbvpkg' + uid();
    try {
      await mkFinding(tenant.id, dev.id, cves[0], '2.0', pkg);
      await mkFinding(tenant.id, dev.id, cves[1], '2.5', pkg);
      await mkFinding(tenant.id, dev.id, cves[2], '9.9', pkg);
      const out = await verifyPackageFindings(dev.id, pkg, '2.5', 'debian');
      expect(out.evaluated).toBe(3);
      expect(out.verifiedFindings.length).toBe(2);
      const rows: any[] = await prisma.finding.findMany({ where: { deviceId: dev.id }, include: { vulnerability: true } });
      const byCve: any = Object.fromEntries(rows.map((r: any) => [r.vulnerability.cveId, r.status]));
      expect(byCve[cves[0]]).toBe('verified_fixed');
      expect(byCve[cves[1]]).toBe('verified_fixed');
      expect(byCve[cves[2]]).toBe('open'); // higher threshold stays active
    } finally {
      await cleanup(dev.id, cves);
    }
  }, 30000);

  it('pip prerelease does not verify the final (dialect-aware, no FP)', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    const cve = `CVE-2099-PBV${uid().toUpperCase()}`;
    const pkg = 'pbvpy' + uid();
    try {
      await mkFinding(tenant.id, dev.id, cve, '1.0', pkg);
      const out = await verifyPackageFindings(dev.id, pkg, '1.0rc1', 'pip');
      expect(out.verifiedFindings.length).toBe(0);
      const row: any = await prisma.finding.findFirst({ where: { deviceId: dev.id } });
      expect(String(row.status)).toBe('open');
    } finally {
      await cleanup(dev.id, [cve]);
    }
  }, 30000);

  it('skips non-version targets (null/latest/KB) and settled rows', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    const cves = [`CVE-2099-PBV${uid().toUpperCase()}`, `CVE-2099-PBV${uid().toUpperCase()}`, `CVE-2099-PBV${uid().toUpperCase()}`];
    const pkg = 'pbvskip' + uid();
    try {
      await mkFinding(tenant.id, dev.id, cves[0], null as any, pkg);
      await mkFinding(tenant.id, dev.id, cves[1], 'latest', pkg);
      await mkFinding(tenant.id, dev.id, cves[2], '99.0', pkg, 'dismissed');
      const out = await verifyPackageFindings(dev.id, pkg, '99.0', 'debian');
      expect(out.verifiedFindings.length).toBe(0);
      expect(out.skipped).toBe(2); // null + latest (dismissed never evaluated)
      const rows: any[] = await prisma.finding.findMany({ where: { deviceId: dev.id } });
      expect(rows.every((r: any) => String(r.status) !== 'verified_fixed')).toBe(true);
    } finally {
      await cleanup(dev.id, cves);
    }
  }, 30000);

  it('flips linked success tasks with their findings (no parked success)', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    const cve = `CVE-2099-PBV${uid().toUpperCase()}`;
    const pkg = 'pbvlink' + uid();
    try {
      const { finding } = await mkFinding(tenant.id, dev.id, cve, '2.0', pkg);
      const params = { pkg, targetVersion: '2.0' };
      const task: any = await prisma.remediationTask.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, findingId: finding.id, action: 'pkg_update',
          paramsJson: (isSqlite() ? JSON.stringify(params) : params) as any,
          payloadHash: 'ph', signature: 'sig', status: 'success', dryRun: false,
        } as any,
      });
      const out = await verifyPackageFindings(dev.id, pkg, '2.0', 'debian');
      expect(out.verifiedFindings).toContain(finding.id);
      expect(out.verifiedTasks).toContain(task.id);
      const trow: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(String(trow.status)).toBe('verified');
      const frow: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(String(frow.status)).toBe('verified_fixed');
    } finally {
      await cleanup(dev.id, [cve]);
    }
  }, 30000);

  it('respects the auto_verify_remediation toggle (OFF = no-op)', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    const cve = `CVE-2099-PBV${uid().toUpperCase()}`;
    const pkg = 'pbvtog' + uid();
    let prev: any = null;
    try {
      await mkFinding(tenant.id, dev.id, cve, '2.0', pkg);
      prev = await prisma.platformSetting.findUnique({ where: { key: 'auto_verify_remediation' } });
      await prisma.platformSetting.upsert({
        where: { key: 'auto_verify_remediation' },
        update: { value: 'false' },
        create: { key: 'auto_verify_remediation', value: 'false' } as any,
      });
      const out = await verifyPackageFindings(dev.id, pkg, '2.0', 'debian');
      expect(out.verifiedFindings.length).toBe(0);
      const row: any = await prisma.finding.findFirst({ where: { deviceId: dev.id } });
      expect(String(row.status)).toBe('open');
    } finally {
      try {
        if (prev) await prisma.platformSetting.update({ where: { key: 'auto_verify_remediation' }, data: { value: String(prev.value) } });
        else await prisma.platformSetting.delete({ where: { key: 'auto_verify_remediation' } }).catch(() => {});
      } catch {}
      await cleanup(dev.id, [cve]);
    }
  }, 30000);
});
