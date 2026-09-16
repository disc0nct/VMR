import { describe, it, expect, afterAll } from 'vitest';
import { prisma, isDbAvailable } from './prisma.js';
import { policyScoped, policiesScoped, defaultTenantId } from './policy.js';

// Round-6 (R6-4) regression: policies are TENANT-SCOPED. A permissive
// auto_remediate policy in tenant DEFAULT must not auto-remediate tenant B
// devices (override mode); restrictive freeze/exclusion rows in default DO
// apply to B (union mode). Sweep is the integration surface.

const uid = () => Math.random().toString(36).slice(2, 8);
let tenantB = '';
const cleanup: { devices: string[]; vulns: string[]; pols: string[] } = { devices: [], vulns: [], pols: [] };

async function mkTenantB() {
  const t = await prisma.tenant.create({ data: { name: 'ft-tenant-b-' + uid() } as any });
  tenantB = t.id;
  return tenantB;
}
async function mkPolicy(tenantId: string, cfg: any, type = 'auto_remediate') {
  const p: any = await prisma.policy.create({ data: { tenantId, type, name: 'ft-ts-' + uid(), enabled: true, configJson: JSON.stringify(cfg) } as any });
  cleanup.pols.push(p.id);
  return p;
}
async function mkDeviceWithFinding(tenantId: string, risk: number) {
  const d: any = await prisma.device.create({ data: { id: 'dev_ts_' + uid(), tenantId, hostname: 'ts-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'ft-ts' } as any });
  cleanup.devices.push(d.id);
  await prisma.agent.create({ data: { deviceId: d.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  const cve = 'CVE-2099-' + (String(Date.now()).slice(-5) + uid()).replace(/[^0-9]/g, '7'); // MSRC-compatible digit id
  const v: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.0, fixedVersion: '3.0.9' } as any });
  cleanup.vulns.push(v.id);
  await prisma.software.create({ data: { deviceId: d.id, name: 'ts-openssl', version: '1.0.0', vendor: 'debian' } as any }).catch(() => {});
  await prisma.finding.create({ data: { tenantId, deviceId: d.id, vulnerabilityId: v.id, status: 'open', riskScore: risk, evidenceJson: JSON.stringify({ scanner: 'trivy', pkg: 'ts-openssl', software: { name: 'ts-openssl', version: '1.0.0', vendor: 'debian' } }) } as any });
  return d;
}

describe('R6-4 tenant-scoped policies', () => {
  it('helper semantics: override isolates, union shares default', async () => {
    if (!(await isDbAvailable())) return;
    const dflt = await defaultTenantId();
    await mkTenantB();
    await mkPolicy(dflt!, { riskThreshold: 10, allowActions: ['pkg_update'] });
    // Override: tenant B sees NOTHING (default's permissive policy is not B's).
    expect(await policyScoped('auto_remediate', tenantB)).toBeNull();
    // Default tenant itself still resolves.
    expect(await policyScoped('auto_remediate', dflt)).toBeTruthy();
    // Union: a default freeze IS visible to B (restrictions stay platform-wide).
    await mkPolicy(dflt!, { groups: ['*'] }, 'freeze');
    const frz = await policiesScoped('freeze', tenantB, 'union');
    expect(frz.length).toBeGreaterThanOrEqual(1);
    const frzB = await policiesScoped('freeze', tenantB, 'override');
    expect(frzB.length).toBe(0);
  }, 30000);

  it('trigger gate: default-tenant policy creates no task on tenant-B device; B policy does', async () => {
    if (!(await isDbAvailable())) return;
    const dflt = await defaultTenantId();
    await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
    const arm = { riskThreshold: 50, allowActions: ['pkg_update'], requireApproval: false };
    await mkPolicy(dflt!, arm);
    const dB = await mkDeviceWithFinding(tenantB, 95);
    const { maybeAutoRemediate } = await import('../modules/inventory/routes.js');
    const vRow: any = await prisma.vulnerability.findFirst({ where: { findings: { some: { deviceId: dB.id } } } });
    const fRow: any = await prisma.finding.findFirst({ where: { deviceId: dB.id } });
    const dev: any = await prisma.device.findUnique({ where: { id: dB.id }, include: { agent: true } });
    const ctx = { device: dev, agentHeartbeat: dev?.agent?.lastHeartbeat ?? new Date(), tenantId: tenantB, createdFindingId: fRow.id, cveId: vRow.cveId, pkgRaw: 'ts-openssl', targetVersionRaw: vRow.fixedVersion, risk: 95, vendorRaw: 'debian' };
    await maybeAutoRemediate(ctx); // gate A: default policy exists but is NOT tenant B's
    expect(await prisma.remediationTask.count({ where: { deviceId: dB.id } })).toBe(0);
    await mkPolicy(tenantB, arm);
    await maybeAutoRemediate(ctx); // gate B: own-tenant policy -> task created
    expect(await prisma.remediationTask.count({ where: { deviceId: dB.id } })).toBe(1);
  }, 60000);
});

afterAll(async () => {
  for (const d of cleanup.devices) { await prisma.remediationTask.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.finding.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.software.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.agent.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.device.delete({ where: { id: d } }).catch(() => {}); }
  for (const v of cleanup.vulns) { await prisma.patch.deleteMany({ where: { vulnerabilityId: v } }).catch(() => {}); await prisma.vulnerability.delete({ where: { id: v } }).catch(() => {}); }
  for (const p of cleanup.pols) await prisma.policy.delete({ where: { id: p } }).catch(() => {});
  if (tenantB) { await prisma.tenant.delete({ where: { id: tenantB } }).catch(() => {}); }
  await prisma.platformSetting.update({ where: { key: 'auto_remediation_enabled' }, data: { value: 'false' } }).catch(() => {});
});
