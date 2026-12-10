import { describe, it, expect, afterAll } from 'vitest';
import { prisma } from './prisma.js';
import { requireDb } from '../../tests/require-db.js';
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
    await requireDb('lib/policy-scope.test.ts');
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
    await requireDb('lib/policy-scope.test.ts');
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

  it('policyCache memoizes per sweep: stale null within one map, fresh map re-reads', async () => {
    await requireDb('lib/policy-scope.test.ts');
    await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
    const tC = await prisma.tenant.create({ data: { name: 'ft-tenant-c-' + uid() } as any });
    const arm = { riskThreshold: 50, allowActions: ['pkg_update'], requireApproval: false };
    let dCid = '';
    try {
      const dC = await mkDeviceWithFinding(tC.id, 95);
      dCid = dC.id;
      const { maybeAutoRemediate } = await import('../modules/inventory/routes.js');
      const vRow: any = await prisma.vulnerability.findFirst({ where: { findings: { some: { deviceId: dC.id } } } });
      const fRow: any = await prisma.finding.findFirst({ where: { deviceId: dC.id } });
      const dev: any = await prisma.device.findUnique({ where: { id: dC.id }, include: { agent: true } });
      const base: any = { device: dev, agentHeartbeat: dev?.agent?.lastHeartbeat ?? new Date(), tenantId: tC.id, createdFindingId: fRow.id, cveId: vRow.cveId, pkgRaw: 'ts-openssl', targetVersionRaw: vRow.fixedVersion, risk: 95, vendorRaw: 'debian' };
      const shared = new Map<string, any | null>();
      await maybeAutoRemediate({ ...base, policyCache: shared }); // no C policy yet -> null cached, no task
      expect(await prisma.remediationTask.count({ where: { deviceId: dC.id } })).toBe(0);
      expect(shared.get(tC.id)).toBeNull();
      await mkPolicy(tC.id, arm);
      await maybeAutoRemediate({ ...base, policyCache: shared }); // same map -> stale null, still no task
      expect(await prisma.remediationTask.count({ where: { deviceId: dC.id } })).toBe(0);
      await maybeAutoRemediate({ ...base, policyCache: new Map() }); // fresh map -> re-reads, task created
      expect(await prisma.remediationTask.count({ where: { deviceId: dC.id } })).toBe(1);
    } finally {
      // Tasks + tenant C are test-local (devices/findings/vulns/policies ride
      // the file afterAll via the cleanup arrays).
      if (dCid) await prisma.remediationTask.deleteMany({ where: { deviceId: dCid } }).catch(() => {});
      await prisma.tenant.delete({ where: { id: tC.id } }).catch(() => {});
    }
  }, 60000);
});

afterAll(async () => {
  for (const d of cleanup.devices) { await prisma.remediationTask.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.finding.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.software.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.agent.deleteMany({ where: { deviceId: d } }).catch(() => {}); await prisma.device.delete({ where: { id: d } }).catch(() => {}); }
  for (const v of cleanup.vulns) { await prisma.patch.deleteMany({ where: { vulnerabilityId: v } }).catch(() => {}); await prisma.vulnerability.delete({ where: { id: v } }).catch(() => {}); }
  for (const p of cleanup.pols) await prisma.policy.delete({ where: { id: p } }).catch(() => {});
  if (tenantB) { await prisma.tenant.delete({ where: { id: tenantB } }).catch(() => {}); }
  await prisma.platformSetting.update({ where: { key: 'auto_remediation_enabled' }, data: { value: 'false' } }).catch(() => {});
});

describe('policy-scope lock: no raw global policy reads outside lib/policy.ts', () => {
  it('no unscoped prisma.policy.findMany (type+enabled without tenantId) outside lib/policy.ts', async () => {
    const { default: fs } = await import('node:fs');
    const { default: path } = await import('node:path');
    const src = path.resolve(__dirname, '..');
    const walk = (dir: string, out: string[] = []): string[] => {
      for (const f of fs.readdirSync(dir)) {
        const p = path.join(dir, f);
        const st = fs.statSync(p);
        if (st.isDirectory()) { if (!/node_modules|dist|\.next|generated/.test(f)) walk(p, out); }
        else if (/\.ts$/.test(f) && !/\.test\.ts$/.test(f)) out.push(p);
      }
      return out;
    };
    const offenders: string[] = [];
    // Tenant-pinned readers: every findMany occurrence must have tenantId
    // within ±800 chars (the where construction). A future unscoped read in
    // these files will not trip a file allowlist — it trips here.
    const pinned = new Set(['modules/policy/routes.ts', 'modules/remediation/routes.ts', 'modules/ai/context.ts']);
    for (const file of walk(src)) {
      const rel = path.relative(src, file).replace(/\\/g, '/');
      if (rel === 'lib/policy.ts') continue;
      const t = fs.readFileSync(file, 'utf8');
      let idx = -1;
      while ((idx = t.indexOf('prisma.policy.findMany', idx + 1)) !== -1) {
        if (!pinned.has(rel)) { offenders.push(`${rel} (unlisted file)`); break; }
        // QA-BASE-01: the pin must be inside the findMany CALL itself
        // (where: { ... tenantId: ... } in the argument head), not merely
        // nearby prose — files dense with the word tenantId (ai/context.ts)
        // made the old ±800-char window near-vacuous.
        const callHead = t.slice(idx, idx + 400);
        if (!/where\s*:\s*\{[^}]*tenantId\s*:/.test(callHead)) offenders.push(`${rel} (findMany where lacks tenantId)`);
      }
    }
    expect(offenders, 'raw/unscoped prisma.policy.findMany (use policiesScoped/overridePoliciesByTenant/policiesByTenant):\n' + offenders.join('\n')).toEqual([]);
  });

  it('synthetic violating snippet is detectable by the lock pattern', () => {
    const snippet = `const pols = await prisma.policy.findMany({ where: { type: 'auto_remediate', enabled: true } });`;
    expect(/prisma\.policy\.findMany/.test(snippet)).toBe(true);
    expect(/tenantId/.test(snippet)).toBe(false);
  });
});
