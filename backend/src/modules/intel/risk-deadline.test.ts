import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { recomputeFindingRisks } from './ingestor.js';
import { requireDb } from '../../../tests/require-db.js';

let deviceId = '';
let vulnerabilityId = '';
let tenantId = '';

beforeEach(async () => {
  await requireDb('modules/intel/risk-deadline.test.ts');
  vi.stubEnv('RISK_MODEL_V2', 'false');
  const tenant = await prisma.tenant.create({ data: { name: `intel-deadline-${Math.random().toString(36).slice(2, 8)}` } });
  tenantId = tenant.id;
  deviceId = `dev_intel_deadline_${Math.random().toString(36).slice(2, 8)}`;
  vulnerabilityId = `vuln_intel_deadline_${Math.random().toString(36).slice(2, 8)}`;
  await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'intel-deadline-host', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 } });
  await prisma.vulnerability.create({ data: { id: vulnerabilityId, cveId: `CVE-2099-${Date.now()}`, cvss: 7.5, kev: false } });
});

afterEach(async () => {
  vi.unstubAllEnvs();
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
  await prisma.vulnerability.delete({ where: { id: vulnerabilityId } }).catch(() => {});
  await prisma.tenant.delete({ where: { id: tenantId } }).catch(() => {});
});

describe('intel recompute deadlines', () => {
  it('tenant-scoped recompute preserves an earlier deadline while updating risk', async () => {
    const earlier = new Date(Date.now() + 86400000);
    const finding = await prisma.finding.create({ data: { tenantId, deviceId, vulnerabilityId, status: 'open', riskScore: 0, slaDue: earlier } });
    const out = await recomputeFindingRisks(tenantId);
    expect(out.recomputed).toBe(1);
    const after = await prisma.finding.findUnique({ where: { id: finding.id } });
    expect(after!.riskScore).toBeGreaterThan(0);
    expect(after!.slaDue).toEqual(earlier);
  });
});
