import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { reopenCorrelationFinding } from './ingest.js';
import { requireDb } from '../../../tests/require-db.js';

let deviceId = '';
let vulnerabilityId = '';
let tenantId = '';

beforeEach(async () => {
  await requireDb('modules/inventory/risk-deadline.test.ts');
  vi.stubEnv('RISK_MODEL_V2', 'false');
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  tenantId = tenant!.id;
  deviceId = `dev_deadline_${Math.random().toString(36).slice(2, 8)}`;
  vulnerabilityId = `vuln_deadline_${Math.random().toString(36).slice(2, 8)}`;
  await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'deadline-host', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 } });
  await prisma.vulnerability.create({ data: { id: vulnerabilityId, cveId: `CVE-2099-${Date.now()}`, cvss: 7.5, kev: false, fixedVersion: '2.0.0', aliases: 'deadline-pkg' } });
});

afterEach(async () => {
  vi.unstubAllEnvs();
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
  await prisma.vulnerability.delete({ where: { id: vulnerabilityId } }).catch(() => {});
});

describe('inventory recompute deadlines', () => {
  it('reopening a finding recomputes risk but preserves an earlier SLA deadline', async () => {
    const earlier = new Date(Date.now() + 86400000);
    const finding = await prisma.finding.create({ data: { tenantId, deviceId, vulnerabilityId, status: 'verified_fixed', riskScore: 0, slaDue: earlier, evidenceJson: JSON.stringify({ software: { name: 'deadline-pkg', version: '1.0.0' } }) } });
    const device = await prisma.device.findUnique({ where: { id: deviceId } });
    const vuln = await prisma.vulnerability.findUnique({ where: { id: vulnerabilityId } });
    expect(await reopenCorrelationFinding(finding, vuln, { name: 'deadline-pkg', version: '1.0.0' }, device)).toBe(true);
    const after = await prisma.finding.findUnique({ where: { id: finding.id } });
    expect(after!.status).toBe('open');
    expect(after!.riskScore).toBeGreaterThan(0);
    expect(after!.slaDue).toEqual(earlier);
  });
});
