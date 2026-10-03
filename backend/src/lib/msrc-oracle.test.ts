import { describe, it, expect, afterAll } from 'vitest';
import { prisma } from './prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { evaluateWindowsOs } from './lifecycle-sync.js';

// Round-6 MSRC->KB auto-close, oracle half: a Win7 host carrying the fixing KB
// (agent-reported as windows-kb Software rows) must have its '*' catalog
// finding auto-closed as false_positive (nothing was remediated - the report
// was wrong for this host), while CVEs without mapped/installed KBs stay open.

const uid = () => Math.random().toString(36).slice(2, 8);
let deviceId = '';
const vulnIds: string[] = [];

async function seed() {
  const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
  const dev: any = await prisma.device.create({ data: { id: 'dev_ms_' + uid(), tenantId: t!.id, hostname: 'ms-' + uid(), os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601', arch: 'x64', criticality: 3, group: 'ft-ms' } as any });
  deviceId = dev.id;
  const mk = async (tag: string) => {
    const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-MS${tag}${uid().toUpperCase()}`, cvss: 8.5 } as any });
    vulnIds.push(v.id);
    await prisma.patch.create({ data: { vulnerabilityId: v.id, os: 'windows', pkg: 'windows_7', fixedVersion: '*', source: 'nvd' } as any });
    return v;
  };
  const covered = await mk('A'); // mapped + installed KB
  const mappedButMissing = await mk('B'); // mapped KB not installed
  const unmapped = await mk('C'); // no msrc data at all
  await prisma.patch.create({ data: { vulnerabilityId: covered.id, os: 'windows', pkg: 'windows_7', fixedVersion: 'KB4500327', source: 'msrc' } as any });
  await prisma.patch.create({ data: { vulnerabilityId: mappedButMissing.id, os: 'windows', pkg: 'windows_7', fixedVersion: 'KB9999999', source: 'msrc' } as any });
  await prisma.software.create({ data: { deviceId, name: 'KB4500327', version: '1/1/2020', vendor: 'windows-kb' } as any });
  for (const v of [covered, mappedButMissing, unmapped]) {
    await prisma.finding.create({ data: { tenantId: (await prisma.device.findUnique({ where: { id: deviceId } }))!.tenantId, deviceId, vulnerabilityId: v.id, status: 'open', riskScore: 80, evidenceJson: JSON.stringify({ os: { product: 'windows', release: '7', fullBuild: '6.1.7601.0', fixedBuild: '*', cpe: 'windows_7', source: 'nvd' }, pkg: 'Windows 7 (7601)' }) } as any });
  }
  return { covered, mappedButMissing, unmapped };
}

describe('evaluateWindowsOs KB oracle', () => {
  it('KB-installed windows-os finding auto-closes as false_positive; others stay open', async () => {
    // requireDb() THROWS rather than returning a boolean, so there is no value
    // here a caller could skip on. It is the first statement of the callback, so
    // it is on the unconditional path: a broken or unreachable test database now
    // fails this test instead of reporting it as a pass having asserted nothing.
    await requireDb('msrc-oracle/kb-installed-fp');
    const { covered, mappedButMissing, unmapped } = await seed();
    const r = await evaluateWindowsOs(deviceId);
    expect(r.evaluated).toBe(true);
    const f = (id: string) => prisma.finding.findFirst({ where: { deviceId, vulnerabilityId: id } });
    expect((await f(covered.id))?.status).toBe('false_positive');
    expect((await f(mappedButMissing.id))?.status).toBe('open');
    expect((await f(unmapped.id))?.status).toBe('open');
  }, 30000);
});

afterAll(async () => {
  if (!deviceId) return;
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.software.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { vulnerabilityId: { in: vulnIds } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: { in: vulnIds } } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
});
