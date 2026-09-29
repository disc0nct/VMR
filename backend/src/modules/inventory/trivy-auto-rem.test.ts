import { describe, it, expect } from "vitest";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { processInventoryJob } from "../inventory/routes.js";

// GAP2 (production readiness 2026-09-15): the auto-remediation trigger lived
// ONLY inside the alias-correlation new-finding branch, so the trivy path -
// the primary real-world CVE source (distro/lockfile scans) - could never
// auto-create a task, and findings created by trivy on an earlier ingest were
// invisible to it forever. The trigger is now shared: discovery via EITHER
// path can auto-remediate under the same gate stack (toggle/breaker/online/
// threshold/dedup/24h-guard/freeze/rings/empty-pkg guard).
const uid = () => Math.random().toString(36).slice(2, 8);
let deviceId = '';
let tenantId = '';
const cveIds: string[] = [];

import { afterAll } from "vitest";
import { requireDb } from '../../../tests/require-db.js';
afterAll(async () => {
  if (!deviceId) return;
  await prisma.remediationTask.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  const vs: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: cveIds } }, select: { id: true } }).catch(() => []);
  if (vs.length) await prisma.vulnerability.deleteMany({ where: { id: { in: vs.map((x) => x.id) } } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
  await autoOff();
});

async function autoOn(requireApproval: boolean) {
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
  await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft3-tri-' } } });
  await prisma.policy.create({ data: { tenantId, type: 'auto_remediate', name: 'ft3-tri-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 50, allowActions: ['pkg_update'], requireApproval }) } as any });
}
async function autoOff() {
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'false' }, update: { value: 'false' } });
  await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft3-tri-' } } }).catch(() => {});
}

describe('trivy-path auto-remediation', () => {
  it('creates+promotes through the shared trigger for a trivy-discovered package', async () => {
        await requireDb('trivy-auto-rem');
    let t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!t) t = await prisma.tenant.create({ data: { name: 'default' } as any });
    tenantId = t.id;
    deviceId = 'dev_tri_' + uid();
    await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'tri-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'default' } as any });
    await prisma.agent.create({ data: { deviceId, version: 'test', status: 'online', lastHeartbeat: new Date() } as any });
    const cve = 'CVE-2099-TRI1' + uid().toUpperCase();
    cveIds.push(cve);
    const pkg = 'tripkg' + uid();
    try {
      await autoOn(false);
      // E3 (round-5): auto pkg_update requires the package to EXIST in the
      // device inventory (a lockfile hit the host cannot apt-install is skipped
      // with an audit, not queued doomed). Software row present => triggers.
      await processInventoryJob(deviceId, {
        hostname: 'tri', os: 'Linux', osVersion: '22.04', arch: 'x64',
        collectors: {
          software: [{ name: pkg, version: '1.0', vendor: 'test' }],
          trivy: [{ cve, pkg, installed: '1.0', fixed: '2.0', cvss: 9.5, severity: 'CRITICAL', target: '/' }],
        },
      });
      const v: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
      expect(v).toBeTruthy();
      const f: any = await prisma.finding.findFirst({ where: { deviceId, vulnerabilityId: v.id } });
      expect(f).toBeTruthy();
      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId } });
      const auto = tasks.filter((x) => x.action === 'pkg_update' && String(x.paramsJson || '').includes(pkg));
      expect(auto.length).toBe(1);
      expect(auto[0].status).toBe('scheduled');
      // finding reflects the queued remediation (S2 granularity on the auto path)
      expect(f.status).toBe('remediation_approved');
      // and the auto-dispatch worker would now finish the job: leave for its own test
    } finally { await autoOff(); }
  }, 30000);

  it('trivy row whose only package identity is a TARGET FILE never spawns a doomed pkg_update', async () => {
        await requireDb('trivy-auto-rem');
    const cve = 'CVE-2099-TRI2' + uid().toUpperCase();
    cveIds.push(cve);
    try {
      await autoOn(false);
      await processInventoryJob(deviceId, {
        hostname: 'tri', os: 'Linux', osVersion: '22.04', arch: 'x64',
        collectors: { trivy: [{ cve, pkg: '', installed: '1.0', fixed: '2.0', cvss: 9.5, target: 'poetry.lock' }] },
      });
      const v: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId, action: 'pkg_update', paramsJson: { contains: 'poetry.lock' } as any } });
      expect(tasks.length).toBe(0);
      // and the empty-package guard audited WHY (operator visibility)
      const sup: any[] = await prisma.auditEvent.findMany({ where: { action: 'remediation.auto_suppressed_recent', afterJson: { contains: cve } as any } });
      expect(sup.some((e) => String((e as any).afterJson).includes('no-package-evidence'))).toBe(true);
      const f: any = await prisma.finding.findFirst({ where: { deviceId, vulnerabilityId: v.id } });
      expect(f.status).toBe('open'); // finding exists, flagged for manual review
    } finally { await autoOff(); }
  }, 30000);

  it('requireApproval=true parks the auto task at pending_approval and leaves the finding open', async () => {
        await requireDb('trivy-auto-rem');
    const cve = 'CVE-2099-TRI3' + uid().toUpperCase();
    cveIds.push(cve);
    const pkg = 'tripkg3' + uid();
    try {
      await autoOn(true);
      await processInventoryJob(deviceId, {
        hostname: 'tri', os: 'Linux', osVersion: '22.04', arch: 'x64',
        collectors: {
          software: [{ name: pkg, version: '1.0', vendor: 'test' }],
          trivy: [{ cve, pkg, installed: '1.0', fixed: '2.0', cvss: 9.5, target: '/' }],
        },
      });
      const v: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId, action: 'pkg_update', paramsJson: { contains: pkg } as any } });
      expect(tasks.length).toBe(1);
      expect(tasks[0].status).toBe('pending_approval');
      const f: any = await prisma.finding.findFirst({ where: { deviceId, vulnerabilityId: v.id } });
      expect(f.status).toBe('open');
    } finally { await autoOff(); }
  }, 30000);
});
