import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../main.js";
import { prisma } from "../lib/prisma.js";
import { requireDb } from '../../tests/require-db.js';
import { sweepBacklogAutoRem } from "../worker/auto-dispatch.js";
import { isKernelPinnedPkg } from "../lib/finding-index.js";

// Round-6 kernel-header purge flow (server half): version-named kernel
// packages cannot be apt-upgraded; the auto trigger + sweep must route them
// to software_remove{purge:true} when the policy allows that action, create
// exactly ONE purge task per superseded package (not one per CVE - the 4,074
// fan-out class), and suppress with an audit when the policy does not allow
// removal.

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
let tenantA = '';
const deviceIds: string[] = [];
const cveIds: string[] = [];

async function linuxDevice() {
  const t = await prisma.tenant.findFirst({ where: { name: 'default' } }); tenantA = t!.id;
  const d: any = await prisma.device.create({ data: { id: 'dev_kp_' + uid(), tenantId: tenantA, hostname: 'kp-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'ft-kp' } as any });
  deviceIds.push(d.id);
  await prisma.agent.create({ data: { deviceId: d.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  return d;
}
async function headerFinding(d: any, cveTag: string, pkg: string) {
  const cve = `CVE-2099-KP${cveTag}${uid().toUpperCase()}`;
  cveIds.push(cve);
  const v: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.0, fixedVersion: '5.15.0-138.148~20.04.1', aliases: `linux,trivy,${pkg}` } as any });
  const f: any = await prisma.finding.create({ data: { tenantId: d.tenantId, deviceId: d.id, vulnerabilityId: v.id, status: 'open', riskScore: 70, evidenceKind: 'trivy', evidenceJson: JSON.stringify({ software: { name: pkg, version: '5.15.0-46.49', vendor: 'debian' }, matchedAlias: true }) } as any });
  return f;
}
async function arm(allow: string[]) {
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
  await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-kp' } } });
  await prisma.policy.create({ data: { tenantId: tenantA, type: 'auto_remediate', name: 'ft-kp-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 50, allowActions: allow, requireApproval: false }) } as any });
}
async function cleanup(d: any) {
  await prisma.remediationTask.deleteMany({ where: { deviceId: d.id } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { deviceId: d.id } }).catch(() => {});
  await prisma.software.deleteMany({ where: { deviceId: d.id } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId: d.id } }).catch(() => {});
  await prisma.device.delete({ where: { id: d.id } }).catch(() => {});
  if (cveIds.length) await prisma.vulnerability.deleteMany({ where: { cveId: { in: cveIds } } }).catch(() => {});
  await prisma.platformSetting.update({ where: { key: 'auto_remediation_enabled' }, data: { value: 'false' } }).catch(() => {});
  await prisma.policy.deleteMany({ where: { type: 'auto_remediate', name: { startsWith: 'ft-kp' } } }).catch(() => {});
  deviceIds.length = 0; cveIds.length = 0;
}

describe('kernel-pinned auto routing', () => {
  it('classifier exported', () => {
    expect(isKernelPinnedPkg('linux-headers-5.15.0-46-generic')).toBe(true);
    expect(isKernelPinnedPkg('linux-modules-extra-6.2.0-39')).toBe(true);
    expect(isKernelPinnedPkg('linux-hwe-5.15-headers-5.15.0-46')).toBe(true); // QA F7.2 split-name shape
    expect(isKernelPinnedPkg('linux-headers-5.15.0-46-generic-hwe-20.04')).toBe(true);
    expect(isKernelPinnedPkg('linux-headers-generic')).toBe(false);
    expect(isKernelPinnedPkg('linux-hwe-tools-5.15')).toBe(false);
    expect(isKernelPinnedPkg('libssl1.1')).toBe(false);
  });

  it('allowActions:[software_remove] only REACHES the reroute (QA F1.1 - was dead code)', async () => {
    await requireDb('worker/kernel-purge.test.ts');
    const d = await linuxDevice();
    const pkg = 'linux-headers-5.15.0-46-generic';
    await prisma.software.create({ data: { deviceId: d.id, name: pkg, version: '5.15.0-46.49', vendor: 'debian' } as any });
    try {
      await arm(['software_remove']); // deliberately WITHOUT pkg_update
      await headerFinding(d, 'SRO', pkg);
      await sweepBacklogAutoRem(Date.now() + 120000);
      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId: d.id } });
      expect(tasks.length).toBe(1);
      expect(tasks[0].action).toBe('software_remove');
    } finally { await cleanup(d); }
  }, 40000);

  it('sweep creates ONE software_remove purge task for the superseded package, not one per CVE', async () => {
    await requireDb('worker/kernel-purge.test.ts');
    const d = await linuxDevice();
    const pkg = 'linux-headers-5.15.0-46-generic';
    await prisma.software.create({ data: { deviceId: d.id, name: pkg, version: '5.15.0-46.49', vendor: 'debian' } as any });
    try {
      await arm(['pkg_update', 'software_remove']);
      await headerFinding(d, 'A', pkg);
      await headerFinding(d, 'B', pkg);
      await headerFinding(d, 'C', pkg);
      await sweepBacklogAutoRem(Date.now() + 120000);
      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId: d.id } });
      expect(tasks.length).toBe(1); // one purge per superseded package
      expect(tasks[0].action).toBe('software_remove');
      const params = typeof tasks[0].paramsJson === 'string' ? JSON.parse(tasks[0].paramsJson) : tasks[0].paramsJson;
      expect(params.pkg).toBe(pkg);
      expect(params.purge).toBe(true);
      expect(tasks[0].targetPkg).toBe(pkg);
      expect(['scheduled', 'pending_approval']).toContain(tasks[0].status);
    } finally { await cleanup(d); }
  }, 40000);

  it('policy without software_remove suppresses instead of queueing a doomed pkg_update', async () => {
    await requireDb('worker/kernel-purge.test.ts');
    const d = await linuxDevice();
    const pkg = 'linux-image-5.4.0-42-generic';
    await prisma.software.create({ data: { deviceId: d.id, name: pkg, version: '5.4.0-42.46', vendor: 'debian' } as any });
    try {
      await arm(['pkg_update']);
      await headerFinding(d, 'D', pkg);
      await sweepBacklogAutoRem(Date.now() + 120000);
      const tasks: any = await prisma.remediationTask.count({ where: { deviceId: d.id } });
      expect(tasks).toBe(0);
    } finally { await cleanup(d); }
  }, 40000);

  it('bulk-create routes kernel fan-out to ONE software_remove purge task (not one per finding)', async () => {
    await requireDb('worker/kernel-purge.test.ts');
    const d = await linuxDevice();
    const pkg = 'linux-headers-5.15.0-46-generic';
    await prisma.software.create({ data: { deviceId: d.id, name: pkg, version: '5.15.0-46.49', vendor: 'debian' } as any });
    try {
      // Arm our own policy: test.db is copied from dev.db, which may carry an
      // auto_remediate policy whose allowActions lacks software_remove — that
      // would silently skip every kernel-pinned row (policy-disallow path).
      await arm(['pkg_update', 'software_remove']);
      const fs: any[] = [];
      for (const tag of ['X', 'Y', 'Z']) fs.push(await headerFinding(d, tag, pkg));
      const token = jwt.sign({ sub: 'test-op-kp', email: 'op-kp@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
      const res = await request(app).post('/api/v1/remediations/bulk-create').set('Authorization', `Bearer ${token}`).send({ findingIds: fs.map((f: any) => f.id) });
      expect(res.status).toBe(200);
      expect(res.body.created?.length).toBe(1);
      expect(res.body.skipped?.length).toBe(2);
      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId: d.id } });
      expect(tasks.length).toBe(1);
      expect(tasks[0].action).toBe('software_remove');
      const params = typeof tasks[0].paramsJson === 'string' ? JSON.parse(tasks[0].paramsJson) : tasks[0].paramsJson;
      expect(params.purge).toBe(true);
      expect(tasks[0].targetPkg).toBe(pkg);
    } finally { await cleanup(d); }
  }, 40000);
});
