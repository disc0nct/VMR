import { describe, it, expect, afterEach } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = (sub?: string) => bearer('Operator', sub);
const uid = () => Math.random().toString(36).slice(2, 8);

async function createDevice(hostname: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_av_' + uid(), tenantId: tenant.id, hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  return { tenant, dev };
}

async function sweep(deviceId: string, cveIds: string[], settingKey?: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
  if (cveIds.length) await prisma.vulnerability.deleteMany({ where: { cveId: { in: cveIds } } }).catch(() => {});
  if (settingKey) await prisma.platformSetting.deleteMany({ where: { key: settingKey } }).catch(() => {});
}

async function seedVulnFinding(deviceId: string, tenantId: string, tag: string, pkg: string, installed: string, fixed: string) {
  const cve = `CVE-2099-AV${tag}${uid().toUpperCase().slice(0, 4)}`;
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: cve, cvss: 8.1, description: 'auto-verify test fixture', fixedVersion: fixed, aliases: pkg } as any,
  });
  await prisma.software.create({ data: { deviceId, name: pkg, version: installed, vendor: 'test' } as any });
  const finding: any = await prisma.finding.create({
    data: { tenantId, deviceId, vulnerabilityId: vuln.id, status: 'open', riskScore: 70, slaDue: new Date(Date.now() + 86400000) } as any,
  });
  return { vuln, finding, cve };
}

async function mkTask(deviceId: string, findingId: string, pkg: string, target: string) {
  const r = await request(app).post('/api/v1/remediations')
    .set('Authorization', op()).set('Idempotency-Key', 'av-' + uid())
    .send({ deviceId, findingId, action: 'pkg_update', params: { pkg, targetVersion: target } });
  expect(r.status).toBe(201);
  const id = r.body.task.id;
  await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', op()).send({ reason: 'auto-verify test' });
  // skip schedule: patch status straight to success with a plausible result (unit-level)
  await prisma.remediationTask.update({ where: { id }, data: { status: 'success' } as any });
  return id;
}

describe("auto-verify after success", () => {
  // Registry so a mid-test assertion failure can never leak fixture devices
  // (fleet-wide suites like lifecycle summary count every device row).
  const live: { deviceId: string; cves: string[] }[] = [];
  const track = (deviceId: string, cve?: string) => {
    const e = live.find((l) => l.deviceId === deviceId);
    if (e) { if (cve && !e.cves.includes(cve)) e.cves.push(cve); }
    else live.push({ deviceId, cves: cve ? [cve] : [] });
  };
  afterEach(async () => {
    await prisma.platformSetting.deleteMany({ where: { key: 'auto_verify_remediation' } }).catch(() => {});
    while (live.length) {
      const { deviceId, cves } = live.pop()!;
      await sweep(deviceId, cves);
    }
  });

  it("settings toggle defaults ON, PUT validates, GET round-trips", async () => {
    const g1 = await request(app).get('/api/v1/settings').set('Authorization', bearer('SuperAdmin'));
    expect(g1.status).toBe(200);
    // default absent = ON (the user asked for auto-verify; toggle is for opting out)
    expect(g1.body.settings.auto_verify_remediation ?? 'true').toBe('true');
    const bad = await request(app).put('/api/v1/settings').set('Authorization', bearer('SuperAdmin')).send({ key: 'auto_verify_remediation', value: 'banana' });
    expect(bad.status).toBe(400);
    const off = await request(app).put('/api/v1/settings').set('Authorization', bearer('SuperAdmin')).send({ key: 'auto_verify_remediation', value: 'false' });
    expect(off.status).toBe(200);
    const g2 = await request(app).get('/api/v1/settings').set('Authorization', bearer('SuperAdmin'));
    expect(g2.body.settings.auto_verify_remediation).toBe('false');
    const analystPut = await request(app).put('/api/v1/settings').set('Authorization', bearer('Analyst')).send({ key: 'auto_verify_remediation', value: 'true' });
    expect(analystPut.status).toBe(403);
  });

  it("ingest with toggle ON auto-verifies success tasks when inventory shows the fix", async () => {
        await requireDb('auto-verify');
    await request(app).put('/api/v1/settings').set('Authorization', bearer('SuperAdmin')).send({ key: 'auto_verify_remediation', value: 'true' });
    const { tenant, dev } = await createDevice('autover-' + uid());
    track(dev.id);
    const { vuln, finding, cve } = await seedVulnFinding(dev.id, tenant.id, 'A', 'testpkg', '1.0', '2.0');
    const taskId = await mkTask(dev.id, finding.id, 'testpkg', '2.0');
    // inventory arrives showing the FIXED version -> success task should flip to verified, finding to verified_fixed
    const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64',
      collectors: { software: [{ name: 'testpkg', version: '2.0', vendor: 'test' }] },
    });
    expect(r.status).toBe(200);
    const t = await prisma.remediationTask.findUnique({ where: { id: taskId } });
    expect((t as any).status).toBe('verified');
    const f = await prisma.finding.findUnique({ where: { id: finding.id } });
    expect((f as any).status).toBe('verified_fixed');
    track(dev.id, cve);
    await sweep(dev.id, [cve]);
  });

  it("ingest with toggle ON does NOT verify when inventory still shows the vulnerable version", async () => {
        await requireDb('auto-verify');
    await request(app).put('/api/v1/settings').set('Authorization', bearer('SuperAdmin')).send({ key: 'auto_verify_remediation', value: 'true' });
    const { tenant, dev } = await createDevice('autover-' + uid());
    track(dev.id);
    const { vuln, finding, cve } = await seedVulnFinding(dev.id, tenant.id, 'B', 'testpkg', '1.0', '2.0');
    const taskId = await mkTask(dev.id, finding.id, 'testpkg', '2.0');
    const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64',
      collectors: { software: [{ name: 'testpkg', version: '1.0', vendor: 'test' }] },
    });
    expect(r.status).toBe(200);
    const t = await prisma.remediationTask.findUnique({ where: { id: taskId } });
    expect((t as any).status).toBe('success'); // unchanged, awaiting manual verify
    const f = await prisma.finding.findUnique({ where: { id: finding.id } });
    // S2 lifecycle granularity: mkTask APPROVED the task, so the finding now
    // reads remediation_approved (not plain 'open') while verification waits.
    expect((f as any).status).toBe('remediation_approved');
    track(dev.id, cve);
    await sweep(dev.id, [cve]);
  });

  it("ingest with toggle OFF never auto-verifies", async () => {
        await requireDb('auto-verify');
    await request(app).put('/api/v1/settings').set('Authorization', bearer('SuperAdmin')).send({ key: 'auto_verify_remediation', value: 'false' });
    const { tenant, dev } = await createDevice('autover-' + uid());
    track(dev.id);
    const { vuln, finding, cve } = await seedVulnFinding(dev.id, tenant.id, 'C', 'testpkg', '1.0', '2.0');
    const taskId = await mkTask(dev.id, finding.id, 'testpkg', '2.0');
    const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64',
      collectors: { software: [{ name: 'testpkg', version: '2.0', vendor: 'test' }] },
    });
    expect(r.status).toBe(200);
    const t = await prisma.remediationTask.findUnique({ where: { id: taskId } });
    expect((t as any).status).toBe('success');
    track(dev.id, cve);
    await sweep(dev.id, [cve]);
  });

  it("exact-name matcher: lxqt-sudo no longer satisfies a sudo fix (regression)", async () => {
        await requireDb('auto-verify');
    await request(app).put('/api/v1/settings').set('Authorization', bearer('SuperAdmin')).send({ key: 'auto_verify_remediation', value: 'true' });
    const { tenant, dev } = await createDevice('autover-' + uid());
    track(dev.id);
    // device has BOTH sudo (fixed 1.8.31-1ubuntu1.5) and lxqt-sudo (stale 0.14.1-0ubuntu1)
    await prisma.software.create({ data: { deviceId: dev.id, name: 'sudo', version: '1.8.31-1ubuntu1.5', vendor: 'test' } as any });
    await prisma.software.create({ data: { deviceId: dev.id, name: 'lxqt-sudo', version: '0.14.1-0ubuntu1', vendor: 'test' } as any });
    const { vuln, finding, cve } = await seedVulnFinding(dev.id, tenant.id, 'D', 'sudo', '1.8.31-1ubuntu1', '1.8.31-1ubuntu1.2');
    const taskId = await mkTask(dev.id, finding.id, 'sudo', '1.8.31-1ubuntu1.2');
    const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '20.04', arch: 'x64',
      collectors: { software: [
        { name: 'sudo', version: '1.8.31-1ubuntu1.5', vendor: 'test' },
        { name: 'lxqt-sudo', version: '0.14.1-0ubuntu1', vendor: 'test' },
      ] },
    });
    expect(r.status).toBe(200);
    const t = await prisma.remediationTask.findUnique({ where: { id: taskId } });
    expect((t as any).status).toBe('verified'); // must use sudo 1.8.31... row, NOT lxqt-sudo 0.14.1
    track(dev.id, cve);
    await sweep(dev.id, [cve]);
  });
});
