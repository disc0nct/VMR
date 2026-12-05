import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

const auth = () => testBearer('Operator');
const created: string[] = [];
const vulnerabilities: string[] = [];
const protectedDue = new Date(Date.now() + 30 * 86400000);

async function createDevice(over: Record<string, unknown> = {}): Promise<any> {
  const res = await request(app).post('/api/v1/devices').set('Authorization', auth()).send({
    hostname: `context-${Math.random().toString(36).slice(2, 8)}`,
    os: 'Linux',
    osVersion: '22.04',
    arch: 'x64',
    criticality: 1,
    ...over,
  });
  expect(res.status).toBe(201);
  created.push(res.body.device.id);
  return res.body.device;
}

function parseAudit(value: any): any {
  return typeof value === 'string' ? JSON.parse(value) : value;
}

beforeEach(async () => {
  await requireDb('modules/inventory/device-context.test.ts');
  vi.stubEnv('RISK_MODEL_V2', 'false');
});

afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  for (const id of created.splice(0)) {
    await prisma.finding.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.remediationTask.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.scan.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.device.delete({ where: { id } }).catch(() => {});
  }
  for (const id of vulnerabilities.splice(0)) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
});

describe('device context API', () => {
  it('exposes nullable tri-state context and the current risk model in list/detail payloads', async () => {
    const device = await createDevice();
    const detail = await request(app).get(`/api/v1/devices/${device.id}`).set('Authorization', auth());
    expect(detail.status).toBe(200);
    expect(detail.body.device).toMatchObject({
      owner: null,
      environment: null,
      internetFacing: null,
      portsAt: null,
      assetExposure: { exposure: 2, internetFacing: false, source: 'observed', listeningPorts: 0, runningServices: 0 },
      riskModel: { enabled: false, version: 'v1' },
    });
    const list = await request(app).get('/api/v1/devices').set('Authorization', auth());
    expect(list.status).toBe(200);
    expect(list.body.devices.find((row: any) => row.id === device.id)).toMatchObject({ owner: null, environment: null, internetFacing: null });
  });

  it('normalizes owner/environment, preserves null/true tri-state and audits before/after', async () => {
    const device = await createDevice();
    const saved = await request(app).put(`/api/v1/devices/${device.id}`).set('Authorization', auth()).send({
      owner: '  Team Ops  ',
      environment: ' PROD ',
      internetFacing: null,
    });
    expect(saved.status).toBe(200);
    expect(saved.body.device).toMatchObject({ owner: 'Team Ops', environment: 'prod', internetFacing: null });
    const audit = await prisma.auditEvent.findFirst({ where: { action: 'device.updated', targetId: device.id } });
    expect(audit).toBeTruthy();
    expect(parseAudit(audit!.beforeJson)).toMatchObject({ owner: null, environment: null, internetFacing: null });
    expect(parseAudit(audit!.afterJson)).toEqual({ owner: 'Team Ops', environment: 'prod', internetFacing: null });

    const exposed = await request(app).put(`/api/v1/devices/${device.id}`).set('Authorization', auth()).send({ internetFacing: true });
    expect(exposed.status).toBe(200);
    expect(exposed.body.device.internetFacing).toBe(true);
    expect(exposed.body.device.assetExposure).toMatchObject({ exposure: 8, internetFacing: true, source: 'operator' });
    const internal = await request(app).put(`/api/v1/devices/${device.id}`).set('Authorization', auth()).send({ internetFacing: false });
    expect(internal.status).toBe(200);
    expect(internal.body.device.internetFacing).toBe(false);
  });

  it.each([
    [{ owner: '   ' }, 'owner'],
    [{ owner: 'x'.repeat(121) }, 'owner'],
    [{ environment: '' }, 'environment'],
    [{ environment: 'Production/Blue' }, 'environment'],
    [{ environment: 'x'.repeat(33) }, 'environment'],
    [{ internetFacing: 'false' }, 'internetFacing'],
    [{ owner: 'team', unknownContext: true }, 'Unrecognized'],
  ])('rejects invalid context without changing the device: %j', async (patch, message) => {
    const device = await createDevice();
    const res = await request(app).put(`/api/v1/devices/${device.id}`).set('Authorization', auth()).send(patch);
    expect(res.status).toBe(400);
    expect(String(res.body.error)).toContain(message);
    const detail = await request(app).get(`/api/v1/devices/${device.id}`).set('Authorization', auth());
    expect(detail.body.device).toMatchObject({ owner: null, environment: null, internetFacing: null });
  });

  it('stamps portsAt only when a ports snapshot is persisted and exposes fresh exposure', async () => {
    const device = await createDevice();
    const first = await request(app).post(`/api/v1/devices/${device.id}/inventory`).set('Authorization', auth()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64', collectors: { services: [{ name: 'cron', status: 'running' }] },
    });
    expect(first.status).toBe(200);
    let detail = await request(app).get(`/api/v1/devices/${device.id}`).set('Authorization', auth());
    expect(detail.body.device.portsAt).toBeNull();

    const withPorts = await request(app).post(`/api/v1/devices/${device.id}/inventory`).set('Authorization', auth()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64', collectors: { ports: [{ port: 443, protocol: 'tcp', state: 'LISTEN', local: '0.0.0.0:443' }] },
    });
    expect(withPorts.status).toBe(200);
    detail = await request(app).get(`/api/v1/devices/${device.id}`).set('Authorization', auth());
    expect(Number.isNaN(new Date(detail.body.device.portsAt).getTime())).toBe(false);
    expect(detail.body.device.assetExposure).toMatchObject({ exposure: 4, listeningPorts: 1, runningServices: 1 });
    const stamped = detail.body.device.portsAt;

    const withoutPorts = await request(app).post(`/api/v1/devices/${device.id}/inventory`).set('Authorization', auth()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64', collectors: {},
    });
    expect(withoutPorts.status).toBe(200);
    detail = await request(app).get(`/api/v1/devices/${device.id}`).set('Authorization', auth());
    expect(detail.body.device.portsAt).toBe(stamped);
  });
});

describe('device context risk recompute', () => {
  it('recomputes only mutable findings when criticality/internet-facing changes under v2 and never pushes a deadline later', async () => {
    vi.stubEnv('RISK_MODEL_V2', 'true');
    const device = await createDevice();
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const vuln = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-${Math.random().toString(36).slice(2, 8).toUpperCase()}`, cvss: 7.5, kev: false } });
    const second = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-${Math.random().toString(36).slice(2, 8).toUpperCase()}`, cvss: 7.5, kev: false } });
    vulnerabilities.push(vuln.id, second.id);
    const earlier = new Date(Date.now() + 86400000);
    const open = await prisma.finding.create({ data: { tenantId: tenant!.id, deviceId: device.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 0, slaDue: earlier } });
    await prisma.finding.create({ data: { tenantId: tenant!.id, deviceId: device.id, vulnerabilityId: second.id, status: 'verified_fixed', riskScore: 5, slaDue: protectedDue } });
    const res = await request(app).put(`/api/v1/devices/${device.id}`).set('Authorization', auth()).send({ criticality: 4, internetFacing: true });
    expect(res.status).toBe(200);
    expect(res.body.riskRecompute).toMatchObject({ status: 'ok', scanned: 1, updated: 1, failed: 0 });
    const after = await prisma.finding.findUnique({ where: { id: open.id } });
    expect(after!.riskScore).toBe(67);
    expect(after!.slaDue).toEqual(earlier);
    const protectedAfter = await prisma.finding.findFirst({ where: { deviceId: device.id, status: 'verified_fixed' } });
    expect(protectedAfter!.riskScore).toBe(5);
    expect(protectedAfter!.slaDue).toEqual(protectedDue);
  });

  it('keeps the context save successful and returns a failure when recompute cannot read findings', async () => {
    vi.stubEnv('RISK_MODEL_V2', 'true');
    const device = await createDevice();
    const spy = vi.spyOn(prisma.finding, 'findMany').mockRejectedValueOnce(new Error('injected recompute read failure'));
    const res = await request(app).put(`/api/v1/devices/${device.id}`).set('Authorization', auth()).send({ internetFacing: true });
    expect(res.status).toBe(200);
    expect(res.body.device.internetFacing).toBe(true);
    expect(res.body.riskRecompute).toMatchObject({ status: 'failed' });
    expect(String(res.body.riskRecompute.error)).toContain('injected recompute read failure');
    spy.mockRestore();
  });

  it('does not recompute when the flag is off', async () => {
    const device = await createDevice();
    const res = await request(app).put(`/api/v1/devices/${device.id}`).set('Authorization', auth()).send({ criticality: 4 });
    expect(res.status).toBe(200);
    expect(res.body.riskRecompute).toBeUndefined();
  });
});
