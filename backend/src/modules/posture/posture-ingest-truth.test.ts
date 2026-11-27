/**
 * Posture ingest truthfulness. The agent's counts are claims; the server
 * stores/uses the counts derived from the findings, merges duplicate check
 * rows, and keeps the audit's own instant as the effective time. A delayed
 * report must not regress the device snapshot.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { completeRunningRequests } from './routes.js';

const uid = () => Math.random().toString(36).slice(2, 10);
const USER = 'posture-truth-operator';

let tenantId = '';
let deviceId = '';
let token = '';
const createdRequests: string[] = [];

beforeAll(async () => {
  await requireDb('posture/posture-ingest-truth.test.ts');
  const tenant = await prisma.tenant.create({ data: { name: `posture-truth-${uid()}` } as any });
  tenantId = tenant.id;
  await ensureTestUser(USER, 'Operator', { tenantId });
  token = `Bearer ${testToken({ sub: USER, role: 'Operator', tenantId, ver: 1 })}`;
  const device = await prisma.device.create({
    data: {
      id: `dev_posture_truth_${uid()}`,
      tenantId,
      hostname: 'posture-truth-host',
      os: 'Linux',
      osVersion: '12',
      arch: 'x64',
      criticality: 2,
      group: 'posture-truth',
    } as any,
  });
  deviceId = device.id;
});

afterAll(async () => {
  await prisma.postureFinding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.postureAudit.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.postureAuditRequest.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
  await prisma.user.deleteMany({ where: { id: USER } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: tenantId } }).catch(() => {});
});

function reportBody(overrides: Record<string, unknown> = {}) {
  return {
    tool: 'lynis',
    toolVersion: '3.1.7',
    score: 70,
    passed: 10,
    failed: 0,
    warned: 0,
    auditedAt: new Date(Date.now() - 2 * 3600_000).toISOString(),
    findings: [
      { checkId: 'ssh-7408', title: 'SSH', severity: 'medium', status: 'warn', detail: 'AllowTcpForwarding', suggestion: 'disable forwarding' },
      { checkId: 'SSH-7408', title: 'Weak SSH', severity: 'high', status: 'fail', detail: 'PermitRootLogin', suggestion: 'disable root login' },
    ],
    ...overrides,
  };
}

describe('posture ingest derives its counts and keeps the audit instant', () => {
  it('stores one merged finding and the derived counts, not the agent counts', async () => {
    const auditedAt = new Date(Date.now() - 2 * 3600_000).toISOString();
    const res = await request(app)
      .post(`/api/v1/devices/${deviceId}/posture`)
      .set('Authorization', token)
      .send(reportBody({ failed: 0, warned: 0, auditedAt }));
    expect(res.status, JSON.stringify(res.body)).toBe(200);

    const audit = await prisma.postureAudit.findFirst({
      where: { deviceId },
      orderBy: { createdAt: 'desc' },
      include: { findings: true },
    });
    expect(audit).not.toBeNull();
    expect(audit).toMatchObject({ failedCount: 1, warnedCount: 0, passedCount: 10 });
    expect(new Date(audit!.auditedAt as any).toISOString()).toBe(auditedAt);
    expect(audit!.findings).toHaveLength(1);
    expect(audit!.findings[0]).toMatchObject({ checkId: 'SSH-7408', status: 'fail', severity: 'high' });
    expect(audit!.findings[0].detail).toContain('AllowTcpForwarding');
    expect(audit!.findings[0].detail).toContain('PermitRootLogin');

    const device = await prisma.device.findUnique({ where: { id: deviceId } });
    expect(device?.postureScore).toBe(70);
    expect(new Date(device!.postureAt as any).toISOString()).toBe(auditedAt);
  }, 30000);

  it('keeps a delayed older report out of the device snapshot', async () => {
    const older = new Date(Date.now() - 4 * 3600_000).toISOString();
    const res = await request(app)
      .post(`/api/v1/devices/${deviceId}/posture`)
      .set('Authorization', token)
      .send(reportBody({
        score: 40,
        passed: 5,
        failed: 1,
        warned: 0,
        auditedAt: older,
        findings: [{ checkId: 'OTHER-1', title: 'Other', severity: 'high', status: 'fail' }],
      }));
    expect(res.status, JSON.stringify(res.body)).toBe(200);

    const device = await prisma.device.findUnique({ where: { id: deviceId } });
    expect(device?.postureScore).toBe(70);
    expect(new Date(device!.postureAt as any).toISOString()).not.toBe(older);

    // The report itself is still retained as history: a late delivery is not
    // discarded, it just cannot become the latest state.
    const rows = await prisma.postureAudit.findMany({ where: { deviceId }, orderBy: { createdAt: 'asc' } });
    expect(rows).toHaveLength(2);
    expect(new Date(rows[1].auditedAt as any).toISOString()).toBe(older);
  }, 30000);
});

describe('posture audit request lifecycle', () => {
  afterEach(async () => {
    await prisma.postureAuditRequest.deleteMany({ where: { deviceId } }).catch(() => {});
  });

  it('allows only one live request per device at the database level', async () => {
    const first = await prisma.postureAuditRequest.create({
      data: { deviceId, requestedBy: 'test', status: 'requested' } as any,
    });
    createdRequests.push(first.id);
    await expect(prisma.postureAuditRequest.create({
      data: { deviceId, requestedBy: 'test', status: 'running' } as any,
    })).rejects.toMatchObject({ code: 'P2002' });
  }, 30000);

  it('completes a requested (not just running) request when a fresh report lands', async () => {
    const req = await prisma.postureAuditRequest.create({
      data: { deviceId, requestedBy: 'test', status: 'requested' } as any,
    });
    createdRequests.push(req.id);
    await completeRunningRequests(deviceId, 'audit-test-id');
    const after = await prisma.postureAuditRequest.findUnique({ where: { id: req.id } });
    expect(after?.status).toBe('completed');
    expect(after?.auditId).toBe('audit-test-id');
  }, 30000);
});
