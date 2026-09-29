import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { stdoutIndicatesMissingTool, isToolMissingExit } from '../../lib/auto-verify.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_tool_' + uid(), tenantId: tenant.id, hostname: 'tool-' + uid(), os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 2, group: 'workstations' } as any,
  });
  return { tenant, dev };
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

async function mkDispatched(deviceId: string) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
    deviceId, action: 'pkg_update', params: { pkg: 'tool-probe-pkg', targetVersion: '1.0' },
  });
  expect(c.status).toBe(201);
  const id = c.body.task.id;
  await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', op()).send({});
  await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
  return id as string;
}

describe('TOOL_MISSING server guard', () => {
  it('unit: stdout patterns are tool-missing (case-insensitive)', () => {
    expect(stdoutIndicatesMissingTool(`'winget' is not recognized as an internal or external command`)).toBe(true);
    expect(stdoutIndicatesMissingTool(`winget is not recognized as an internal or external command`)).toBe(true);
    expect(stdoutIndicatesMissingTool(`winget: command not found`)).toBe(true);
    expect(stdoutIndicatesMissingTool(`bash: winget: command not found`)).toBe(true);
    expect(stdoutIndicatesMissingTool(`/usr/bin/apt: No such file or directory`)).toBe(true);
    expect(stdoutIndicatesMissingTool(`No Such File Or Directory: pip3`)).toBe(true);
    expect(stdoutIndicatesMissingTool(`upgraded openssl to 3.0.14`)).toBe(false);
    expect(stdoutIndicatesMissingTool(``)).toBe(false);
    expect(isToolMissingExit(127)).toBe(true);
    expect(isToolMissingExit(0)).toBe(false);
    expect(isToolMissingExit(1)).toBe(false);
  });

  it('coerces exit-0 winget-missing stdout to failed + TOOL_MISSING (persisted + surfaced)', async () => {
        await requireDb('tool-missing');
    const { dev } = await setup();
    try {
      const id = await mkDispatched(dev.id);
      const wingetStdout = `'winget' is not recognized as an internal or external command,\r\noperable program or batch file.`;
      const r = await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', op()).send({
        exitCode: 0, stdout: wingetStdout,
      });
      expect(r.status).toBe(200);
      expect(r.body.task.status).toBe('failed');
      expect(r.body.task.resultJson.errorCode).toBe('TOOL_MISSING');
      expect(String(r.body.task.resultJson.errorDetail || '')).toMatch(/nothing was installed/i);
      const db: any = await prisma.remediationTask.findUnique({ where: { id } });
      const rj: any = typeof db.resultJson === 'string' ? JSON.parse(db.resultJson) : db.resultJson;
      expect(rj.errorCode).toBe('TOOL_MISSING');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('tags exit 127 as TOOL_MISSING even when already failed', async () => {
        await requireDb('tool-missing');
    const { dev } = await setup();
    try {
      const id = await mkDispatched(dev.id);
      const r = await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', op()).send({
        exitCode: 127, stdout: `bash: line 1: winget: command not found`,
      });
      expect(r.status).toBe(200);
      expect(r.body.task.status).toBe('failed');
      expect(r.body.task.resultJson.errorCode).toBe('TOOL_MISSING');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('tags No such file or directory for manager binary as TOOL_MISSING', async () => {
        await requireDb('tool-missing');
    const { dev } = await setup();
    try {
      const id = await mkDispatched(dev.id);
      const r = await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', op()).send({
        exitCode: 0, stdout: `bash: /usr/bin/apt: No such file or directory`,
      });
      expect(r.status).toBe(200);
      expect(r.body.task.status).toBe('failed');
      expect(r.body.task.resultJson.errorCode).toBe('TOOL_MISSING');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('does not flag genuine success stdout', async () => {
        await requireDb('tool-missing');
    const { dev } = await setup();
    try {
      const id = await mkDispatched(dev.id);
      const r = await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', op()).send({
        exitCode: 0, stdout: `upgraded tool-probe-pkg to 1.0`,
      });
      expect(r.status).toBe(200);
      expect(r.body.task.status).toBe('success');
      expect(r.body.task.resultJson.errorCode).toBeUndefined();
    } finally {
      await cleanup(dev.id);
    }
  });
});
