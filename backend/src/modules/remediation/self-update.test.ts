import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'operator@test.local', role: 'Operator', tenantId: 't_default' }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function ensureDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_su_' + tag + '_' + uid(), tenantId: tenant.id, hostname: 'su-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  return dev.id;
}

async function cleanupTasks(ids: string[], deviceId?: string) {
  try { await prisma.remediationTask.deleteMany({ where: { id: { in: ids } } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  if (deviceId) { try { await prisma.device.delete({ where: { id: deviceId } }); } catch {} }
}

// self_update fleet rollout (v2): the agent already executes self_update
// (download + sha-verify + staged swap), but the create allow-list rejected
// the action, so rollout was impossible through the audited pipeline.
describe('self_update task creation (fleet rollout)', () => {
  it('creates a self_update task with binaryUrl + binarySha256', { timeout: 60000 }, async () => {
    if (!(await isDbAvailable())) return;
    const deviceId = await ensureDevice('create');
    const ids: string[] = [];
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'self_update',
        params: { binaryUrl: 'http://vmr:3001/api/v1/agent/download/vmr-agent-linux-amd64', binarySha256: 'a'.repeat(64), reason: 'fleet rollout' },
      });
      expect(c.status).toBe(201);
      ids.push(c.body.task.id);
      expect(c.body.task.status).toBe('pending_approval');
    } finally {
      await cleanupTasks(ids, deviceId);
    }
  });

  it('rejects self_update without binaryUrl/binarySha256 (agent would refuse)', { timeout: 60000 }, async () => {
    if (!(await isDbAvailable())) return;
    const deviceId = await ensureDevice('noval');
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'self_update', params: { reason: 'missing url' },
      });
      expect(c.status).toBe(400);
    } finally {
      await cleanupTasks([], deviceId);
    }
  });
});
