import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../main.js";
import { prisma, isDbAvailable } from "../lib/prisma.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = (sub?: string) => bearer('Operator', sub);
const uid = () => Math.random().toString(36).slice(2, 8);

// The gate compares the header against Device.certFingerprint (lower-cased, so
// any stable string works as a fixture; 64 hex chars mirrors real sha256 fps).
const FINGERPRINT = 'ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12';

async function createDevice(opts: { fingerprint?: string } = {}) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: {
      id: 'dev_gate_' + uid(), tenantId: tenant.id, hostname: 'gate-test-' + uid(),
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default',
      ...(opts.fingerprint ? { certFingerprint: opts.fingerprint } : {}),
    } as any,
  });
  return dev;
}

async function createTask(deviceId: string) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
    deviceId, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
  });
  expect([200, 201]).toContain(c.status);
  return c.body.task.id as string;
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

describe('agent gate — POST /remediations/:id/result resolves task→device identity', () => {
  it('anonymous POST without fingerprint → 401 and the forged result is not stored', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await createDevice();
    try {
      const taskId = await createTask(dev.id);
      const anon = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .send({ exitCode: 0, stdout: 'forged success evidence', attestationSig: 'ed25519:attacker' });
      expect([401, 403]).toContain(anon.status);
      const got = await request(app).get(`/api/v1/remediations/${taskId}`).set('Authorization', op());
      expect(got.body.task.status).toBe('pending_approval');
      expect(got.body.task.resultJson?.exitCode).toBeUndefined();
    } finally {
      await cleanup(dev.id);
    }
  });

  it('correct X-VMR-Cert-Fingerprint header → 200 (real agent flow preserved)', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await createDevice({ fingerprint: FINGERPRINT });
    try {
      const taskId = await createTask(dev.id);
      const ok = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .set('X-VMR-Cert-Fingerprint', FINGERPRINT)
        .send({ exitCode: 0, stdout: 'upgraded openssl to 3.0.14', attestationSig: 'ed25519:agent-sig' });
      expect(ok.status).toBe(200);
      expect(ok.body.task.status).toBe('success');
      expect(ok.body.task.resultJson.attestation).toBe('agent');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('wrong fingerprint (device exists with a pinned fp) → 401', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await createDevice({ fingerprint: FINGERPRINT });
    try {
      const taskId = await createTask(dev.id);
      const bad = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .set('X-VMR-Cert-Fingerprint', 'ff'.repeat(32))
        .send({ exitCode: 0, stdout: 'spoofed fp' });
      expect([401, 403]).toContain(bad.status);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('operator JWT fallback still accepted (dashboard compat)', async () => {
    if (!(await isDbAvailable())) return;
    const dev = await createDevice();
    try {
      const taskId = await createTask(dev.id);
      const ok = await request(app).post(`/api/v1/remediations/${taskId}/result`)
        .set('Authorization', op())
        .send({ exitCode: 1, stdout: 'attempted upgrade failed' });
      expect(ok.status).toBe(200);
      expect(ok.body.task.status).toBe('failed');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('unknown task id → 404 (no silent fall-through)', async () => {
    if (!(await isDbAvailable())) return;
    const nf = await request(app).post('/api/v1/remediations/t_gate_missing_' + uid() + '/result')
      .send({ exitCode: 0, stdout: 'x' });
    expect(nf.status).toBe(404);
  });
});
