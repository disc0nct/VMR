import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { AGENT_MIRROR_TEST_ROOT_ENV, packagesDir } from '../../lib/agent-mirror.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'operator@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

// The staged app is a FIXTURE in a per-run mirror, not a file written into the
// operator's agent/dist/packages (where it was one file's staged package
// becoming another file's input). The stamping under test reads the same
// resolver the serve path does, so the contract is unchanged.
let mirrorRoot = '';
const previousSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
beforeAll(() => {
  mirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-remediation-mirror-'));
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = mirrorRoot;
});
afterAll(() => {
  if (previousSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = previousSeam;
  try { fs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
});

function metaPath() { return path.join(packagesDir(), 'packages-meta.json'); }

async function ensureDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_mirror_' + tag + '_' + uid(), tenantId: tenant.id, hostname: 'mirror-' + tag, os: 'Windows', osVersion: '10', arch: 'x64', criticality: 2, group: 'servers' } as any,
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

// MSI stamping (v2, mirrors the MSU-stamping contract): a pkg_update whose
// package matches a staged mirror app gets msiUrl + msiSha256 baked into the
// signed params, so the agent installs the mirrored bytes with msiexec
// instead of needing winget/choco at all. Unmatched packages keep the
// legacy manager path (params untouched).
describe('pkg_update mirrored-package stamping', () => {
  it('stamps msiUrl + msiSha256 for a staged app', { timeout: 60000 }, async () => {
    await requireDb('package-mirror');
    fs.mkdirSync(packagesDir(), { recursive: true });
    const realMeta = fs.existsSync(metaPath()) ? fs.readFileSync(metaPath(), 'utf8') : null;
    const bytes = 'R8-MIRROR-MSI';
    fs.writeFileSync(path.join(packagesDir(), 'r8mirrorpkg-1.0.msi'), bytes);
    fs.writeFileSync(metaPath(), JSON.stringify({ apps: { r8mirrorpkg: { version: '1.0', file: 'r8mirrorpkg-1.0.msi' } } }));
    const deviceId = await ensureDevice('stamp');
    const ids: string[] = [];
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'pkg_update', params: { pkg: 'r8mirrorpkg', targetVersion: '1.0' },
      });
      expect(c.status).toBe(201);
      ids.push(c.body.task.id);
      const params = c.body.task.paramsJson ?? c.body.task.params;
      expect(String(params.msiUrl)).toMatch(/\/api\/v1\/agent\/packages\/r8mirrorpkg$/);
      expect(params.msiSha256).toBe(crypto.createHash('sha256').update(bytes).digest('hex'));
    } finally {
      await cleanupTasks(ids, deviceId);
      fs.rmSync(path.join(packagesDir(), 'r8mirrorpkg-1.0.msi'), { force: true });
      if (realMeta !== null) fs.writeFileSync(metaPath(), realMeta);
      else fs.rmSync(metaPath(), { force: true });
    }
  });

  it('leaves params untouched for unmirrored packages (legacy path)', { timeout: 60000 }, async () => {
    await requireDb('package-mirror');
    const deviceId = await ensureDevice('nostamp');
    const ids: string[] = [];
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'pkg_update', params: { pkg: 'definitely-not-mirrored-xyz', targetVersion: '9.9' },
      });
      expect(c.status).toBe(201);
      ids.push(c.body.task.id);
      const params = c.body.task.paramsJson ?? c.body.task.params;
      expect(params.msiUrl).toBeUndefined();
      expect(params.msiSha256).toBeUndefined();
    } finally {
      await cleanupTasks(ids, deviceId);
    }
  });
});
