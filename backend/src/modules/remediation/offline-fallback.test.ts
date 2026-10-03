import { describe, it, expect, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
const fpFor = (tag: string) => crypto.createHash('sha256').update(`offline-fallback-${tag}`).digest('hex');
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

function bearer(role: string, sub?: string) {
  const s = sub || `test-${role.toLowerCase()}`;
  return `Bearer ${jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}
const op = () => bearer('Operator');
const viewer = () => bearer('Viewer');

function bundleBaseDir(): string {
  const here = fileURLToPath(import.meta.url);
  return path.resolve(path.dirname(here), '..', '..', '..', 'data', 'offline-pkg');
}

async function mkDevice(os: string, osVersion: string, arch = 'x64', tag = uid()) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const fp = fpFor(tag);
  const dev: any = await prisma.device.create({
    data: { id: `dev_offline_${tag}`, tenantId: tenant.id, hostname: `offline-${tag}`, os, osVersion, arch, criticality: 2, group: 'lab', certFingerprint: fp } as any,
  });
  return { tenant, dev, fp };
}

async function mkTask(deviceId: string, tenantId: string, opts: { status?: string; pkg?: string; targetVersion?: string; result?: any } = {}) {
  const params = { pkg: opts.pkg ?? `offlinepkg${uid().toLowerCase()}`, targetVersion: opts.targetVersion ?? '1.2.3' };
  const payloadHash = `fb-${uid()}`;
  const { signCommand } = await import('../../lib/pki.js');
  const result = opts.result ?? { exitCode: 100, stdout: 'E: Unable to locate package offlinepkg1' };
  return prisma.remediationTask.create({
    data: {
      tenantId, deviceId, action: 'pkg_update',
      paramsJson: (isSqlite() ? JSON.stringify(params) : params) as any,
      payloadHash, signature: signCommand(payloadHash), status: opts.status ?? 'failed', dryRun: false,
      resultJson: (isSqlite() ? JSON.stringify(result) : result) as any,
    } as any,
  });
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

function rmBundleDir(sha: string) {
  try { fs.rmSync(path.join(bundleBaseDir(), sha.toLowerCase()), { recursive: true, force: true }); } catch {}
}

afterEach(() => {
  (globalThis as any).__offlineStub = null;
  vi_unstub();
});
function vi_unstub() {
  try {
    const g: any = globalThis as any;
    if (g.__offlineOrigFetch) {
      g.fetch = g.__offlineOrigFetch;
      delete g.__offlineOrigFetch;
    }
  } catch {}
}
function stubGlobalFetch(bytes: string) {
  const g: any = globalThis as any;
  if (!g.__offlineOrigFetch) g.__offlineOrigFetch = g.fetch;
  const b = Buffer.from(bytes);
  // BE-026: the bundle STAGING path is a STREAM, so the stub must hand the
  // route a real body stream. A stub that only offered `arrayBuffer` would
  // have exercised the whole-buffering shape it is supposed to be evidence
  // against, which is how a test ends up passing for the wrong reason.
  g.fetch = async () => ({
    ok: true,
    status: 200,
    url: 'https://deb.debian.org/debian/pool/x/x.deb',
    headers: { get: (n: string) => (String(n).toLowerCase() === 'content-length' ? String(b.length) : null) },
    body: new ReadableStream({
      start(controller) { controller.enqueue(new Uint8Array(b)); controller.close(); },
    }),
    arrayBuffer: async () => b,
  });
}

describe('POST /remediations/:id/fallback-resolve auth + guards', () => {
  it('no-auth 401, viewer 403 (Operator+ only)', async () => {
        await requireDb('offline-fallback');
    const { tenant, dev } = await mkDevice('Ubuntu', '22.04');
    try {
      const task: any = await mkTask(dev.id, tenant.id);
      const anon = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).send({});
      expect(anon.status).toBe(401);
      const vw = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', viewer()).send({});
      expect(vw.status).toBe(403);
      expect(vw.body.code).toBe('FORBIDDEN');
    } finally {
      await cleanupDevice(dev.id);
    }
  });

  it('failed-only guard: non-failed tasks get 409 and no bundle work happens', async () => {
        await requireDb('offline-fallback');
    const { tenant, dev } = await mkDevice('Ubuntu', '22.04');
    try {
      const pending: any = await mkTask(dev.id, tenant.id, { status: 'pending_approval', result: {} });
      const r = await request(app).post(`/api/v1/remediations/${pending.id}/fallback-resolve`).set('Authorization', op()).send({});
      expect(r.status).toBe(409);
      expect(r.body.code).toBe('CONFLICT');
    } finally {
      await cleanupDevice(dev.id);
    }
  });

  it('locate/version guard: failed tasks without locate signals get 409', async () => {
        await requireDb('offline-fallback');
    const { tenant, dev } = await mkDevice('Ubuntu', '22.04');
    try {
      const generic: any = await mkTask(dev.id, tenant.id, { result: { exitCode: 1, stdout: 'something else broke' } });
      const r = await request(app).post(`/api/v1/remediations/${generic.id}/fallback-resolve`).set('Authorization', op()).send({});
      expect(r.status).toBe(409);
      expect(r.body.code).toBe('CONFLICT');
    } finally {
      await cleanupDevice(dev.id);
    }
  });

  it('SLES returns honest SCC failure (UPSTREAM_UNAVAILABLE, explicit reason)', async () => {
        await requireDb('offline-fallback');
    const { tenant, dev } = await mkDevice('SLES', '15.5', 'x86_64');
    try {
      const task: any = await mkTask(dev.id, tenant.id, { result: { exitCode: 1, stdout: 'No match for argument: openssl' } });
      const before = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', op()).send({});
      expect(r.status).toBe(502);
      expect(r.body.code).toBe('UPSTREAM_UNAVAILABLE');
      expect(String(r.body.error || r.body.reason || '')).toMatch(/SCC/i);
      const after = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      expect(after).toBe(before);
    } finally {
      await cleanupDevice(dev.id);
    }
  });

  it('Alpine pruned branch returns explicit PACKAGE_NOT_MIRRORED', async () => {
        await requireDb('offline-fallback');
    const { tenant, dev } = await mkDevice('Alpine', 'v3.12', 'x86_64');
    try {
      const task: any = await mkTask(dev.id, tenant.id, { result: { exitCode: 1, stdout: 'ERROR: unable to select packages: openssl (no such package)' } });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', op()).send({});
      expect(r.status).toBe(404);
      expect(r.body.code).toBe('PACKAGE_NOT_MIRRORED');
      expect(String(r.body.error || r.body.reason || '')).toMatch(/pruned/i);
    } finally {
      await cleanupDevice(dev.id);
    }
  });
});

describe('fallback-resolve happy path + bundle delivery (stubbed fetch)', () => {
  it('pins bytes content-addressed, returns offline_pkg_install params, serves via device identity; and CREATES the reservation task', async () => {
        await requireDb('offline-fallback');
    const tag = uid();
    const { tenant, dev, fp } = await mkDevice('Ubuntu', '22.04', 'x64', tag);
    const pkg = `offlinepkg${tag.toLowerCase()}`;
    let sha = '';
    stubGlobalFetch(`BUNDLE-FIXTURE-${tag}`);
    try {
      const task: any = await mkTask(dev.id, tenant.id, { pkg, targetVersion: '1.2.3', result: { exitCode: 100, stdout: `E: Unable to locate package ${pkg}` } });
      const before = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', op()).send({});
      expect(r.status).toBe(200);
      expect(r.body.params.pkg).toBe(pkg);
      expect(r.body.params.kind).toBe('deb');
      expect(r.body.params.targetVersion).toBe('1.2.3');
      expect(r.body.params.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(String(r.body.params.url)).toContain('/api/v1/agent/offline-pkg/');
      expect(String(r.body.params.url)).toContain(r.body.params.sha256);
      expect(r.body.bundle.origin).toBeTruthy();
      sha = String(r.body.params.sha256);
      // WK-012, wave 8. This assertion used to be `expect(after).toBe(before)` and
      // the case title said "creates NO task" - it PINNED the window the row is
      // about, because a resolve that created nothing left the sha named by no row
      // for as long as the operator thought, and the GC's reference set is built
      // from tasks. The resolver now creates the `offline_pkg_install` task itself,
      // so the row IS the reservation. The behavioural proof - the real sweeper
      // keeping the bytes this resolve pinned - is
      // src/modules/remediation/wk-012-resolve-reservation.test.ts.
      const after = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      expect(after, 'the resolve created no task, so these bytes are named by nothing while the operator thinks').toBe(before + 1);
      expect(r.body.reservationTaskId, 'the resolve did not report the task it created').toBeTruthy();

      const row: any = await prisma.auditEvent.findFirst({ where: { action: 'remediation.fallback_resolved', targetId: task.id }, orderBy: [{ createdAt: 'desc' }] });
      expect(row).toBeTruthy();

      // Bundle delivery auth: anonymous 401, viewer 403, fingerprint 200.
      const anon = await request(app).get(`/api/v1/agent/offline-pkg/${sha}`);
      expect(anon.status).toBe(401);
      const vw = await request(app).get(`/api/v1/agent/offline-pkg/${sha}`).set('Authorization', viewer());
      expect(vw.status).toBe(403);
      const ok = await request(app).get(`/api/v1/agent/offline-pkg/${sha}`).set('X-VMR-Cert-Fingerprint', fp);
      expect(ok.status).toBe(200);
      expect(ok.headers['x-package-sha256']).toBe(sha);
      expect(Buffer.from(ok.body).toString()).toBe(`BUNDLE-FIXTURE-${tag}`);

      // Unknown bundle -> honest PACKAGE_NOT_MIRRORED (device-authed so the 404 is honest).
      const miss = await request(app).get('/api/v1/agent/offline-pkg/' + '0'.repeat(64)).set('X-VMR-Cert-Fingerprint', fp);
      expect(miss.status).toBe(404);
      expect(miss.body.code).toBe('PACKAGE_NOT_MIRRORED');

      // Malformed digest -> 400.
      const bad = await request(app).get('/api/v1/agent/offline-pkg/nothex').set('X-VMR-Cert-Fingerprint', fp);
      expect(bad.status).toBe(400);
    } finally {
      if (sha) rmBundleDir(sha);
      await cleanupDevice(dev.id);
    }
  });
});
