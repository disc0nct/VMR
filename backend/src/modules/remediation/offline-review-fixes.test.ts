import { describe, it, expect, beforeAll, afterEach, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';
import { signCommand } from '../../lib/pki.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { taskIndexFields } from '../../lib/finding-index.js';
import { getPlaybookForTask, offlineBundleParamsError, offlineBundleUrlShapeError } from './routes.js';
import { DOOMED_CODES } from '../../worker/auto-dispatch.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * Review-fix lock tests (offline-package fallback hardening):
 *  S5  getPlaybookForTask has an explicit offline_pkg_install branch
 *  S8  creation requires a pinned targetVersion (non-empty, !== 'latest')
 *  B5  creation + dispatch pin url to this server's bundle URL
 *  B4  upstream fetches never follow redirects (redirect:'manual', 3xx = fail)
 *  S9  bundle download fetch carries a 30s timeout
 *  B7  FALLBACK_BLOCKED is a doomed (fail-honest) auto-dispatch code
 *  NIT offline dpkg/rpm dep-breakage lines flag needsAttention
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
const op = () => `Bearer ${jwt.sign({ sub: 'test-off-op', email: 'off@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const sa = () => `Bearer ${jwt.sign({ sub: 'test-offsa-sa', email: 'offsa@test.local', role: 'SuperAdmin', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

// Pinned test origin: offlineBundleParamsError pins bundle URLs to
// configuredPublicUrl() only (Host and ?serverUrl are attacker-controlled).
// dotenv (via main.js) may load SERVER_URL from backend/.env — override to
// BUNDLE_ORIGIN for this file so create/schedule origin checks are hermetic.
const BUNDLE_ORIGIN = 'http://127.0.0.1:3001';
const QS = `?serverUrl=${encodeURIComponent(BUNDLE_ORIGIN)}`;
// P2: env pins live in beforeAll (not module scope) — under
// fileParallelism:false all files share process.env, so a module-scope pin
// leaks into every file running after this import until afterAll.
let _prevPublicUrl: string | undefined;
let _prevServerUrl: string | undefined;
beforeAll(() => {
  _prevPublicUrl = process.env.VMR_PUBLIC_URL;
  _prevServerUrl = process.env.SERVER_URL;
  process.env.VMR_PUBLIC_URL = BUNDLE_ORIGIN;
  process.env.SERVER_URL = BUNDLE_ORIGIN;
});
const shaFor = (ch: string) => ch.repeat(64);
// WK-012: `POST /remediations` now verifies the pinned bytes are still in the
// content-addressed store, so a fixture that asserts a 201 has to actually stage
// them. `offlinePkgBaseDir()` is derived from `import.meta.url`, never cwd.
const bundleBaseDir = (): string => path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'data', 'offline-pkg');
const stageBundle = (sha: string, body = 'offline-review-fixes fixture bytes'): string => {
  const dir = path.join(bundleBaseDir(), sha);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.deb'), body);
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ sha256: sha, size: body.length, storedAt: new Date().toISOString() }));
  return sha;
};
const bundleParams = (sha: string, extra: any = {}) => ({
  pkg: 'offpkg' + uid().toLowerCase(),
  kind: 'deb',
  sha256: sha,
  url: `${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${sha}`,
  targetVersion: '1.2.3',
  ...extra,
});

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_offrf_${tag}`, tenantId: tenant.id, hostname: `offrf-${tag}`, os: 'Ubuntu', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  return { tenant, dev };
}

async function mkOfflineTaskDirect(tenantId: string, deviceId: string, params: any) {
  const payloadHash = hashPayloadShort(params);
  return prisma.remediationTask.create({
    data: {
      tenantId, deviceId, findingId: null, action: 'offline_pkg_install',
      paramsJson: (isSqliteUrl() ? JSON.stringify(params) : params) as any,
      ...taskIndexFields(params),
      payloadHash, signature: signCommand(payloadHash), status: 'pending_approval', dryRun: false,
    } as any,
  });
}

async function mkOptInPolicy(tenantId: string) {
  return prisma.policy.create({
    data: { tenantId, type: 'auto_remediate', name: 'offrf-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 10, requireApproval: false, allowActions: ['pkg_update', 'offline_pkg_install'], allowThirdPartyFallback: true }) } as any,
  });
}

async function cleanup(devId: string, policyId?: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.delete({ where: { id: devId } }); } catch {}
  if (policyId) { try { await prisma.policy.delete({ where: { id: policyId } }); } catch {} }
}

afterEach(() => {
  try {
    const g: any = globalThis as any;
    if (g.__offrfOrigFetch) {
      g.fetch = g.__offrfOrigFetch;
      delete g.__offrfOrigFetch;
    }
  } catch {}
});

afterAll(() => {
  if (_prevPublicUrl === undefined) delete process.env.VMR_PUBLIC_URL;
  else process.env.VMR_PUBLIC_URL = _prevPublicUrl;
  if (_prevServerUrl === undefined) delete process.env.SERVER_URL;
  else process.env.SERVER_URL = _prevServerUrl;
});

describe('B7: FALLBACK_BLOCKED fails honestly in auto-dispatch', () => {
  it('is a doomed code (no 60s re-audit spin)', () => {
    expect(DOOMED_CODES.has('FALLBACK_BLOCKED')).toBe(true);
    expect(DOOMED_CODES.has('MANAGER_MISSING')).toBe(true);
  });
});

describe('S5: getPlaybookForTask explicit offline branch', () => {
  it('maps offline_pkg_install explicitly, independent of params fallthrough', () => {
    expect(getPlaybookForTask({ action: 'offline_pkg_install', paramsJson: { pkg: 'openssl' } })).toBe('linux_patch.yml');
    // No pkg at all must still resolve explicitly (never application_update fallthrough).
    expect(getPlaybookForTask({ action: 'offline_pkg_install', paramsJson: {} })).toBe('linux_patch.yml');
  });
});

describe('offline bundle URL pin helpers (B5)', () => {
  it('shape rejects open upstream URLs, accepts bundle paths', () => {
    expect(offlineBundleUrlShapeError('https://example.invalid/pool/x_1.0_amd64.deb')).toMatch(/bundle URL/);
    expect(offlineBundleUrlShapeError('not-a-url')).toMatch(/absolute/);
    expect(offlineBundleUrlShapeError(`${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${shaFor('c')}`)).toBeNull();
  });
  it('origin pin uses configured public URL only; Host and ?serverUrl cannot widen it', () => {
    const prevPublic = process.env.VMR_PUBLIC_URL;
    const prevServer = process.env.SERVER_URL;
    try {
      process.env.VMR_PUBLIC_URL = BUNDLE_ORIGIN;
      delete process.env.SERVER_URL;
      const sha = shaFor('d');
      const params = { url: `${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${sha}`, sha256: sha };
      // Host header is attacker-controlled and must be ignored for the pin.
      const withHost = { get: () => 'other.example:3001', query: {}, protocol: 'http' };
      expect(offlineBundleParamsError(params, withHost)).toBeNull();
      // ?serverUrl pointing elsewhere does NOT re-pin a bundle URL that
      // already matches configured origin (the old bypass asserted the inverse).
      const foreignQuery = { get: () => 'x', query: { serverUrl: 'http://evil.example:3001' }, protocol: 'http' };
      expect(offlineBundleParamsError(params, foreignQuery)).toBeNull();
      // ?serverUrl cannot authorize a foreign-origin bundle URL either.
      const evilParams = { url: `http://evil.example:3001/api/v1/agent/offline-pkg/${sha}`, sha256: sha };
      expect(offlineBundleParamsError(evilParams, foreignQuery)).toMatch(/this server/);
      // url hex must equal params sha256.
      expect(offlineBundleParamsError({ ...params, sha256: shaFor('e') }, withHost)).toMatch(/match params sha256/);
      // No configured origin: synthetic worker path is shape + absolute + sha only.
      delete process.env.VMR_PUBLIC_URL;
      delete process.env.SERVER_URL;
      expect(offlineBundleParamsError(params, { get: () => undefined, query: {}, protocol: 'http' })).toBeNull();
    } finally {
      if (prevPublic === undefined) delete process.env.VMR_PUBLIC_URL;
      else process.env.VMR_PUBLIC_URL = prevPublic;
      if (prevServer === undefined) delete process.env.SERVER_URL;
      else process.env.SERVER_URL = prevServer;
    }
  });
});

describe('S8+B5: POST /remediations offline creation validation', () => {
  it("rejects targetVersion 'latest' and missing targetVersion", async () => {
        await requireDb('offline-review-fixes');
    const { dev } = await mkDevice(uid());
    try {
      const sha = shaFor('f');
      const base = { pkg: 'offlib', kind: 'deb', sha256: sha, url: `${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${sha}` };
      const latest = await request(app).post(`/api/v1/remediations${QS}`).set('Authorization', op()).send({
        deviceId: dev.id, action: 'offline_pkg_install', params: { ...base, targetVersion: 'latest' },
      });
      expect(latest.status).toBe(400);
      expect(JSON.stringify(latest.body)).toMatch(/targetVersion/);
      const missing = await request(app).post(`/api/v1/remediations${QS}`).set('Authorization', op()).send({
        deviceId: dev.id, action: 'offline_pkg_install', params: { ...base },
      });
      expect(missing.status).toBe(400);
      expect(JSON.stringify(missing.body)).toMatch(/targetVersion/);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('rejects non-bundle urls and unknown kinds; accepts apk/arch + pinned bundle', async () => {
        await requireDb('offline-review-fixes');
    const { dev } = await mkDevice(uid());
    try {
      const sha = shaFor('0');
      stageBundle(sha);
      const open = await request(app).post(`/api/v1/remediations${QS}`).set('Authorization', op()).send({
        deviceId: dev.id, action: 'offline_pkg_install',
        params: { pkg: 'offlib', kind: 'deb', sha256: sha, url: 'https://example.invalid/pool/offlib_1.0_amd64.deb', targetVersion: '1.0' },
      });
      expect(open.status).toBe(400);
      const badKind = await request(app).post(`/api/v1/remediations${QS}`).set('Authorization', op()).send({
        deviceId: dev.id, action: 'offline_pkg_install',
        params: { pkg: 'offlib', kind: 'exe', sha256: sha, url: `${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${sha}`, targetVersion: '1.0' },
      });
      expect(badKind.status).toBe(400);
      for (const kind of ['apk', 'arch']) {
        const ok = await request(app).post(`/api/v1/remediations${QS}`).set('Authorization', op()).send({
          deviceId: dev.id, action: 'offline_pkg_install',
          params: { pkg: 'offlib', kind, sha256: sha, url: `${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${sha}`, targetVersion: '1.0' },
        });
        expect(ok.status).toBe(201);
      }
      const debSha = stageBundle(shaFor('1'));
      const deb = await request(app).post(`/api/v1/remediations${QS}`).set('Authorization', op()).send({
        deviceId: dev.id, action: 'offline_pkg_install', params: bundleParams(debSha),
      });
      expect(deb.status).toBe(201);
    } finally {
      await cleanup(dev.id);
      for (const s of [shaFor('0'), shaFor('1')]) { try { fs.rmSync(path.join(bundleBaseDir(), s), { recursive: true, force: true }); } catch {} }
    }
  });
});

describe('B5: dispatch refuses non-bundle urls, dispatches pinned bundles', () => {
  it('400 VALIDATION for a foreign url even with fallback opt-in', async () => {
        await requireDb('offline-review-fixes');
    const { tenant, dev } = await mkDevice(uid());
    const pol: any = await mkOptInPolicy(tenant.id);
    try {
      const sha = shaFor('2');
      const task: any = await mkOfflineTaskDirect(tenant.id, dev.id, {
        pkg: 'offevil', kind: 'deb', sha256: sha,
        url: 'https://evil.example/pool/offevil_9.9_amd64.deb', targetVersion: '9.9',
      });
      await request(app).post(`/api/v1/remediations/${task.id}/approve`).set('Authorization', sa()).send({});
      const s = await request(app).post(`/api/v1/remediations/${task.id}/schedule${QS}`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(s.status).toBe(400);
      expect(s.body.code).toBe('VALIDATION');
      const after: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(String(after.status)).not.toBe('dispatched');
    } finally {
      await cleanup(dev.id, pol.id);
    }
  });

  it('pinned bundle + opt-in dispatches through the normal flow', async () => {
        await requireDb('offline-review-fixes');
    const { tenant, dev } = await mkDevice(uid());
    const pol: any = await mkOptInPolicy(tenant.id);
    try {
      const task: any = await mkOfflineTaskDirect(tenant.id, dev.id, bundleParams(shaFor('3')));
      await request(app).post(`/api/v1/remediations/${task.id}/approve`).set('Authorization', sa()).send({});
      const s = await request(app).post(`/api/v1/remediations/${task.id}/schedule${QS}`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(s.status).toBe(200);
      expect(s.body.task.status).toBe('dispatched');
    } finally {
      await cleanup(dev.id, pol.id);
    }
  });
});

describe('NIT: offline dpkg/rpm dep-breakage flags needsAttention', () => {
  it('success with dependency-problems stdout is flagged; clean stdout is not', async () => {
        await requireDb('offline-review-fixes');
    const { tenant, dev } = await mkDevice(uid());
    const pol: any = await mkOptInPolicy(tenant.id);
    try {
      const bad: any = await mkOfflineTaskDirect(tenant.id, dev.id, bundleParams(shaFor('4')));
      await request(app).post(`/api/v1/remediations/${bad.id}/approve`).set('Authorization', sa()).send({});
      const s = await request(app).post(`/api/v1/remediations/${bad.id}/schedule${QS}`).set('Authorization', sa()).send({ windowId: 'immediate', force: true });
      expect(s.status).toBe(200);
      const r = await request(app).post(`/api/v1/remediations/${bad.id}/result`).set('Authorization', sa()).send({
        exitCode: 0,
        stdout: 'Unpacking offpkg (1.2.3) ...\ndpkg: dependency problems prevent configuration of offpkg:\n offpkg depends on libfoo (>= 2); however:\n  Version of libfoo on system is 1.',
      });
      expect(r.status).toBe(200);
      const rj = typeof r.body.task.resultJson === 'string' ? JSON.parse(r.body.task.resultJson) : r.body.task.resultJson;
      expect(rj.needsAttention).toBe('dependency-conflicts');

      const good: any = await mkOfflineTaskDirect(tenant.id, dev.id, bundleParams(shaFor('5')));
      await request(app).post(`/api/v1/remediations/${good.id}/approve`).set('Authorization', sa()).send({});
      // Mutex: the first task finished (success), so the second may dispatch.
      const s2 = await request(app).post(`/api/v1/remediations/${good.id}/schedule${QS}`).set('Authorization', sa()).send({ windowId: 'immediate', force: true, ignoreMutex: true });
      expect(s2.status).toBe(200);
      const r2 = await request(app).post(`/api/v1/remediations/${good.id}/result`).set('Authorization', sa()).send({ exitCode: 0, stdout: 'Unpacking offpkg (1.2.3) ...\nSetting up offpkg (1.2.3) ...' });
      expect(r2.status).toBe(200);
      const rj2 = typeof r2.body.task.resultJson === 'string' ? JSON.parse(r2.body.task.resultJson) : r2.body.task.resultJson;
      expect(rj2.needsAttention).toBeFalsy();
    } finally {
      await cleanup(dev.id, pol.id);
    }
  });
});

describe('B4+S9: fallback-resolve never follows redirects, fetches are bounded', () => {
  it('302 answers 502 with no off-allowlist follow; both fetches use manual+timeout', async () => {
        await requireDb('offline-review-fixes');
    const { tenant, dev } = await mkDevice(uid());
    const seen: any[] = [];
    const g: any = globalThis as any;
    if (!g.__offrfOrigFetch) g.__offrfOrigFetch = g.fetch;
    const BYTES = Buffer.from('BUNDLE-BYTES-REDIRECT-PROBE');
    let calls = 0;
    g.fetch = async (_url: string, init: any = {}) => {
      seen.push({ init });
      calls++;
      // Resolver candidate (first call) serves bytes; the route's second fetch
      // is answered with a redirect — which must be refused, never followed.
      if (calls === 1) {
        return {
          ok: true,
          status: 200,
          headers: { get: (n: string) => (String(n).toLowerCase() === 'content-length' ? String(BYTES.length) : null) },
          arrayBuffer: async () => BYTES,
        };
      }
      return {
        ok: false,
        status: 302,
        headers: { get: () => 'https://evil.example/pool/offredir_1.2.3_amd64.deb' },
        arrayBuffer: async () => Buffer.from('redirect'),
      };
    };
    try {
      const task: any = await prisma.remediationTask.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, action: 'pkg_update',
          paramsJson: (isSqliteUrl() ? JSON.stringify({ pkg: 'offredir', targetVersion: '1.2.3' }) : { pkg: 'offredir', targetVersion: '1.2.3' }) as any,
          payloadHash: `rr-${uid()}`, signature: signCommand(`rr-${uid()}`), status: 'failed', dryRun: false,
          resultJson: (isSqliteUrl() ? JSON.stringify({ exitCode: 100, stdout: 'E: Unable to locate package offredir' }) : { exitCode: 100, stdout: 'E: Unable to locate package offredir' }) as any,
        } as any,
      });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', op()).send({});
      expect(r.status).toBe(502);
      expect(r.body.code).toBe('UPSTREAM_UNAVAILABLE');
      // Resolver fetch (wrapper) + route second fetch: redirect manual + timeout signal.
      expect(seen.length).toBeGreaterThanOrEqual(2);
      for (const s of seen) {
        expect(s.init?.redirect).toBe('manual');
        expect(s.init?.signal instanceof AbortSignal).toBe(true);
      }
    } finally {
      await cleanup(dev.id);
    }
  });

  it('302 from every mirror answers 502 from the resolver (no follow)', async () => {
        await requireDb('offline-review-fixes');
    const { tenant, dev } = await mkDevice(uid());
    const g: any = globalThis as any;
    if (!g.__offrfOrigFetch) g.__offrfOrigFetch = g.fetch;
    g.fetch = async () => ({
      ok: false,
      status: 302,
      headers: { get: () => null },
      arrayBuffer: async () => Buffer.from('redirect'),
    });
    try {
      const task: any = await prisma.remediationTask.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, action: 'pkg_update',
          paramsJson: (isSqliteUrl() ? JSON.stringify({ pkg: 'offredir2', targetVersion: '1.2.3' }) : { pkg: 'offredir2', targetVersion: '1.2.3' }) as any,
          payloadHash: `rr-${uid()}`, signature: signCommand(`rr-${uid()}`), status: 'failed', dryRun: false,
          resultJson: (isSqliteUrl() ? JSON.stringify({ exitCode: 100, stdout: 'E: Unable to locate package offredir2' }) : { exitCode: 100, stdout: 'E: Unable to locate package offredir2' }) as any,
        } as any,
      });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', op()).send({});
      expect(r.status).toBe(502);
      expect(r.body.code).toBe('UPSTREAM_UNAVAILABLE');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('finding-less offline task verifies via agent attestation (not no-finding)', async () => {
        await requireDb('offline-review-fixes');
    const { tenant, dev } = await mkDevice(uid());
    const sha = shaFor('a');
    const params = bundleParams(sha, { pkg: 'offver', targetVersion: '1.2.3' });
    const stdout = 'Setting up offver (1.2.3) ...\n--- installed version offver ---\n1.2.3\nName: offver\nVersion: 1.2.3';
    try {
      const task: any = await mkOfflineTaskDirect(tenant.id, dev.id, params);
      await prisma.remediationTask.update({
        where: { id: task.id },
        data: {
          status: 'success',
          resultJson: (isSqliteUrl() ? JSON.stringify({ exitCode: 0, stdout }) : { exitCode: 0, stdout }) as any,
        } as any,
      });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/verify`).set('Authorization', op()).send({});
      expect(r.status).toBe(200);
      const row: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(String(row.status)).toBe('verified');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('finding-less offline task with older attested version stays failed', async () => {
        await requireDb('offline-review-fixes');
    const { tenant, dev } = await mkDevice(uid());
    const sha = shaFor('b');
    const params = bundleParams(sha, { pkg: 'offver', targetVersion: '1.2.3' });
    const stdout = 'Name: offver\nVersion: 1.0.0';
    try {
      const task: any = await mkOfflineTaskDirect(tenant.id, dev.id, params);
      await prisma.remediationTask.update({
        where: { id: task.id },
        data: {
          status: 'success',
          resultJson: (isSqliteUrl() ? JSON.stringify({ exitCode: 0, stdout }) : { exitCode: 0, stdout }) as any,
        } as any,
      });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/verify`).set('Authorization', op()).send({});
      expect(r.status).toBe(200);
      const row: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      // Definitive non-verdict on a live-state method flips to failed (not
      // verify_failed — that status is scanner-driven; see finalStatus rule).
      expect(String(row.status)).toBe('failed');
    } finally {
      await cleanup(dev.id);
    }
  });
});
