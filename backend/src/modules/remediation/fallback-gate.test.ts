import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import fs from "node:fs";
import path from "node:path";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { isSqliteUrl } from "../../lib/db.js";
import { signCommand } from "../../lib/pki.js";
import { hashPayloadShort } from "../../lib/hash.js";
import { taskIndexFields } from "../../lib/finding-index.js";
import { isOfflineFallbackAllowedByConfig, checkOfflineFallbackAllowed } from "../../lib/policy.js";

/**
 * Track D - third-party fallback (offline_pkg_install) policy gate.
 *
 * The offline bundle is third-party bytes: dispatch requires explicit
 * per-tenant opt-in (own auto_remediate policy lists 'offline_pkg_install'
 * in allowActions AND sets config allowThirdPartyFallback=true; default is
 * deny). The gate lives in dispatchTaskCore - the single core shared by the
 * manual schedule route AND the auto-dispatch worker - so fallback can NEVER
 * fire from auto-remediation without opt-in. Refusal is 403 FALLBACK_BLOCKED
 * with a remediation.fallback_blocked audit event; the task row is untouched.
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
const opFor = (tenantId: string) =>
  `Bearer ${jwt.sign({ sub: 'test-fb-op-' + uid(), email: 'fbop@test.local', role: 'Operator', tenantId }, JWT_SECRET, { expiresIn: '1h' })}`;

const BUNDLE_SHA = 'a'.repeat(64);
// Pinned test origin: offlineBundleParamsError pins to configuredPublicUrl()
// only — override dotenv's SERVER_URL so the origin check matches under supertest.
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

const OFFLINE_PARAMS = {
  pkg: 'fb-probe-pkg',
  kind: 'deb',
  sha256: BUNDLE_SHA,
  url: `${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${BUNDLE_SHA}`,
  targetVersion: '2.0',
};

const cleanup: { taskIds: string[]; deviceIds: string[]; policyIds: string[]; tenantIds: string[] } =
  { taskIds: [], deviceIds: [], policyIds: [], tenantIds: [] };

async function mkTenant(): Promise<any> {
  const t: any = await prisma.tenant.create({ data: { name: 'ft-fallback-' + uid() } as any });
  cleanup.tenantIds.push(t.id);
  return t;
}

async function mkDevice(tenantId: string): Promise<any> {
  const d: any = await prisma.device.create({
    data: { id: 'dev_fb_' + uid(), tenantId, hostname: 'fb-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  cleanup.deviceIds.push(d.id);
  return d;
}

async function mkPolicy(tenantId: string, cfg: any): Promise<any> {
  const p: any = await prisma.policy.create({
    data: { tenantId, type: 'auto_remediate', name: 'ft-fb-' + uid(), enabled: true, configJson: JSON.stringify(cfg) } as any,
  });
  cleanup.policyIds.push(p.id);
  return p;
}

// Direct row create: POST /remediations DOES accept offline_pkg_install (the
// create enum includes it), but these rows are normally minted from
// fallback-resolve params — the gate must judge such rows however they
// arrive (direct POST, fallback-resolve params, future auto paths).
async function mkOfflineTask(tenantId: string, deviceId: string): Promise<any> {
  const params = { ...OFFLINE_PARAMS };
  const payloadHash = hashPayloadShort(params);
  const t: any = await prisma.remediationTask.create({
    data: {
      tenantId,
      deviceId,
      findingId: null,
      action: 'offline_pkg_install',
      paramsJson: (isSqliteUrl() ? JSON.stringify(params) : params) as any,
      ...taskIndexFields(params),
      payloadHash,
      signature: signCommand(payloadHash),
      status: 'pending_approval',
      dryRun: false,
    } as any,
  });
  cleanup.taskIds.push(t.id);
  return t;
}

afterAll(async () => {
  if (_prevPublicUrl === undefined) delete process.env.VMR_PUBLIC_URL;
  else process.env.VMR_PUBLIC_URL = _prevPublicUrl;
  if (_prevServerUrl === undefined) delete process.env.SERVER_URL;
  else process.env.SERVER_URL = _prevServerUrl;
  for (const id of cleanup.taskIds) await prisma.remediationTask.deleteMany({ where: { id } }).catch(() => {});
  for (const id of cleanup.policyIds) await prisma.policy.deleteMany({ where: { id } }).catch(() => {});
  for (const id of cleanup.deviceIds) {
    await prisma.remediationTask.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.finding.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.software.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.device.delete({ where: { id } }).catch(() => {});
  }
  for (const id of cleanup.tenantIds) await prisma.tenant.delete({ where: { id } }).catch(() => {});
});

describe('isOfflineFallbackAllowedByConfig (pure, default deny)', () => {
  it('denies empty/missing config', () => {
    expect(isOfflineFallbackAllowedByConfig({}).allowed).toBe(false);
    expect(isOfflineFallbackAllowedByConfig(null).allowed).toBe(false);
    expect(isOfflineFallbackAllowedByConfig(undefined).allowed).toBe(false);
  });
  it('denies when allowActions lacks offline_pkg_install (names the missing half)', () => {
    const v = isOfflineFallbackAllowedByConfig({ allowActions: ['pkg_update'], allowThirdPartyFallback: true });
    expect(v.allowed).toBe(false);
    expect(v.reason).toContain('offline_pkg_install');
  });
  it('denies when the flag is absent/false without the action', () => {
    expect(isOfflineFallbackAllowedByConfig({ allowActions: ['offline_pkg_install'] }).allowed).toBe(false);
    expect(isOfflineFallbackAllowedByConfig({ allowActions: ['offline_pkg_install'], allowThirdPartyFallback: false }).allowed).toBe(false);
    // Exactly true: truthy strings are NOT consent.
    expect(isOfflineFallbackAllowedByConfig({ allowActions: ['offline_pkg_install'], allowThirdPartyFallback: 'true' }).allowed).toBe(false);
  });
  it('allows only with both halves', () => {
    const v = isOfflineFallbackAllowedByConfig({ allowActions: ['pkg_update', 'offline_pkg_install'], allowThirdPartyFallback: true });
    expect(v.allowed).toBe(true);
  });
});

describe('checkOfflineFallbackAllowed (tenant-scoped)', () => {
  it('denies with no own policy; allows with flag+allowAction on the OWN tenant', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const t: any = await mkTenant();
    const denied = await checkOfflineFallbackAllowed(t.id);
    expect(denied.allowed).toBe(false);
    expect(denied.reason).toContain('no enabled auto_remediate policy');
    await mkPolicy(t.id, { riskThreshold: 10, requireApproval: true, allowActions: ['pkg_update'] });
    expect((await checkOfflineFallbackAllowed(t.id)).allowed).toBe(false);
    const t2: any = await mkTenant();
    // Opt-in on ANOTHER tenant must not leak: t1 stays denied.
    await mkPolicy(t2.id, { riskThreshold: 10, requireApproval: true, allowActions: ['offline_pkg_install'], allowThirdPartyFallback: true });
    expect((await checkOfflineFallbackAllowed(t.id)).allowed).toBe(false);
    expect((await checkOfflineFallbackAllowed(t2.id)).allowed).toBe(true);
  }, 30000);
});

describe('dispatchTaskCore fallback gate (HTTP)', () => {
  it('default-deny: 403 FALLBACK_BLOCKED + audit, task untouched', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const t: any = await mkTenant();
    const d: any = await mkDevice(t.id);
    const task: any = await mkOfflineTask(t.id, d.id);
    const auth = opFor(t.id);
    const ap = await request(app).post(`/api/v1/remediations/${task.id}/approve`).set('Authorization', auth).send({});
    expect([200, 201]).toContain(ap.status);
    const s = await request(app).post(`/api/v1/remediations/${task.id}/schedule${QS}`).set('Authorization', auth).send({ windowId: 'immediate', force: true });
    expect(s.status).toBe(403);
    expect(s.body.code).toBe('FALLBACK_BLOCKED');
    expect(String(s.body.error)).toContain('allowThirdPartyFallback');
    const after: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
    expect(String(after.status)).not.toBe('dispatched');
    const ev: any = await (prisma as any).auditEvent.findFirst({ where: { action: 'remediation.fallback_blocked', targetId: task.id } });
    expect(ev).toBeTruthy();
  }, 30000);

  it('opt-in: flag+allowAction dispatches through the normal flow', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const t: any = await mkTenant();
    const d: any = await mkDevice(t.id);
    await mkPolicy(t.id, { riskThreshold: 10, requireApproval: false, allowActions: ['pkg_update', 'offline_pkg_install'], allowThirdPartyFallback: true });
    const task: any = await mkOfflineTask(t.id, d.id);
    const auth = opFor(t.id);
    const ap = await request(app).post(`/api/v1/remediations/${task.id}/approve`).set('Authorization', auth).send({});
    expect([200, 201]).toContain(ap.status);
    const s = await request(app).post(`/api/v1/remediations/${task.id}/schedule${QS}`).set('Authorization', auth).send({ windowId: 'immediate', force: true });
    expect(s.status).toBe(200);
    expect(s.body.task.status).toBe('dispatched');
  }, 30000);

  it('auto path shares the gate: auto-dispatch routes through dispatchTaskCore', async () => {
    const src = fs.readFileSync(path.resolve(__dirname, '../../worker/auto-dispatch.ts'), 'utf8');
    expect(src).toContain('dispatchTaskCore');
  });
});
