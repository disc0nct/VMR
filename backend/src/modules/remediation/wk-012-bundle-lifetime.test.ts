/**
 * WK-012, the half the remediation module can close: a task may not be created
 * for an offline bundle whose bytes are gone.
 *
 * THE FILED SEQUENCE, reproduced end to end and then closed:
 *
 *   1. `POST /remediations/:id/fallback-resolve` pins an upstream package into
 *      the content-addressed store and returns `offline_pkg_install` params. It
 *      creates NO task - the operator reviews the params and presses the button.
 *   2. `worker/offline-bundle-gc.ts` builds its reference set from non-terminal
 *      `offline_pkg_install` TASKS. Nothing points at the bundle yet, so it is
 *      invisible to the sweep, and once the TTL is up `rmSync` takes the bytes.
 *   3. The operator now presses the button. `POST /remediations` validates the
 *      params - shape, origin, pinned `targetVersion` - and creates the task.
 *
 *   Before this change step 3 succeeded and produced a task whose agent fetch
 *   404s with `PACKAGE_NOT_MIRRORED` in the middle of an install, hours or days
 *   after an operator was told the fallback had been resolved.
 *
 * WHAT IS ASSERTED, WITH THE CONTROL BESIDE IT IN EACH CASE:
 *   - a bundle that is NOT in the store is refused with `BUNDLE_NOT_MIRRORED`,
 *     no task row is created, and the refusal is audited. The control is the
 *     next case: the same request against a bundle that IS on disk is 201, so
 *     the refusal is about the bytes and not about the request.
 *   - a bundle whose directory exists but whose artifact is ZERO bytes is also
 *     refused: `GET /agent/offline-pkg/:sha` would serve it and the agent would
 *     install an empty file. The control is the non-empty case beside it.
 *   - the refusal names the remedy, because a refusal nobody can act on is not
 *     a safety property.
 *
 * WHAT IS **NOT** CLAIMED HERE: the row stays OPEN. The durable reservation
 * that would close the residual window - between this existence check and the
 * agent's fetch - has to be honoured by the GC's reference set, and
 * `worker/offline-bundle-gc.ts` is not this lane's file. The rename-to-tombstone
 * the row also asks for is in the same file. This test is the create-side half
 * and nothing more.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import request from 'supertest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';

const BUNDLE_ORIGIN = 'http://127.0.0.1:3001';
const QS = `?serverUrl=${encodeURIComponent(BUNDLE_ORIGIN)}`;
const uid = () => Math.random().toString(36).slice(2, 8);

let _prevPublicUrl: string | undefined;
let _prevServerUrl: string | undefined;
let opAuth = '';
const staged: string[] = [];

beforeAll(async () => {
  _prevPublicUrl = process.env.VMR_PUBLIC_URL;
  _prevServerUrl = process.env.SERVER_URL;
  process.env.VMR_PUBLIC_URL = BUNDLE_ORIGIN;
  process.env.SERVER_URL = BUNDLE_ORIGIN;
  const tenantId = (await prisma.tenant.findFirst({ where: { name: 'default' } }) || (await prisma.tenant.create({ data: { name: 'default' } } as any))).id;
  await ensureTestUser('wk012-op', 'Operator', { tenantId });
  opAuth = testBearer('Operator', tenantId, 'wk012-op');
});

afterAll(() => {
  if (_prevPublicUrl === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = _prevPublicUrl;
  if (_prevServerUrl === undefined) delete process.env.SERVER_URL; else process.env.SERVER_URL = _prevServerUrl;
});

afterEach(() => {
  for (const s of staged.splice(0)) {
    try { fs.rmSync(path.join(bundleBaseDir(), s), { recursive: true, force: true }); } catch { /* best effort */ }
  }
});

// Derived from import.meta.url, never cwd: the root vitest config and this
// workspace's config collect the same file, and a cwd-derived path has two
// answers for one file.
function bundleBaseDir(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'data', 'offline-pkg');
}

const shaFor = (ch: string) => ch.repeat(64);

function stage(sha: string, body: string | null): string {
  staged.push(sha);
  const dir = path.join(bundleBaseDir(), sha);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ sha256: sha, size: body ? body.length : 0, storedAt: new Date().toISOString() }));
  if (body !== null) fs.writeFileSync(path.join(dir, 'package.deb'), body);
  return sha;
}

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_wk012_${tag}`, tenantId: tenant.id, hostname: `wk012-${tag}`, os: 'Ubuntu', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  return dev;
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

const params = (sha: string, pkg: string) => ({
  pkg, kind: 'deb', sha256: sha,
  url: `${BUNDLE_ORIGIN}/api/v1/agent/offline-pkg/${sha}`,
  targetVersion: '1.2.3',
});

const create = (deviceId: string, p: any) =>
  request(app).post(`/api/v1/remediations${QS}`).set('Authorization', opAuth)
    .send({ deviceId, action: 'offline_pkg_install', params: p });

describe('WK-012: an offline task may not be created for a bundle that is not there', () => {
  it('REFUSES a bundle the store does not hold, creates no task, and names the remedy', async () => {
    await requireDb('wk-012-bundle-lifetime');
    const tag = uid();
    const dev = await mkDevice(tag);
    try {
      const gone = shaFor('7'); // never staged
      const before = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      const r = await create(dev.id, params(gone, `wk012gone${tag}`));
      expect(r.status, `expected a 409, got ${r.status}: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(409);
      expect(r.body.code).toBe('BUNDLE_NOT_MIRRORED');
      expect(String(r.body.error), 'the refusal offered no remedy').toMatch(/fallback-resolve/);
      const after = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      expect(after, 'a refused create still wrote a task row').toBe(before);
      // A refusal nobody can observe is not a safety property.
      const ev: any[] = await prisma.auditEvent.findMany({ where: { action: 'remediation.offline_bundle_missing' }, select: { targetId: true, afterJson: true } });
      expect(ev.length, 'the refusal was not audited').toBeGreaterThan(0);
      expect(JSON.stringify(ev[0]?.afterJson ?? ''), 'the audit did not name the bundle').toContain(gone);

      // --- POSITIVE CONTROL, IMMEDIATELY AFTER: the same request against a
      // bundle that IS on disk is accepted. Without this the 409 above would be
      // satisfied by a create route that refuses every offline task.
      const present = stage(shaFor('8'), 'wk-012 staged bundle bytes');
      const ok = await create(dev.id, params(present, `wk012ok${tag}`));
      expect(ok.status, `a staged bundle was refused: ${JSON.stringify(ok.body).slice(0, 300)}`).toBe(201);
      const row: any = await prisma.remediationTask.findUnique({ where: { id: String(ok.body.task.id) } });
      const pj = typeof row.paramsJson === 'string' ? JSON.parse(row.paramsJson) : row.paramsJson;
      expect(pj.sha256, 'the created task does not point at the bundle we staged').toBe(present);
    } finally { await cleanup(dev.id); }
  }, 30000);

  it('REFUSES a bundle whose directory exists but whose artifact is empty', async () => {
    await requireDb('wk-012-bundle-lifetime');
    const tag = uid();
    const dev = await mkDevice(tag);
    try {
      // The shape a killed download or a half-restored mirror leaves behind.
      // `GET /agent/offline-pkg/:sha` finds a `package.*` and serves it, so an
      // empty artifact would be INSTALLED rather than refused.
      const empty = stage(shaFor('9'), '');
      const r = await create(dev.id, params(empty, `wk012empty${tag}`));
      expect(r.status, `an empty artifact was accepted: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(409);
      expect(r.body.code).toBe('BUNDLE_NOT_MIRRORED');
      const rows = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
      expect(rows, 'a refused create still wrote a task row').toBe(0);
    } finally { await cleanup(dev.id); }
  }, 30000);

  it('a missing bundle is refused at CREATE, which is where the filed sequence lands', async () => {
    // The row's reproduction, stated as an invariant rather than as a race:
    // whatever happens between the resolver and the create, the create is the
    // last moment the server can see the bytes, so that is where it looks.
    await requireDb('wk-012-bundle-lifetime');
    const tag = uid();
    const dev = await mkDevice(tag);
    try {
      const sha = stage(shaFor('a'), 'bytes that will be swept');
      const shaOk = await create(dev.id, params(sha, `wk012seq${tag}`));
      expect(shaOk.status, 'the staged bundle was refused').toBe(201);
      // GC removes the bundle. The ALREADY-CREATED task is now dangling - that
      // is the residual window, and it belongs to the worker half of this row,
      // which is why the row stays open. What must not happen is a SECOND
      // create against the same missing bytes.
      try { fs.rmSync(path.join(bundleBaseDir(), sha), { recursive: true, force: true }); } catch { /* nothing to sweep */ }
      const after = await create(dev.id, params(sha, `wk012seq2${tag}`));
      expect(after.status, `a create against swept bytes was accepted: ${JSON.stringify(after.body).slice(0, 300)}`).toBe(409);
      expect(after.body.code).toBe('BUNDLE_NOT_MIRRORED');
    } finally { await cleanup(dev.id); }
  }, 30000);
});
