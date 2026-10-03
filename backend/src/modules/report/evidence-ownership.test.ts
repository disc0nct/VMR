import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * P1 Task 5 — evidence ownership is READ, never synthesized.
 *
 * Two boundaries, one rule. Neither may invent an owner:
 *
 *  1. `report/routes.ts findingInTenant` answered a caller-supplied
 *     `(findingId, deviceId)` pair with a fabricated `{id, deviceId, fallback}`
 *     owner whenever the database was unreachable. The write then planted
 *     evidence under another tenant's host, and the read served whatever was
 *     already on disk for that pair. "I could not check" was rendered as
 *     "yes, you own it".
 *
 *  2. `report/evidence.ts findRecordedAttempt` collapsed a command-store
 *     failure and a genuine "no such attempt" into one `null`, so an
 *     unreadable store produced a confident "unverified: names a nonce the
 *     store never issued" row — written into the evidence tree — for a proof
 *     the platform had simply not been able to look at yet.
 *
 * Both now answer an explicit unavailable result and touch nothing.
 *
 * EVIDENCE_ROOT is pinned to a temp dir before `./evidence.js` is imported
 * (it reads the env at module load), which is also why the app is imported
 * dynamically rather than statically.
 */
const uid = () => randomUUID().slice(0, 8);

let evidenceRoot = '';
let app: any;
let storeEvidence: (rec: any) => Promise<any>;
let getEvidenceDiff: (deviceId: string, findingId: string) => Promise<any | null>;

let tenantId = '';
let tenantBId = '';
let deviceId = '';
let deviceBId = '';
let vulnId = '';
let findingId = '';
let findingBId = '';
let operator: string;

/** Files the store would leave under <root>/<device>/<finding>/ if it wrote. */
function evidenceFiles(dev: string, fnd: string): string[] {
  const dir = join(evidenceRoot, dev, fnd);
  return existsSync(dir) ? readdirSync(dir).sort() : [];
}

beforeAll(async () => {
  evidenceRoot = mkdtempSync(join(tmpdir(), 'vmr-evidence-ownership-'));
  process.env.EVIDENCE_ROOT = evidenceRoot;
  const mod: any = await import('./evidence.js');
  storeEvidence = mod.storeEvidence;
  getEvidenceDiff = mod.getEvidenceDiff;
  app = (await import('../../main.js')).app;
    await requireDb('evidence-ownership');

  const existing: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
  const tenant = existing || (await prisma.tenant.create({ data: { name: 'default' } } as any));
  tenantId = String(tenant.id);
  tenantBId = `t_evown_b_${uid()}`;
  await prisma.tenant.upsert({ where: { id: tenantBId }, update: {}, create: { id: tenantBId, name: tenantBId } as any });
  operator = `evown-op-${uid()}`;
  await ensureTestUser(operator, 'Operator', { tenantId });

  deviceId = `dev_evown_${uid()}`;
  deviceBId = `dev_evown_b_${uid()}`;
  await prisma.device.createMany({
    data: [
      { id: deviceId, tenantId, hostname: 'evown-a', os: 'Linux', osVersion: '2099', arch: 'x64' },
      { id: deviceBId, tenantId: tenantBId, hostname: 'evown-b', os: 'Linux', osVersion: '2099', arch: 'x64' },
    ] as any,
  });
  const cve = `CVE-2099-EVOWN${uid().toUpperCase()}`;
  const v: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.1 } as any });
  vulnId = String(v.id);
  findingId = `fnd_evown_${uid()}`;
  findingBId = `fnd_evown_b_${uid()}`;
  await prisma.finding.createMany({
    data: [
      { id: findingId, tenantId, deviceId, vulnerabilityId: vulnId, status: 'open' },
      { id: findingBId, tenantId: tenantBId, deviceId: deviceBId, vulnerabilityId: vulnId, status: 'open' },
    ] as any,
  });
});

afterAll(async () => {
  if (await isDbAvailable()) {
    await prisma.finding.deleteMany({ where: { id: { in: [findingId, findingBId] } } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { id: vulnId } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: { in: [deviceId, deviceBId] } } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: tenantBId } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: operator } }).catch(() => {});
  }
  try { rmSync(evidenceRoot, { recursive: true, force: true }); } catch {}
  vi.restoreAllMocks();
});

/** A shape-valid device result proof, so the store read is actually attempted. */
function shapedProof(dev: string, taskId: string) {
  return {
    taskId,
    deviceId: dev,
    tenantId: null,
    action: 'pkg_update',
    nonce: 'nonce-that-looks-real',
    signature: `ed25519:${'A'.repeat(86)}`,
  };
}

describe('report/evidence.ts: an unreadable command store is unavailable, not a verdict', () => {
  it('storeEvidence reports the store as unavailable and writes NOTHING to the evidence tree', async () => {
        await requireDb('evidence-ownership');
    const taskId = `task-evown-${uid()}`;
    const rec: any = {
      deviceId,
      findingId,
      taskId,
      action: 'pkg_update',
      preJson: { v: 1 },
      postJson: { v: 2 },
      preHash: 'sha256:pre',
      postHash: 'sha256:post',
      createdAt: new Date().toISOString(),
      resultProof: shapedProof(deviceId, taskId),
    };
    const spy = vi.spyOn(prisma.commandNonce, 'findFirst').mockRejectedValue(new Error('command store unreachable'));
    let result: any;
    try {
      result = await storeEvidence(rec);
    } finally {
      spy.mockRestore();
    }
    // An EXPLICIT unavailable result — not a stored row, and not a
    // confident "unverified" verdict about a proof nobody could check.
    expect(result.stored).toBe(false);
    expect(result.code).toBe('EVIDENCE_OWNERSHIP_UNAVAILABLE');
    expect(String(result.reason || '')).toMatch(/store/i);
    // Not one byte landed: pre.json, post.json and diff.json are all absent.
    expect(evidenceFiles(deviceId, findingId)).toEqual([]);
    expect(await getEvidenceDiff(deviceId, findingId)).toBeNull();
  }, 30000);

  it('a readable store that genuinely issued nothing still records an unverified row', async () => {
        await requireDb('evidence-ownership');
    const taskId = `task-evown-absent-${uid()}`;
    const orphan = `fnd_evown_orphan_${uid()}`;
    const result = await storeEvidence({
      deviceId,
      findingId: orphan,
      taskId,
      action: 'pkg_update',
      preJson: { v: 1 },
      postJson: { v: 2 },
      preHash: 'sha256:pre',
      postHash: 'sha256:post',
      createdAt: new Date().toISOString(),
      resultProof: shapedProof(deviceId, taskId),
    } as any);
    expect(result.stored).toBe(true);
    expect(evidenceFiles(deviceId, orphan)).toEqual(['diff.json', 'post.json', 'pre.json']);
    const diff = await getEvidenceDiff(deviceId, orphan);
    expect(diff.verified).toBe(false);
    expect(diff.verifiedReason).toMatch(/store never issued/i);
  }, 30000);
});

describe('report/routes.ts: an unreadable owner is unavailable, never synthesized', () => {
  const hadUrl = 'DATABASE_URL' in process.env;
  const savedUrl = process.env.DATABASE_URL;

  afterAll(() => {
    if (hadUrl) process.env.DATABASE_URL = savedUrl;
    else delete process.env.DATABASE_URL;
  });

  it('an evidence WRITE with no readable tenant store is refused and plants no files', async () => {
        await requireDb('evidence-ownership');
    const fnd = `fnd_evown_nodb_${uid()}`;
    const bearer = `Bearer ${testToken({ sub: operator, role: 'Operator', tenantId })}`;
    delete process.env.DATABASE_URL;
    let write: any;
    let read: any;
    try {
      write = await request(app).post('/api/v1/reports/evidence')
        .set('Authorization', bearer)
        .send({ deviceId, findingId: fnd, preJson: { v: 1 }, postJson: { v: 2 } });
      read = await request(app).get(`/api/v1/reports/evidence/${deviceId}/${fnd}/diff`).set('Authorization', bearer);
    } finally {
      if (hadUrl) process.env.DATABASE_URL = savedUrl;
      else delete process.env.DATABASE_URL;
    }
    // Not 201 with a fabricated owner: the platform could not establish who
    // owns this finding, so it says so instead of inventing an answer.
    expect([404, 503], `write -> ${write.status} ${JSON.stringify(write.body).slice(0, 200)}`).toContain(write.status);
    expect([404, 503], `read -> ${read.status} ${JSON.stringify(read.body).slice(0, 200)}`).toContain(read.status);
    expect(evidenceFiles(deviceId, fnd)).toEqual([]);
  }, 30000);
});
