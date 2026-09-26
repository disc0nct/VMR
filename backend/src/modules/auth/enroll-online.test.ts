import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import forge from 'node-forge';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { getEnrollSecret } from '../../lib/vault.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import {
  __resetEnrollLimiterForTests,
  __setEnrollmentFailurePointForTests,
  enrollmentClaimKey,
} from './routes.js';

// P1 Task 4 / BE-007 — single-use, strict, durably acknowledged enrollment.
//
// Before this change the enrollment token was a bearer credential with a
// 15-minute lifetime and NOTHING else: `enrollDevice` minted a fresh
// `dev_xxxxxxx` id on every call, so one captured token could enrol an
// unbounded number of rogue devices, and the CSR was handed straight to
// `issueDeviceCert` with no strength, algorithm or subject check. Worse, the
// whole identity write sat in a `try { ... } catch { /* using stub */ }`, so a
// database failure between the device insert and the agent insert still
// answered 200 with a certificate for a device that did not exist.
//
// Locked here, all through the real `app` and the real Prisma client:
//   1. ONE token, ONE durable identity (concurrent AND sequential replay).
//   2. Invalid CSRs issue nothing and do NOT burn the token.
//   3. device + agent + certificate metadata + audit commit together, or the
//      request fails with a bounded retry reference and leaves nothing behind.
//   4. MFA state is only reported once it is actually persisted.
//
// Test-token discipline (P1 Task 3): the user JWT comes from the shared helper
// (`testBearer`) so it carries `ver` and names a seeded principal; the
// enrollment JWT is signed with the app's own `getEnrollSecret()`.

const op = () => testBearer('Operator');
const uid = () => Math.random().toString(36).slice(2, 10);
const suffix = uid();

// Real self-signed CSR via node-forge (same shape the Go agent posts).
function makeCsr(cn: string, bits = 2048): string {
  const keys = forge.pki.rsa.generateKeyPair(bits);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: 'commonName', value: cn }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

/**
 * A genuine ECDSA PKCS#10 (P-256), assembled by hand.
 *
 * The vendored node-forge build is RSA-only (`pki.ecdsa` is absent), so this
 * fixture cannot be produced with `createCertificationRequest` and the real
 * device agent would never send one either. The CA library cannot represent an
 * EC key at all, so the server must refuse the request outright rather than
 * falling back to "issue whatever the CSR carried" — the observable contract
 * asserted below is: 400, and nothing persisted.
 */
function makeEcCsr(cn: string): string {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki: any = forge.asn1.fromDer(publicKey.export({ type: 'spki', format: 'der' }).toString('binary'));
  const oid = (dotted: string) =>
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(dotted).getBytes());
  const subject = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      oid('2.5.4.3'),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.UTF8, false, cn),
    ]),
  ]);
  const info = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, forge.asn1.integerToDer(0).getBytes()),
    subject,
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      oid('1.2.840.10045.2.1'),
      oid('1.2.840.10045.3.1.7'),
      spki.value[1],
    ]),
    forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, []),
  ]);
  const signature = crypto.sign('sha256', Buffer.from(forge.asn1.toDer(info).getBytes(), 'binary'), {
    key: privateKey,
    dsaEncoding: 'der',
  });
  const csrDer = forge.asn1.toDer(
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      info,
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [oid('1.2.840.10045.4.3.2')]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.BITSTRING, false, `\x00${signature.toString('binary')}`),
    ]),
  ).getBytes();
  const body = Buffer.from(csrDer, 'binary').toString('base64').match(/.{1,64}/g) || [];
  return `-----BEGIN CERTIFICATE REQUEST-----\n${body.join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
}

function enrollToken(tenantId: string, jti: string | null = `jti-${suffix}-${uid()}`): string {
  return jwt.sign({ scope: 'enroll', tenantId, ...(jti ? { jti } : {}) }, getEnrollSecret(), {
    expiresIn: '15m',
  } as any);
}

function enrollBody(token: string, deviceId: string, csr = makeCsr(deviceId), extra: Record<string, any> = {}) {
  return {
    enrollToken: token,
    csr,
    deviceId,
    hostname: `host-${deviceId}`,
    os: 'Linux',
    osVersion: '22.04',
    arch: 'x64',
    ...extra,
  };
}
const postEnroll = (body: any) => request(app).post('/api/v1/auth/enroll').send(body);

const TENANT = `tenant-enroll-claim-${suffix}`;
const OTHER_TENANT = `tenant-enroll-other-${suffix}`;
let deviceA = `dev-claim-a-${suffix}`;
let deviceB = `dev-claim-b-${suffix}`;
let otherDevice = `dev-claim-foreign-${suffix}`;
const createdDevices = new Set<string>();

async function cleanupDevice(deviceId: string) {
  try { await prisma.deviceResultKey.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

beforeEach(async () => {
  // The 10/5min enroll IP bucket is process-global and shared with the EST
  // route; reset it so this file's many enrollments are order-independent.
  __resetEnrollLimiterForTests();
  __setEnrollmentFailurePointForTests(null);
  if (!(await isDbAvailable())) return;
  deviceA = `dev-claim-a-${suffix}-${uid()}`;
  deviceB = `dev-claim-b-${suffix}-${uid()}`;
  otherDevice = `dev-claim-foreign-${suffix}-${uid()}`;
  for (const id of [TENANT, OTHER_TENANT]) {
    await prisma.tenant.upsert({ where: { id }, update: {}, create: { id, name: id } });
  }
});

afterEach(async () => {
  __setEnrollmentFailurePointForTests(null);
  vi.restoreAllMocks();
  if (!(await isDbAvailable())) return;
  const ids = [...createdDevices];
  // Claims first: they reference the devices by id and nothing else.
  if (ids.length) await prisma.enrollmentClaim.deleteMany({ where: { deviceId: { in: ids } } }).catch(() => {});
  for (const id of ids) await cleanupDevice(id);
  createdDevices.clear();
  await prisma.enrollmentClaim.deleteMany({ where: { OR: [{ tenantId: TENANT }, { tenantId: OTHER_TENANT }] } });
  await prisma.tenant.deleteMany({ where: { id: { in: [TENANT, OTHER_TENANT] } } }).catch(() => {});
});

describe('strict one-time enrollment', () => {
  it('atomically consumes one signed enrollment token under concurrency', async () => {
    if (!(await isDbAvailable())) return;
    const token = enrollToken(TENANT);
    createdDevices.add(deviceA);
    createdDevices.add(deviceB);
    const [first, second] = await Promise.all([
      postEnroll(enrollBody(token, deviceA)),
      postEnroll(enrollBody(token, deviceB)),
    ]);
    expect([first.status, second.status].sort()).toEqual([200, 409]);

    // Exactly ONE durable identity exists for the one token, and the claim row
    // that records the consumption is the single row the transaction committed.
    expect(await prisma.device.count({ where: { tenantId: TENANT } })).toBe(1);
    const claims = await prisma.enrollmentClaim.findMany({ where: { jtiHash: enrollmentClaimKey(token) } });
    expect(claims).toHaveLength(1);
    expect(claims[0].consumedAt).toBeInstanceOf(Date);
    expect(String(claims[0].tenantId)).toBe(TENANT);
    // The claim points at the device that actually committed, not at the loser.
    const winner = first.status === 200 ? deviceA : deviceB;
    expect(String(claims[0].deviceId)).toBe(winner);
    const committed = await prisma.device.findUnique({ where: { id: winner } });
    expect(committed?.certFingerprint).toBeTruthy();
    // The losing request must not have left a half-written identity behind.
    const loser = first.status === 200 ? deviceB : deviceA;
    expect(await prisma.device.count({ where: { id: loser } })).toBe(0);
    expect(await prisma.agent.count({ where: { deviceId: loser } })).toBe(0);
  }, 60000);

  it('refuses a sequential replay of the same token', async () => {
    if (!(await isDbAvailable())) return;
    const token = enrollToken(TENANT);
    createdDevices.add(deviceA);
    createdDevices.add(deviceB);
    const first = await postEnroll(enrollBody(token, deviceA));
    expect(first.status).toBe(200);
    const replay = await postEnroll(enrollBody(token, deviceB));
    expect(replay.status).toBe(409);
    expect(replay.body.deviceId).toBeUndefined();
    expect(await prisma.device.count({ where: { tenantId: TENANT } })).toBe(1);
  }, 60000);

  it('returns the same committed device for a controlled retry of one token', async () => {
    if (!(await isDbAvailable())) return;
    const token = enrollToken(TENANT);
    createdDevices.add(deviceA);
    const first = await postEnroll(enrollBody(token, deviceA));
    expect(first.status).toBe(200);
    // A retry that re-presents the SAME identity is idempotent, not a conflict:
    // the device never loses the ability to finish an enrollment whose first
    // response was lost in transit.
    const retry = await postEnroll(enrollBody(token, deviceA));
    expect(retry.status).toBe(200);
    expect(retry.body.deviceId).toBe(first.body.deviceId);
    expect(await prisma.device.count({ where: { tenantId: TENANT } })).toBe(1);
    expect(await prisma.enrollmentClaim.count({ where: { jtiHash: enrollmentClaimKey(token) } })).toBe(1);
  }, 60000);

  it('never persists the enrollment token itself', async () => {
    if (!(await isDbAvailable())) return;
    const jti = `jti-secret-${suffix}-${uid()}`;
    const token = enrollToken(TENANT, jti);
    createdDevices.add(deviceA);
    const res = await postEnroll(enrollBody(token, deviceA));
    expect(res.status).toBe(200);
    const claim: any = await prisma.enrollmentClaim.findFirst({ where: { tenantId: TENANT } });
    expect(claim).not.toBeNull();
    // The key is a digest, and neither the bearer nor the raw jti is anywhere
    // in the row: a database read cannot be replayed as a credential.
    expect(claim.jtiHash).toMatch(/^[0-9a-f]{64}$/);
    expect(claim.jtiHash).toBe(enrollmentClaimKey(token));
    expect(JSON.stringify(claim)).not.toContain(jti);
    expect(JSON.stringify(claim)).not.toContain(token);
  }, 60000);

  it('keeps a token without a jti single-use as well', async () => {
    if (!(await isDbAvailable())) return;
    const token = enrollToken(TENANT, null);
    createdDevices.add(deviceA);
    createdDevices.add(deviceB);
    const first = await postEnroll(enrollBody(token, deviceA));
    expect(first.status).toBe(200);
    const replay = await postEnroll(enrollBody(token, deviceB));
    expect(replay.status).toBe(409);
    expect(await prisma.device.count({ where: { tenantId: TENANT } })).toBe(1);
  }, 60000);

  it('stamps the claim with the token tenant and creates nothing in another tenant', async () => {
    if (!(await isDbAvailable())) return;
    const token = enrollToken(TENANT);
    createdDevices.add(deviceA);
    const res = await postEnroll(enrollBody(token, deviceA));
    expect(res.status).toBe(200);
    expect(String(res.body.tenantId)).toBe(TENANT);
    const claim: any = await prisma.enrollmentClaim.findFirst({ where: { tenantId: TENANT } });
    expect(claim).not.toBeNull();
    expect(await prisma.device.count({ where: { tenantId: OTHER_TENANT } })).toBe(0);
  }, 60000);

  it('refuses an expired enrollment token without persisting anything', async () => {
    if (!(await isDbAvailable())) return;
    const token = jwt.sign(
      { scope: 'enroll', tenantId: TENANT, jti: `jti-exp-${uid()}`, exp: Math.floor(Date.now() / 1000) - 10 },
      getEnrollSecret(),
    );
    const res = await postEnroll(enrollBody(token, deviceA));
    expect(res.status).toBe(401);
    expect(await prisma.device.count({ where: { tenantId: TENANT } })).toBe(0);
    expect(await prisma.enrollmentClaim.count({ where: { tenantId: TENANT } })).toBe(0);
  }, 60000);

  it('refuses to re-enrol a device id owned by another tenant', async () => {
    if (!(await isDbAvailable())) return;
    await prisma.device.create({
      data: {
        id: otherDevice,
        tenantId: OTHER_TENANT,
        hostname: 'foreign',
        os: 'Linux',
        osVersion: '1',
        arch: 'amd64',
        certFingerprint: 'ab'.repeat(32),
      },
    });
    createdDevices.add(otherDevice);
    const res = await postEnroll(enrollBody(enrollToken(TENANT), otherDevice));
    expect(res.status).toBe(409);
    const untouched: any = await prisma.device.findUnique({ where: { id: otherDevice } });
    expect(untouched.tenantId).toBe(OTHER_TENANT);
    expect(untouched.certFingerprint).toBe('ab'.repeat(32));
  }, 60000);
});

describe('invalid CSRs issue nothing and do not burn the token', () => {
  it.each([
    ['weak-rsa', () => makeCsr(deviceA, 1024)],
    ['ecdsa', () => makeEcCsr(deviceA)],
    ['wrong-cn', () => makeCsr('someone-elses-device')],
    ['empty-subject', () => {
      const keys = forge.pki.rsa.generateKeyPair(2048);
      const csr = forge.pki.createCertificationRequest();
      csr.publicKey = keys.publicKey;
      csr.setSubject([]);
      csr.sign(keys.privateKey, forge.md.sha256.create());
      return forge.pki.certificationRequestToPem(csr);
    }],
    ['malformed', () => 'not-a-real-csr'],
  ])('rejects %s before issuance', async (kind, makeCsrInput) => {
    if (!(await isDbAvailable())) return;
    const token = enrollToken(TENANT);
    createdDevices.add(deviceA);
    const res = await postEnroll(enrollBody(token, deviceA, makeCsrInput()));
    expect(res.status).toBe(400);
    expect(res.body.deviceCert).toBeUndefined();
    expect(res.body.deviceId).toBeUndefined();
    expect(await prisma.device.count({ where: { id: deviceA } })).toBe(0);
    // Nothing was claimed: the token is still good, so a corrected retry with
    // the SAME token must still succeed.
    expect(await prisma.enrollmentClaim.count({ where: { tenantId: TENANT } })).toBe(0);
    const retry = await postEnroll(enrollBody(token, deviceA));
    expect(retry.status).toBe(200);
    expect(retry.body.deviceId).toBe(deviceA);
  }, 60000);
});

describe('the identity commits or nothing does', () => {
  it('commits device, agent, certificate metadata and audit together', async () => {
    if (!(await isDbAvailable())) return;
    createdDevices.add(deviceA);
    const token = enrollToken(TENANT);
    const res = await postEnroll(enrollBody(token, deviceA));
    expect(res.status).toBe(200);
    expect(res.body.deviceId).toBe(deviceA);

    const device: any = await prisma.device.findUnique({ where: { id: deviceA } });
    expect(device.certFingerprint).toBe(String(res.body.certFingerprint).toLowerCase());
    const agent: any = await prisma.agent.findUnique({ where: { deviceId: deviceA } });
    expect(agent.status).toBe('active');
    expect(agent.lastHeartbeat).not.toBeNull();
    expect(agent.certExpiry).toBeInstanceOf(Date);
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: 'device.enrolled', targetId: deviceA },
      orderBy: { createdAt: 'desc' },
    });
    expect(audit).not.toBeNull();
    expect(audit.hashChain).toBeTruthy();
  }, 60000);

  it('returns a bounded retry reference and leaves nothing behind when the transaction fails', async () => {
    if (!(await isDbAvailable())) return;
    createdDevices.add(deviceA);
    const token = enrollToken(TENANT);
    // Fail between the device insert and the agent insert.
    __setEnrollmentFailurePointForTests('after-device');

    const res = await postEnroll(enrollBody(token, deviceA));

    expect(res.status).toBeGreaterThanOrEqual(500);
    expect(res.body.deviceId).toBeUndefined();
    expect(res.body.deviceCert).toBeUndefined();
    // A bounded, non-credential retry reference: useful to an operator, useless
    // as a replayable secret.
    expect(String(res.body.retryRef || '')).toMatch(/^[0-9a-f]{12}$/);
    expect(JSON.stringify(res.body)).not.toContain(token);
    // No partial durable row, and no orphan certificate receipt.
    expect(await prisma.device.count({ where: { id: deviceA } })).toBe(0);
    expect(await prisma.agent.count({ where: { deviceId: deviceA } })).toBe(0);
    expect(await prisma.enrollmentClaim.count({ where: { tenantId: TENANT } })).toBe(0);
    expect(await prisma.auditEvent.count({ where: { action: 'device.enrolled', targetId: deviceA } })).toBe(0);
  }, 60000);

  it('leaves the token spendable after a rolled-back attempt', async () => {
    if (!(await isDbAvailable())) return;
    createdDevices.add(deviceA);
    const token = enrollToken(TENANT);
    __setEnrollmentFailurePointForTests('after-device');
    expect((await postEnroll(enrollBody(token, deviceA))).status).toBeGreaterThanOrEqual(500);

    __setEnrollmentFailurePointForTests(null);
    const retry = await postEnroll(enrollBody(token, deviceA));
    expect(retry.status).toBe(200);
    expect(retry.body.deviceId).toBe(deviceA);
  }, 60000);

  it('fails closed when the database is unavailable instead of returning an unbacked 200', async () => {
    if (!(await isDbAvailable())) return;
    createdDevices.add(deviceA);
    const spy = vi.spyOn(prisma, '$queryRaw').mockRejectedValue(new Error('database is locked'));
    try {
      const res = await postEnroll(enrollBody(enrollToken(TENANT), deviceA));
      expect(res.status).toBe(503);
      expect(res.body.deviceId).toBeUndefined();
      expect(await prisma.device.count({ where: { id: deviceA } })).toBe(0);
    } finally {
      spy.mockRestore();
    }
  }, 60000);
});

describe('enroll marks host instantly online', () => {
  it('POST /api/v1/auth/enroll -> device lists as online with active agent heartbeat', async () => {
    if (!(await isDbAvailable())) return;
    const host = 'enroll-online-' + uid();
    const r = await request(app).post('/api/v1/auth/enroll').send({
      enrollToken: enrollToken('t_default'), csr: makeCsr(host),
      hostname: host, os: 'Linux', osVersion: '22.04', arch: 'x64',
    });
    expect(r.status).toBe(200);
    expect(typeof r.body.deviceId).toBe('string');
    try {
      // Agent row carries an instant heartbeat (enrollment counts as check-in).
      const agent: any = await prisma.agent.findUnique({ where: { deviceId: r.body.deviceId } });
      expect(agent).not.toBeNull();
      expect(agent.status).toBe('active');
      expect(agent.lastHeartbeat).not.toBeNull();
      expect(Date.now() - new Date(agent.lastHeartbeat).getTime()).toBeLessThan(120_000);
      // Platform list computes online from that heartbeat (< 5 min window).
      const list = await request(app).get('/api/v1/devices').set('Authorization', op());
      expect(list.status).toBe(200);
      const row = (list.body.devices || []).find((d: any) => d.hostname === host);
      expect(row).toBeDefined();
      expect(row.online).toBe(true);
    } finally {
      await cleanupDevice(r.body.deviceId);
    }
  }, 60000);

  it('POST /api/v1/enroll (one-liner mount) -> same instant-online', async () => {
    if (!(await isDbAvailable())) return;
    const host = 'enroll-online2-' + uid();
    const r = await request(app).post('/api/v1/enroll').send({
      enrollToken: enrollToken('t_default'), csr: makeCsr(host),
      hostname: host, os: 'Windows', osVersion: '11', arch: 'x64',
    });
    expect(r.status).toBe(200);
    try {
      const agent: any = await prisma.agent.findUnique({ where: { deviceId: r.body.deviceId } });
      expect(agent?.status).toBe('active');
      expect(agent?.lastHeartbeat).not.toBeNull();
      const list = await request(app).get('/api/v1/devices').set('Authorization', op());
      const row = (list.body.devices || []).find((d: any) => d.hostname === host);
      expect(row?.online).toBe(true);
    } finally {
      await cleanupDevice(r.body.deviceId);
    }
  }, 60000);
});

// The claim is persisted state, so it has to exist in BOTH dialects. This is a
// LEDGER check, not a behaviour proxy: the behaviour above proves the SQLite
// claim table works end to end through the real Prisma client, and what this
// catches is the "added to one provider only" defect class — a schema or
// migration that exists for the Windows/SQLite path and is missing from the
// Docker/PostgreSQL path, which no amount of SQLite testing can see.
describe('one-time enrollment claim exists in both provider histories', () => {
  const prismaDir = path.resolve(__dirname, '../../../prisma');
  const MIGRATION = '20260925020000_enrollment_claim';

  it.each([
    ['schema.sqlite.prisma', 'sqlite'],
    ['schema.prisma', 'postgresql'],
  ])('%s declares the claim with a unique key and no JSON column', (file) => {
    const text = fs.readFileSync(path.join(prismaDir, file), 'utf8');
    expect(text).toMatch(/model EnrollmentClaim \{/);
    expect(text).toMatch(/jtiHash\s+String\s+@unique/);
    expect(text).toMatch(/consumedAt\s+DateTime\?/);
    // Neither dialect needs a JSON column here, so there is no sqlite/pg
    // string-vs-Json divergence to get wrong.
    const block = text.slice(text.indexOf('model EnrollmentClaim {'), text.indexOf('model PostureAudit {'));
    expect(block).not.toMatch(/Json/);
  });

  it.each([
    ['migrations', 'sqlite'],
    ['postgres-migrations', 'postgresql'],
  ])('%s/%s is appended as new history, never a rewrite of applied work', (dir) => {
    const sql = fs.readFileSync(path.join(prismaDir, dir, MIGRATION, 'migration.sql'), 'utf8');
    expect(sql).toMatch(/CREATE TABLE "EnrollmentClaim"/);
    expect(sql).toMatch(/CREATE UNIQUE INDEX "EnrollmentClaim_jtiHash_key"/);
    // Forward-only: an additive table, no column rewritten or dropped.
    expect(sql).not.toMatch(/DROP\s+(COLUMN|TABLE)|RENAME TO|ALTER COLUMN/i);
  });

  it('the provider migrations declare the same columns and the same indexes', () => {
    const read = (dir: string) => fs.readFileSync(path.join(prismaDir, dir, MIGRATION, 'migration.sql'), 'utf8');
    // Columns: name + nullability. Types differ by dialect (DATETIME vs
    // TIMESTAMP(3)) and the primary key is inline on sqlite but a named
    // CONSTRAINT on PostgreSQL, so comparing raw statements would be comparing
    // spelling. Comparing the column contract is what has to match.
    const columns = (sql: string) => {
      const body = sql.slice(sql.indexOf('CREATE TABLE "EnrollmentClaim" (') + 'CREATE TABLE "EnrollmentClaim" ('.length);
      const inner = body.slice(0, body.indexOf(');'));
      return inner
        .split('\n')
        .map((line) => line.trim().replace(/,$/, ''))
        .filter((line) => line.startsWith('"'))
        .map((line) => `${line.split(/\s+/)[0]} ${/NOT NULL/.test(line) ? 'NOT NULL' : 'NULL'}`)
        .sort();
    };
    const indexes = (sql: string) =>
      sql.split('\n')
        .map((line) => line.trim())
        .filter((line) => /^CREATE (UNIQUE )?INDEX/.test(line))
        .sort();
    const sqlite = read('migrations');
    const postgres = read('postgres-migrations');
    expect(columns(postgres)).toEqual(columns(sqlite));
    expect(indexes(postgres)).toEqual(indexes(sqlite));
  });

  it('the new migration sorts after the session-version history in both ledgers', () => {
    for (const dir of ['migrations', 'postgres-migrations']) {
      const names = fs.readdirSync(path.join(prismaDir, dir)).filter((n) => /^\d{14}_/.test(n)).sort();
      expect(names, dir).toContain(MIGRATION);
      expect(names.indexOf(MIGRATION), dir).toBeGreaterThan(names.indexOf('20260925010000_session_version'));
    }
  });

  it('the claim table is live in the migrated test database with a unique key', async () => {
    if (!(await isDbAvailable())) return;
    // Behavioural, through the client: the row round-trips and the unique index
    // is a real constraint, not just a declaration in a schema file.
    const probe = `probe-${uid()}`;
    await prisma.enrollmentClaim.create({ data: { jtiHash: probe, tenantId: TENANT, expiresAt: new Date(Date.now() + 60000) } });
    await expect(prisma.enrollmentClaim.create({ data: { jtiHash: probe, tenantId: TENANT, expiresAt: new Date(Date.now() + 60000) } }))
      .rejects.toMatchObject({ code: 'P2002' });
    await prisma.enrollmentClaim.deleteMany({ where: { jtiHash: probe } });
  });
});

describe('P3: enroll-token validation is body-POST only + login hardening', () => {
  it('GET /api/v1/auth/enroll?token= is gone (no bearer token in query/logs)', async () => {
    // Anonymous: the global gate 401s (the old route would have 200'd on a
    // valid token with no auth at all). Authed: no route matches (404).
    const anon = await request(app).get('/api/v1/auth/enroll?token=' + encodeURIComponent(enrollToken('t_default')));
    expect(anon.status).toBe(401);
    const authed = await request(app).get('/api/v1/auth/enroll?token=' + encodeURIComponent(enrollToken('t_default'))).set('Authorization', op());
    expect(authed.status).toBe(404);
  });
  it('POST /api/v1/auth/enroll/validate accepts body tokens, rejects junk', async () => {
    const good = await request(app).post('/api/v1/auth/enroll/validate').send({ token: enrollToken('t_default') });
    expect(good.status).toBe(200);
    expect(good.body.valid).toBe(true);
    expect(good.headers['cache-control']).toMatch(/no-store/);
    const bad = await request(app).post('/api/v1/auth/enroll/validate').send({ token: 'bogus' });
    expect(bad.status).toBe(401);
    const missing = await request(app).post('/api/v1/auth/enroll/validate').send({});
    expect(missing.status).toBe(400);
  });
  it('unknown email on a seeded DB stays 401 (no demo fallback for deleted accounts)', async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post('/api/v1/auth/login').send({ email: `nosuch-${uid()}@test.local`, password: 'anything' });
    expect(r.status).toBe(401);
  });
});
