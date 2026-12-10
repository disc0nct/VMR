import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import forge from 'node-forge';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { getEnrollSecret } from '../../lib/vault.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import {
  __resetEnrollLimiterForTests,
  __setEnrollmentFailurePointForTests,
  enrollmentClaimKey,
} from './routes.js';
import { registerDeviceResultKey } from '../../lib/command-store.js';
import { declaredReclaimProofText, enrollmentResultKeyProofText } from '../../lib/result-proof.js';
import { csrPublicKeyFingerprint } from '../../lib/pki.js';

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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
    const token = enrollToken(TENANT);
    createdDevices.add(deviceA);
    const first = await postEnroll(enrollBody(token, deviceA));
    expect(first.status).toBe(200);
    const firstHostId = first.body.hostId;
    expect(String(firstHostId)).toMatch(/^HOST-[a-z0-9-]+-[0-9A-Z]{8}$/);
    // A retry that re-presents the SAME identity is idempotent, not a conflict:
    // the device never loses the ability to finish an enrollment whose first
    // response was lost in transit. The display id is stable across the retry.
    const retry = await postEnroll(enrollBody(token, deviceA));
    expect(retry.status).toBe(200);
    expect(retry.body.deviceId).toBe(first.body.deviceId);
    expect(retry.body.hostId).toBe(firstHostId);
    const committed: any = await prisma.device.findUnique({ where: { id: deviceA }, select: { hostId: true } });
    expect(committed.hostId).toBe(firstHostId);
    expect(await prisma.device.count({ where: { tenantId: TENANT } })).toBe(1);
    expect(await prisma.enrollmentClaim.count({ where: { jtiHash: enrollmentClaimKey(token) } })).toBe(1);
  }, 60000);

  it('never persists the enrollment token itself', async () => {
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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

  // R2-04: a declared re-claim of a row WITH a registered result key must
  // prove possession of that key. Token possession alone rotates the cert
  // pin — with the proof, a cloned config + leaked token cannot impersonate
  // the host. Keyless legacy rows keep the token-only path.
  async function registerResultKey(deviceId: string, tenant: string) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubB64 = (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).subarray(-32).toString('base64url');
    const challenge = `setup-${uid()}`;
    const msg = Buffer.from(enrollmentResultKeyProofText({ challenge, deviceId, tenantId: tenant }), 'utf8');
    const proof = crypto.sign(null, msg, privateKey).toString('base64url');
    await registerDeviceResultKey({
      deviceId, tenantId: tenant, challenge,
      resultKeyId: `rk-${uid()}`, resultPublicKeyB64: pubB64, resultKeyProof: proof,
    });
    return { privateKey, publicKeyB64: pubB64 };
  }

  it('declared reclaim of a keyed device without possession proof is refused, pin untouched', async () => {
    await requireDb('modules/auth/enroll-online.test.ts');
    createdDevices.add(deviceA);
    const first = await postEnroll(enrollBody(enrollToken(TENANT), deviceA));
    expect(first.status).toBe(200);
    await registerResultKey(deviceA, TENANT);
    const before: any = await prisma.device.findUnique({ where: { id: deviceA } });
    const refusedToken = enrollToken(TENANT);
    const res = await postEnroll(enrollBody(refusedToken, deviceA));
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('ENROLLMENT_RECLAIM_PROOF_REQUIRED');
    const after: any = await prisma.device.findUnique({ where: { id: deviceA } });
    expect(after.certFingerprint).toBe(before.certFingerprint);
    // QA-04: the refusal rolled the claim back with its transaction — the
    // agent's undeclared fallback (same token, new row) depends on it.
    const claimKey = enrollmentClaimKey(refusedToken, jwt.decode(refusedToken) as any);
    expect(await prisma.enrollmentClaim.findUnique({ where: { jtiHash: claimKey } })).toBeNull();
    const retryId = `dev-retry-undeclared-${suffix}`;
    const retry = await postEnroll({
      enrollToken: refusedToken, csr: makeCsr(retryId), hostname: 'retry-host', os: 'Linux', osVersion: '1', arch: 'x64',
    });
    expect(retry.status).toBe(200);
    // Undeclared enrollments get a server-minted id (the CSR CN is not reused).
    expect(retry.body.deviceId).toBeTruthy();
    expect(retry.body.deviceId).not.toBe(deviceA);
    createdDevices.add(retry.body.deviceId);
  }, 60000);

  it('declared reclaim with a valid possession proof rotates the cert on the same row and audits the reclaim', async () => {
    await requireDb('modules/auth/enroll-online.test.ts');
    createdDevices.add(deviceA);
    const first = await postEnroll(enrollBody(enrollToken(TENANT), deviceA));
    expect(first.status).toBe(200);
    const { privateKey } = await registerResultKey(deviceA, TENANT);
    const before: any = await prisma.device.findUnique({ where: { id: deviceA } });
    const jti2 = `jti-reclaim-${uid()}`;
    const token2 = enrollToken(TENANT, jti2);
    const csr2 = makeCsr(deviceA);
    const proof = crypto.sign(null, Buffer.from(declaredReclaimProofText({ challenge: jti2, deviceId: deviceA, csrKeyFingerprint: csrPublicKeyFingerprint(csr2) }), 'utf8'), privateKey).toString('base64url');
    const res = await postEnroll(enrollBody(token2, deviceA, csr2, { declaredProof: proof }));
    expect(res.status).toBe(200);
    expect(res.body.deviceId).toBe(deviceA);
    const after: any = await prisma.device.findUnique({ where: { id: deviceA } });
    expect(after.certFingerprint).not.toBe(before.certFingerprint);
    expect(after.hostId).toBe(before.hostId);
    const audit: any = await prisma.auditEvent.findFirst({ where: { action: 'device.enrolled', targetId: deviceA }, orderBy: { createdAt: 'desc' } });
    const aj = typeof audit.afterJson === 'string' ? JSON.parse(audit.afterJson) : audit.afterJson;
    expect(aj.declaredReclaim).toBe(true);
    expect(aj.priorCertFingerprint).toBe(before.certFingerprint);
    expect(aj.reclaimProof).toBe('verified');
  }, 60000);

  // QA-05: a well-shaped but wrong signature, and a valid proof replayed
  // under a DIFFERENT token's jti, both refuse — a verifier regression
  // that accepts any 86-char string must not pass this suite.
  it('declared reclaim refuses garbage proofs and cross-token proof replay', async () => {
    await requireDb('modules/auth/enroll-online.test.ts');
    createdDevices.add(deviceA);
    const first = await postEnroll(enrollBody(enrollToken(TENANT), deviceA));
    expect(first.status).toBe(200);
    const { privateKey } = await registerResultKey(deviceA, TENANT);
    const before: any = await prisma.device.findUnique({ where: { id: deviceA } });
    const garbage = await postEnroll(enrollBody(enrollToken(TENANT), deviceA, makeCsr(deviceA), { declaredProof: 'A'.repeat(86) }));
    expect(garbage.status).toBe(401);
    expect(garbage.body.code).toBe('ENROLLMENT_RECLAIM_PROOF_REQUIRED');
    const jtiA = `jti-a-${uid()}`;
    const jtiB = `jti-b-${uid()}`;
    const csrA = makeCsr(deviceA);
    const proofForA = crypto.sign(null, Buffer.from(declaredReclaimProofText({ challenge: jtiA, deviceId: deviceA, csrKeyFingerprint: csrPublicKeyFingerprint(csrA) }), 'utf8'), privateKey).toString('base64url');
    const replay = await postEnroll(enrollBody(enrollToken(TENANT, jtiB), deviceA, csrA, { declaredProof: proofForA }));
    expect(replay.status).toBe(401);
    expect(replay.body.code).toBe('ENROLLMENT_RECLAIM_PROOF_REQUIRED');
    const after: any = await prisma.device.findUnique({ where: { id: deviceA } });
    expect(after.certFingerprint).toBe(before.certFingerprint);
  }, 60000);

  // QA-07: a REVOKED registered key blocks declared reclaim outright —
  // revoking a compromised key must never silently reopen token-only
  // reclaim, and a proof by the revoked key itself does not authorize.
  it('declared reclaim is blocked when the registered result key is revoked', async () => {
    await requireDb('modules/auth/enroll-online.test.ts');
    createdDevices.add(deviceA);
    const first = await postEnroll(enrollBody(enrollToken(TENANT), deviceA));
    expect(first.status).toBe(200);
    const { privateKey } = await registerResultKey(deviceA, TENANT);
    await prisma.deviceResultKey.update({ where: { deviceId: deviceA }, data: { revokedAt: new Date() } });
    const before: any = await prisma.device.findUnique({ where: { id: deviceA } });
    const jti2 = `jti-revoked-${uid()}`;
    const csr2 = makeCsr(deviceA);
    const proof = crypto.sign(null, Buffer.from(declaredReclaimProofText({ challenge: jti2, deviceId: deviceA, csrKeyFingerprint: csrPublicKeyFingerprint(csr2) }), 'utf8'), privateKey).toString('base64url');
    const res = await postEnroll(enrollBody(enrollToken(TENANT, jti2), deviceA, csr2, { declaredProof: proof }));
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('ENROLLMENT_RECLAIM_PROOF_REQUIRED');
    const after: any = await prisma.device.findUnique({ where: { id: deviceA } });
    expect(after.certFingerprint).toBe(before.certFingerprint);
  }, 60000);

  it('declared reclaim of a keyless legacy row needs no proof', async () => {
    await requireDb('modules/auth/enroll-online.test.ts');
    createdDevices.add(deviceA);
    const first = await postEnroll(enrollBody(enrollToken(TENANT), deviceA));
    expect(first.status).toBe(200);
    const second = await postEnroll(enrollBody(enrollToken(TENANT), deviceA));
    expect(second.status).toBe(200);
    expect(second.body.deviceId).toBe(deviceA);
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
    createdDevices.add(deviceA);
    const token = enrollToken(TENANT);
    const res = await postEnroll(enrollBody(token, deviceA));
    expect(res.status).toBe(200);
    expect(res.body.deviceId).toBe(deviceA);

    const device: any = await prisma.device.findUnique({ where: { id: deviceA } });
    expect(device.certFingerprint).toBe(String(res.body.certFingerprint).toLowerCase());
    expect(device.hostId).toBe(res.body.hostId);
    expect(String(device.hostId)).toMatch(/^HOST-[a-z0-9-]+-[0-9A-Z]{8}$/);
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
      expect(String(row?.hostId)).toMatch(/^HOST-[a-z0-9-]+-[0-9A-Z]{8}$/);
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
    await requireDb('modules/auth/enroll-online.test.ts');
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
    await requireDb('modules/auth/enroll-online.test.ts');
    const r = await request(app).post('/api/v1/auth/login').send({ email: `nosuch-${uid()}@test.local`, password: 'anything' });
    expect(r.status).toBe(401);
  });
});

// ─── BE-011: the ENROLLMENT half of the "security-sensitive success after a
// best-effort write" row ─────────────────────────────────────────────────────
//
// The MFA half of BE-011 is closed and proved (session-cookie.test.ts:
// "never reports success when the update did not commit" and "…when the
// database cannot be reached at all"). The enrollment half had NO test that
// names `ENROLLMENT_DB_UNAVAILABLE` anywhere in backend/, and the existing
// "fails closed when the database is unavailable" case above asserts only a
// bare `503` — which a missing `code` export would also answer, and which says
// nothing about the two properties that actually matter here:
//
//   1. NO HALF ENROLLMENT. A certificate for a host the platform has never
//      heard of is the shape this row exists about. The claim row, the device
//      row, the agent row and the audit are ONE transaction, so "nothing
//      committed" has to mean all four, on every stage of the failure.
//   2. THE TOKEN IS NOT BURNED. A fail-closed refusal that consumed the one
//      credential an operator has is a denial of service wearing the costume
//      of a safety control, so the retry with the SAME token must still work.
//
// Both are negative claims, so each test establishes the positive first: the
// same route, the same token shape, the same CSR, against a healthy store,
// committing all four rows. Without that, "no row exists" is satisfied by a
// route that never worked.
describe('BE-011: enrollment fails closed on a store outage and on a partial write', () => {
  /** The four things "the identity committed" means, asserted as one shape. */
  async function identityRows(deviceId: string) {
    return {
      device: await prisma.device.count({ where: { id: deviceId } }),
      agent: await prisma.agent.count({ where: { deviceId } }),
      claim: await prisma.enrollmentClaim.count({ where: { tenantId: TENANT } }),
      audit: await prisma.auditEvent.count({ where: { action: 'device.enrolled', targetId: deviceId } }),
    };
  }

  /**
   * The same shape, minus the audit row, for use AFTER a cleanup.
   *
   * The audit chain is APPEND-ONLY and deliberately so: a `device.enrolled`
   * event is a statement about the past, and deleting it to tidy a fixture would
   * break the very property the chain exists for. So "the fixture is gone" is
   * provable for the device, the agent and the claim, and is deliberately NOT
   * claimed for the audit. That is why the negative claims below are made
   * against device ids that never enrolled, where an absent audit row really is
   * a change and not a survivor.
   */
  async function clearedIdentityRows(deviceId: string) {
    return {
      device: await prisma.device.count({ where: { id: deviceId } }),
      agent: await prisma.agent.count({ where: { deviceId } }),
      claim: await prisma.enrollmentClaim.count({ where: { tenantId: TENANT } }),
    };
  }

  it('a store outage is answered ENROLLMENT_DB_UNAVAILABLE on BOTH mounts, burns nothing, and leaves the token spendable', async () => {
    // ── POSITIVE CONTROL ────────────────────────────────────────────────────
    // Healthy store, same route, same token/CSR shape. Establishes that all four
    // rows really are written by a successful enrollment, so the four zero
    // counts below are a CHANGE and not a permanent shape.
    const controlDevice = 'dev-be011-ok-' + uid();
    createdDevices.add(controlDevice);
    const controlToken = enrollToken(TENANT);
    const control = await postEnroll(enrollBody(controlToken, controlDevice));
    expect(control.status, `control -> ${control.status} ${JSON.stringify(control.body).slice(0, 200)}`).toBe(200);
    expect(control.body.deviceId).toBe(controlDevice);
    const committed = await identityRows(controlDevice);
    expect(committed, 'the control must commit device + agent + claim + audit').toEqual({ device: 1, agent: 1, claim: 1, audit: 1 });
    // Free the identity so the counts below are measured against a clean slate
    // rather than against this control's own row.
    await cleanupDevice(controlDevice);
    createdDevices.delete(controlDevice);
    await prisma.enrollmentClaim.deleteMany({ where: { deviceId: controlDevice } }).catch(() => {});
    expect(await clearedIdentityRows(controlDevice)).toEqual({ device: 0, agent: 0, claim: 0 });

    // ── THE OUTAGE ──────────────────────────────────────────────────────────
    // `isDbAvailable()` is a real `SELECT 1` against the configured primary, and
    // it is the exact call the guard makes, so refusing it is a real store
    // outage rather than a flag somebody flipped. Nothing above the database
    // boundary is stubbed.
    const outage = new Error('connection to 127.0.0.1:5432 refused (SELECT 1)');
    const spy = vi.spyOn(prisma, '$queryRaw').mockRejectedValue(outage);
    const outageDevices: string[] = [];
    try {
      for (const [mount, deviceId] of [
        ['/api/v1/auth/enroll', 'dev-be011-outage-a-' + uid()],
        // The one-liner alias mount the Go agent actually uses. It is a
        // separate `Router` (`enrollRouter`) running the same handler, so
        // gating one is not evidence about the other.
        ['/api/v1/enroll', 'dev-be011-outage-b-' + uid()],
      ] as const) {
        outageDevices.push(deviceId);
        const token = enrollToken(TENANT);
        const res = await request(app).post(mount).send(enrollBody(token, deviceId));
        expect(res.status, `${mount} -> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
        // The TYPED code, not `>= 500`: a missing/renamed export answers 500 and
        // would sail through that assertion.
        expect(res.body.code, `${mount} body ${JSON.stringify(res.body)}`).toBe('ENROLLMENT_DB_UNAVAILABLE');
        expect(res.body.error).toMatch(/database/i);
        // A bounded, non-credential retry reference, and never the bearer.
        expect(String(res.body.retryRef || '')).toMatch(/^[0-9a-f]{12}$/);
        expect(res.body.retryAfterSeconds).toBe(5);
        expect(JSON.stringify(res.body)).not.toContain(token);
        // No identity of any kind: a certificate-bearing host that the platform
        // does not know about is the whole failure.
        expect(res.body.deviceId).toBeUndefined();
        expect(res.body.deviceCert).toBeUndefined();
        expect(res.body.certFingerprint).toBeUndefined();
        expect(res.body.resultKeyChallenge).toBeUndefined();

        // PROVEN BY THE RECORD, before the status is even considered: no device,
        // no agent, and — the one that matters most — NO CLAIM, so the
        // credential this request carried is still unspent.
        const rows = await identityRows(deviceId);
        expect(rows, `${mount} left durable state behind: ${JSON.stringify(rows)}`).toEqual({
          device: 0, agent: 0, claim: 0, audit: 0,
        });
      }
    } finally {
      spy.mockRestore();
      for (const id of outageDevices) await cleanupDevice(id);
    }

    // ── AND THE TOKEN IS STILL GOOD ──────────────────────────────────────────
    // The one request the outage must NOT have cost the operator: the same token
    // presented after the store recovers, committed for real. A guard that
    // refused by spending the credential would pass every assertion above and
    // strand the host.
    const recoveredDevice = 'dev-be011-recovered-' + uid();
    createdDevices.add(recoveredDevice);
    const recoveredToken = enrollToken(TENANT);
    const armed = vi.spyOn(prisma, '$queryRaw').mockRejectedValue(outage);
    const refused = await postEnroll(enrollBody(recoveredToken, recoveredDevice));
    armed.mockRestore();
    expect(refused.status).toBe(503);
    expect(refused.body.code).toBe('ENROLLMENT_DB_UNAVAILABLE');

    const retry = await postEnroll(enrollBody(recoveredToken, recoveredDevice));
    expect(retry.status, `retry after recovery -> ${retry.status} ${JSON.stringify(retry.body).slice(0, 200)}`).toBe(200);
    expect(retry.body.deviceId).toBe(recoveredDevice);
    expect(await identityRows(recoveredDevice)).toEqual({ device: 1, agent: 1, claim: 1, audit: 1 });
  }, 60000);

  // The two stages the existing "the identity commits or nothing does" block
  // does not drive. `after-claim` is the earliest possible partial state (the
  // credential is spent, the host does not exist); `after-agent` is the one
  // that would leave a device WITH an agent and therefore read as enrolled
  // everywhere the UI looks.
  it.each([
    ['after-claim' as const, 'the credential is spent'],
    ['after-agent' as const, 'the device AND its agent both exist'],
  ])('a store failure at %s (%s) leaves no identity at all and names the outage', async (stage, _why) => {
    void _why;
    // ── POSITIVE CONTROL ────────────────────────────────────────────────────
    // Same stage, healthy store: the rows the stage would have written really
    // are written, so "no rows" below is a rollback, not a never-run pipeline.
    const controlDevice = 'dev-be011-ctl-' + uid();
    createdDevices.add(controlDevice);
    const controlToken = enrollToken(TENANT);
    const control = await postEnroll(enrollBody(controlToken, controlDevice));
    expect(control.status, `control -> ${control.status} ${JSON.stringify(control.body).slice(0, 200)}`).toBe(200);
    expect(await identityRows(controlDevice)).toEqual({ device: 1, agent: 1, claim: 1, audit: 1 });
    await cleanupDevice(controlDevice);
    createdDevices.delete(controlDevice);
    await prisma.enrollmentClaim.deleteMany({ where: { deviceId: controlDevice } }).catch(() => {});
    expect(await clearedIdentityRows(controlDevice)).toEqual({ device: 0, agent: 0, claim: 0 });

    // ── THE FAILURE ─────────────────────────────────────────────────────────
    const deviceId = 'dev-be011-partial-' + uid();
    createdDevices.add(deviceId);
    const token = enrollToken(TENANT);
    __setEnrollmentFailurePointForTests(stage);

    const res = await postEnroll(enrollBody(token, deviceId));
    __setEnrollmentFailurePointForTests(null);

    // The typed refusal. `ENROLLMENT_PERSIST_FAILED`, not `>= 500` — the
    // transaction failing is a different fact from the store being unreachable
    // and the console branches on it.
    expect(res.status, `-> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`).toBe(503);
    expect(res.body.code).toBe('ENROLLMENT_PERSIST_FAILED');
    expect(res.body.error).toMatch(/nothing was enrolled/i);
    expect(res.body.deviceId).toBeUndefined();
    expect(res.body.deviceCert).toBeUndefined();
    expect(String(res.body.retryRef || '')).toMatch(/^[0-9a-f]{12}$/);
    expect(JSON.stringify(res.body)).not.toContain(token);

    // PROVEN BY THE RECORD: the transaction rolled back COMPLETELY. A device
    // with an agent and no audit, or a spent claim with no device, is the
    // half-enrollment this row is about.
    const rows = await identityRows(deviceId);
    expect(rows, `a failure at ${stage} left durable state behind: ${JSON.stringify(rows)}`).toEqual({
      device: 0, agent: 0, claim: 0, audit: 0,
    });

    // The token is still spendable, so a retry converges rather than needing a
    // new credential the operator may not have.
    const retry = await postEnroll(enrollBody(token, deviceId));
    expect(retry.status, `retry after ${stage} -> ${retry.status} ${JSON.stringify(retry.body).slice(0, 200)}`).toBe(200);
    expect(retry.body.deviceId).toBe(deviceId);
    expect(await identityRows(deviceId)).toEqual({ device: 1, agent: 1, claim: 1, audit: 1 });
  }, 60000);
});
