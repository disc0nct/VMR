import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import forge from 'node-forge';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { getEnrollSecret } from '../../lib/vault.js';
import { registerDeviceResultKey } from '../../lib/command-store.js';
import { declaredReclaimProofText, enrollmentResultKeyProofText } from '../../lib/result-proof.js';
import { csrPublicKeyFingerprint } from '../../lib/pki.js';

// R2-04 (QA-03): EST rotations are possession-gated like /enroll. Both EST
// credential paths historically proved only bearer values (enroll token,
// pin fingerprint string, presented cert PEM copy); with a registered
// result key, rotation now additionally requires the declared-reclaim
// signature over challenge|deviceId|csrKeyFingerprint. Keyless rows keep
// the prior path.

const uid = () => Math.random().toString(36).slice(2, 10);
const TENANT = `tenant-est-reclaim-${uid()}`;
const PIN = 'ab'.repeat(32);
const prevMtlsCaPath = process.env.MTLS_CA_PATH;
let deviceId = '';
let keylessDeviceId = '';
let resultPrivateKey: crypto.KeyObject;

function makeCsr(cn: string): string {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: 'commonName', value: cn }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

function enrollToken(jti: string): string {
  return jwt.sign({ scope: 'enroll', tenantId: TENANT, jti }, getEnrollSecret(), { expiresIn: '15m' } as any);
}

async function registerResultKey(id: string): Promise<crypto.KeyObject> {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubB64 = (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).subarray(-32).toString('base64url');
  const challenge = `setup-${uid()}`;
  const proof = crypto.sign(null, Buffer.from(enrollmentResultKeyProofText({ challenge, deviceId: id, tenantId: TENANT }), 'utf8'), privateKey).toString('base64url');
  await registerDeviceResultKey({
    deviceId: id, tenantId: TENANT, challenge,
    resultKeyId: `rk-${uid()}`, resultPublicKeyB64: pubB64, resultKeyProof: proof,
  });
  return privateKey as crypto.KeyObject;
}

beforeAll(async () => {
  await requireDb('modules/agent/est-reclaim.test.ts');
  // isMtlsEnabled() reads the env dynamically; any non-empty value enables
  // the EST routes in-process (no TLS termination happens under supertest).
  process.env.MTLS_CA_PATH = 'test-ca-bundle.pem';
  deviceId = `dev-est-reclaim-${uid()}`;
  keylessDeviceId = `dev-est-keyless-${uid()}`;
  await prisma.tenant.upsert({ where: { id: TENANT }, update: {}, create: { id: TENANT, name: TENANT } });
  await prisma.device.create({
    data: { id: deviceId, tenantId: TENANT, hostname: 'est-reclaim', os: 'Linux', osVersion: '22.04', arch: 'x64', certFingerprint: PIN },
  });
  await prisma.device.create({
    data: { id: keylessDeviceId, tenantId: TENANT, hostname: 'est-keyless', os: 'Linux', osVersion: '22.04', arch: 'x64' },
  });
  resultPrivateKey = await registerResultKey(deviceId);
});

afterAll(async () => {
  if (prevMtlsCaPath === undefined) delete process.env.MTLS_CA_PATH;
  else process.env.MTLS_CA_PATH = prevMtlsCaPath;
  for (const id of [deviceId, keylessDeviceId]) {
    await prisma.deviceResultKey.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.device.delete({ where: { id } }).catch(() => {});
  }
  await prisma.tenant.delete({ where: { id: TENANT } }).catch(() => {});
});

describe('EST declared-reclaim possession gate (R2-04)', () => {
  it('simpleenroll refuses a keyed device rotation without proof, pin untouched', async () => {
    const res = await request(app)
      .post('/api/v1/agent/est/simpleenroll')
      .set('x-vmr-cert-fingerprint', PIN)
      .send({ enrollToken: enrollToken(`jti-${uid()}`), deviceId, csr: makeCsr(deviceId) });
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('ENROLLMENT_RECLAIM_PROOF_REQUIRED');
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId } });
    expect(dev.certFingerprint).toBe(PIN);
  }, 60000);

  it('simpleenroll accepts a valid possession proof bound to token jti + CSR key', async () => {
    const jti = `jti-${uid()}`;
    const csr = makeCsr(deviceId);
    const proof = crypto.sign(null, Buffer.from(declaredReclaimProofText({ challenge: jti, deviceId, csrKeyFingerprint: csrPublicKeyFingerprint(csr) }), 'utf8'), resultPrivateKey).toString('base64url');
    const res = await request(app)
      .post('/api/v1/agent/est/simpleenroll')
      .set('x-vmr-cert-fingerprint', PIN)
      .send({ enrollToken: enrollToken(jti), deviceId, csr, declaredProof: proof });
    expect(res.status).toBe(200);
    expect(res.body.deviceId).toBe(deviceId);
    expect(res.body.certFingerprint).toBeTruthy();
  }, 60000);

  it('simpleenroll needs no proof for a keyless legacy device', async () => {
    const res = await request(app)
      .post('/api/v1/agent/est/simpleenroll')
      .send({ enrollToken: enrollToken(`jti-${uid()}`), deviceId: keylessDeviceId, csr: makeCsr(keylessDeviceId) });
    expect(res.status).toBe(200);
    expect(res.body.deviceId).toBe(keylessDeviceId);
  }, 60000);
});
