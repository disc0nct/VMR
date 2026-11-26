/**
 * A result key already bound to another device is a REFUSAL, not an outage.
 *
 * THE DEFECT. `DeviceResultKey.fingerprint` is unique across devices on purpose
 * (the key IS the signing identity), but `registerDeviceResultKey` let the
 * Prisma P2002 escape, and the route's catch-all answered
 * `503 DB_UNAVAILABLE "Result key could not be stored - retry shortly"`. A
 * cloned VM image carries the source host's key, so the clone retried that 503
 * forever and never registered a key - the live campaign had to move the key
 * row between devices in the database by hand.
 *
 * WHAT IS ASSERTED. The store throws a typed 409, and the row for the FIRST
 * device is untouched - the fix must not "free" the fingerprint by stealing or
 * revoking the binding of the device that legitimately owns it.
 *
 * THE POSITIVE CONTROL is the second case: a second device with its OWN key
 * registers normally, so the refusal is specific to the shared key rather than
 * a store that refuses every second registration.
 */
import { afterEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { prisma } from './prisma.js';
import { registerDeviceResultKey } from './command-store.js';
import { issueResultKeyChallenge } from './result-proof.js';
import { getEnrollSecret } from './vault.js';
import { requireDb } from '../../tests/require-db.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const devices: string[] = [];

async function makeDevice(tenantId: string) {
  const dev: any = await prisma.device.create({
    data: {
      id: 'dev_rkcoll_' + uid(), tenantId, hostname: 'rkcoll-' + uid(), os: 'Linux', osVersion: '22.04',
      arch: 'x64', criticality: 2, group: 'rkcoll',
      certFingerprint: crypto.createHash('sha256').update(uid()).digest('hex'),
    } as any,
  });
  devices.push(dev.id);
  return dev;
}

function keyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as any;
  return {
    privateKey,
    publicKeyB64: (publicKey.export({ format: 'jwk' }) as any).x as string,
    privateB64: jwk.d as string,
  };
}

async function register(deviceId: string, tenantId: string, kp: ReturnType<typeof keyPair>) {
  const challenge = issueResultKeyChallenge({ deviceId, tenantId, secret: getEnrollSecret() });
  const proof = crypto
    .sign(null, Buffer.from(`enroll-result-key-v1|${challenge}|${deviceId}|${tenantId}`, 'utf8'),
      crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x: kp.publicKeyB64, d: kp.privateB64 }, format: 'jwk' }))
    .toString('base64url');
  return registerDeviceResultKey({
    deviceId,
    tenantId,
    challenge,
    resultKeyId: 'rk-' + crypto.createHash('sha256').update(kp.publicKeyB64).digest('hex').slice(0, 16),
    resultPublicKeyB64: kp.publicKeyB64,
    resultKeyProof: proof,
  });
}

afterEach(async () => {
  for (const id of devices.splice(0)) {
    await prisma.deviceResultKey.deleteMany({ where: { deviceId: id } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id } }).catch(() => {});
  }
});

describe('result key fingerprint collision', () => {
  it('refuses a key already bound to another device and leaves that binding intact', async () => {
    requireDb();
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });

    const first = await makeDevice(tenant.id);
    const kp = keyPair();
    const registered = await register(first.id, String(tenant.id), kp);
    expect(registered.fingerprint).toBeTruthy();

    const second = await makeDevice(tenant.id);
    let thrown: any = null;
    try {
      await register(second.id, String(tenant.id), kp);
    } catch (e) {
      thrown = e;
    }
    expect(thrown, 'the same public key was accepted for a second device').toBeTruthy();
    expect(thrown.code).toBe('RESULT_KEY_ALREADY_BOUND');
    expect(thrown.status).toBe(409);

    // The first device still owns the key - a refusal must not move the binding.
    const owner: any = await prisma.deviceResultKey.findUnique({ where: { deviceId: first.id } });
    expect(owner).toBeTruthy();
    expect(String(owner.fingerprint)).toBe(String(registered.fingerprint));
    const secondRow = await prisma.deviceResultKey.findUnique({ where: { deviceId: second.id } });
    expect(secondRow, 'the refused device was given the other device key').toBeNull();
  }, 30_000);

  it('POSITIVE CONTROL: a second device with its own key registers normally', async () => {
    requireDb();
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });

    const first = await makeDevice(tenant.id);
    const a = await register(first.id, String(tenant.id), keyPair());
    const second = await makeDevice(tenant.id);
    const b = await register(second.id, String(tenant.id), keyPair());
    expect(a.fingerprint).not.toBe(b.fingerprint);
    expect(await prisma.deviceResultKey.findUnique({ where: { deviceId: second.id } })).toBeTruthy();
  }, 30_000);
});
