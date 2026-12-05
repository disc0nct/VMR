import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { prisma } from './prisma.js';
import { beginCommandAttempt, commitSignedEnvelope } from './command-store.js';
import { canonicalEnvelopeText } from './command-envelope.js';
import { dispatchLatencySeconds, renderMetrics } from './metrics.js';
import { requireDb } from '../../tests/require-db.js';

const tenantId = 'obs-command-tenant';
const deviceId = 'obs-command-device';
const taskId = 'obs-command-task';
const sha256 = (value: string) => createHash('sha256').update(value, 'utf8').digest('hex');

beforeAll(async () => {
  await requireDb('command dispatch observability');
  await prisma.tenant.create({ data: { id: tenantId, name: tenantId } });
  await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'command-observability', os: 'Linux', osVersion: '12', arch: 'amd64' } });
}, 30_000);

afterAll(async () => {
  await prisma.commandNonce.deleteMany({ where: { taskId } }).catch(() => {});
  await prisma.remediationTask.deleteMany({ where: { id: taskId } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: tenantId } }).catch(() => {});
}, 30_000);

describe('command dispatch observability', () => {
  it('records task creation to first signed dispatch once at the successful claim boundary', async () => {
    const now = new Date(Date.now() - 7 * 86400000);
    await prisma.remediationTask.create({ data: {
      id: taskId, tenantId, deviceId, action: 'pkg_update', paramsJson: JSON.stringify({ pkg: 'openssl' }),
      payloadHash: 'f'.repeat(64), status: 'scheduled', createdAt: new Date(now.getTime() - 12_000),
    } });
    const reservation = await beginCommandAttempt({
      taskId, deviceId, tenantId, action: 'pkg_update', now, expiresAt: new Date(now.getTime() + 300_000),
    });
    const body = {
      version: 1 as const, taskId, deviceId, tenantId, action: 'pkg_update', params: { pkg: 'openssl' },
      dryRun: false, nonce: reservation.nonce, issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 300_000).toISOString(), artifacts: [],
    };
    const payloadHash = sha256(canonicalEnvelopeText(body));
    const envelope = { ...body, payloadHash };
    const signature = 'ed25519:fixture-signature';
    const signedBytes = canonicalEnvelopeText(envelope);
    const wireBytes = `${signedBytes.slice(0, -1)},"payloadHash":${JSON.stringify(payloadHash)},"signature":${JSON.stringify(signature)}}`;
    const envelopeHash = sha256(wireBytes);
    const before = dispatchLatencySeconds.count();

    await commitSignedEnvelope({
      taskId, deviceId, tenantId, action: 'pkg_update', nonce: reservation.nonce,
      claimToken: reservation.claimToken, envelope, envelopeHash, signature,
    }, { now });

    expect(dispatchLatencySeconds.count()).toBe(before + 1);
    expect(renderMetrics()).toContain('vmr_dispatch_latency_seconds_sum 12\n');
    expect((await prisma.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe('dispatched');
  }, 30_000);
});
