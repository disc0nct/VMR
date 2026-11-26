/**
 * Local command delivery and its durable scan consequence.
 *
 * `delivered:true` means a real long-poll waiter took the command array. The
 * route tests below prove why that distinction is durable: `running` suppresses
 * scan re-delivery for 30 minutes and `scan.delivered` is a hashed audit row, so
 * a false positive would hide the scan until its recovery path was re-enabled.
 *
 * Hermetic except for the two route cases, which use the provisioned per-run
 * database like every other route suite. No broker or Redis is involved.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../main.js';
import { prisma } from '../lib/prisma.js';
import { publishCommand } from './command-bus.js';
import { hasWaiter, waitForCommands } from '../lib/realtime.js';
import { signCommandEnvelope, verifyCommandEnvelope } from '../lib/command-envelope.js';
import { serverPublicKeyB64 } from '../lib/pki.js';

const DEV = 'local-bus-device';

/** A real signed envelope, so verification is genuinely exercised. */
function signedCommand(deviceId: string = DEV, taskId: string = 'local-bus-cmd-1') {
  const now = Date.now();
  return signCommandEnvelope({
    version: 1,
    taskId,
    deviceId,
    tenantId: null,
    action: 'pkg_update',
    params: { pkg: 'openssl' },
    dryRun: false,
    artifacts: [],
    nonce: `${taskId}-nonce`,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 300_000).toISOString(),
  });
}

describe('command bus: the local hand-off is the only delivery', () => {
  it('is handed a command the bus can verify against the active server key', () => {
    // Positive control for every delivery assertion below: an unsigned or
    // malformed fixture would exercise only the producer-warning path.
    expect(verifyCommandEnvelope(signedCommand(), serverPublicKeyB64())).toBe(true);
  });

  it('returns exactly delivered/outcome and hands the command to a parked waiter', async () => {
    const command = signedCommand();
    const pending = waitForCommands(DEV, 1_000);
    expect(hasWaiter(DEV), 'positive control: the waiter must be registered').toBe(true);

    const result = await publishCommand(DEV, command);

    expect(Object.keys(result).sort(), 'transport metadata must not leak into the public verdict')
      .toEqual(['delivered', 'outcome']);
    expect(result).toEqual({ delivered: true, outcome: 'local-delivered' });
    await expect(pending).resolves.toEqual([command]);
    expect(hasWaiter(DEV)).toBe(false);
  });

  it('never wakes a parked waiter with an invalid envelope', async () => {
    const deviceId = 'local-bus-invalid';
    const valid = signedCommand(deviceId, 'local-bus-invalid-task');
    const pending = waitForCommands(deviceId, 2_000);
    expect(hasWaiter(deviceId), 'positive control: the waiter must be parked before the invalid publish').toBe(true);

    const unsigned = { ...valid, signature: undefined };
    const tampered = { ...valid, params: { pkg: 'tampered' } };
    for (const invalid of [unsigned, tampered, [valid, tampered]]) {
      expect(await publishCommand(deviceId, invalid)).toEqual({ delivered: false, outcome: 'local-queued' });
      expect(hasWaiter(deviceId), 'an invalid envelope woke the agent waiter').toBe(true);
    }

    expect(await publishCommand(deviceId, valid)).toEqual({ delivered: true, outcome: 'local-delivered' });
    await expect(pending).resolves.toEqual([valid]);
  });

  it('returns local-queued when no device is long-polling', async () => {
    const deviceId = 'local-bus-no-waiter';
    expect(hasWaiter(deviceId), 'positive control: the negative case requires no waiter').toBe(false);

    const result = await publishCommand(deviceId, signedCommand(deviceId, 'local-bus-no-waiter-task'));

    expect(result).toEqual({ delivered: false, outcome: 'local-queued' });
  });
});

describe('local delivery has a durable scan consequence', () => {
  const secret = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
  const ids = { tenant: 'local-scan-tenant', device: 'local-scan-device', fingerprint: 'c'.repeat(64), user: 'local-scan-user' };
  let scanIds: string[] = [];

  function auth() {
    return `Bearer ${jwt.sign({ sub: ids.user, email: 'local-scan@test.local', role: 'Operator', tenantId: ids.tenant, ver: 1 }, secret, { expiresIn: '1h' })}`;
  }

  beforeEach(async () => {
    scanIds = [];
    await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
    await prisma.user.upsert({ where: { id: ids.user }, update: { role: 'Operator', enabled: true, sessionVersion: 1 }, create: { id: ids.user, email: 'local-scan@test.local', passwordHash: 'fixture', role: 'Operator', tenantId: ids.tenant, enabled: true, sessionVersion: 1 } });
    await prisma.device.upsert({ where: { id: ids.device }, update: {}, create: { id: ids.device, tenantId: ids.tenant, hostname: 'local-scan-host', os: 'Linux', osVersion: '1', arch: 'amd64', group: 'servers', certFingerprint: ids.fingerprint } as any });
  });

  afterEach(async () => {
    for (const id of scanIds) await prisma.scan.deleteMany({ where: { id } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: ids.device } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: ids.device } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: ids.user } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: ids.tenant } }).catch(() => {});
  });

  it('leaves a trigger requested and unaudited when no device is long-polling', async () => {
    expect(hasWaiter(ids.device), 'positive control: the recovery case requires no waiter').toBe(false);

    const res = await request(app).post('/api/v1/scans/trigger').set('Authorization', auth()).send({ deviceId: ids.device });
    expect(res.status).toBe(201);
    for (const scan of res.body.scans || []) scanIds.push(String(scan.id));
    expect(scanIds).toHaveLength(1);

    // `running` suppresses the 30-minute re-delivery in collectCommands, so a
    // false `running` here is a lost scan, not a cosmetic label.
    const row: any = await prisma.scan.findUnique({ where: { id: scanIds[0] } });
    expect(row.status).toBe('requested');

    const delivered = await prisma.auditEvent.count({ where: { action: 'scan.delivered', targetId: scanIds[0] } });
    expect(delivered).toBe(0);
  }, 60_000);

  it('marks the scan running and audited when a device really is long-polling', async () => {
    // Positive control for the case above: the same route DOES mark running
    // and audit delivery when a real hand-off happens.
    const pending = waitForCommands(ids.device, 5_000);
    expect(hasWaiter(ids.device), 'positive control: the waiter must be registered').toBe(true);

    const res = await request(app).post('/api/v1/scans/trigger').set('Authorization', auth()).send({ deviceId: ids.device });
    expect(res.status).toBe(201);
    for (const scan of res.body.scans || []) scanIds.push(String(scan.id));
    expect(scanIds).toHaveLength(1);
    const received = await pending;
    expect((received || []).some((command: any) => command.action === 'run_scan')).toBe(true);

    const row: any = await prisma.scan.findUnique({ where: { id: scanIds[0] } });
    expect(row.status).toBe('running');

    const delivered = await prisma.auditEvent.count({ where: { action: 'scan.delivered', targetId: scanIds[0] } });
    expect(delivered).toBe(1);
  }, 60_000);
});
