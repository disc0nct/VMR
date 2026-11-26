/**
 * A delivery-only scan envelope's result is ACKNOWLEDGED, not 404'd.
 *
 * The defect (LVM-006): `POST /scans/trigger` issues a signed command envelope
 * whose `taskId` is the Scan row id (`modules/scan/routes.ts`), because a Scan
 * has no RemediationTask to claim. The agent posts a result for every executed
 * action to `/remediations/:id/result`, so every operator-triggered scan ended
 * with `reported <scanId> -> 404` in the agent journal - AFTER the inventory
 * push had already completed the scan. The route already resolves two other
 * non-task ids (self-update receipts and posture commands); this adds the scan
 * case with the same discipline:
 *
 *   - device-authenticated only (a scan result comes from the scan's device);
 *   - the scan's OWN device only (a fingerprint for another host is a 404);
 *   - no status write: the inventory push owns completion, and a result that
 *     arrives first is not proof the scan landed;
 *   - unknown ids still 404 (the negative control that keeps this from
 *     becoming "acknowledge everything").
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const secret = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const ids = {
  tenant: 'p0-scanack-tenant',
  device: 'p0-scanack-device',
  other: 'p0-scanack-other',
  fingerprint: 'c'.repeat(64),
  otherFingerprint: 'd'.repeat(64),
  user: 'p0-scanack-user',
};
const scanIds: string[] = [];

function auth() {
  return `Bearer ${jwt.sign(
    { sub: ids.user, email: 'p0-scanack@test.local', role: 'Operator', tenantId: ids.tenant, ver: 1 },
    secret,
    { expiresIn: '1h' },
  )}`;
}

async function makeScan(deviceId = ids.device) {
  const scan: any = await prisma.scan.create({
    data: { deviceId, status: 'running', startedAt: new Date() } as any,
  });
  scanIds.push(scan.id);
  return scan;
}

beforeEach(async () => {
  requireDb();
  scanIds.length = 0;
  await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
  await prisma.user.upsert({
    where: { id: ids.user },
    update: { role: 'Operator', enabled: true, sessionVersion: 1 },
    create: {
      id: ids.user,
      email: 'p0-scanack@test.local',
      passwordHash: 'fixture',
      role: 'Operator',
      tenantId: ids.tenant,
      enabled: true,
      sessionVersion: 1,
    },
  });
  for (const [id, fingerprint] of [
    [ids.device, ids.fingerprint],
    [ids.other, ids.otherFingerprint],
  ] as const) {
    await prisma.device.upsert({
      where: { id },
      update: { certFingerprint: fingerprint },
      create: {
        id,
        tenantId: ids.tenant,
        hostname: id,
        os: 'Linux',
        osVersion: '12',
        arch: 'amd64',
        group: 'servers',
        certFingerprint: fingerprint,
      } as any,
    });
  }
});

afterEach(async () => {
  for (const id of scanIds.splice(0)) await prisma.scan.deleteMany({ where: { id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: { in: [ids.device, ids.other] } } }).catch(() => {});
  await prisma.user.deleteMany({ where: { id: ids.user } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: ids.tenant } }).catch(() => {});
});

describe('scan result acknowledgement (LVM-006)', () => {
  it('acknowledges the result for the scan\'s own device without touching its status', async () => {
    const scan = await makeScan();
    const res = await request(app)
      .post(`/api/v1/remediations/${scan.id}/result`)
      .set('X-VMR-Cert-Fingerprint', ids.fingerprint)
      .send({ exitCode: 0, stdout: 'scan completed' });

    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body).toMatchObject({ ok: true, kind: 'scan', exitCode: 0 });
    const after = await prisma.scan.findUnique({ where: { id: scan.id } });
    expect(after?.status).toBe('running');
  });

  it('refuses a result presented by a different device', async () => {
    const scan = await makeScan();
    const res = await request(app)
      .post(`/api/v1/remediations/${scan.id}/result`)
      .set('X-VMR-Cert-Fingerprint', ids.otherFingerprint)
      .send({ exitCode: 0, stdout: 'not mine' });

    // The device gate binds a resolvable id to its OWN device and fails closed
    // with 401 (never 403/404, which would describe the caller's authority over
    // a row it must not see). Either way the result is not accepted.
    expect([401, 404]).toContain(res.status);
    expect(res.body?.ok).not.toBe(true);
  });

  it('refuses a scan result with a user token and no device identity', async () => {
    const scan = await makeScan();
    const res = await request(app)
      .post(`/api/v1/remediations/${scan.id}/result`)
      .set('Authorization', auth())
      .send({ exitCode: 0, stdout: 'operator replay' });

    expect(res.status).toBe(404);
  });

  it('still 404s an id that is neither a task, a posture command nor a scan', async () => {
    const res = await request(app)
      .post('/api/v1/remediations/nope-not-a-real-id/result')
      .set('X-VMR-Cert-Fingerprint', ids.fingerprint)
      .send({ exitCode: 0, stdout: 'nothing' });

    expect(res.status).toBe(404);
  });
});
