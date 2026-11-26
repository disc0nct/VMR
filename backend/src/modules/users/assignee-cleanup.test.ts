/**
 * QA m4 — a finding assignment must never outlive the identity it names.
 *
 * `Finding.assigneeId` is deliberately a scalar rather than a Prisma relation,
 * so deleting a User does not clear it automatically. The users DELETE route
 * owns that cleanup. Disable is different: the row still exists and ownership
 * is preserved, while `/findings/assignees` intentionally returns enabled users
 * only. The console therefore has to render that absent directory entry as a
 * disabled user rather than as an unmatched <select> or a raw opaque id.
 *
 * Every negative claim below is paired with a positive control against the
 * real route and the real database. No assertion reads source text.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { defaultTenantId, ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

const PREFIX = 'qa-assignee-cleanup-';
const CALLER_ID = `${PREFIX}superadmin`;
const TARGET_ID = `${PREFIX}target`;
const PEER_ID = `${PREFIX}peer`;
const OBSERVED_AT = new Date('2020-01-02T03:04:05.000Z');

let tenantId = '';
let deviceId = '';
let vulnerabilityIds: string[] = [];
let seq = 0;

const auth = () => testBearer('SuperAdmin', tenantId, CALLER_ID);

function auditJson(value: any): any {
  return typeof value === 'string' ? JSON.parse(value) : value;
}

async function makeFinding(assigneeId: string | null): Promise<string> {
  const suffix = `${process.pid.toString(36)}-${(++seq).toString(36)}`;
  const vulnerability = await prisma.vulnerability.create({
    data: {
      cveId: `CVE-2099-${process.pid}${String(seq).padStart(2, '0')}`,
      cvss: 7.5,
      description: 'assignee cleanup fixture',
    },
    select: { id: true },
  });
  vulnerabilityIds.push(vulnerability.id);
  const finding = await prisma.finding.create({
    data: {
      tenantId,
      deviceId,
      vulnerabilityId: vulnerability.id,
      status: 'open',
      riskScore: 50,
      assigneeId,
      lastSeen: OBSERVED_AT,
    },
    select: { id: true },
  });
  return finding.id;
}

beforeEach(async () => {
  await requireDb('modules/users/assignee-cleanup.test.ts');
  tenantId = await defaultTenantId();
  await ensureTestUser(CALLER_ID, 'SuperAdmin', { tenantId });
  await ensureTestUser(TARGET_ID, 'Analyst', { tenantId });
  await ensureTestUser(PEER_ID, 'Operator', { tenantId });

  const suffix = `${process.pid.toString(36)}-${(++seq).toString(36)}`;
  const device = await prisma.device.create({
    data: {
      id: `${PREFIX}device-${suffix}`,
      tenantId,
      hostname: `${PREFIX}host-${suffix}`,
      os: 'Linux',
      osVersion: 'Debian 12',
      arch: 'x86_64',
      criticality: 2,
      group: 'default',
    },
    select: { id: true },
  });
  deviceId = device.id;
  vulnerabilityIds = [];
});

afterEach(async () => {
  await prisma.finding.deleteMany({ where: { deviceId } });
  await prisma.device.deleteMany({ where: { id: deviceId } });
  await prisma.vulnerability.deleteMany({ where: { id: { in: vulnerabilityIds } } });
  await prisma.user.deleteMany({ where: { id: { in: [CALLER_ID, TARGET_ID, PEER_ID] } } });
});

describe('deleting a user clears only that user\'s finding assignments in the same durable write', () => {
  it('clears every assignment to the deleted user, preserves peers, and keeps the user.deleted audit event', async () => {
    const first = await makeFinding(TARGET_ID);
    const second = await makeFinding(TARGET_ID);
    const peerFinding = await makeFinding(PEER_ID);

    // Positive control: the fixture really has the assignments whose cleanup is
    // being claimed. A route that never saw them could otherwise satisfy a null
    // assertion by doing nothing at all.
    expect(await prisma.finding.count({ where: { assigneeId: TARGET_ID } })).toBe(2);
    expect((await prisma.finding.findUnique({ where: { id: peerFinding }, select: { assigneeId: true } }))?.assigneeId).toBe(PEER_ID);

    const deleted = await request(app).delete(`/api/v1/users/${TARGET_ID}`).set('Authorization', auth());

    expect(deleted.status, JSON.stringify(deleted.body)).toBe(200);
    expect(deleted.body.ok).toBe(true);
    expect(await prisma.user.findUnique({ where: { id: TARGET_ID }, select: { id: true } })).toBeNull();
    expect((await prisma.finding.findUnique({ where: { id: first }, select: { assigneeId: true } }))?.assigneeId).toBeNull();
    expect((await prisma.finding.findUnique({ where: { id: second }, select: { assigneeId: true } }))?.assigneeId).toBeNull();
    expect((await prisma.finding.findUnique({ where: { id: first }, select: { lastSeen: true } }))?.lastSeen)
      .toEqual(OBSERVED_AT);
    expect((await prisma.finding.findUnique({ where: { id: peerFinding }, select: { assigneeId: true } }))?.assigneeId).toBe(PEER_ID);

    const event = await prisma.auditEvent.findFirst({
      where: { action: 'user.deleted', targetType: 'user', targetId: TARGET_ID },
      orderBy: { createdAt: 'desc' },
    });
    expect(event, 'the delete must still append its durable audit event').toBeTruthy();
    expect(auditJson(event?.beforeJson)).toMatchObject({
      email: `${TARGET_ID}@test.local`,
      role: 'Analyst',
      sessionsRevoked: true,
      assignmentsCleared: 2,
    });
    expect(event?.afterJson).toBeNull();
  }, 30000);
});

describe('disabling a user preserves ownership and makes the assignee unavailable for new work', () => {
  it('keeps the assignment, revokes sessions, and omits the disabled user from the enabled-only directory', async () => {
    const findingId = await makeFinding(TARGET_ID);
    const peerFinding = await makeFinding(PEER_ID);
    const updatesBefore = await prisma.auditEvent.count({ where: { action: 'user.updated', targetId: TARGET_ID } });

    const disabled = await request(app)
      .patch(`/api/v1/users/${TARGET_ID}`)
      .set('Authorization', auth())
      .send({ disabled: true });

    expect(disabled.status, JSON.stringify(disabled.body)).toBe(200);
    expect(disabled.body.user).toMatchObject({ id: TARGET_ID, disabled: true });
    expect((await prisma.user.findUnique({ where: { id: TARGET_ID }, select: { enabled: true, sessionVersion: true } })))
      .toMatchObject({ enabled: false, sessionVersion: 2 });
    expect((await prisma.finding.findUnique({ where: { id: findingId }, select: { assigneeId: true } }))?.assigneeId).toBe(TARGET_ID);
    expect((await prisma.finding.findUnique({ where: { id: peerFinding }, select: { assigneeId: true } }))?.assigneeId).toBe(PEER_ID);

    const directory = await request(app).get('/api/v1/findings/assignees').set('Authorization', auth());
    expect(directory.status, JSON.stringify(directory.body)).toBe(200);
    const users = directory.body.users as Array<{ id: string; email: string }>;
    expect(users.some((u) => u.id === PEER_ID), 'the enabled peer is the positive control for a working directory').toBe(true);
    expect(users.some((u) => u.id === TARGET_ID), 'a disabled user must not be offered for new assignments').toBe(false);

    expect(await prisma.auditEvent.count({ where: { action: 'user.updated', targetId: TARGET_ID } })).toBe(updatesBefore + 1);
    const event = await prisma.auditEvent.findFirst({
      where: { action: 'user.updated', targetType: 'user', targetId: TARGET_ID },
      orderBy: { createdAt: 'desc' },
    });
    expect(auditJson(event?.beforeJson)).toMatchObject({ enabled: true, sessionVersion: 1 });
    expect(auditJson(event?.afterJson)).toMatchObject({ disabled: true, sessionsRevoked: true });
  }, 30000);
});
