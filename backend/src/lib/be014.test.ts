import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { app } from '../main.js';
import { prisma, requireDb } from './prisma.js';
import { ensureTestUser, testBearer } from '../../tests/jwt-test-helper.js';
import {
  CLAIM_LEASE_MS,
  __resetMemStoreForTests,
  checkIdempotency,
  storeIdempotency,
} from './idempotency.js';

/**
 * BE-014 — the Idempotency-Key is a RESERVATION taken before the side effect,
 * not an advisory lookup recorded after it.
 *
 * THE DEFECT, as found in the code. `checkIdempotency` was a pure read: a key it
 * had not seen came back `duplicate:false`. The route then created the task and
 * only afterwards called `storeIdempotency`, which UPSERTED the key. Two
 * overlapping requests therefore both read "not seen", both created a task, and
 * the second upsert overwrote the first instead of losing to it — the unique
 * index on `IdempotencyKey.id` never arbitrated anything, because the row it
 * arbitrates did not exist yet. One client retry could dispatch a host twice.
 *
 * THE FIX is inside `checkIdempotency` itself (the create route is not this
 * lane's file), so it closes for the existing call site unchanged.
 *
 * THE CLAIM THIS FILE MAKES, and the way it could have been a lie:
 *   - "two concurrent identical creates produce ONE task" is measured on the
 *     task table, not on a return value;
 *   - the same test also asserts the route answers 201 once and 409 once, so a
 *     route that refused BOTH would not pass;
 *   - the unit-level claim "the database arbitrated" is measured by counting
 *     `IdempotencyKey` rows, and is paired with a positive control showing a
 *     legal second key is still admitted.
 */

const uid = () => Math.random().toString(36).slice(2, 10);
const BEARER = () => testBearer('Operator');
const TAG = 'be014-';

let dev: any;

async function seedDevice(): Promise<void> {
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  dev = await prisma.device.create({
    data: {
      id: `dev_${TAG}${uid()}`, tenantId: tenant!.id, hostname: `${TAG}${uid()}`,
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab',
    } as any,
  });
}

beforeAll(async () => {
  // requireDb, not an isDbAvailable() early-return: a silently skipped file is
  // indistinguishable from a passing one.
  requireDb();
  await ensureTestUser('test-operator', 'Operator');
  await seedDevice();
}, 120000);

afterAll(async () => {
  if (!dev) return;
  await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
}, 60000);

describe('BE-014a — the key is claimed before the side effect', () => {
  it('two concurrent claims of the same key+payload produce ONE winner and ONE row', async () => {
    const key = `${TAG}claim-${uid()}`;
    const payload = { deviceId: dev.id, action: 'run_scan', params: {} };

    // Both checks start together. Whichever order the database takes them in,
    // exactly one may come back `duplicate:false` — that is the invariant, and
    // it is a property of the claim, not of the schedule.
    const [a, b] = await Promise.all([checkIdempotency(key, payload), checkIdempotency(key, payload)]);

    const winners = [a, b].filter((r) => !r.duplicate);
    const losers = [a, b].filter((r) => r.duplicate);
    expect(winners.length, `exactly one claim may win, got ${JSON.stringify([a, b])}`).toBe(1);
    expect(losers.length).toBe(1);
    expect(winners[0].state).toBe('claimed');
    // The loser must know WHY it lost, and the durable arm is the only one that
    // can know: the unique index is the arbiter.
    expect(winners[0].durable, 'the arbiter must be the database unique index').toBe(true);
    expect(losers[0].durable).toBe(true);
    expect(losers[0].composite).toBe(winners[0].composite);
    expect(losers[0].state, 'a bare lease with no receipt is in flight, not completed').toBe('in_flight');

    // The OBSERVABLE, on the table and not on a return value.
    const rows = await prisma.idempotencyKey.findMany({ where: { key } });
    expect(rows.length, 'one key, one row').toBe(1);
    expect(rows[0].responseJson, 'a bare reservation carries no receipt yet').toBeNull();

    // The lease is the claim's own expiry, NOT the 24h receipt window: if the
    // request dies between here and `storeIdempotency`, the key must come back.
    const leaseMs = new Date(rows[0].expiresAt).getTime() - new Date(rows[0].createdAt).getTime();
    expect(leaseMs).toBe(CLAIM_LEASE_MS);

    // Clean up so a repeat run starts from a known state.
    await prisma.idempotencyKey.deleteMany({ where: { key } });
  }, 60000);

  it('POSITIVE CONTROL: a DIFFERENT key, and the same key with a different payload, are both admitted', async () => {
    const key = `${TAG}multi-${uid()}`;
    const payloadA = { deviceId: dev.id, action: 'run_scan', params: {} };
    const payloadB = { deviceId: dev.id, action: 'run_scan', params: { probe: 1 } };

    const first = await checkIdempotency(key, payloadA);
    expect(first.duplicate).toBe(false);
    // Same key, DIFFERENT payload: the composite id includes the payload hash,
    // so this is a different resource and must not be refused. (The ledger
    // calls the "same key, different payload" conflict a thing to DEFINE; the
    // shipped contract is key+hash, so it is two resources by construction.)
    const otherPayload = await checkIdempotency(key, payloadB);
    expect(otherPayload.duplicate, 'a different payload is a different composite id').toBe(false);
    expect(otherPayload.composite).not.toBe(first.composite);

    // A repeat of the FIRST payload is refused — that is the client-retry
    // contract the row says must keep working.
    const repeat = await checkIdempotency(key, payloadA);
    expect(repeat.duplicate).toBe(true);

    expect(await prisma.idempotencyKey.count({ where: { key } })).toBe(2);
    await prisma.idempotencyKey.deleteMany({ where: { key } });
  }, 60000);

  it('storing the receipt promotes the lease to the 24h record a retry reads back', async () => {
    const key = `${TAG}receipt-${uid()}`;
    const payload = { deviceId: dev.id, action: 'run_scan', params: {} };

    const claim = await checkIdempotency(key, payload);
    expect(claim.duplicate).toBe(false);
    await storeIdempotency(key, payload, { task: { id: 't-receipt' }, source: 'db' });

    const retry = await checkIdempotency(key, payload);
    expect(retry.duplicate, 'a retry of a COMPLETED request must be refused').toBe(true);
    expect(retry.state, 'a stored receipt is completed, not in flight').toBe('completed');
    expect(retry.existing?.responseJson).toMatchObject({ task: { id: 't-receipt' } });

    const row: any = await prisma.idempotencyKey.findFirst({ where: { key } });
    expect(row.responseJson).toBeTruthy();
    const ttlMs = new Date(row.expiresAt).getTime() - new Date(row.createdAt).getTime();
    expect(ttlMs, 'a completed record holds the full TTL, not the bare lease').toBeGreaterThan(CLAIM_LEASE_MS);

    await prisma.idempotencyKey.deleteMany({ where: { key } });
  }, 60000);

  it('an expired reservation is reclaimed rather than shadowing a legitimate retry', async () => {
    const key = `${TAG}expired-${uid()}`;
    const payload = { deviceId: dev.id, action: 'run_scan', params: {} };

    // Claim for real first, so the row under test has the composite id this
    // function derives rather than one this test restates.
    const claim = await checkIdempotency(key, payload);
    expect(claim.duplicate).toBe(false);
    // Age the row exactly as a request that died between the reservation and the
    // receipt would have left it.
    await prisma.idempotencyKey.update({ where: { id: claim.composite }, data: { expiresAt: new Date(Date.now() - 1000) } });

    const retry = await checkIdempotency(key, payload);
    expect(retry.duplicate, 'an abandoned lease must not shadow the retry that follows it').toBe(false);
    expect(retry.state).toBe('claimed');
    // The reclaimed row is a NEW lease, not the resurrected old one.
    const row: any = await prisma.idempotencyKey.findUnique({ where: { id: claim.composite } });
    expect(new Date(row.expiresAt).getTime()).toBeGreaterThan(Date.now());

    await prisma.idempotencyKey.deleteMany({ where: { key } });
  }, 60000);
});

describe('BE-014b — two identical concurrent creates produce ONE task', () => {
  it('the client-retry contract holds when the two requests actually overlap', async () => {
    const key = `${TAG}http-${uid()}`;
    const body = { deviceId: dev.id, action: 'run_scan', params: {} };
    // No `findingId`: the per-finding dedupe (DUPLICATE_OPEN_TASK) cannot mask
    // or excuse anything here, so any second task is attributable to the
    // idempotency hole and to nothing else.
    const send = () =>
      request(app).post('/api/v1/remediations').set('Authorization', BEARER()).set('Idempotency-Key', key).send(body);

    const before = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
    const [ra, rb] = await Promise.all([send(), send()]);
    const after = await prisma.remediationTask.count({ where: { deviceId: dev.id } });

    const statuses = [ra.status, rb.status].sort((x, y) => x - y);
    // eslint-disable-next-line no-console
    console.log('[be014] concurrent create statuses', statuses.join(' / '), 'tasks', after - before);

    expect(after - before, 'one client retry, ONE task — a second task is a duplicated host mutation').toBe(1);
    // POSITIVE CONTROL, same test: the request was not simply refused twice.
    expect(statuses).toContain(201);
    expect(statuses.filter((s) => s >= 400).length, 'the loser must be refused, not silently duplicated').toBe(1);

    // One reservation, one receipt.
    const rows = await prisma.idempotencyKey.findMany({ where: { key } });
    expect(rows.length).toBe(1);
    expect(rows[0].responseJson, 'the winner stored its receipt').toBeTruthy();

    await prisma.idempotencyKey.deleteMany({ where: { key } });
  }, 60000);

  it('a SEQUENTIAL repeat with the same key is still the documented 409', async () => {
    const key = `${TAG}seq-${uid()}`;
    const body = { deviceId: dev.id, action: 'run_scan', params: { probe: 'seq' } };
    const send = () =>
      request(app).post('/api/v1/remediations').set('Authorization', BEARER()).set('Idempotency-Key', key).send(body);

    const before = await prisma.remediationTask.count({ where: { deviceId: dev.id } });
    const first = await send();
    const again = await send();
    // eslint-disable-next-line no-console
    console.log('[be014] sequential create statuses', first.status, again.status);
    expect([200, 201]).toContain(first.status);
    expect(again.status).toBe(409);
    expect(again.body.code).toBe('CONFLICT');
    expect(again.body.idempotencyKey).toBe(key);
    expect(await prisma.remediationTask.count({ where: { deviceId: dev.id } }), 'the repeat created no second task').toBe(before + 1);

    await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } });
    await prisma.idempotencyKey.deleteMany({ where: { key } });
  }, 60000);
});

describe('BE-014c — the memory arm claims too', () => {
  it('with the durable arbiter unavailable, a repeated key is still refused', async () => {
    // Force the fallback honestly: the model delegate's reads report "nothing
    // there" and its writes fail with something that is NOT a unique violation
    // (an absent table, or a store outage). That is exactly the condition the
    // memory arm exists for, and the test would be worthless if it merely
    // observed the primary path a second time.
    __resetMemStoreForTests();
    const model: any = (prisma as any).idempotencyKey;
    const findSpy = vi.spyOn(model, 'findUnique').mockResolvedValue(null);
    const createSpy = vi.spyOn(model, 'create').mockRejectedValue(Object.assign(new Error('no such table: IdempotencyKey'), { code: 'P2021' }));
    const upsertSpy = vi.spyOn(model, 'upsert').mockRejectedValue(Object.assign(new Error('no such table: IdempotencyKey'), { code: 'P2021' }));
    try {
      const key = `${TAG}mem-${uid()}`;
      const payload = { deviceId: dev.id, action: 'run_scan', params: {} };
      const first = await checkIdempotency(key, payload);
      expect(first.duplicate).toBe(false);
      expect(first.durable, 'with the arbiter down the answer is not durable').toBeUndefined();
      const second = await checkIdempotency(key, payload);
      expect(second.duplicate, 'the memory arm must not admit the same key twice').toBe(true);
      expect(second.state).toBe('in_flight');
      // POSITIVE CONTROL: the arbiter really was down, so the refusal above is
      // the memory arm and not the database.
      expect(createSpy).toHaveBeenCalled();
    } finally {
      findSpy.mockRestore();
      createSpy.mockRestore();
      upsertSpy.mockRestore();
      __resetMemStoreForTests();
    }
  }, 60000);
});
