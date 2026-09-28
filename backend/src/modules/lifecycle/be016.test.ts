/**
 * BE-016 (lifecycle half): a two-person quorum on an ACCEPTED-RISK decision must
 * not lose a vote.
 *
 * WHAT WAS WRONG, and why it is not a theoretical concern. `EolException` has no
 * `updatedAt` and (before this lane) no predicate of any kind on the approval
 * write: the route read `approvalsJson`, parsed it, pushed the caller's identity,
 * and wrote the whole array back with `update({ where: { id } })`. Two operators
 * approving the same exception at the same moment therefore both merged from the
 * SAME array, and the second write DISCARDED the first vote. The blast radius is
 * exactly the shape this repo calls the dominant defect class - a verdict derived
 * from a state that never existed: the quorum read "one approval" after two
 * valid approvals had been given, so a host past end of life stayed un-activated,
 * and the identity whose vote was thrown away could never vote again (the
 * self-approval guard refuses it by design).
 *
 * HOW THE TEST PROVES IT WITHOUT A TIMING RACE. The loss window is between the
 * route's read (deliberately outside the transaction - see the comment in the
 * route) and its write. `vi.spyOn` on `prisma.eolException.findUnique` - a call
 * the production route actually makes, and a Prisma model method rather than an
 * ESM binding - lets the test stand in for the second backend process: it performs
 * the original read and then commits a RIVAL approval before handing the route
 * its now-stale row. The route must merge that rival vote, not overwrite it.
 *
 * The positive control is in the SAME test: with the injection off, two genuine
 * sequential approvals must both be recorded and the quorum must activate. A
 * "no vote was lost" assertion that passed because the route never approved
 * anything would be the unfailable test this repo keeps paying for.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { parseJsonField } from '../../lib/db.js';
import { defaultTenantId, ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

/**
 * The documented bound on the re-read/re-merge, written as a LITERAL on purpose.
 *
 * This file must be able to fail against production code that does not export it
 * at all: importing the constant would make a missing fix read as `undefined` and
 * turn a behavioural assertion into a type-level one. The number is the contract
 * ("re-read and merge at most three times, then say so"), so the test states it.
 */
const EXPECTED_CAS_ATTEMPTS = 3;

const DEVICE_ID = 'dev_be016_eol';
const REASON = 'Vendor appliance on an isolated VLAN, replacement scheduled for next quarter';
const DAY = 86400000;
const expiresAt = () => new Date(Date.now() + 90 * DAY).toISOString();

/**
 * Three REAL principals. `authRequired` reloads the User row behind every token
 * and refuses a subject that has none, so a hand-rolled `jwt.sign` for a subject
 * with no row is the classic way a test "passes" by asserting a 401 it never
 * meant to - hence `ensureTestUser` and the shared token minter.
 */
const CREATOR = 'be016-creator';
const RIVAL = 'be016-rival';
const LATE = 'be016-latecomer';
let tenantId = 't_default';

function asUser(sub: string, role: string): string {
  return `Bearer ${testToken({ sub, role, tenantId })}`;
}
const creator = () => asUser(CREATOR, 'Operator');
const rival = () => asUser(RIVAL, 'TenantAdmin');
const latecomer = () => asUser(LATE, 'Operator');

const url = (p = '') => `/api/v1/lifecycle/exceptions${p}`;

async function sweep(): Promise<void> {
  await prisma.eolException.deleteMany({ where: { deviceId: DEVICE_ID } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: DEVICE_ID } }).catch(() => {});
}

async function ensureDevice(): Promise<void> {
  await prisma.device.create({
    data: { id: DEVICE_ID, tenantId, hostname: 'be016-eol-host', os: 'Windows', osVersion: '7', arch: 'x64', group: 'servers', criticality: 3 } as any,
  });
}

/** Create the accepted-risk exception whose quorum is under test. */
async function createAcceptedRisk(): Promise<string> {
  const res = await request(app)
    .post(url(''))
    .set('Authorization', creator())
    .send({ deviceId: DEVICE_ID, state: 'accepted-risk', reason: REASON, owner: 'infra-team', expiresAt: expiresAt() });
  expect(res.status, `create refused: ${JSON.stringify(res.body)}`).toBe(201);
  return String(res.body.exception.id);
}

function approvalsOf(row: any): Array<{ sub: string }> {
  const parsed = parseJsonField(row?.approvalsJson);
  return Array.isArray(parsed) ? (parsed as Array<{ sub: string }>) : [];
}

describe('BE-016 lifecycle: the EOL quorum append is a compare-and-set', () => {
  beforeAll(async () => {
    await requireDb('be016.test.ts');
    tenantId = await defaultTenantId();
    for (const [sub, role] of [[CREATOR, 'Operator'], [RIVAL, 'TenantAdmin'], [LATE, 'Operator']] as const) {
      await ensureTestUser(sub, role, { tenantId });
    }
  }, 60_000);
  afterEach(async () => { vi.restoreAllMocks(); await sweep(); });
  afterAll(sweep);

  it('keeps a rival approval that committed after this request read the row', async () => {
    await ensureDevice();
    const id = await createAcceptedRisk();

    // POSITIVE CONTROL, same test: with no competing writer, two sequential
    // approvals are both recorded and the quorum activates. This is what makes
    // the assertions below mean something - a route that recorded nothing would
    // otherwise "lose no vote".
    const second = await request(app).post(url(`/${id}/approve`)).set('Authorization', rival()).send({});
    expect(second.status, `positive control refused: ${JSON.stringify(second.body)}`).toBe(200);
    let row = await prisma.eolException.findUnique({ where: { id } });
    expect(approvalsOf(row).map((a) => a.sub)).toEqual(['be016-creator', 'be016-rival']);
    expect(row!.state).toBe('accepted-risk');

    // Reset to a one-approval row so the race below has room to lose a vote.
    await prisma.eolException.update({ where: { id }, data: { approvalsJson: JSON.stringify([{ sub: 'be016-creator', role: 'Operator', at: new Date().toISOString() }]) } });

    // THE RACE. Stand in for the second backend process: the route reads, and
    // before it is handed the row a DIFFERENT approver's vote is committed.
    const delegate = prisma.eolException as any;
    const real = delegate.findUnique.bind(delegate);
    let raced = false;
    vi.spyOn(delegate, 'findUnique').mockImplementation(async (args: any) => {
      const found: any = await real(args);
      if (!raced && found && String(found.id) === id) {
        raced = true;
        const rivals = approvalsOf(found);
        await prisma.eolException.update({
          where: { id },
          data: { approvalsJson: JSON.stringify([...rivals, { sub: 'be016-rival', role: 'TenantAdmin', at: new Date().toISOString() }]) },
        });
      }
      return found;
    });

    const late = await request(app).post(url(`/${id}/approve`)).set('Authorization', latecomer()).send({});
    expect(late.status, `the late approver must not be refused: ${JSON.stringify(late.body)}`).toBe(200);
    // The injection really happened - otherwise the "no vote was lost" claim
    // below is satisfied by a test that never created a race.
    expect(raced, 'the competing write never fired, so nothing was actually raced').toBe(true);

    row = await prisma.eolException.findUnique({ where: { id } });
    const subs = approvalsOf(row).map((a) => a.sub);
    // The defect being closed: `subs` was ['be016-creator','be016-latecomer'] -
    // the rival's vote silently overwritten, and the accepted-risk exception
    // never activated despite two valid approvals.
    expect(subs).toEqual(['be016-creator', 'be016-rival', 'be016-latecomer']);
    expect(new Set(subs).size, 'an identity was recorded twice').toBe(subs.length);
    // The response describes the COMMITTED row, so it agrees with the database.
    expect((late.body.exception?.approvals || []).map((a: any) => a.sub)).toEqual(subs);
    expect(late.body.exception?.active).toBe(true);
  }, 60_000);

  it('reports the refusal when the CAS cannot be won, instead of overwriting', async () => {
    await ensureDevice();
    const id = await createAcceptedRisk();

    // A writer that keeps winning: every read is immediately followed by a
    // rival commit, so the bounded retry is exhausted. The point is not that
    // this race is winnable - it is that losing it is VISIBLE. A refusal nobody
    // can observe is not a safety property, and a silently dropped accepted-risk
    // vote is the defect this row is about.
    const delegate = prisma.eolException as any;
    const real = delegate.findUnique.bind(delegate);
    let races = 0;
    vi.spyOn(delegate, 'findUnique').mockImplementation(async (args: any) => {
      const found: any = await real(args);
      if (found && String(found.id) === id) {
        races++;
        const rivals = approvalsOf(found);
        await prisma.eolException.update({
          where: { id },
          data: { approvalsJson: JSON.stringify([...rivals, { sub: `be016-racer-${races}`, role: 'TenantAdmin', at: new Date().toISOString() }]) },
        });
      }
      return found;
    });

    const res = await request(app).post(url(`/${id}/approve`)).set('Authorization', latecomer()).send({});
    expect(races, 'the competing writer never fired').toBeGreaterThanOrEqual(EXPECTED_CAS_ATTEMPTS);
    expect(res.status, `an exhausted CAS must be a 409, not a silent success: ${JSON.stringify(res.body)}`).toBe(409);
    expect(res.body).toMatchObject({ code: 'STATE_RACE' });
    expect(res.body.casLost).toBe(EXPECTED_CAS_ATTEMPTS);

    // Nothing was attributed to the approver that lost: no `*.approved` event
    // for a vote the database does not hold.
    const row = await prisma.eolException.findUnique({ where: { id } });
    expect(approvalsOf(row).some((a) => a.sub === 'be016-latecomer')).toBe(false);
  }, 60_000);

  it('still refuses a self-approval, an expired row, and a foreign row', async () => {
    await ensureDevice();
    const id = await createAcceptedRisk();

    // The creator is already an approver (auto-recorded on create).
    const self = await request(app).post(url(`/${id}/approve`)).set('Authorization', creator()).send({});
    expect(self.status).toBe(403);
    expect(self.body.error).toBe('quorum_self_approval');

    const missing = await request(app).post(url('/no-such-exception/approve')).set('Authorization', rival()).send({});
    expect(missing.status).toBe(404);

    await prisma.eolException.update({ where: { id }, data: { expiresAt: new Date(Date.now() - DAY) } });
    const expired = await request(app).post(url(`/${id}/approve`)).set('Authorization', rival()).send({});
    expect(expired.status).toBe(409);
    expect(expired.body.error).toBe('exception_expired');
  }, 60_000);
});
