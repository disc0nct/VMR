import { describe, it, expect, vi } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../main.js';
import { prisma } from './prisma.js';
import { requireDb } from '../../tests/require-db.js';

/**
 * A restrictive policy that cannot be read must NOT read as an absent one.
 *
 * `policiesScoped` is the only sanctioned policy read path in this repository, and
 * most policies here are RESTRICTIVE: `exclusion` suppresses CVEs, `freeze` halts
 * remediation, `maintenance_window` narrows when work may run. Both of its catches
 * used to convert a database error into "there are no policies", so a locked or
 * unreachable database did not merely lose data - it turned the safety net OFF while
 * the console kept drawing every restriction as enabled.
 *
 * The consequences point in OPPOSITE directions, which is why "returns an empty
 * list" is not a safe degradation for any of them:
 *
 *  - `getExcludedCves` builds a CVE suppression set. An EMPTY set means no
 *    suppression filter is applied, so every CVE an operator deliberately suppressed
 *    comes back as an OPEN FINDING. A fabricated zero hides a problem; a fabricated
 *    empty exclusion set INVENTS one.
 *  - `freeze` and `maintenance_window` behave the other way: an absent policy means
 *    work proceeds that should have been held.
 *
 * THE INJECTION IS AT THE CALL PRODUCTION CODE MAKES - `prisma.policy.findMany`,
 * the single statement the function issues. Not `vi.mock`: vitest 4.1.11 reports an
 * error thrown by a `vi.mock`-module function as a TEST ERROR even when production
 * code catches it, which turns a green run red for the wrong reason and proves
 * nothing about the catch.
 *
 * The decision in `lib/policy.ts` is `hasConfiguredDatabase()` rather than
 * `withDb`, deliberately. `isDbAvailable()` runs an UNCACHED `SELECT 1` on every
 * call and this is the findings-list hot path, so routing the decision through it
 * would spend a database round-trip on every request to buy a distinction the
 * environment already answers for free.
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign(
    {
      sub: 'test-' + role.toLowerCase(),
      email: `${role.toLowerCase()}@test.local`,
      role,
      tenantId: 't_default',
      ver: 1,
    },
    JWT_SECRET,
    { expiresIn: '1h' },
  );
  return `Bearer ${token}`;
}

describe('a restrictive policy that cannot be read does not read as absent', () => {
  it('POSITIVE CONTROL: the findings list answers, and the policy read really ran', async () => {
    await requireDb('lib/policy-read-silence: the control');

    // No mockImplementation, so the spy CALLS THROUGH to the real Prisma delegate.
    // The control's job is to establish that the route is wired up and the policy
    // read is reached - not to make a second copy of the answer.
    const spy = vi.spyOn(prisma.policy, 'findMany');
    const r = await request(app).get('/api/v1/findings').set('Authorization', bearer('Analyst'));
    const calls = spy.mock.calls.length;
    spy.mockRestore();

    expect(
      calls,
      'POSITIVE CONTROL: the policy read must actually run, or "it did not answer 503" below is explained by a route that was never reached',
    ).toBeGreaterThan(0);
    expect(
      [200, 403],
      `POSITIVE CONTROL: an ordinary findings list must answer normally, got ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`,
    ).toContain(r.status);
  });

  it('a policy read that throws answers 503 DB_UNAVAILABLE, not an empty policy set', async () => {
    await requireDb('lib/policy-read-silence: the refusal');

    let fired = 0;
    const spy = vi.spyOn(prisma.policy, 'findMany').mockImplementation((async () => {
      fired += 1;
      throw Object.assign(new Error('injected: the policy table is locked'), { code: 'P1001' });
    }) as never);

    const r = await request(app).get('/api/v1/findings').set('Authorization', bearer('Analyst'));
    const calls = fired;
    spy.mockRestore();

    expect(calls, 'the injection never fired, so this case proves nothing').toBeGreaterThan(0);
    // EXACT status and EXACT code. Never `>= 500` and never `!= 200`: a missing
    // export answers 500, and a 200 here IS the defect - it would mean the platform
    // reported every suppressed CVE as an open finding.
    expect(r.status, `expected a refusal, got ${r.status} ${JSON.stringify(r.body).slice(0, 240)}`).toBe(503);
    expect(
      String(r.body?.code ?? ''),
      'the code must be machine-readable so an operator can RETRY rather than go looking for a configuration error',
    ).toBe('DB_UNAVAILABLE');
  });
});
