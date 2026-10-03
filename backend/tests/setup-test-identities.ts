import { beforeAll } from 'vitest';
import { prisma } from '../src/lib/prisma.js';
import { defaultTenantId, TEST_SESSION_VERSION } from './jwt-test-helper.js';

/**
 * Test identity catalogue (P1 Task 3 / BE-005) — TESTS ONLY.
 *
 * Since session revocation, `authRequired` reloads the User row behind every
 * token and requires `sessionVersion`/`enabled`/`role` to match. A token for a
 * subject that has no row is refused, so a test can no longer invent a
 * principal out of thin air: the row has to exist.
 *
 * Rather than edit ~100 test files with their own seeding, the STANDARD
 * principals every suite's `bearer()`-style helper mints are seeded here, once
 * per test file, before any test runs. Files with a bespoke principal (their
 * own tenant, an unusual sub, or a per-call role) call `ensureTestUser` from
 * `jwt-test-helper.js` in their own beforeAll/beforeEach — the catalogue is the
 * common case, not a blanket that hides missing fixtures.
 *
 * The catalogue deliberately uses non-seeded emails (`*.fixture.test.local`):
 * `findUserReal` only serves the hardcoded demo users on a ZERO-user database,
 * so these rows can never be mistaken for, or collide with, a real account.
 */
const CATALOGUE: ReadonlyArray<readonly [string, string]> = [
  // The canonical per-role principals every `bearer(role)` helper builds.
  ['test-superadmin', 'SuperAdmin'],
  ['test-tenantadmin', 'TenantAdmin'],
  ['test-analyst', 'Analyst'],
  ['test-operator', 'Operator'],
  ['test-auditor', 'Auditor'],
  ['test-viewer', 'Viewer'],
  // Bespoke but STATIC subjects used by name across the suite.
  ['test-sa', 'SuperAdmin'],
  ['test-super', 'SuperAdmin'],
  ['test-admin', 'SuperAdmin'],
  ['test-op', 'Operator'],
  ['test-op-kp', 'Operator'],
  ['test-bd-op', 'Operator'],
  ['test-bd-v', 'Viewer'],
  ['test-stamp-op', 'Operator'],
  ['test-mirror', 'Operator'],
  ['test-routes', 'Operator'],
  ['test-cancel-op', 'Operator'],
  ['test-cancel-viewer', 'Viewer'],
  ['test-counts-op', 'Operator'],
  ['test-sort-op', 'Operator'],
  ['test-inprog-op', 'Operator'],
  ['test-off-op', 'Operator'],
  ['test-offsa-sa', 'SuperAdmin'],
  ['test-fb-op', 'Operator'],
  ['test-csv-op', 'Operator'],
  ['s3-op', 'Operator'],
  ['test-bucket-op', 'Viewer'],
  ['test-foreign-operator', 'Operator'],
  ['test-foreign-tenantadmin', 'TenantAdmin'],
  ['paranoia-op', 'Operator'],
  ['surf-op', 'Operator'],
  ['gate-op', 'Operator'],
  ['enf-op', 'Operator'],
  ['ssrf-op', 'Operator'],
  ['p0-result-op', 'Operator'],
  ['p0-dryrun-user', 'Operator'],
  ['p0-stale-op', 'SuperAdmin'],
  ['test-evict', 'Operator'],
  ['diag-op', 'Operator'],
  ['prb-test', 'SuperAdmin'],
  ['test-superadmin-users', 'SuperAdmin'],
  // Cross-tenant / approver-identity suites mint a named principal per tenant.
  ['tiso-opa', 'Operator'],
  ['tiso-opb', 'Operator'],
  ['tiso-super', 'SuperAdmin'],
  ['tev-opa', 'Operator'],
  ['tev-super', 'SuperAdmin'],
  ['op-one', 'SuperAdmin'],
  ['op-two', 'SuperAdmin'],
  ['bob-t04', 'Operator'],
  ['bob-t04b', 'Operator'],
  ['alice-t04', 'SuperAdmin'],
  // qa-hardening's `qa-<role>` helper.
  ['qa-superadmin', 'SuperAdmin'],
  ['qa-tenantadmin', 'TenantAdmin'],
  ['qa-analyst', 'Analyst'],
  ['qa-operator', 'Operator'],
  ['qa-auditor', 'Auditor'],
  ['qa-viewer', 'Viewer'],
];

export async function seedTestIdentities(): Promise<number> {
  const tenantId = await defaultTenantId();
  for (const [sub, role] of CATALOGUE) {
    // Upsert (not create): reset enabled/sessionVersion/role each file so a
    // test that disabled, demoted or bumped a fixture principal cannot leak
    // that state into the next file that shares the subject.
    await prisma.user.upsert({
      where: { id: sub },
      update: { role, enabled: true, sessionVersion: TEST_SESSION_VERSION, tenantId },
      create: {
        id: sub,
        email: `${sub}.fixture.test.local`,
        passwordHash: 'test-fixture-not-a-real-hash',
        role,
        tenantId,
        enabled: true,
        sessionVersion: TEST_SESSION_VERSION,
      },
    });
  }
  return CATALOGUE.length;
}

// vitest setupFiles execute once per test FILE, before its module is
// collected. A beforeAll registered here is ordered ahead of the file's own
// hooks, so any fixture that mints a token finds the catalogue already in
// place. Failures are logged, never thrown: a DB-less suite must still run
// (those tests guard on isDbAvailable()).
beforeAll(async () => {
  try {
    const seeded = await seedTestIdentities();
    if (process.env.VMR_TEST_VERBOSE_SEED) console.log(`[test-identities] seeded ${seeded} principals`);
  } catch (e) {
    console.warn('[test-identities] catalogue seed skipped:', String((e as any)?.message || e).slice(0, 160));
  }
}, 120000);
