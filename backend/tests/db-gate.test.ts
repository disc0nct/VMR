import { describe, it, expect } from 'vitest';
import { prisma, isDbAvailable } from '../src/lib/prisma.js';

/**
 * T1 lock: the isolated test database must be up, or the run must go RED —
 * never green-by-absence. Dozens of suites guard on `isDbAvailable()`; a
 * broken DB/test-env (DATABASE_URL unset, copy failed) previously turned the
 * entire security suite vacuous-green. This gate fails first and loud, and
 * pins the test.db identity (never dev.db for writes).
 */
describe('test-database hard gate (T1)', () => {
  it('the isolated throwaway test database is available and is the active database', async () => {
    expect(await isDbAvailable(), 'test database required — refusing vacuous green').toBe(true);
    // The safety property is "a throwaway test DB, never dev.db". The name is
    // parameterised by VMR_TEST_DB (default test.db) so parallel runs in one
    // checkout get their own database instead of clobbering each other, so
    // asserting the literal name 'test.db' would break every parallel lane.
    const url = String(process.env.DATABASE_URL || '');
    const expected = process.env.VMR_TEST_DB || 'test.db';
    expect(url, 'DATABASE_URL must point at the throwaway test database').toContain(expected);
    expect(url, 'refusing to run the suite against the live dev.db').not.toContain('dev.db');
    // Sanity: the isolated copy is readable through the suite client.
    const tenants = await prisma.tenant.count();
    expect(Number.isFinite(tenants)).toBe(true);
  });
});
