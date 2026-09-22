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
  it('test.db is available and is the active database', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    expect(String(process.env.DATABASE_URL || '')).toContain('test.db');
    // Sanity: the isolated copy is readable through the suite client.
    const tenants = await prisma.tenant.count();
    expect(Number.isFinite(tenants)).toBe(true);
  });
});
