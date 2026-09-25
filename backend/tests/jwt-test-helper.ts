import jwt from 'jsonwebtoken';
import { getJwtSecret } from '../src/lib/vault.js';
import { prisma } from '../src/lib/prisma.js';

/**
 * Hermetic test JWTs (P2). Sign with the app's own secret source — vault
 * getJwtSecret() reads live env with the same dev fallback the verifier
 * uses — never a per-file default constant. Per-file
 * `process.env.JWT_SECRET || '<default>'` constants work only by accident of
 * the gitignored backend/.env: on fresh checkouts without it, any file whose
 * default disagrees with the verifier mints tokens the app rejects
 * (paranoia.test.ts used a _for_local default). New tests must use this
 * helper; legacy files migrate opportunistically.
 */
export function testJwtSecret(): string {
  return getJwtSecret();
}

/**
 * P1 Task 3 (BE-005): every login token is bound to the user's current session
 * version, and `resolveSessionUser` REJECTS a token whose `ver` disagrees with
 * the stored row — including a token with no `ver` at all. Test tokens must
 * therefore be minted HERE, with the version of a row that actually exists,
 * and the principal must be a real User (see `ensureTestUser` and
 * `tests/setup-test-identities.ts`, which seeds the standard catalogue before
 * every test file).
 *
 * Hand-rolled `jwt.sign({ sub: 'test-thing', role: 'Operator', ... })` in a test
 * is the failure mode this file exists to prevent: the subject has no User row,
 * so the request is refused with 401 and the test either fails for the wrong
 * reason or "passes" by asserting a 401 it did not mean to assert.
 */
export const TEST_SESSION_VERSION = 1;

export interface TestTokenInput {
  sub: string;
  role: string;
  email?: string;
  tenantId?: string;
  ver?: number;
}

export function testToken(input: TestTokenInput): string {
  return jwt.sign(
    {
      sub: input.sub,
      email: input.email ?? `${input.sub}@test.local`,
      role: input.role,
      tenantId: input.tenantId ?? 't_default',
      ver: input.ver ?? TEST_SESSION_VERSION,
    },
    testJwtSecret(),
    { expiresIn: '1h' },
  );
}

/** `Bearer` header value for a standard principal (`test-<role>` by default). */
export function testBearer(role: string, tenantId = 't_default', sub?: string): string {
  return `Bearer ${testToken({ sub: sub ?? `test-${role.toLowerCase()}`, role, tenantId })}`;
}

/**
 * Create/refresh the User row behind a test principal. Idempotent, and safe to
 * call from any number of hooks: it resets the account to enabled at
 * `sessionVersion`, so a test that deliberately disabled or bumped a fixture
 * user cannot leak that state into the next file.
 */
export async function ensureTestUser(
  sub: string,
  role: string,
  options: { tenantId?: string; ver?: number; passwordHash?: string } = {},
): Promise<string> {
  const tenantId = options.tenantId ?? (await defaultTenantId());
  await prisma.user.upsert({
    where: { id: sub },
    update: { role, enabled: true, sessionVersion: options.ver ?? TEST_SESSION_VERSION, tenantId },
    create: {
      id: sub,
      email: `${sub}@test.local`,
      passwordHash: options.passwordHash ?? 'test-fixture-not-a-real-hash',
      role,
      tenantId,
      enabled: true,
      sessionVersion: options.ver ?? TEST_SESSION_VERSION,
    },
  });
  return sub;
}

/** Batch form of `ensureTestUser` for a suite's bespoke principals. */
export async function ensureTestUsers(pairs: ReadonlyArray<readonly [string, string]>): Promise<void> {
  for (const [sub, role] of pairs) await ensureTestUser(sub, role);
}

let cachedDefaultTenant: string | null = null;
/** The seeded `default` tenant id (created on a schema-only test DB). */
export async function defaultTenantId(): Promise<string> {
  if (cachedDefaultTenant) return cachedDefaultTenant;
  const existing = await prisma.tenant.findFirst({ where: { name: 'default' } });
  cachedDefaultTenant = existing?.id
    ?? (await prisma.tenant.create({ data: { name: 'default' } as any })).id;
  return cachedDefaultTenant;
}
