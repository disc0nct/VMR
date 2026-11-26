import { prisma } from './prisma.js';
import { findDemoUserById } from './demo-users.js';

// Current-state session resolution (P1 Task 3 / BE-005).
//
// ONE helper, used by every authenticated surface: authRequired, the MFA
// routes, `/me`, and both agent-path JWT fallbacks in main.ts. Before this
// existed each of them did `jwt.verify` + blacklist and then TRUSTED the
// token's own role/tenant claims, so an 8h token minted before a delete,
// disable, demote or password change kept full authority until it expired.
//
// THE CHECK IS UNCONDITIONAL. A token is authorized only when the CURRENT user
// row agrees with it on all of:
//
//   1. the row exists          (deleted principal  -> 401)
//   2. enabled is true         (disabled account   -> 401)
//   3. sessionVersion === ver  (credential/role/tenant change, or a
//                               logout-style session rotation, -> 401)
//   4. role === the claim      (out-of-band role edit -> 401)
//
// Explicit decisions, not accidents of the schema default:
//
//   * A token with NO `ver` claim is REJECTED (401 AUTH_SESSION_UNVERIFIED).
//     The login handler always mints `ver`, so a claim-less token can only be a
//     pre-upgrade token — and tolerating it would make the whole control
//     optional, i.e. a fail-open an attacker reaches for by simply omitting a
//     claim. Upgrading therefore logs pre-existing sessions out; that is the
//     safe direction and costs one re-login. (A test fixture that wants a
//     principal the DB does not know must create the row, not drop the claim.)
//   * A missing STORED version resolves to 1, and a claim of anything other
//     than 1 is still rejected. `sessionVersion` is `NOT NULL DEFAULT 1` in
//     BOTH provider schemas and the migrations add the column in place, so
//     every existing row is backfilled to 1 by the same statement that adds it
//     — "no stored version" is not a reachable state, it is only tolerated so a
//     partially-applied provider fails closed instead of crashing.
//   * `tenantId` is NOT part of the revocation tuple. No code path moves a
//     user between tenants (the users PATCH schema has no tenant field), so the
//     signed claim cannot go stale; and a version bump on every identity
//     change means any FUTURE tenant move must rotate the version. The claim is
//     still used verbatim for tenant scoping, exactly as before this change.
//   * The single exception is the non-production demo identity set, which has
//     no User row by construction — see `resolveMissingRow` below.
//
// Infra failure answers 503, never a silent pass — same fail-closed family as
// the revocation check in middleware/auth.ts.
export interface SessionUser {
  id: string;
  email: string;
  role: string;
  tenantId: string;
  /** Current MFA state, so /auth/me can render Account security without a second read. */
  mfaEnabled?: boolean;
}

export type SessionVerdict =
  | { ok: true; user: SessionUser }
  | { ok: false; status: 401 | 503; error: string; code: string };

/** The version every row carries unless a writer has explicitly bumped it. */
export const DEFAULT_SESSION_VERSION = 1;

function unavailable(): SessionVerdict {
  return { ok: false, status: 503, error: 'Session state unavailable — retry shortly', code: 'AUTH_SESSION_UNAVAILABLE' };
}

function invalid(reason: string): SessionVerdict {
  return { ok: false, status: 401, error: `Session no longer valid (${reason})`, code: 'AUTH_REQUIRED' };
}

/**
 * Resolve the CURRENT principal behind a verified token payload.
 * Never throws: an infra failure answers 503 so no caller can mistake an
 * outage for an anonymous caller.
 */
/**
 * The ONE deliberate exception to "no row, no session": the non-production
 * demo identities from lib/demo-users.ts. They have no User row by
 * construction, so the first-boot path (`npm run dev` before `prisma migrate`
 * + `seed`) could otherwise log in successfully and then be refused on every
 * single request.
 *
 * It is deliberately narrow, and it is NOT a general bypass:
 *   - `isDemoFallbackEnabled()` is false in production and when
 *     VMR_ALLOW_DEMO_USERS=false (the same guard the login path already uses,
 *     so this widens nothing that was not already true of those accounts);
 *   - the subject must be one of the five hardcoded demo ids;
 *   - the token must be version-bound at the default version and its role
 *     claim must match that demo identity;
 *   - it is only reached when the DB genuinely has no row for the subject.
 * Anything else with a missing row stays a 401.
 */
function resolveMissingRow(sub: string, ver: number, payload: any): SessionVerdict {
  const demo = findDemoUserById(sub);
  if (!demo) return invalid('user removed');
  if (ver !== DEFAULT_SESSION_VERSION) return invalid('credentials or access changed');
  if (String(demo.role) !== String(payload.role ?? '')) return invalid('role changed');
  return { ok: true, user: { id: demo.id, email: demo.email, role: demo.role, tenantId: String(payload.tenantId ?? demo.tenantId), mfaEnabled: false } };
}

export async function resolveSessionUser(payload: any): Promise<SessionVerdict> {
  const sub = typeof payload?.sub === 'string' ? payload.sub : '';
  if (!sub) return invalid('token subject missing');
  const ver = Number(payload?.ver);
  if (!payload?.ver || !Number.isFinite(ver)) {
    // Fail closed on a claim-less token — see the header comment.
    return { ok: false, status: 401, error: 'Session is not version-bound (re-authentication required)', code: 'AUTH_SESSION_UNVERIFIED' };
  }

  let row: any;
  try {
    // Scalar select only (no JSON-text filter — pg-parity safe).
    row = await prisma.user.findUnique({
      where: { id: sub },
      select: { id: true, email: true, role: true, tenantId: true, enabled: true, sessionVersion: true, mfaEnabled: true },
    });
  } catch {
    return unavailable();
  }

  if (!row) return resolveMissingRow(sub, ver, payload);
  if (row.enabled === false) return invalid('account disabled');
  const stored = row.sessionVersion === null || row.sessionVersion === undefined ? DEFAULT_SESSION_VERSION : Number(row.sessionVersion);
  if (stored !== ver) return invalid('credentials or access changed');
  // Role equality is the belt-and-braces leg: the users PATCH bumps
  // sessionVersion in the same atomic update as a role change, so a mismatch
  // here means an out-of-band edit. Reject rather than silently re-authorize.
  if (String(row.role) !== String(payload.role ?? '')) return invalid('role changed');

  // Authorization reads the CURRENT row, never the claim, except for
  // tenantId (see the header comment on why tenant is not revocation state).
  return { ok: true, user: { id: row.id, email: row.email, role: row.role, tenantId: String(payload.tenantId ?? row.tenantId), mfaEnabled: row.mfaEnabled === true } };
}
