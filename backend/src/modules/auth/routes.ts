import { Router } from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { createHash, randomUUID } from 'node:crypto';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { verifyTotp, generateMfaSecret, otpauthUrl } from '../../lib/totp.js';
import { RateLimiterMemory, RateLimiterRedis } from 'rate-limiter-flexible';

import { issueDeviceCert, serverPublicKeyB64, isRevoked, validateDeviceCsr, assertIssuedCertMatchesCsr, csrPublicKeyFingerprint, type ValidatedDeviceCsr, type IssuedCert } from '../../lib/pki.js';
import { appendAuditDurable } from '../audit/routes.js';
import { enrollmentResultKeyChallenge, issueResultKeyChallenge, verifyDeclaredReclaimProof } from '../../lib/result-proof.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { resolveSessionUser } from '../../lib/session.js';
import { isDemoFallbackEnabled, demoUsers } from '../../lib/demo-users.js';
import { getIpKey } from '../../middleware/rateLimit.js';
import { markAlive } from '../../lib/liveness.js';
import { getJwtSecret, getEnrollSecret } from '../../lib/vault.js';
import { deriveHostId } from '../../lib/host-id.js';
import { asyncHandler } from '../../middleware/async-handler.js';

export const authRouter = Router();

// --- Login brute-force guard: 5 attempts / 5 min per IP+email ---
// Keyed on `${ip}:${email}` (was email-only): password-spraying the whole
// directory from one IP now hits the same counter, and the global IP limiter
// caps the total. The IP is the socket peer unless TRUST_PROXY=true.
// Redis-backed when available (multi-instance safe), memory insurance otherwise.
// The e2e browser lane opts into a higher counter in non-production only; a
// production process ignores the flag and keeps the 5/5-minute guard.
export function loginRateLimitPoints(env: NodeJS.ProcessEnv = process.env): number {
  return env.VMR_E2E_LOGIN_UNLIMITED === '1' && env.NODE_ENV !== 'production' ? 1000 : 5;
}
const LOGIN_POINTS = loginRateLimitPoints();
const loginMemory = new RateLimiterMemory({ points: LOGIN_POINTS, duration: 300 });
let loginLimiter: any = loginMemory;
async function getLoginLimiter(): Promise<any> {
  try {
    if (process.env.REDIS_URL) {
      const { getSharedRedis } = await import('../../lib/redis-shared.js');
      const client = await getSharedRedis();
      if (client) {
        if (!(getLoginLimiter as any)._redis || (getLoginLimiter as any)._client !== client) {
          const { RateLimiterRedis: RLR } = await import('rate-limiter-flexible');
          loginLimiter = new RLR({ storeClient: client, points: LOGIN_POINTS, duration: 300, keyPrefix: 'login', insuranceLimiter: loginMemory, rejectIfRedisNotReady: true });
          (getLoginLimiter as any)._redis = true; (getLoginLimiter as any)._client = client;
        }
      }
    }
  } catch {}
  return loginLimiter;
}

// --- Device enrollment guard: 10 enrollments / 5 min per IP (anti-abuse on the pre-auth CSR endpoint) ---
const enrollMemory = new RateLimiterMemory({ points: 10, duration: 300, keyPrefix: 'enroll-ip' });
let enrollLimiter: any = enrollMemory;
// Exported for the EST simpleenroll route (modules/agent/est.ts): EST consumes
// the same bearer enroll-token, so it shares this bucket (token brute-force
// attempts against /enroll and /est/simpleenroll count together).
export async function getEnrollLimiter(): Promise<any> {
  try {
    if (process.env.REDIS_URL) {
      const { getSharedRedis } = await import('../../lib/redis-shared.js');
      const client = await getSharedRedis();
      if (client) {
        if (!(getEnrollLimiter as any)._redis || (getEnrollLimiter as any)._client !== client) {
          const { RateLimiterRedis: RLR } = await import('rate-limiter-flexible');
          enrollLimiter = new RLR({ storeClient: client, points: 10, duration: 300, keyPrefix: 'enroll-ip', insuranceLimiter: enrollMemory, rejectIfRedisNotReady: true });
          (getEnrollLimiter as any)._redis = true; (getEnrollLimiter as any)._client = client;
        }
      }
    }
  } catch {}
  return enrollLimiter;
}
/** Test-only: reset the enroll/EST IP bucket (sequential suites share one process). */
export function __resetEnrollLimiterForTests(): void {
  enrollLimiter = new RateLimiterMemory({ points: 10, duration: 300, keyPrefix: 'enroll-ip' });
}
const enrollIpGuard: any = async (req: any, res: any, next: any) => {
  try { const lim: any = await getEnrollLimiter(); await lim.consume(getIpKey(req), 1); return next(); }
  catch (rej: any) {
    // Field-test fix (P1): 429s carry Retry-After + X-RateLimit-* so callers back off precisely.
    const secs = Math.max(1, Math.ceil((Number(rej?.msBeforeNext) || 300000) / 1000));
    res.set('Retry-After', String(secs));
    res.set('X-RateLimit-Limit', '10');
    res.set('X-RateLimit-Remaining', '0');
    return res.status(429).json({ error: 'Too many enrollment attempts - wait 5 minutes', retryAfterSeconds: secs });
  }
};

// --- Logout token blacklist: Redis when available, in-memory fallback ---
// Exported for tests: the eviction cap contract is observable size behavior.
export const revokedMemory = new Map<string, number>();
// Cap: unbounded per-logout growth would leak memory for the process lifetime.
// On overflow the OLDEST entries are evicted (Map iterates in insertion order) —
// safe because these are long-expired tokens; the durable cache/Redis blacklist
// remains the source of truth for isTokenRevoked.
const REVOKED_MEMORY_CAP = 10000;

// Evicts oldest entries down to the cap. Pure over the map so it is unit-testable.
export function capRevokedMemory(): number {
  if (revokedMemory.size <= REVOKED_MEMORY_CAP) return 0;
  const excess = revokedMemory.size - REVOKED_MEMORY_CAP;
  let evicted = 0;
  for (const key of revokedMemory.keys()) {
    revokedMemory.delete(key);
    if (++evicted >= excess) break;
  }
  return evicted;
}

export async function revokeToken(token: string) {
  const { getCache } = await import('../../lib/cache.js');
  const cache = await getCache();
  // 8h = max JWT lifetime
  await cache.blacklistAdd(token, 8 * 3600);
  revokedMemory.set(token, Date.now() + 8 * 3600 * 1000); // always also memory (fast path)
  capRevokedMemory();
}

export async function isTokenRevoked(token: string): Promise<boolean> {
  if (revokedMemory.has(token)) return true;
  const { getCache } = await import('../../lib/cache.js');
  const cache = await getCache();
  return cache.blacklistHas(token);
}

// Hardcoded fallback ONLY when DB is not available (Windows sqlite not yet migrated or in-memory mode)
// Real data is in Prisma (sqlite file:./dev.db or postgres). This fallback ensures `npm run dev` works even before `npx prisma migrate`
// PRODUCTION GUARD: known-password fallback accounts must never authenticate in
// production — a DB outage there is a fail-closed event, not a downgrade to demo users.
function isFallbackEnabled(): boolean {
  return isDemoFallbackEnabled();
}
let _fallbackCache: any[] | null = null;
function getFallbackUsers(): any[] {
  if (!isFallbackEnabled()) return [];
  return demoUsers();
}

async function findUserReal(email: string) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      // Handle both sqlite (String JSON) and postgres (Json) — but user has no Json fields, so direct
      const user = await prisma.user.findUnique({ where: { email } });
      if (user) {
        // Check if configJson etc are strings (sqlite) — not needed for user, but ensure we return consistent shape
        return user;
      }
      // DB reachable but user not found: fall through to fallback ONLY on a
      // fresh (zero-user) database (first boot). P3 fix: the old code served
      // demo users for ANY unknown email, so a disabled/deleted account kept
      // authenticating as its demo namesake whenever the names collided.
      // If fallback disabled (prod) → fail-closed null.
      if (!isFallbackEnabled()) return null;
      try {
        const userCount = await prisma.user.count();
        if (userCount > 0) return null;
      } catch {
        return null;
      }
      return getFallbackUsers().find(u => u.email === email) || null;
    } catch (e) {
      // DB available but query failed — FAIL-CLOSED: never downgrade to demo users on transient outage.
      console.warn('[auth] DB lookup failed (fail-closed, no fallback):', String(e).slice(0, 120));
      return null;
    }
  }
  if (!isFallbackEnabled()) return null;
  return getFallbackUsers().find(u => u.email === email) || null;
}

authRouter.post('/login', asyncHandler(async (req, res) => {
  const schema = z.object({ email: z.string().email(), password: z.string().min(1), totpCode: z.string().optional() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  const { email, password, totpCode } = parsed.data;
  try { const lim: any = await getLoginLimiter(); await lim.consume(`${getIpKey(req)}:${email.toLowerCase()}`, 1); } catch (rej: any) {
    // Field-test fix (P1): 429s carry Retry-After + X-RateLimit-* so callers back off precisely.
    const secs = Math.max(1, Math.ceil((Number(rej?.msBeforeNext) || 300000) / 1000));
    res.set('Retry-After', String(secs));
    res.set('X-RateLimit-Limit', String(LOGIN_POINTS));
    res.set('X-RateLimit-Remaining', '0');
    return res.status(429).json({ error: 'Too many login attempts - wait 5 minutes', retryAfterSeconds: secs });
  }
  const user: any = await findUserReal(email);
  // P3: constant-time login path — the old `!user || !bcrypt.compare` skipped
  // bcrypt for unknown emails, letting attackers enumerate accounts by timing.
  // Unknown users compare against a fixed dummy hash (never stored anywhere,
  // so it can never authenticate) and still fail below on !user.
  const DUMMY_HASH = '$2a$10$qslP0lELJhanOcIFjjjEwed87.Vcq4MnJbGC3lXm30qT688EI2dP6';
  let pwOk = false;
  try { pwOk = await bcrypt.compare(password, user?.passwordHash || DUMMY_HASH); } catch { pwOk = false; }
  if (!user || !pwOk) return res.status(401).json({ error: 'Invalid credentials', code: 'AUTH_REQUIRED' });
  // MFA check: if enabled, a valid TOTP code is mandatory
  if (user.mfaEnabled) {
    if (!totpCode) return res.status(401).json({ error: 'MFA required', code: 'AUTH_REQUIRED', mfaRequired: true });
    if (!user.mfaSecret || !verifyTotp(user.mfaSecret, totpCode)) {
      return res.status(401).json({ error: 'Invalid MFA code', code: 'AUTH_REQUIRED', mfaRequired: true });
    }
  }
  // P1 Task 3 / BE-005: `ver` binds the token to the user's current session
  // version. Every authenticated surface reloads the user and requires a
  // match, so a password/role/enable change (or a delete) revokes this token
  // immediately rather than leaving it authoritative for the full 8h.
  const token = jwt.sign({ sub: user.id, email: user.email, role: user.role, tenantId: user.tenantId, ver: Number(user.sessionVersion ?? 1) }, getJwtSecret(), { expiresIn: '8h' });
  // HttpOnly session cookie (the Next.js proxy gate reads it server-side):
  // XSS can no longer steal the session via document.cookie/localStorage
  // alone. Secure only behind TLS (localhost dev stays http). The JSON body
  // keeps carrying the token for the Authorization-header flow (native
  // clients, vmrctl) — both credentials are accepted, either suffices.
  // NOTE (residual): the frontend still persists the JSON token in
  // localStorage for that header flow, so a full XSS session-theft requires
  // script access EITHER WAY today — the HttpOnly cookie wins only for the
  // proxy gate + cookie-only clients. Path forward: cookie-only auth
  // (credentials:include on all 20 fetch sites) + drop the localStorage write.
  try {
    res.cookie('vmr_token', token, sessionCookieOptions(req));
  } catch {}
  res.json({ token, user: { id: user.id, email: user.email, role: user.role, tenantId: user.tenantId, mfaEnabled: !!user.mfaEnabled } });
}));

authRouter.post('/logout', asyncHandler(async (req, res) => {
  // P1 Task 3 / BE-005: revoking only a presented Bearer left a cookie-only
  // session's token live for the rest of its 8h lifetime — clearing the
  // browser cookie is not revocation. Revoke whichever credential the caller
  // actually presented (header first, then the session cookie), exactly the
  // precedence tokenFromRequest uses to authenticate.
  const presented = mfaTokenFrom(req);
  if (presented) await revokeToken(presented);
  // Mirror the login cookie attributes (Secure included): a bare
  // clearCookie({path}) can leave the Secure/HttpOnly cookie retained.
  // maxAge is omitted (express deprecates it on clearCookie; expiry in the
  // past is automatic).
  try { const { maxAge: _drop, ...clearOpts } = sessionCookieOptions(req); res.clearCookie('vmr_token', clearOpts); } catch {}
  res.json({ ok: true });
}));

/**
 * Shared login/logout cookie attributes.
 *
 * FE-032: this used to SPECIAL-CASE localhost and hand out
 * `SameSite=None; Secure` there, on the theory that "browsers treat localhost
 * as a secure context and allow SameSite=None cookies". That is exactly the
 * CSRF hole: `SameSite=None` is the only value that ATTACHES the cookie to a
 * cross-site request, so the default (non-production) launcher - the one every
 * developer runs, and the one a real deployment is copied from - would carry
 * the session cookie on a cross-site simple POST from any page the developer
 * visited, and every write route in this app is cookie-authenticated.
 *
 * There is no reason for it. The console (:3000) and the API (:3001) are both
 * on `localhost`, and SameSite is computed on the registrable domain, NOT the
 * port - so `Lax` sends the cookie for the console's own XHR exactly as it
 * always has. The dev launcher is plain HTTP, so `Secure` is also wrong there:
 * it is set only when the transport is genuinely https.
 *
 * Exported for the test that locks this contract.
 */
export function sessionCookieOptions(req: any) {
  const forwardedProto = String(req.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  const secure = (req as any).secure === true || forwardedProto === 'https';
  // Lax everywhere: the console is same-site (same host, different port), so
  // the session still travels on every XHR/fetch it makes.
  return { httpOnly: true, sameSite: 'lax' as const, secure, maxAge: 8 * 3600 * 1000, path: '/' };
}

// --- MFA setup: returns secret + otpauth URL; must then be confirmed with a valid code ---
function mfaTokenFrom(req: any): string | null {
  const h = req.headers?.authorization;
  if (typeof h === 'string' && h.startsWith('Bearer ')) return h.slice(7);
  const ch = req.headers?.cookie;
  if (typeof ch === 'string') {
    for (const part of ch.split(';')) {
      const [k, ...rest] = part.trim().split('=');
      if (k === 'vmr_token' && rest.join('=')) { try { return decodeURIComponent(rest.join('=')); } catch { return null; } }
    }
  }
  if (req.cookies?.vmr_token) return String(req.cookies.vmr_token);
  return null;
}
async function mfaVerify(req: any, res: any): Promise<any | null> {
  const token = mfaTokenFrom(req);
  if (!token) { res.status(401).json({ error: 'Missing token', code: 'AUTH_REQUIRED' }); return null; }
  let p: any; try { p = jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'] }); } catch { res.status(401).json({ error: 'Invalid token', code: 'AUTH_REQUIRED' }); return null; }
  try {
    if (await isTokenRevoked(token)) { res.status(401).json({ error: 'Token revoked (logged out)', code: 'AUTH_REQUIRED' }); return null; }
  } catch {
    res.status(503).json({ error: 'Token revocation check unavailable — retry shortly', code: 'AUTH_REVOCATION_UNAVAILABLE' });
    return null;
  }
  // P1 Task 3 / BE-005: the same current-state check authRequired applies. MFA
  // setup/enable/disable are identity mutations, so a token minted before a
  // demote/disable/delete must not be able to change MFA state either.
  const session = await resolveSessionUser(p);
  if (!session.ok) { res.status(session.status).json({ error: session.error, code: session.code }); return null; }
  return p;
}
authRouter.post('/mfa/setup', asyncHandler(async (req, res, next) => {
  const p: any = await mfaVerify(req, res);
  if (!p) return;
  try {
    const dbOk = await isDbAvailable();
    if (!dbOk) return res.status(503).json({ error: 'MFA setup requires DB' });
    const user: any = await prisma.user.findUnique({ where: { id: p.sub } });
    if (!user) return res.status(401).json({ error: 'Invalid session', code: 'AUTH_REQUIRED' });

    // Reenrollment changes which future codes can authenticate the account. A
    // session alone is therefore insufficient while MFA is active: require the
    // password or the CURRENT factor before staging anything. The active seed
    // and enabled flag remain untouched until /mfa/enable confirms the pending
    // seed, so a stolen session cannot install an attacker-known factor.
    if (user.mfaEnabled) {
      const { password, totpCode } = req.body ?? {};
      const passwordOk = typeof password === 'string' && password.length > 0
        ? await bcrypt.compare(password, user.passwordHash).catch(() => false)
        : false;
      const totpOk = typeof totpCode === 'string' && !!user.mfaSecret
        && verifyTotp(user.mfaSecret, totpCode);
      if (!passwordOk && !totpOk) {
        return res.status(401).json({ error: 'Password or current MFA code required to set up MFA', code: 'AUTH_REQUIRED' });
      }
    }

    const secret = generateMfaSecret();
    if (user.mfaEnabled) {
      await prisma.user.update({ where: { id: p.sub }, data: { mfaPendingSecret: secret } });
    } else {
      // First-time enrollment keeps the existing API shape: mfaSecret is the
      // staged seed until a valid code enables it.
      await prisma.user.update({ where: { id: p.sub }, data: { mfaSecret: secret, mfaPendingSecret: null } });
    }
    res.json({ secret, otpauthUrl: otpauthUrl(secret, p.email) });
  } catch (e) { next(e); }
}));

authRouter.post('/mfa/enable', asyncHandler(async (req, res, next) => {
  const p: any = await mfaVerify(req, res);
  if (!p) return;
  try {
    const { code } = req.body ?? {};
    const dbOk = await isDbAvailable();
    if (!dbOk) return res.status(503).json({ error: 'MFA requires DB' });
    const user = await prisma.user.findUnique({ where: { id: p.sub } });
    const pendingSecret = user?.mfaPendingSecret ?? null;
    const secret = pendingSecret || user?.mfaSecret;
    if (!secret) return res.status(400).json({ error: 'Run /mfa/setup first' });
    if (!verifyTotp(secret, typeof code === 'string' ? code : '')) return res.status(401).json({ error: 'Invalid code — check authenticator app', code: 'AUTH_REQUIRED' });

    // Promote a pending reenrollment in ONE conditional write. If another
    // request replaced or cleared the pending seed after our read, the old code
    // cannot promote it and the caller is told to retry with the current setup.
    const promoted = pendingSecret
      ? await prisma.user.updateMany({
        where: { id: p.sub, mfaPendingSecret: pendingSecret },
        data: { mfaSecret: pendingSecret, mfaPendingSecret: null, mfaEnabled: true },
      })
      : await prisma.user.updateMany({
        where: { id: p.sub, mfaSecret: secret, mfaPendingSecret: null },
        data: { mfaEnabled: true },
      });
    if (promoted.count !== 1) {
      return res.status(409).json({ error: 'MFA setup changed — run setup again', code: 'MFA_SETUP_CHANGED' });
    }
    res.json({ ok: true, mfaEnabled: true });
  } catch (e) { next(e); }
}));

authRouter.post('/mfa/disable', asyncHandler(async (req, res, next) => {
  const p: any = await mfaVerify(req, res);
  if (!p) return;
  try {
    const { password } = req.body;
    // P1 Task 4 / BE-007: the reply must describe the PERSISTED state. The old
    // `if (dbOk) await update(...)` followed by an unconditional
    // `{ ok: true, mfaEnabled: false }` claimed a second factor had been turned
    // off when nothing had been written at all, and turned a failed write into
    // an opaque 500. Disabling a second factor is the one MFA answer that must
    // never be optimistic: a console showing "MFA off" over a row that still has
    // it on is a false statement about the account's security.
    //
    // The availability check comes FIRST so an outage answers 503 rather than
    // masquerading as a wrong password (401) — the same fail-closed vocabulary
    // the enrollment path and mfaVerify already use.
    if (!(await isDbAvailable())) {
      return res.status(503).json({ error: 'MFA state unavailable — retry shortly', code: 'MFA_STATE_UNAVAILABLE' });
    }
    const user: any = await findUserReal(p.email);
    if (!user || !(await bcrypt.compare(password || '', user.passwordHash))) return res.status(401).json({ error: 'Password required to disable MFA', code: 'AUTH_REQUIRED' });
    try {
      await prisma.user.update({ where: { id: p.sub }, data: { mfaEnabled: false, mfaSecret: null, mfaPendingSecret: null } });
    } catch (e) {
      console.warn('[auth] MFA disable did not persist', String(e).slice(0, 160));
      return res.status(503).json({ error: 'MFA state could not be saved — retry shortly', code: 'MFA_PERSIST_FAILED' });
    }
    // Read back what was committed rather than echoing the intent.
    const stored: any = await prisma.user.findUnique({ where: { id: p.sub }, select: { mfaEnabled: true, mfaSecret: true, mfaPendingSecret: true } });
    if (!stored || stored.mfaEnabled !== false || stored.mfaSecret !== null || stored.mfaPendingSecret !== null) {
      return res.status(503).json({ error: 'MFA state could not be confirmed — retry shortly', code: 'MFA_PERSIST_FAILED' });
    }
    res.json({ ok: true, mfaEnabled: false });
  } catch (e) { next(e); }
}));

authRouter.get('/me', asyncHandler(async (req, res) => {
  const token = mfaTokenFrom(req);
  if (!token) return res.status(401).json({ error: 'Missing token', code: 'AUTH_REQUIRED' });
  try {
    try {
      if (await isTokenRevoked(token)) return res.status(401).json({ error: 'Token revoked (logged out)', code: 'AUTH_REQUIRED' });
    } catch {
      return res.status(503).json({ error: 'Token revocation check unavailable — retry shortly', code: 'AUTH_REVOCATION_UNAVAILABLE' });
    }
    const p: any = jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'] });
    // Same current-state check as authRequired, and the response is rendered
    // from the CURRENT user row so a demotion is visible immediately.
    const session = await resolveSessionUser(p);
    if (!session.ok) return res.status(session.status).json({ error: session.error, code: session.code });
    res.json({ id: session.user.id, email: session.user.email, role: session.user.role, tenantId: session.user.tenantId, mfaEnabled: !!session.user.mfaEnabled });
  } catch { res.status(401).json({ error: 'Invalid token', code: 'AUTH_REQUIRED' }); }
}));

// Enrollment: issues one-time enrollment token (for agent installer). Requires a valid
// user JWT (operators/dashboard mint installer tokens); agents enroll via POST /enroll.
// H2 tenant pinning: only SuperAdmin may mint for an arbitrary tenant —
// everyone else is pinned to their own tenant (a TenantAdmin/Operator could
// otherwise enroll foreign hosts into their own scope or vice versa).
authRouter.post('/enroll-token', asyncHandler(authRequired), requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), asyncHandler(async (req, res) => {
  let tenantId = 't_default';
  if ((req as any).user?.role === 'SuperAdmin') {
    tenantId = req.body?.tenantId || 't_default';
  } else {
    // THE COMMENT ABOVE THIS ROUTE STATES THE INVARIANT, AND THE CODE BROKE IT IN
    // TWO PLACES AT ONCE. It said: "only SuperAdmin may mint for an arbitrary
    // tenant - everyone else is pinned to their own tenant (a TenantAdmin/Operator
    // could otherwise enroll foreign hosts into their own scope or vice versa)".
    //
    // The old body was `tenantId = (await currentTenantId(req)) || 't_default'`
    // inside a try whose catch also assigned `'t_default'`. So an UNRESOLVED scope
    // widened to the platform default tenant, and a THROWN lookup - a locked
    // database, a transient outage - did the same. Either way a TenantAdmin or
    // Operator received an enroll token scoped to a tenant they do not own, and
    // could enroll a host into it. That is the exact cross-tenant failure the
    // comment above names, reachable by causing a database hiccup.
    //
    // An enroll token is a CREDENTIAL, so a scope that cannot be established must
    // mint nothing. `currentTenantId` is the LOSSY view by design - it collapses
    // "unresolved" and "absent" to null - so the honest three-valued answer is
    // `resolveTenantScope`, the same derivation `inventory`'s create-device path
    // already uses for the same decision. One shape, two routes.
    const { resolveTenantScope, unresolvedScopeResponse } = await import('../../lib/tenant.js');
    const scope = await resolveTenantScope(req, { allowPlatform: false });
    if (scope.kind === 'unresolved') {
      // Answers 503 when the database could not be asked and a typed refusal
      // otherwise, so an outage is retryable and a bad claim is not.
      return unresolvedScopeResponse(scope, res);
    }
    if (scope.kind !== 'tenant') {
      // A platform scope reaching a non-SuperAdmin is a claim this route must not
      // honour, and it is refused rather than quietly pinned to the default.
      return res.status(403).json({
        error: 'Only a SuperAdmin platform request may mint an enrollment token for the platform scope',
        code: 'FORBIDDEN',
      });
    }
    tenantId = scope.tenantId;
  }
  const token = jwt.sign({ scope: 'enroll', tenantId }, getEnrollSecret(), { expiresIn: '15m', jwtid: randomUUID() });
  // AG-003: the enrollment challenge IS this token's jti. A device proves
  // possession of its result key over it, so a captured enroll request cannot
  // be replayed against another device/tenant, and the server never has to
  // distribute key material to prove anything.
  res.json({ enrollToken: token, serverUrl: process.env.SERVER_URL || 'https://vmr.local:3001', expiresIn: '15m', resultKeyChallenge: enrollmentResultKeyChallenge(jwt.decode(token)) });
}));

// Device identity fields must be non-empty strings (length-capped) when provided;
// absent fields fall back to server defaults in the issuance flow below.
function invalidEnrollField(v: any): boolean {
  return v !== undefined && (typeof v !== 'string' || !v.trim() || v.length > 128);
}

// osBuild is optional enrichment (agents that can't detect a build omit it);
// when present it must be a string capped at 128 like the sibling identity fields.
function invalidOsBuildField(v: any): boolean {
  return v !== undefined && (typeof v !== 'string' || v.length > 128);
}

// A client may declare the device id it is enrolling as (so the enrollment
// token can be retried idempotently, and so the CSR subject can be bound to a
// known identity). When absent the server mints one. Either way the value ends
// up as a primary key, so it is charset- and length-capped: no whitespace, no
// path separators, nothing that could rewrite a stored pin's meaning.
const ENROLL_DEVICE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
function invalidDeviceIdField(v: any): boolean {
  return v !== undefined && (typeof v !== 'string' || !ENROLL_DEVICE_ID_RE.test(v));
}

// --- P1 Task 4 / BE-007: the one-time enrollment claim -----------------------
//
// The enrollment token used to be a bearer credential and nothing else: valid
// for 15 minutes, unlimited uses. `enrollDevice` minted a fresh `dev_xxxxxxx`
// on every call, so a captured token could enrol an unbounded number of rogue
// devices, and nothing recorded that the token had been spent. The claim below
// makes consumption DURABLE and ATOMIC:
//
//   * the key is a SHA-256 digest — of the token's `jti`, which is what
//     /enroll-token mints (`jwtid: randomUUID()`), or of the signed token
//     itself for a token that carries no jti. The bearer is never persisted, so
//     a database read cannot be replayed as a credential, and a jti-less token
//     is single-use too rather than an exemption from the whole control;
//   * the claim row, the device row, the agent row and the `device.enrolled`
//     audit event are written in ONE transaction. "The token is spent" and "the
//     identity exists" therefore cannot disagree, and a partial write (device
//     without agent, identity without audit) is impossible rather than merely
//     unlikely;
//   * the unique index is the concurrency boundary: a replay that races the
//     winner loses on the insert and is answered 409, never a second device;
//   * a controlled retry — the SAME token for the SAME device — returns the
//     committed device, so a response lost in transit does not strand a
//     device that the platform has already recorded.
//
// The token is NEVER persisted, and nothing about the claim is a cache: it is
// the record of a spent credential.
const ENROLLMENT_TXN_TIMEOUT_MS = 20000;
const ENROLLMENT_LOCK_RETRIES = 3;
const ENROLLMENT_LOCK_BACKOFF_MS = [60, 180];

export type EnrollmentFailurePoint = 'after-claim' | 'after-device' | 'after-agent' | 'after-audit';
let enrollmentFailurePointForTests: EnrollmentFailurePoint | null = null;

/**
 * Test-only: make the enrollment transaction fail at a named stage.
 *
 * Partial persistence is the failure this whole task is about, and it cannot be
 * produced from the outside: a transaction either commits or it does not, so the
 * only way to test the "does not" half is to break it deliberately between two
 * writes. Refused outside a vitest runtime, exactly like the pki.ts seams.
 */
export function __setEnrollmentFailurePointForTests(stage: EnrollmentFailurePoint | null): void {
  if (process.env.NODE_ENV !== 'test' || process.env.VITEST !== 'true') {
    throw new Error('__setEnrollmentFailurePointForTests is test-only');
  }
  enrollmentFailurePointForTests = stage;
}
function maybeFailEnrollmentAt(stage: EnrollmentFailurePoint): void {
  if (enrollmentFailurePointForTests !== stage) return;
  throw Object.assign(new Error(`enrollment transaction failed at ${stage}`), { code: 'ENROLLMENT_INJECTED_FAILURE' });
}

/**
 * The unique claim key for an enrollment token.
 *
 * ONE derivation, used by the writer and asserted by the tests, so the two can
 * never disagree about what "the same token" means.
 */
export function enrollmentClaimKey(token: string, payload?: any): string {
  const claims = payload ?? jwt.decode(token);
  const jti = typeof claims?.jti === 'string' && claims.jti.trim() ? claims.jti.trim() : '';
  // The `jti:`/`token:` prefixes keep the two kinds from ever colliding.
  return createHash('sha256').update(jti ? `jti:${jti}` : `token:${token}`).digest('hex');
}

/** The token's own expiry, so the claim set is prunable and never outlives it. */
function enrollmentClaimExpiry(payload: any): Date {
  const exp = Number(payload?.exp);
  if (Number.isFinite(exp) && exp > 0) return new Date(exp * 1000);
  return new Date(Date.now() + 15 * 60 * 1000);
}

/** Bounded, non-credential operator reference for a failed enrollment. */
function enrollmentRetryRef(): string {
  return createHash('sha256').update(`${randomUUID()}`).digest('hex').slice(0, 12);
}

function isUniqueViolation(e: any): boolean {
  const code = String(e?.code ?? '');
  return code === 'P2002' || /unique constraint|UNIQUE constraint failed/i.test(String(e?.message ?? ''));
}
function isLockContention(e: any): boolean {
  const code = String(e?.code ?? '');
  return code === 'P2024' || /database is locked|database table is locked|SQLITE_BUSY/i.test(String(e?.message ?? ''));
}
function isEnrollmentControlError(e: any): boolean {
  // 401 = declared-reclaim proof gate (ENROLLMENT_RECLAIM_PROOF_REQUIRED):
  // a deliberate refusal, never a lock-retryable contention failure.
  return e?.status === 409 || e?.status === 400 || e?.status === 401;
}

/** Retry the whole transaction on SQLite write-lock contention. */
async function withEnrollmentLockRetry<T>(run: () => Promise<T>): Promise<T> {
  let lastErr: any;
  for (let attempt = 0; attempt < ENROLLMENT_LOCK_RETRIES; attempt++) {
    try {
      return await run();
    } catch (e) {
      lastErr = e;
      if (isEnrollmentControlError(e) || !isLockContention(e)) throw e;
      await new Promise((r) => setTimeout(r, ENROLLMENT_LOCK_BACKOFF_MS[Math.min(attempt, ENROLLMENT_LOCK_BACKOFF_MS.length - 1)]));
    }
  }
  throw lastErr;
}

type EnrollOutcome =
  | { kind: 'committed'; deviceId: string }
  | { kind: 'retry'; deviceId: string }
  | { kind: 'conflict'; reason: string };

/** What does re-presenting an already-consumed token mean? */
function classifyRepeatClaim(
  claim: any,
  requestedDeviceId: string | null,
): { kind: 'retry'; deviceId: string } | { kind: 'conflict'; reason: string } {
  const committed = claim?.deviceId ? String(claim.deviceId) : null;
  if (requestedDeviceId && committed && committed === requestedDeviceId) {
    return { kind: 'retry', deviceId: committed };
  }
  return { kind: 'conflict', reason: 'this enrollment token was already used to enroll a device' };
}

interface EnrollIdentityFields {
  tenantId: string;
  requestedDeviceId: string | null;
  // Declared-reclaim possession proof (R2-04): required when the declared
  // row already exists AND has a registered result key. enrollChallenge is
  // the token jti the proof is bound to (server-derived, never client-sent).
  declaredProof?: string;
  enrollChallenge?: string | null;
  csrKeyFingerprint: string;
  host: string;
  os: string;
  osVersion: string;
  arch: string;
  osBuild?: string;
  ipAddress?: string;
}

/** Device columns shared by the create and the in-place re-enrollment update. */
function deviceIdentityData(fields: EnrollIdentityFields, issued: IssuedCert) {
  return {
    hostname: fields.host,
    os: fields.os,
    osVersion: fields.osVersion,
    arch: fields.arch,
    ...(fields.osBuild ? { osBuild: fields.osBuild } : {}),
    certFingerprint: issued.fingerprintSha256,
    lastSeen: new Date(),
  };
}

/**
 * R2-04 possession gate for DECLARED re-claims: when the declared row
 * already exists AND has a registered result key, the enrollee must prove
 * possession of that key (signature over the token-jti-bound reclaim
 * text). Token possession alone rotates the cert pin onto a claimant's
 * key — with the proof, a cloned config + leaked token is not enough.
 * Rows with NO registered key (legacy) keep the token-only path; the
 * audit's declaredReclaim fields keep either path visible. The agent
 * treats ENROLLMENT_RECLAIM_PROOF_REQUIRED as "fall back to undeclared
 * enrollment" (catastrophic-loss case: data dir gone incl. result key).
 */
async function assertDeclaredReclaimProof(tx: any, deviceId: string, fields: EnrollIdentityFields): Promise<'verified' | 'keyless-legacy'> {
  const storedKey: any = await tx.deviceResultKey.findFirst({ where: { deviceId } });
  if (!storedKey) return 'keyless-legacy';
  if (storedKey.revokedAt) {
    // A REVOKED key must not silently downgrade the reclaim to token-only
    // (QA-07): the row stays blocked for declared reclaim until the key is
    // re-registered through a possession-proven path. Same refusal code —
    // the agent falls back to undeclared enrollment and logs it loudly.
    throw Object.assign(new Error('declared re-enroll refused: the registered result key for this device is revoked'), {
      status: 401, code: 'ENROLLMENT_RECLAIM_PROOF_REQUIRED',
    });
  }
  const ok = fields.enrollChallenge
    ? verifyDeclaredReclaimProof({ challenge: fields.enrollChallenge, deviceId, csrKeyFingerprint: fields.csrKeyFingerprint, publicKeyB64: String(storedKey.publicKeyB64), declaredProof: fields.declaredProof })
    : false;
  if (!ok) {
    throw Object.assign(new Error('declared re-enroll requires proof of possession of the enrolled result key'), {
      status: 401, code: 'ENROLLMENT_RECLAIM_PROOF_REQUIRED',
    });
  }
  return 'verified';
}

/** Refusal visibility (QA-08): gate throws roll back their transaction, so the refusal audit is a separate best-effort append outside it. */
async function auditReclaimRefusal(deviceId: string | null, jtiHash: string): Promise<void> {
  try {
    const auditMod: any = await import('../audit/routes.js');
    await auditMod.appendAudit({
      action: 'device.enroll_reclaim_refused', targetType: 'device', targetId: deviceId || 'unknown',
      afterJson: { jtiHash: jtiHash.slice(0, 12), reason: 'proof-required' },
    });
  } catch { /* best-effort: the 401 already answered */ }
}

/**
 * The gated identity rotation shared by both retry shapes (sequential claim
 * replay inside commitEnrollment's transaction, and the concurrent-race
 * loser via retryEnrolledIdentity's own transaction): tenant guard,
 * possession gate, identity update, agent upsert. Returns the prior pin
 * and gate mode for the caller's audit row.
 */
async function rotateDeclaredIdentity(tx: any, deviceId: string, issued: IssuedCert, fields: EnrollIdentityFields): Promise<{ hostId: string; priorFingerprint: string; mode: 'verified' | 'keyless-legacy' }> {
  const row: any = await tx.device.findUnique({ where: { id: deviceId }, select: { tenantId: true, hostId: true, certFingerprint: true } });
  if (!row || String(row.tenantId) !== fields.tenantId) {
    throw Object.assign(new Error('the device this token enrolled no longer exists'), {
      status: 409, code: 'ENROLLMENT_CLAIM_CONSUMED',
    });
  }
  const mode = await assertDeclaredReclaimProof(tx, deviceId, fields);
  const hostId = row.hostId || deriveHostId(fields.host, deviceId);
  await tx.device.update({ where: { id: deviceId }, data: { ...deviceIdentityData(fields, issued), hostId } });
  await tx.agent.upsert({
    where: { deviceId },
    update: { status: 'active', lastHeartbeat: new Date(), certExpiry: issued.expiresAt },
    create: { deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date(), certExpiry: issued.expiresAt },
  });
  return { hostId, priorFingerprint: row.certFingerprint ? String(row.certFingerprint) : '', mode };
}

/**
 * The atomic core: claim the token, create the device + agent, stamp the
 * certificate metadata, append the audit. All of it or none of it.
 */
async function commitEnrollment(input: {
  jtiHash: string;
  expiresAt: Date;
  validated: ValidatedDeviceCsr;
  issued: IssuedCert;
  fields: EnrollIdentityFields;
}): Promise<EnrollOutcome> {
  const { jtiHash, expiresAt, issued, fields } = input;
  return withEnrollmentLockRetry(() => prisma.$transaction(async (tx: any) => {
    const existing: any = await tx.enrollmentClaim.findUnique({ where: { jtiHash } });
    if (existing) {
      const classified = classifyRepeatClaim(existing, fields.requestedDeviceId);
      if (classified.kind !== 'retry') return classified;
      // QA-01: sequential same-token retry rotates through the SAME gate as
      // every other reclaim. Returning the pre-issued cert here without
      // rotation (the pre-gate behavior) bypassed possession proof entirely
      // and left the stored pin stale.
      const rotated = await rotateDeclaredIdentity(tx, classified.deviceId, issued, fields);
      await appendAuditDurable(tx, {
        action: 'device.enrolled', targetType: 'device', targetId: classified.deviceId,
        afterJson: {
          hostname: fields.host, os: fields.os, certSerial: issued.serial,
          hostId: rotated.hostId,
          certFingerprint: issued.fingerprintSha256, keyBits: input.validated.keyBits,
          via: 'enroll', credential: 'token', retry: true, deviceTenant: fields.tenantId,
          declaredReclaim: true, priorCertFingerprint: rotated.priorFingerprint, reclaimProof: rotated.mode,
        },
      });
      return { kind: 'retry' as const, deviceId: classified.deviceId };
    }
    await tx.enrollmentClaim.create({
      data: { jtiHash, tenantId: fields.tenantId, deviceId: fields.requestedDeviceId, expiresAt, consumedAt: new Date() },
    });
    maybeFailEnrollmentAt('after-claim');

    let deviceId = fields.requestedDeviceId;
    let enrolledHostId = '';
    let reclaimPriorFingerprint = '';
    let reclaimMode = '';
    if (deviceId) {
      const row: any = await tx.device.findUnique({ where: { id: deviceId }, select: { tenantId: true, hostId: true, certFingerprint: true } });
      // A device id is a primary key, and re-using another tenant's id would
      // silently move a host between tenants (and re-point its cert pin).
      if (row && String(row.tenantId) !== fields.tenantId) {
        throw Object.assign(new Error('device id is already enrolled in another tenant'), {
          status: 409, code: 'ENROLLMENT_DEVICE_TAKEN',
        });
      }
      // The display id is written ONCE. Re-enrollment (including a renamed host)
      // must never change it, otherwise the operator's support ticket reference
      // silently stops matching the host.
      enrolledHostId = row?.hostId || deriveHostId(fields.host, deviceId);
      reclaimMode = await assertDeclaredReclaimProof(tx, deviceId, fields);
      // Declared re-claim of an EXISTING row (R2-04): the possession gate
      // above ran BEFORE this upsert — a claimant needs the tenant enroll
      // token AND a signature by the result key already registered for this
      // row over the token-jti/CSR-bound reclaim text. The audit below
      // records the reclaim (prior fingerprint + gate mode) either way.
      reclaimPriorFingerprint = row?.certFingerprint || '';
      await tx.device.upsert({
        where: { id: deviceId },
        update: { ...deviceIdentityData(fields, issued), hostId: enrolledHostId },
        create: { id: deviceId, tenantId: fields.tenantId, criticality: 2, group: 'default', hostId: enrolledHostId, ...deviceIdentityData(fields, issued) },
      });
    } else {
      const created: any = await tx.device.create({
        data: { tenantId: fields.tenantId, criticality: 2, group: 'default', ...deviceIdentityData(fields, issued) },
      });
      const createdId = String(created.id);
      deviceId = createdId;
      enrolledHostId = deriveHostId(fields.host, createdId);
      await tx.device.update({ where: { id: createdId }, data: { hostId: enrolledHostId } });
    }
    maybeFailEnrollmentAt('after-device');

    // Enrollment IS a check-in: the agent just talked to us, so record a
    // heartbeat now — otherwise the host shows Offline (online derives from
    // Agent.lastHeartbeat < 5min) until its first heartbeat cycle.
    await tx.agent.upsert({
      where: { deviceId },
      update: { version: '0.1.0', status: 'active', lastHeartbeat: new Date(), certExpiry: issued.expiresAt },
      create: { deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date(), ...(fields.ipAddress ? { ipAddress: fields.ipAddress } : {}), certExpiry: issued.expiresAt },
    });
    maybeFailEnrollmentAt('after-agent');

    // The claim names the identity that committed, so a retry is answerable.
    if (deviceId !== fields.requestedDeviceId) {
      await tx.enrollmentClaim.update({ where: { jtiHash }, data: { deviceId } });
    }
    const committedId = String(deviceId);
    await appendAuditDurable(tx, {
      action: 'device.enrolled',
      targetType: 'device',
      targetId: committedId,
      // Convention: no tenantId, so appendAudit stamps literal 't_default' like
      // every other writer (a real tenant id here would poison auditScope for
      // default-tenant chain readers). The real device tenant is preserved
      // afterJson.deviceTenant as forensics, never as scoping.
      afterJson: {
        hostname: fields.host, os: fields.os, certSerial: issued.serial,
        hostId: enrolledHostId,
        certFingerprint: issued.fingerprintSha256, keyBits: input.validated.keyBits,
        via: 'enroll', credential: 'token', deviceTenant: fields.tenantId,
        ...(reclaimPriorFingerprint ? { declaredReclaim: true, priorCertFingerprint: reclaimPriorFingerprint, reclaimProof: reclaimMode } : {}),
      },
    });
    maybeFailEnrollmentAt('after-audit');
    return { kind: 'committed', deviceId: committedId } as EnrollOutcome;
  }, { timeout: ENROLLMENT_TXN_TIMEOUT_MS }));
}

/**
 * The controlled retry: the token is spent, the device is this one, and the
 * first response was lost. Rotate the certificate material onto the SAME
 * identity in one transaction, so the device ends up with a usable cert and the
 * platform with exactly one enrolled host.
 */
async function retryEnrolledIdentity(input: {
  deviceId: string;
  validated: ValidatedDeviceCsr;
  issued: IssuedCert;
  fields: EnrollIdentityFields;
}): Promise<EnrollOutcome> {
  const { deviceId, issued, fields } = input;
  return withEnrollmentLockRetry(() => prisma.$transaction(async (tx: any) => {
    const rotated = await rotateDeclaredIdentity(tx, deviceId, issued, fields);
    await appendAuditDurable(tx, {
      action: 'device.enrolled',
      targetType: 'device',
      targetId: deviceId,
      afterJson: {
        hostname: fields.host, os: fields.os, certSerial: issued.serial,
        hostId: rotated.hostId,
        certFingerprint: issued.fingerprintSha256, keyBits: input.validated.keyBits,
        via: 'enroll', credential: 'token', retry: true, deviceTenant: fields.tenantId,
        declaredReclaim: true, priorCertFingerprint: rotated.priorFingerprint, reclaimProof: rotated.mode,
      },
    });
    return { kind: 'retry', deviceId } as EnrollOutcome;
  }, { timeout: ENROLLMENT_TXN_TIMEOUT_MS }));
}

/** Resolve the token's tenant. Resolve-only: `t_default` is the platform tenant. */
async function resolveEnrollmentTenant(tenantIdRaw: string): Promise<string> {
  const wantName = tenantIdRaw === 't_default' ? 'default' : tenantIdRaw;
  const tenant = await prisma.tenant.findFirst({ where: { OR: [{ id: tenantIdRaw }, { name: wantName }] } });
  if (tenant) return tenant.id;
  if (tenantIdRaw === 't_default') {
    const dflt = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (dflt) return dflt.id;
  }
  throw Object.assign(new Error('Unknown tenant: ' + String(tenantIdRaw).slice(0, 64)), {
    status: 400, code: 'UNKNOWN_TENANT',
  });
}

// Shared enrollment core — used by both POST /enroll (mounted at /api/v1/auth/enroll)
// and POST / (mounted at /api/v1/enroll). Single implementation keeps the CSR
// validation, tenant resolution, cert issuance and instant-online rules in sync.
//
// AG-003: the reply also carries a short-lived result-key CHALLENGE (never a
// key). The device mints its own Ed25519 result keypair before enrolling and
// redeems that challenge against POST /api/v1/agent/result-key once it knows the
// device id this call mints for it.
async function enrollDevice(req: any, res: any) {
  const { enrollToken, csr, hostname, os, osVersion, arch, ipAddress, osBuild, deviceId: declaredDeviceId, declaredProof } = req.body;
  if (!enrollToken || !csr) return res.status(400).json({ error: 'enrollToken and csr required' });
  if (declaredProof !== undefined && (typeof declaredProof !== 'string' || declaredProof.length > 256)) {
    return res.status(400).json({ error: 'declaredProof must be a base64url Ed25519 signature', code: 'VALIDATION' });
  }
  if ([hostname, os, osVersion, arch].some(invalidEnrollField)) return res.status(400).json({ error: 'hostname/os/osVersion/arch must be non-empty strings (max 128 chars)' });
  if (invalidOsBuildField(osBuild)) return res.status(400).json({ error: 'osBuild must be a string (max 128 chars)' });
  if (invalidDeviceIdField(declaredDeviceId)) return res.status(400).json({ error: 'deviceId must be 1-128 chars of [A-Za-z0-9._:-]' });
  // A one-time claim needs a database to live in. There is no honest 200
  // without one: the identity would be a certificate for a host the platform
  // has never heard of.
  if (!(await isDbAvailable())) {
    return res.status(503).json({ error: 'Enrollment requires the database — retry shortly', code: 'ENROLLMENT_DB_UNAVAILABLE', retryRef: enrollmentRetryRef(), retryAfterSeconds: 5 });
  }
  let payload: any;
  try {
    payload = jwt.verify(enrollToken, getEnrollSecret(), { algorithms: ['HS256'] });
  } catch {
    return res.status(401).json({ error: 'Invalid or expired enrollToken' });
  }
  if (payload.scope !== 'enroll') return res.status(401).json({ error: 'Invalid enroll token scope' });

  let tenantId: string;
  try {
    tenantId = await resolveEnrollmentTenant(payload.tenantId || 't_default');
  } catch (e: any) {
    if (e?.status === 400) return res.status(400).json({ error: e.message, code: e.code });
    return res.status(503).json({ error: 'Tenant resolution unavailable — retry shortly', code: 'ENROLLMENT_TENANT_UNAVAILABLE', retryRef: enrollmentRetryRef(), retryAfterSeconds: 5 });
  }

  // Strict CSR validation BEFORE any issuance: parseable PKCS#10, self-signed,
  // RSA >= 2048, and a subject bound to the enrolling device id when the request
  // declared one. The EST validator is the same function (lib/pki.ts), so the
  // default enrollment path is no longer a laxer standard than the EST one.
  let validated: ValidatedDeviceCsr;
  try {
    validated = validateDeviceCsr(csr, declaredDeviceId);
  } catch (e: any) {
    return res.status(e?.status || 400).json({ error: 'CSR rejected: ' + (e?.message || 'invalid'), code: e?.code || 'CSR_REJECTED' });
  }

  const fields: EnrollIdentityFields = {
    tenantId,
    requestedDeviceId: typeof declaredDeviceId === 'string' ? declaredDeviceId : null,
    declaredProof: typeof declaredProof === 'string' ? declaredProof : undefined,
    enrollChallenge: enrollmentResultKeyChallenge(payload),
    csrKeyFingerprint: csrPublicKeyFingerprint(validated.csrPem),
    host: hostname || `host-${uidish()}`,
    os: os || 'Unknown',
    osVersion: osVersion || '0.0.0',
    arch: arch || 'x64',
    ...(osBuild ? { osBuild } : {}),
    ...(ipAddress ? { ipAddress } : {}),
  };
  const issued = issueCertificateOrFail(validated, fields.requestedDeviceId, res);
  if (!issued) return;

  const jtiHash = enrollmentClaimKey(enrollToken, payload);
  let outcome: EnrollOutcome;
  try {
    outcome = await commitEnrollment({ jtiHash, expiresAt: enrollmentClaimExpiry(payload), validated, issued, fields });
  } catch (e: any) {
    if (isUniqueViolation(e)) {
      // Lost the race for the unique claim key. The winner has committed (the
      // index only releases once it does), so the claim is readable now and the
      // honest answer is whatever that committed identity implies.
      const winner: any = await prisma.enrollmentClaim.findUnique({ where: { jtiHash } }).catch(() => null);
      if (winner) {
        const raced = classifyRepeatClaim(winner, fields.requestedDeviceId);
        if (raced.kind === 'retry') {
          try { outcome = await retryEnrolledIdentity({ deviceId: raced.deviceId, validated, issued, fields }); }
          catch (inner: any) {
            // QA-02: control refusals (incl. the reclaim proof gate) keep
            // their exact status/code — converting them to a generic 503
            // would strand the agent's undeclared-fallback keying on 401.
            if (isEnrollmentControlError(inner)) {
              if (inner.code === 'ENROLLMENT_RECLAIM_PROOF_REQUIRED') void auditReclaimRefusal(fields.requestedDeviceId, jtiHash);
              return res.status(inner.status).json({ error: inner.message, code: inner.code });
            }
            return enrollmentFailure(res, inner, jtiHash);
          }
        } else {
          return conflictResponse(res, raced.reason);
        }
      } else {
        return enrollmentFailure(res, e, jtiHash);
      }
    } else if (isEnrollmentControlError(e)) {
      if (e.code === 'ENROLLMENT_RECLAIM_PROOF_REQUIRED') void auditReclaimRefusal(fields.requestedDeviceId, jtiHash);
      return res.status(e.status).json({ error: e.message, code: e.code });
    } else {
      return enrollmentFailure(res, e, jtiHash);
    }
  }

  if (outcome.kind === 'conflict') return conflictResponse(res, outcome.reason);

  // Everything above is committed. Only now does the request become a success,
  // and only now is the platform-side liveness registry told about the host
  // (instant online without waiting for the first heartbeat cycle).
  const deviceId = outcome.deviceId;
  markAlive(deviceId);
  const enrolled = await prisma.device.findUnique({ where: { id: deviceId }, select: { hostId: true } }).catch(() => null);
  const hostId = enrolled?.hostId || deriveHostId(fields.host, deviceId);
  res.json({
    deviceId, hostId, deviceCert: issued.certPem, caChain: issued.caChainPem, certFingerprint: issued.fingerprintSha256,
    serverPublicKey: serverPublicKeyB64(), tenantId, enrolledAt: new Date().toISOString(),
    // AG-003: the device mints its own result key and redeems this
    // short-lived, device+tenant-bound challenge to register the public half
    // (POST /api/v1/agent/result-key). There is deliberately NO result key -
    // and no result private key - in this response.
    resultKeyChallenge: issueResultKeyChallenge({ deviceId, tenantId, secret: getEnrollSecret() }),
  });
}

/** A short random token-shaped id for hosts that declared no device id. */
function uidish(): string {
  return Math.random().toString(36).slice(2, 9);
}

/**
 * Issue the certificate, or answer and return null.
 *
 * The certificate is signed BEFORE the transaction (issuance is a pure CA
 * operation with no durable side effect), and it is verified to carry the CSR's
 * public key. The compensation the old code needed — "revoke on failure" — is
 * unnecessary here precisely because issuance writes nothing: a certificate
 * nobody receives is inert, and a device whose transaction failed is told so
 * with a retry reference instead of being handed a cert the platform does not
 * know about.
 */
function issueCertificateOrFail(validated: ValidatedDeviceCsr, deviceId: string | null, res: any): IssuedCert | null {
  let issued: IssuedCert;
  try {
    issued = issueDeviceCert(validated.csrPem, deviceId || 'pending');
  } catch (e: any) {
    res.status(e?.status || 400).json({ error: 'CSR rejected: ' + (e?.message || 'issuance failed'), code: e?.code || 'CSR_REJECTED' });
    return null;
  }
  try {
    assertIssuedCertMatchesCsr(issued.certPem, validated);
  } catch (e: any) {
    res.status(e?.status || 500).json({ error: e?.message || 'issuance failed', code: e?.code || 'CERT_ISSUANCE_FAILED' });
    return null;
  }
  return issued;
}

function conflictResponse(res: any, reason: string) {
  return res.status(409).json({ error: reason, code: 'ENROLLMENT_CLAIM_CONSUMED' });
}

/**
 * A failed enrollment: never a 200, never a partial identity, and never the
 * token. The retry reference is a short random digest — enough for an operator
 * to correlate a log line, useless as a credential. The log carries the CLAIM
 * digest for the same reason: correlatable with the claim table, not a
 * credential.
 */
function enrollmentFailure(res: any, e: any, claimKeyDigest: string) {
  console.warn('[enroll] transaction failed, nothing committed', String(e?.message || e).slice(0, 160), 'claim=' + claimKeyDigest.slice(0, 12));
  return res.status(503).json({
    error: 'Enrollment did not commit — nothing was enrolled. Retry with a fresh token.',
    code: 'ENROLLMENT_PERSIST_FAILED',
    retryRef: enrollmentRetryRef(),
    retryAfterSeconds: 5,
  });
}

authRouter.post('/enroll', asyncHandler(enrollIpGuard), asyncHandler(enrollDevice));

// P3: enroll-token VALIDATION lives here (POST body), not in a GET query.
// The old GET /enroll?token= put a bearer-equivalent token (replayable for
// 15 min to enroll rogue devices) into access logs, proxy logs and shell
// history. No in-repo consumer used it. Browser/proxy caching refused too.
const enrollValidate = async (req: any, res: any) => {
  const token = (req.body as any)?.token;
  if (typeof token !== 'string' || !token) return res.status(400).json({ error: 'token required in request body' });
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  try {
    const payload: any = jwt.verify(token, getEnrollSecret(), { algorithms: ['HS256'] });
    res.json({ valid: true, tenantId: payload.tenantId, expiresAt: new Date(payload.exp * 1000).toISOString() });
  } catch { res.status(401).json({ valid: false, error: 'Invalid or expired' }); }
};
authRouter.post('/enroll/validate', asyncHandler(enrollValidate));

// P1 Task 3 / BE-006 — enrollment-only alias router.
//
// `/api/v1/enroll` used to mount the ENTIRE authRouter behind a device
// `agentPath` classification, so the alias served login, logout, /me,
// enroll-token, verify-cert and all three MFA mutations with NO user auth (and
// with read-only tokens accepted for the MFA writes). This router carries the
// three enrollment endpoints and NOTHING else: the same handler functions as
// the /api/v1/auth mount, so CSR validation, tenant resolution, cert issuance,
// result-key challenges and the enroll IP limiter cannot drift apart.
//
// The relative paths match the /api/v1/auth mount on purpose — the agent
// enrolls against POST /api/v1/enroll, and POST /api/v1/enroll/enroll plus
// /api/v1/enroll/enroll/validate stay byte-compatible with the old alias.
export const enrollRouter = Router();
enrollRouter.post('/', asyncHandler(enrollIpGuard), asyncHandler(enrollDevice));
enrollRouter.post('/enroll', asyncHandler(enrollIpGuard), asyncHandler(enrollDevice));
enrollRouter.post('/enroll/validate', asyncHandler(enrollValidate));

// Verify a device cert: fingerprint format + stored fingerprint match + expiry + CRL.
// Intent: JWT-gated device-health probe (global gate enforces a valid write-role
// JWT; anonymous callers never reach here). Kept gated because the response
// distinguishes unknown-device vs revoked vs mismatch — an oracle for
// fingerprint enumeration if left pre-auth. Enroll-style IP rate limit guards
// brute-force fingerprint probing even with a stolen low-priv token.
authRouter.post('/verify-cert', asyncHandler(enrollIpGuard), asyncHandler(async (req, res) => {
  const { fingerprint, deviceId } = (req.body ?? {}) as { fingerprint?: unknown; deviceId?: unknown };
  if (typeof fingerprint !== 'string' || !/^[0-9a-fA-F]{64}$/.test(fingerprint)) {
    return res.status(400).json({ valid: false, error: 'fingerprint must be 64-char hex sha256' });
  }
  try {
    if (isRevoked(fingerprint)) return res.status(401).json({ valid: false, error: 'Certificate revoked' });
    if (deviceId !== undefined) {
      if (typeof deviceId !== 'string' || !deviceId.trim()) return res.status(400).json({ valid: false, error: 'Invalid deviceId' });
      // NOTE: no isRevoked(deviceId) here — the CRL holds cert serials /
      // fingerprints, not device IDs, so a device-ID lookup is semantically
      // wrong. Revocation is enforced via the fingerprint CRL check above
      // plus the stored-fingerprint match and expiry below.
      if (await isDbAvailable()) {
        const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { certFingerprint: true, agent: { select: { certExpiry: true } } } });
        if (!dev) return res.status(404).json({ valid: false, error: 'Unknown device' });
        if (dev.certFingerprint && String(dev.certFingerprint).toLowerCase() !== fingerprint.toLowerCase()) {
          return res.status(401).json({ valid: false, error: 'Fingerprint mismatch' });
        }
        const expiry = dev.agent?.certExpiry ? new Date(dev.agent.certExpiry) : null;
        if (expiry && Number.isFinite(expiry.getTime()) && expiry.getTime() < Date.now()) {
          return res.status(401).json({ valid: false, error: 'Certificate expired' });
        }
      }
    }
  } catch (e) {
    return res.status(500).json({ valid: false, error: 'Verification failed' });
  }
  res.json({ valid: true });
}));
