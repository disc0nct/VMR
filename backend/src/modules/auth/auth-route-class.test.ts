/**
 * ============================================================================
 * BE-028 — the AUTHENTICATION CLASS of every route the auth router serves.
 * ============================================================================
 *
 * THE DEFECT THIS NAMES
 *
 * `/api/v1/enroll` used to be classified as a device `agentPath` (which is an
 * authentication BYPASS for that prefix) while the application mounted the
 * whole multi-purpose `authRouter` under it. The two facts composed: an
 * anonymous caller reached `POST /verify-cert`, and a valid read-only
 * Viewer/Auditor token reached `POST /mfa/setup|enable|disable` and `GET /me`.
 *
 * THE CODE HAS TWO CONTROLS, AND ONLY ONE OF THEM WAS BEHAVIOURLY LOCKED
 *
 *   1. the mount — `/api/v1/enroll` serves an enrollment-only router. Locked
 *      behaviourally by `src/modules/auth/enrollment-alias.test.ts`, which
 *      sweeps the LIVE router tables over HTTP. That file is referenced, not
 *      duplicated, here.
 *   2. the gate — the global `/api/v1` middleware's pre-auth surface is an
 *      EXACT method+path allow-list, and everything else falls through to
 *      `authRequired` + the write-role chain. NOTHING locked this, and the
 *      mount alone cannot lock it: because the alias now serves only three
 *      enrollment routes, a widened pre-auth rule over `/api/v1/enroll` is
 *      UNOBSERVABLE there (every alias path 404s either way — the 404 masks
 *      the gate entirely). It is only observable at the canonical
 *      `/api/v1/auth` mount, where the handlers are real. That is what the
 *      first describe below is for, and it is the half the row was actually
 *      filed against: "anonymous callers can reach certificate verification;
 *      a valid read-only Viewer/Auditor token can reach MFA."
 *
 * WHY EVERY ASSERTION HERE IS PAIRED WITH A POSITIVE CONTROL
 *
 * The global gate runs BEFORE routing, so a gated path answers 401 whether or
 * not a handler is mounted there. "anonymous gets 401" is therefore true of a
 * route that does not exist, and on its own it proves nothing. Every route
 * below is probed three times:
 *
 *   ADMIT   — a correctly authorised caller, which must SUCCEED (a real 200,
 *             a real minted secret, a real enrollment token). This is what
 *             makes the 401/403 below attributable to the gate rather than to
 *             an absent route.
 *   ANON    — must be refused with the GATE's exact body.
 *   READONLY— Viewer/Auditor. Must be refused on a write and must SUCCEED on
 *             a read. The success leg is the control for the 403 leg: a
 *             "read-only roles are refused everywhere" world would pass the
 *             403 assertions and fail this one.
 *
 * The refusals are asserted against the gate's EXACT body, not merely a
 * status. `{ error: 'Missing token', code: 'AUTH_REQUIRED' }` and
 * `{ error: 'Forbidden: SuperAdmin,... required', code: 'FORBIDDEN' }` are
 * emitted by the gate and by nothing else in this application, so the match is
 * a layer attribution rather than a coincidence.
 *
 * THE ALLOW-LIST IS LOCKED FROM BOTH SIDES
 *
 * `ALLOW_LIST` below is a hand-written SPECIFICATION, because an allow-list
 * entry cannot be observed by absence — only its complement can. It is not
 * left as a mirror somebody can forget to update:
 *
 *   - every entry is proven by a request that the gate ADMITS, and
 *   - the complement is derived from the ROUTER (`routesOf(authRouter)`), so a
 *     new auth route is automatically swept and fails until classified, and
 *   - the entry set must EQUAL (pre-auth classes of the live auth router) ∪
 *     (routes the live alias router serves). A stale entry and an unlisted
 *     route both fail.
 *
 * So editing the allow-list in `main.ts` without editing it here is a RED run,
 * and that is the review checkpoint a security allow-list should have.
 *
 * WHAT IS DELIBERATELY NOT CLAIMED
 *
 * A pre-auth rule widened over `/api/v1/enroll` ALONE is not observable from
 * the outside, and no amount of test-writing changes that: the alias serves
 * only pre-auth routes, so a widened rule and no rule produce byte-identical
 * responses on every alias path. What IS observable is that such a widening is
 * a latent hazard, and the conjunct that would make it exploitable — a
 * non-enrollment route on the alias router — is locked from both ends here and
 * in `enrollment-alias.test.ts`. Widening the allow-list over `/api/v1/auth`,
 * or widening `agentPath` to cover `/api/v1/auth`, IS observable and IS
 * caught: see the ADMIT/ANON legs, which answer 200/401 respectively once the
 * gate is bypassed.
 *
 * TIMING: measured on this checkout (2026-09-28, five lanes running), the
 * slowest test is 118 ms — `POST /mfa/disable`, which is the only bcrypt
 * comparison at cost 10 — and the whole file's tests total 895 ms. The
 * 30 000 ms budgets below are therefore ~250x the measurement: declared so a
 * loaded box fails on its own terms rather than on a coincidence, and the
 * number is here so nobody has to guess whether the budget is hiding something.
 * ============================================================================
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import bcrypt from 'bcryptjs';
import request from 'supertest';
import { app } from '../../main.js';
import { authRouter, enrollRouter, __resetEnrollLimiterForTests } from './routes.js';
import { prisma } from '../../lib/prisma.js';
import { base32Decode, totpAt } from '../../lib/totp.js';
import { defaultTenantId, ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

const MOUNT = '/api/v1/auth';

// --- Attribution anchors ---------------------------------------------------
// Both bodies are emitted by the global gate and by nothing else. A handler
// answering 401 for its own reasons says something different ("Password
// required to disable MFA"), which is precisely why the body is compared and
// not just the status.
const GATE_NO_TOKEN = { error: 'Missing token', code: 'AUTH_REQUIRED' };
const GATE_NO_WRITE = { error: 'Forbidden: SuperAdmin,TenantAdmin,Analyst,Operator required', code: 'FORBIDDEN' };

/** Every method+path a live Express router actually serves (route layers only). */
function routesOf(router: any): string[] {
  return (router?.stack ?? [])
    .filter((layer: any) => layer?.route)
    .flatMap((layer: any) =>
      Object.keys(layer.route.methods).map((m: string) => `${m.toUpperCase()} ${layer.route.path}`),
    )
    .sort();
}

// --- Fixtures --------------------------------------------------------------
// Dedicated principals, never the shared `test-*` catalogue: `/mfa/setup` and
// `/mfa/enable` write MFA state onto the token's subject, and
// `tests/setup-test-identities.ts` resets role/enabled/sessionVersion but NOT
// mfaSecret — so touching a catalogue principal would leak a staged second
// factor into every later file. These rows are deleted in afterAll.
const PREFIX = 'be028-';
const OPS = `${PREFIX}op`;                 // write-role control for the plain writes
const OP_ENABLE = `${PREFIX}op-enable`;     // control principal, MFA secret pre-staged
const OP_DISABLE = `${PREFIX}op-disable`;   // control principal, password pre-staged
const VIEWER = `${PREFIX}viewer`;
const AUDITOR = `${PREFIX}auditor`;
/**
 * Its own principal, used ONCE. `POST /logout` revokes whatever credential the
 * caller presented, and the revocation blacklist is process-global — so probing
 * logout with the shared Viewer token makes every LATER Viewer request in this
 * file answer 401 "Token revoked (logged out)". That is a real behaviour, and it
 * would have made five unrelated 403 assertions pass for the wrong reason. A
 * throwaway subject keeps the revocation contained.
 */
const LOGOUT = `${PREFIX}logout`;

/** A throwaway enrollment secret, base32 so `verifyTotp` accepts it. */
const STAGED_SECRET = 'JBSWY3DPEHPK3PXP';
const STAGED_PASSWORD = 'Be028Control123!';
/** 64 hex chars, the shape `/verify-cert` requires. */
const FINGERPRINT = 'a'.repeat(64);
/** The handler-specific answer of every enrollment route probed below. */
const ENROLL_BODY_ERROR = { error: 'enrollToken and csr required' };

type Body = Record<string, unknown>;
type Principal = 'anon' | typeof OPS | typeof OP_ENABLE | typeof OP_DISABLE | typeof VIEWER | typeof AUDITOR | typeof LOGOUT;

let tenantId = '';
const ROLE: Record<Exclude<Principal, 'anon'>, string> = {
  [OPS]: 'Operator',
  [OP_ENABLE]: 'Operator',
  [OP_DISABLE]: 'Operator',
  [VIEWER]: 'Viewer',
  [AUDITOR]: 'Auditor',
  [LOGOUT]: 'Viewer',
};

function bearer(who: Exclude<Principal, 'anon'>): string {
  return `Bearer ${testToken({ sub: who, role: ROLE[who], tenantId })}`;
}

/** A currently-valid TOTP code for the staged secret. */
function liveTotp(): string {
  return totpAt(base32Decode(STAGED_SECRET), Math.floor(Date.now() / 1000 / 30));
}

beforeAll(async () => {
  tenantId = await defaultTenantId();
  await ensureTestUser(OPS, 'Operator', { tenantId });
  await ensureTestUser(OP_ENABLE, 'Operator', { tenantId });
  await ensureTestUser(OP_DISABLE, 'Operator', { tenantId });
  await ensureTestUser(VIEWER, 'Viewer', { tenantId });
  await ensureTestUser(AUDITOR, 'Auditor', { tenantId });
  await ensureTestUser(LOGOUT, 'Viewer', { tenantId });
  // The two MFA controls need their subject PRECONDITIONED, so each control is
  // a single request that genuinely succeeds rather than a request that merely
  // fails inside the handler.
  await prisma.user.update({ where: { id: OP_ENABLE }, data: { mfaSecret: STAGED_SECRET, mfaEnabled: false } });
  await prisma.user.update({ where: { id: OP_DISABLE }, data: { passwordHash: bcrypt.hashSync(STAGED_PASSWORD, 10) } });
}, 120000);

afterAll(async () => {
  // No gate on this delete: it removes ONLY this file's own `be028-` rows, and
  // a database that cannot be cleaned is a failure worth failing over, not a
  // reason to leave a staged MFA secret behind for the next file.
  await prisma.user.deleteMany({ where: { id: { startsWith: PREFIX } } });
}, 120000);

beforeEach(() => {
  // The 10-per-5-minutes enrollment IP bucket is process-global and shared with
  // the EST route. Resetting it per request makes every verdict in this file
  // independent of the request ORDER and of how much of the bucket other
  // suites in the same file (or the EST suite) already spent — otherwise a
  // 429 could stand in for a gate verdict and the test would be green for the
  // wrong reason. The ONE test that is ABOUT this bucket resets once and then
  // makes its own eleven calls.
  __resetEnrollLimiterForTests();
});

/**
 * One request, with the enrollment IP bucket cleared first.
 *
 * `at()` targets the canonical auth mount; `atUrl()` takes an absolute path and
 * exists for the two paths that are NOT on that mount (`/api/v1/enroll` and its
 * subpaths). They are separate functions on purpose: a single helper that
 * rewrote a full URL into a mount-relative one produced
 * `/api/v1/auth/api/v1/enroll/` and answered 404, which is a reminder that a
 * "clever" path helper is a second derivation of where a route lives.
 */
function send(method: string, url: string, who: Principal, body?: Body) {
  __resetEnrollLimiterForTests();
  const req = (request(app) as any)[method.toLowerCase()](url);
  if (who !== 'anon') req.set('Authorization', bearer(who));
  return req.send(body ?? {});
}
function at(method: string, path: string, who: Principal, body?: Body) {
  return send(method, `${MOUNT}${path}`, who, body);
}

// --- The declared auth class of every auth-router route -------------------
interface Verdict {
  status: number;
  /** Exact body equality — used where the claim is WHICH LAYER answered. */
  body?: Record<string, unknown>;
  /** Own properties that must be present — the shape of a real success. */
  has?: string[];
  /** The body must echo the calling principal's role (GET /me). */
  bodyRole?: boolean;
}
interface Call extends Verdict {
  as: Principal;
  send?: Body | (() => Body);
}
interface Spec {
  klass: 'preauth' | 'read' | 'write';
  /** Must SUCCEED. Without these legs every refusal below is unattributable. */
  admit: Call[];
  /** null exactly when the route is pre-auth BY DESIGN. */
  anonymous: Verdict | null;
  /** Viewer/Auditor. On a `read` route these must SUCCEED, not refuse. */
  readOnly: Call[];
}

const SPEC: Record<string, Spec> = {
  'GET /me': {
    klass: 'read',
    // The read-class control: a read-only role IS allowed to read /me. This is
    // what makes the 403-on-writes legs meaningful — a world where read-only
    // sessions are refused everywhere would pass those and fail this.
    admit: [{ as: AUDITOR, status: 200, bodyRole: true }],
    anonymous: { status: 401, body: GATE_NO_TOKEN },
    readOnly: [{ as: VIEWER, status: 200, bodyRole: true }],
  },
  'POST /login': {
    klass: 'preauth',
    admit: [{ as: 'anon', status: 400, body: { error: 'email: Required; password: Required' } }],
    anonymous: null,
    readOnly: [{ as: VIEWER, status: 400, body: { error: 'email: Required; password: Required' } }],
  },
  'POST /logout': {
    klass: 'preauth',
    admit: [{ as: 'anon', status: 200, body: { ok: true } }],
    anonymous: null,
    // The throwaway subject: this probe REVOKES the credential it presents.
    readOnly: [{ as: LOGOUT, status: 200, body: { ok: true } }],
  },
  'POST /enroll': {
    klass: 'preauth',
    admit: [{ as: 'anon', status: 400, body: ENROLL_BODY_ERROR }],
    anonymous: null,
    readOnly: [{ as: VIEWER, status: 400, body: ENROLL_BODY_ERROR }],
  },
  'POST /enroll/validate': {
    klass: 'preauth',
    admit: [{ as: 'anon', status: 400, body: { error: 'token required in request body' } }],
    anonymous: null,
    readOnly: [{ as: VIEWER, status: 400, body: { error: 'token required in request body' } }],
  },
  'POST /mfa/setup': {
    klass: 'write',
    // A real 200 carrying a real staged second factor — the control that says
    // the handler is live at this path. An anonymous caller getting the same
    // 200 is the BE-028 defect, in its most literal form.
    admit: [{ as: OPS, status: 200, has: ['secret', 'otpauthUrl'] }],
    anonymous: { status: 401, body: GATE_NO_TOKEN },
    readOnly: [{ as: VIEWER, status: 403, body: GATE_NO_WRITE }, { as: AUDITOR, status: 403, body: GATE_NO_WRITE }],
  },
  'POST /mfa/enable': {
    klass: 'write',
    admit: [{ as: OP_ENABLE, status: 200, body: { ok: true, mfaEnabled: true }, send: () => ({ code: liveTotp() }) }],
    anonymous: { status: 401, body: GATE_NO_TOKEN },
    readOnly: [{ as: VIEWER, status: 403, body: GATE_NO_WRITE }, { as: AUDITOR, status: 403, body: GATE_NO_WRITE }],
  },
  'POST /mfa/disable': {
    klass: 'write',
    admit: [{ as: OP_DISABLE, status: 200, body: { ok: true, mfaEnabled: false }, send: () => ({ password: STAGED_PASSWORD }) }],
    anonymous: { status: 401, body: GATE_NO_TOKEN },
    readOnly: [{ as: VIEWER, status: 403, body: GATE_NO_WRITE }, { as: AUDITOR, status: 403, body: GATE_NO_WRITE }],
  },
  'POST /enroll-token': {
    klass: 'write',
    admit: [{ as: OPS, status: 200, has: ['enrollToken'] }],
    anonymous: { status: 401, body: GATE_NO_TOKEN },
    readOnly: [{ as: VIEWER, status: 403, body: GATE_NO_WRITE }, { as: AUDITOR, status: 403, body: GATE_NO_WRITE }],
  },
  'POST /verify-cert': {
    klass: 'write',
    // The fingerprint oracle. A 200 here with a write token, and a 401 with
    // none, is the whole certificate-verification half of the row.
    admit: [{ as: OPS, status: 200, body: { valid: true }, send: () => ({ fingerprint: FINGERPRINT }) }],
    anonymous: { status: 401, body: GATE_NO_TOKEN },
    readOnly: [{ as: VIEWER, status: 403, body: GATE_NO_WRITE }, { as: AUDITOR, status: 403, body: GATE_NO_WRITE }],
  },
};

function check(res: any, want: Verdict, who: string, what: string) {
  // A 404 means the handler is not at this path at all, which would make every
  // OTHER assertion in this test vacuous, so it is checked FIRST and reported in
  // its own words rather than as a bare "expected 400 to be 404".
  expect(res.status, `${what} as ${who}: 404 means the route is not mounted here, so nothing else in this test is provable`).not.toBe(404);
  expect(res.status, `${what} as ${who} — the gate's exact body is what makes the attribution; got ${JSON.stringify(res.body)}`).toBe(want.status);
  if (want.body) expect(res.body, `${what} as ${who}`).toEqual(want.body);
  for (const k of want.has ?? []) expect(res.body, `${what} as ${who}: ${k} is missing from a success body`).toHaveProperty(k);
  if (want.bodyRole) expect(res.body.role, `${what} as ${who}: /me must render the CALLER's role`).toBe(ROLE[who as Exclude<Principal, 'anon'>]);
}

describe('BE-028: every route the auth router serves has its declared authentication class', () => {
  it('the router serves routes, and this suite classifies every one of them', () => {
    const served = routesOf(authRouter);
    // Non-vacuity: an empty router would make every sweep below prove nothing
    // (and `it.each` over an empty list would report a green, empty file).
    expect(served.length, 'authRouter serves no routes — this suite would prove nothing').toBeGreaterThan(0);
    expect(
      served.filter((r) => !SPEC[r]),
      'a route was added to the auth router with no declared auth class here. Classify it (control + refusals) rather than leaving it unswept.',
    ).toEqual([]);
  });

  it.each(Object.keys(SPEC))('%s admits its authorised caller and refuses everyone else', async (route) => {
    const spec = SPEC[route];
    const [method, path] = route.split(' ');

    // CONTROLS FIRST. Each must SUCCEED, so the refusals below can only be the
    // gate refusing a live handler — never an absent route, never a handler
    // that 400s for the same reason the refusal claims.
    for (const admit of spec.admit) {
      check(await at(method, path, admit.as, typeof admit.send === 'function' ? admit.send() : admit.send), admit, admit.as, `CONTROL ${route}`);
    }
    expect(spec.admit.length, `CONTROL: ${route} declares no admitting request, so its refusals are unattributable`).toBeGreaterThan(0);

    if (spec.anonymous) {
      check(await at(method, path, 'anon'), spec.anonymous, 'anon', `ANONYMOUS ${route}`);
    } else {
      expect(spec.klass, `${route} has no anonymous verdict but is not pre-auth: every non-pre-auth route must refuse anonymous`).toBe('preauth');
    }

    for (const ro of spec.readOnly) {
      const res = await at(method, path, ro.as);
      check(res, ro, ro.as, `READ-ONLY ${route}`);
      if (spec.klass === 'read') {
        // A read-class route must admit a read-only role, and the SAME request
        // shape on a write-class route must be refused. Asserting both is what
        // makes 'read-only roles are refused' unfalsifiable-by-accident.
        expect(res.status, `${route} is a read-class route; a read-only role must not be refused it`).toBe(200);
      }
    }
  }, 30000);
});

// --- The pre-auth surface is an ALLOW-LIST, not a prefix -------------------
/**
 * The specification. Hand-written on purpose: an allow-list ENTRY cannot be
 * observed by absence, only its complement can, and the complement is swept
 * from the live router above. This list is nevertheless not a mirror somebody
 * can forget — the test below requires it to EQUAL (the live auth router's
 * pre-auth classes) ∪ (the live alias router's routes), and every entry is
 * proven by a request.
 */
const ALLOW_LIST: readonly string[] = [
  'POST /api/v1/auth/login',
  'POST /api/v1/auth/logout',
  'POST /api/v1/auth/enroll',
  'POST /api/v1/auth/enroll/validate',
  'POST /api/v1/enroll',
  'POST /api/v1/enroll/enroll',
  'POST /api/v1/enroll/enroll/validate',
];

/** `/` on a router mounted at `/api/v1/enroll` IS `POST /api/v1/enroll`. */
function aliasPathsOf(router: any): string[] {
  return routesOf(router)
    .map((r) => {
      const [method, p] = r.split(' ');
      return `${method} /api/v1/enroll${p === '/' ? '' : p}`;
    })
    .sort();
}

describe('BE-028: the pre-auth surface is an exact method+path allow-list', () => {
  it('the allow-list is fully accounted for by the two routers it covers', () => {
    const served = routesOf(authRouter);
    expect(served.length, 'authRouter serves no routes — the allow-list closure below would be vacuous').toBeGreaterThan(0);

    // What the auth router's own declared classes say must be pre-auth...
    const fromAuthRouter = served
      .filter((r) => SPEC[r]?.klass === 'preauth')
      .map((r) => `POST /api/v1/auth${r.split(' ')[1]}`);
    // ...plus everything the enrollment-only alias router actually serves.
    const fromAliasRouter = aliasPathsOf(enrollRouter);
    expect(fromAliasRouter.length, 'the alias router serves no routes — the closure below would be vacuous').toBeGreaterThan(0);

    expect(
      [...fromAuthRouter, ...fromAliasRouter].sort(),
      'the allow-list, as specified here, no longer equals (the live auth router\'s pre-auth classes + the live alias router\'s routes). A new pre-auth route, a retired one, or an edit to main.ts that was not mirrored here shows up here.',
    ).toEqual([...ALLOW_LIST].sort());
  });

  it('every allow-listed path is admitted anonymously, and reaches its handler', async () => {
    // The positive half. Without it the allow-list above could be satisfied by
    // a gate that refuses everything, and the refusals elsewhere would then be
    // the only evidence — which is exactly the shape of a vacuous security
    // test.
    const admitted: Record<string, Verdict> = {
      'POST /api/v1/auth/login': { status: 400, body: { error: 'email: Required; password: Required' } },
      'POST /api/v1/auth/logout': { status: 200, body: { ok: true } },
      'POST /api/v1/auth/enroll': { status: 400, body: ENROLL_BODY_ERROR },
      'POST /api/v1/auth/enroll/validate': { status: 400, body: { error: 'token required in request body' } },
      'POST /api/v1/enroll': { status: 400, body: ENROLL_BODY_ERROR },
      'POST /api/v1/enroll/enroll': { status: 400, body: ENROLL_BODY_ERROR },
      'POST /api/v1/enroll/enroll/validate': { status: 400, body: { error: 'token required in request body' } },
    };
    expect(Object.keys(admitted).sort(), 'a new allow-list entry has no stated admitted answer here').toEqual([...ALLOW_LIST].sort());

    for (const key of ALLOW_LIST) {
      const [method, url] = key.split(' ');
      const res = await send(method, url, 'anon');
      check(res, admitted[key], 'anon', `ALLOW-LISTED ${key}`);
      expect(res.body, `${key} is allow-listed, so the gate must NOT have answered`).not.toEqual(GATE_NO_TOKEN);
    }
  }, 30000);

  it('a shape ADJACENT to an allow-listed path is NOT waved through', async () => {
    // THE ALLOW-LIST-SHAPE CASE. Each pair is two URLs the ROUTER serves
    // identically (Express' default non-strict routing ignores the trailing
    // slash), and the gate must treat them differently because only one of the
    // two is a key in the allow-list. A prefix rule — the shape BE-028 was
    // built on, and the shape a "simplify the allow-list" refactor comes back
    // as — collapses each pair, the anonymous leg answers with the handler
    // instead of the gate, and this goes red.
    const PAIRS: ReadonlyArray<readonly [string, string]> = [
      ['/api/v1/enroll', '/api/v1/enroll/'],
      ['/api/v1/enroll/enroll', '/api/v1/enroll/enroll/'],
      ['/api/v1/auth/enroll', '/api/v1/auth/enroll/'],
    ];

    for (const [allowListed, adjacent] of PAIRS) {
      // 1. The allow-listed sibling really is pre-auth. If this ever stops
      //    holding, the refusal below would be a vacuous pair.
      const admitted = await send('POST', allowListed, 'anon');
      check(admitted, { status: 400, body: ENROLL_BODY_ERROR }, 'anon', `ALLOW-LISTED ${allowListed}`);

      // 2. CONTROL: the adjacent shape is a LIVE route for an authorised
      //    caller. Without this, "anonymous is refused" would also be what an
      //    unmounted path answers.
      const authorised = await send('POST', adjacent, OPS);
      check(authorised, { status: 400, body: ENROLL_BODY_ERROR }, OPS, `ADJACENT ${adjacent}`);

      // 3. The claim: not in the allow-list, so the gate refuses it, and the
      //    refusal is the gate's own body.
      const anon = await send('POST', adjacent, 'anon');
      check(anon, { status: 401, body: GATE_NO_TOKEN }, 'anon', `ADJACENT ${adjacent}`);
      expect(anon.body, `${adjacent} must not be answered by the enrollment handler`).not.toEqual(ENROLL_BODY_ERROR);

      // 4. And a read-only session is refused at the same layer.
      const readOnly = await send('POST', adjacent, VIEWER);
      check(readOnly, { status: 403, body: GATE_NO_WRITE }, VIEWER, `ADJACENT ${adjacent}`);
    }
  }, 30000);
});

// --- The certificate-verification oracle keeps its enrollment IP limiter ---
/**
 * The behavioural twin of `src/lib/hardening-routes.static.test.ts`'s
 * `fix53 verify-cert guard`, which asserted this by grepping
 * `src/modules/auth/routes.ts` for `verify-cert` and `enrollIpGuard` in any
 * order. Dropping the middleware argument from the mount left every substring
 * in place, which is why that file's own disposition called the twin the
 * cheapest missing one on the list. It is that twin.
 *
 * `/verify-cert` is one of the routes BE-028 names, and the reason it carries
 * this limiter at all is the row's own blast radius: its responses distinguish
 * unknown device from revoked from mismatched, so a JWT-gated oracle is a
 * fingerprint-enumeration primitive unless it is rate limited.
 */
describe('BE-028: the certificate-verification oracle keeps the enrollment IP limiter', () => {
  it('ten authorised probes are served and the eleventh is refused with X-RateLimit-Limit: 10', async () => {
    // Reset ONCE and make the eleven calls without resetting in between —
    // resetting per call is what would make this test pass for the wrong
    // reason (nothing would ever be limited).
    __resetEnrollLimiterForTests();
    const probe = () =>
      request(app).post('/api/v1/auth/verify-cert').set('Authorization', bearer(OPS)).send({ fingerprint: FINGERPRINT });

    for (let i = 1; i <= 10; i++) {
      const res = await probe();
      expect(res.status, `probe ${i} of 10 must be served — the limiter may not bite before its tenth point`).toBe(200);
      expect(res.body, `probe ${i} of 10`).toEqual({ valid: true });
    }

    const eleventh = await probe();
    expect(eleventh.status, 'the eleventh probe must be limited').toBe(429);
    expect(eleventh.headers['x-ratelimit-limit'], 'the limiter must advertise its own budget').toBe('10');
    expect(eleventh.headers['retry-after'], 'a limited caller must be told how long to wait').toBeTruthy();
    // A limited verifier must not also answer the oracle question.
    expect(eleventh.body).not.toHaveProperty('valid', true);
  }, 30000);
});
