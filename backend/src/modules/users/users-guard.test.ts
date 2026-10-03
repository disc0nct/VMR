/**
 * P0 / BE-052 — the users SuperAdmin gate, and the test that goes RED without it.
 *
 * ── WHAT WAS WRONG ────────────────────────────────────────────────────────
 *
 * `users` was the only router in `src/main.ts` whose role guard was applied at
 * the MOUNT rather than inside the router:
 *
 *     app.use('/api/v1/users', asyncHandler(authRequired), requireRole('SuperAdmin'), usersRouter);
 *
 * `settings`, `policy`, `lifecycle`, `audit` and `auth` all carry theirs
 * internally; `modules/users/routes.ts` carried none and documented the
 * arrangement with a COMMENT. A comment is not a control. The finding was
 * confirmed by MUTATION rather than by reading: deleting `requireRole` from that
 * one call site left **5 files / 69 tests / 0 failed / exit 0**, so the whole
 * user-management authorization was untested, and
 * `src/middleware/async-handler.test.ts` already imports `usersRouter` bare —
 * so the unguarded shape exists in this repo today and one careless second
 * mount would have served every user in every tenant, plus user creation, to
 * any authenticated caller.
 *
 * WHY THIS IS P0 AND NOT P1. The API's *write* authorization is a single line —
 * `main.ts`'s global gate, `requireRole(...WRITE_ROLES)(req, res, next)` — and
 * that line IS tested (removing it fails 14 tests in `tenant-isolation.test.ts`).
 * `users` is the only router that NARROWS on top of it, and a per-router
 * narrowing layered on a tested global gate is untested BY CONSTRUCTION: remove
 * the narrowing and the coarser gate still refuses a Viewer, so the suite stays
 * green while a TenantAdmin creates and lists users.
 *
 * ── THE FIX ───────────────────────────────────────────────────────────────
 *
 * The guard moved INTO `routes.ts` as the router's own first layer, so the
 * control travels with the thing it protects. Delete the
 * `usersRouter.use('/', asyncHandler(authRequired), requireRole('SuperAdmin'))`
 * line and every `describe` below goes red.
 *
 * ── WHY TWO MOUNTS ────────────────────────────────────────────────────────
 *
 * The defect was "the guard lives somewhere else", so testing only the assembled
 * `app` would test `main.ts` again. The decisive mount here is the SECOND one:
 * `usersRouter` wired into a bare `express()` with nothing else on it. It proves
 * the authorization is a property of the ROUTER. `async-handler.test.ts` can —
 * and does — import that same router bare; before the fix that import was an
 * unauthenticated superuser surface, and after it, it is not.
 *
 * ── WHY EVERY REFUSAL IS PAIRED WITH A SUPERADMIN SUCCESS IN THE SAME BODY ──
 *
 * "Not 200" is satisfied by a route that 404s, by a body that fails validation,
 * and by an endpoint that 500s for everyone. So each role case first drives the
 * request as a SuperAdmin against the SAME method and the SAME path, and asserts
 * the handler really ran and really changed state; only then does it assert the
 * role under test is refused, and refused BY THE GUARD — exact 403 +
 * `code: 'FORBIDDEN'` + a message naming SuperAdmin, which is the exact
 * `requireRole` output and nothing else in the module produces. No `>= 500` and
 * no `!== 200` anywhere: a missing export answers 500, so a `>= 500` assertion
 * would pass with the fix entirely absent.
 *
 * ── WHY THE STATE ASSERTIONS ───────────────────────────────────────────────
 *
 * A refusal that returns 403 but has already run the handler is not a control.
 * After the four refusals each case re-reads the victim row and re-reads the
 * refused POST's email from the DATABASE, so "refused" means "nothing happened",
 * not "the response said 403".
 *
 * ── FIXTURES ──────────────────────────────────────────────────────────────
 *
 * `requireDb()` — never `isDbAvailable()`, which returns false both for a broken
 * environment and for transient SQLite contention, and treating either as
 * "skip" is how a green run reports success it did not earn. Every row this file
 * creates carries the `be052b-` id/email prefix and is removed in `afterAll` —
 * including the SuperAdmin principals, because a leaked SuperAdmin changes the
 * answer of `last-superadmin.test.ts`. No table-wide count is ever asserted; the
 * provisioned rows carry reserved `cmt_testseed_*` ids. One SuperAdmin subject
 * per mount keeps each case off a shared 100-req/min `userLimiter` bucket (on
 * the assembled app the request consumes it twice — main.ts's gate and the
 * router's own `authRequired`).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import express from 'express';
import request from 'supertest';
import { app } from '../../main.js';
import { usersRouter } from './routes.js';
import { prisma } from '../../lib/prisma.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

/** The five roles the gate must refuse. SuperAdmin is the control, not a case. */
const NON_SUPERADMINS = ['TenantAdmin', 'Analyst', 'Operator', 'Auditor', 'Viewer'] as const;

/** `requireRole`'s own response, verbatim. Only that helper emits it. */
const GUARD_REFUSAL = { error: 'Forbidden: SuperAdmin required', code: 'FORBIDDEN' };

/** `authRequired`'s own responses, verbatim — for the ordering (401) claims. */
const NO_TOKEN = { error: 'Missing token', code: 'AUTH_REQUIRED' };
const BAD_TOKEN = { error: 'Invalid token', code: 'AUTH_REQUIRED' };

/** All rows this file creates are prefixed, so cleanup is one scoped delete. */
const PREFIX = 'be052b-';

/** The row the REFUSED PATCH/DELETE aim at. Never touched by a control. */
const VICTIM_ID = `${PREFIX}victim`;
/** A subject with a correctly signed SuperAdmin token and NO User row. */
const GHOST_ID = `${PREFIX}ghost`;

let seq = 0;
const uniq = (what: string) => `${what}-${(++seq).toString(36)}-${process.pid.toString(36)}`;

type Victim = { role: string; enabled: boolean | null; sessionVersion: number | null };
let victimBaseline: Victim | null = null;

type Mount = { label: string; server: any; superSub: string };

/**
 * Both mounts serve the IDENTICAL absolute path, so the only variable between
 * them is whether `main.ts` assembled the route — which is the whole point.
 */
function mounts(): Mount[] {
  // A bare app: json parsing (the POST/PATCH bodies need it) and nothing else.
  // No global gate, no rate limiter, no error funnel, no other router.
  const bare = express();
  bare.use(express.json());
  bare.use('/api/v1/users', usersRouter);
  return [
    { label: 'the assembled app (main.ts)', server: app, superSub: `${PREFIX}sa-app` },
    { label: 'the users router mounted bare, with no help from main.ts', server: bare, superSub: `${PREFIX}sa-bare` },
  ];
}

const superAuth = (m: Mount) => testBearer('SuperAdmin', 't_default', m.superSub);
/** The catalogue principal per role (tests/setup-test-identities.ts seeds it). */
const roleAuth = (role: string) => testBearer(role);

async function mkTarget(role = 'Viewer'): Promise<string> {
  const id = `${PREFIX}${uniq('t')}`;
  await ensureTestUser(id, role);
  return id;
}

type Control = { id: string; run: (auth: string, label: string) => Promise<void> };

/** What a SuperAdmin press on each of the four routes is expected to DO. */
function controlsFor(m: Mount): Control[] {
  return [
    {
      id: 'GET /api/v1/users (the whole roster)',
      run: async (auth, ctx) => {
        const r = await request(m.server).get('/api/v1/users').set('Authorization', auth);
        expect(r.status, `${ctx}: a SuperAdmin MUST be able to read the roster — otherwise the refusal below proves nothing`).toBe(200);
        expect(Array.isArray(r.body?.users), `${ctx}: the roster is this route's payload, so "200" is not enough`).toBe(true);
        expect(typeof r.body?.total).toBe('number');
      },
    },
    {
      id: 'POST /api/v1/users (create)',
      run: async (auth, ctx) => {
        const email = `${PREFIX}${uniq('made')}.created@test.local`;
        const r = await request(m.server)
          .post('/api/v1/users')
          .set('Authorization', auth)
          .send({ email, password: 'Be052bGuard123!', role: 'Viewer' });
        expect(r.status, `${ctx}: a SuperAdmin MUST be able to create a user`).toBe(201);
        expect(r.body?.user?.email).toBe(email);
        const row = await prisma.user.findUnique({ where: { email }, select: { id: true } });
        expect(row, `${ctx}: the create must have reached the DATABASE, not just answered 201`).toBeTruthy();
      },
    },
    {
      id: 'PATCH /api/v1/users/:id (role change)',
      run: async (auth, ctx) => {
        const target = await mkTarget('Viewer');
        const r = await request(m.server)
          .patch(`/api/v1/users/${target}`)
          .set('Authorization', auth)
          .send({ role: 'Auditor' });
        expect(r.status, `${ctx}: a SuperAdmin MUST be able to change a role`).toBe(200);
        expect(r.body?.user?.role, `${ctx}: the role must actually have changed`).toBe('Auditor');
        const row = await prisma.user.findUnique({ where: { id: target }, select: { role: true } });
        expect(row?.role, `${ctx}: the change must be in the DATABASE`).toBe('Auditor');
      },
    },
    {
      id: 'DELETE /api/v1/users/:id',
      run: async (auth, ctx) => {
        const target = await mkTarget('Viewer');
        const r = await request(m.server).delete(`/api/v1/users/${target}`).set('Authorization', auth);
        expect(r.status, `${ctx}: a SuperAdmin MUST be able to delete a user`).toBe(200);
        expect(r.body?.ok, `${ctx}: the delete must have really happened`).toBe(true);
        const row = await prisma.user.findUnique({ where: { id: target }, select: { id: true } });
        expect(row, `${ctx}: the row must be GONE — a 200 over an untouched row is not a delete`).toBeNull();
      },
    },
  ];
}

beforeAll(async () => {
  await requireDb('BE-052 users guard');
  for (const m of mounts()) await ensureTestUser(m.superSub, 'SuperAdmin');
  await ensureTestUser(VICTIM_ID, 'Viewer');
  victimBaseline = await prisma.user.findUnique({
    where: { id: VICTIM_ID },
    select: { role: true, enabled: true, sessionVersion: true },
  });
  expect(victimBaseline, 'the refusal victim row must exist before the suite judges anything').toBeTruthy();
}, 120000);

afterAll(async () => {
  // Scoped by the prefix this file owns. Deliberately not a blanket delete: the
  // provisioned rows (cmt_testseed_*) and every other suite's fixtures are not
  // ours, and a leaked SuperAdmin here would change last-superadmin.test.ts.
  await prisma.user.deleteMany({
    where: { OR: [{ id: { startsWith: PREFIX } }, { email: { startsWith: PREFIX } }] },
  });
});

/* ==================================================================== *
 * 1. THE DELIVERABLE: every non-SuperAdmin role is refused BY THE GUARD,
 *    with the SuperAdmin positive control in the same body.
 * ==================================================================== */

describe('every non-SuperAdmin role is refused by the users guard, with a SuperAdmin control in the same body', () => {
  for (const m of mounts()) {
    for (const role of NON_SUPERADMINS) {
      // Each case drives eight real requests plus database reads against a
      // serial SQLite file (measured 184-202ms per case in this worktree), so
      // it declares its own budget rather than inheriting the bare 5s default
      // and failing on machine load instead of on its own terms.
      it(`${m.label} — ${role} is refused on all four routes, and each route works for SuperAdmin`, async () => {
        const ctx = `${m.label} / ${role}`;
        const auth = roleAuth(role);

        // --- POSITIVE CONTROL, FIRST, on each of the very same routes. -------
        for (const c of controlsFor(m)) {
          await c.run(superAuth(m), `${ctx} — control: ${c.id}`);
        }

        // --- THE CLAIM: the guard refuses this role. --------------------------
        // 1. the roster read
        const read = await request(m.server).get('/api/v1/users').set('Authorization', auth);
        expect(read.status, `${ctx}: the control above read this exact route as SuperAdmin, so 404/500/400 cannot be what is answering`).toBe(403);
        expect(read.body?.code, `${ctx}: 'FORBIDDEN' is requireRole's code — a 404 carries NOT_FOUND and a validation failure carries no code`).toBe('FORBIDDEN');
        expect(read.body?.error, `${ctx}: the guard names the role it wants`).toContain('SuperAdmin');

        // 2. account creation — the write that would hand out authority
        const refusedEmail = `${PREFIX}${uniq('refused')}.probe@test.local`;
        const create = await request(m.server)
          .post('/api/v1/users')
          .set('Authorization', auth)
          .send({ email: refusedEmail, password: 'Be052bGuard123!', role: 'SuperAdmin' });
        expect(create.status, `${ctx}: the control above created a user on this exact route, so nothing else can be answering`).toBe(403);
        expect(create.body?.code).toBe('FORBIDDEN');
        expect(create.body?.error).toContain('SuperAdmin');

        // 3. + 4. demote and delete, aimed at a real row
        const demote = await request(m.server)
          .patch(`/api/v1/users/${VICTIM_ID}`)
          .set('Authorization', auth)
          .send({ role: 'Viewer', disabled: true });
        expect(demote.status, `${ctx}: the control above patched this exact route, so 404 (unknown id) cannot be the answer`).toBe(403);
        expect(demote.body?.code).toBe('FORBIDDEN');
        expect(demote.body?.error).toContain('SuperAdmin');

        const remove = await request(m.server).delete(`/api/v1/users/${VICTIM_ID}`).set('Authorization', auth);
        expect(remove.status, `${ctx}: the control above deleted on this exact route, so 404 cannot be the answer`).toBe(403);
        expect(remove.body?.code).toBe('FORBIDDEN');
        expect(remove.body?.error).toContain('SuperAdmin');

        // --- AND THE REFUSAL WAS A REFUSAL, NOT A SIDE EFFECT. ---------------
        const victim = await prisma.user.findUnique({
          where: { id: VICTIM_ID },
          select: { role: true, enabled: true, sessionVersion: true },
        });
        expect(victim, `${ctx}: a refused DELETE must not have removed the row`).toEqual(victimBaseline);
        const ghost = await prisma.user.findUnique({ where: { email: refusedEmail }, select: { id: true } });
        expect(ghost, `${ctx}: a refused POST /users must not have created the account`).toBeNull();
      }, 30000);
    }
  }
});

/* ==================================================================== *
 * 2. THE WHOLE GUARD ENVELOPE, exactly — the flat {error, code} funnel.
 *    Stated as an equality so no OTHER module's refusal shape can stand in.
 * ==================================================================== */

describe("the refusal is requireRole's own body, not merely some 403", () => {
  for (const m of mounts()) {
    it(`${m.label} — a Viewer gets exactly {error, code: FORBIDDEN}`, async () => {
      const r = await request(m.server).get('/api/v1/users').set('Authorization', roleAuth('Viewer'));
      expect(r.status).toBe(403);
      // `middleware/errorHandler.ts` funnels the FLAT {error, code} — never the
      // nested {error: {code, message}} a plan sketch assumed. requireRole
      // answers directly, so this is exactly its two keys and nothing else.
      expect(r.body).toEqual(GUARD_REFUSAL);
    }, 30000);
  }
});

/* ==================================================================== *
 * 3. ORDER IS THE POINT: authenticate FIRST, then the role. An anonymous
 *    caller is 401, never 403 — a 403 would assert a role the server never
 *    established, and would tell an unauthenticated prober that the route
 *    exists and what it demands.
 * ==================================================================== */

describe('the unauthenticated case is 401, because authRequired runs before requireRole', () => {
  for (const m of mounts()) {
    it(`${m.label} — no token answers 401 AUTH_REQUIRED on all four routes`, async () => {
      for (const [method, path] of [
        ['get', '/api/v1/users'],
        ['post', '/api/v1/users'],
        ['patch', `/api/v1/users/${VICTIM_ID}`],
        ['delete', `/api/v1/users/${VICTIM_ID}`],
      ] as const) {
        const r = await request(m.server)[method](path);
        const where = `${m.label} — ${method.toUpperCase()} ${path}`;
        expect(r.status, `${where}: must be 401, not 403 — nothing has been authenticated yet`).toBe(401);
        expect(r.body?.code, `${where}: authRequired's code`).toBe('AUTH_REQUIRED');
        expect(r.body, `${where}: 403 here would be a role claim about an anonymous caller`).toEqual(NO_TOKEN);
      }
    }, 30000);

    it(`${m.label} — a forged token answers 401, not 403`, async () => {
      const r = await request(m.server).get('/api/v1/users').set('Authorization', 'Bearer not.a.jwt');
      expect(r.status).toBe(401);
      expect(r.body).toEqual(BAD_TOKEN);
    }, 30000);

    it(`${m.label} — a signed SuperAdmin token for a principal with NO row answers 401`, async () => {
      // The ordering claim, stated against the strongest possible case: a token
      // whose CLAIM is SuperAdmin, correctly signed, carrying a session version.
      // If the role check ran first it would answer 403; because authRequired
      // re-resolves the CURRENT principal first (BE-005), the missing row is
      // refused as 401. This is what makes the gate downstream of
      // authentication rather than beside it.
      const token = testBearer('SuperAdmin', 't_default', GHOST_ID);
      expect(token).toContain('.'); // sanity: a real JWT was minted
      const r = await request(m.server).get('/api/v1/users').set('Authorization', token);
      expect(r.status, 'a SuperAdmin CLAIM with no user row must be 401 (no session), never 403').toBe(401);
      expect(r.body?.code).toBe('AUTH_REQUIRED');
    }, 30000);
  }
});

/* ==================================================================== *
 * 4. WHICH LAYER ANSWERS, STATED — so a refusal is never attributed to
 *    the wrong one. main.ts's global gate refuses every non-GET under
 *    /api/v1 whose role is not in WRITE_ROLES, BEFORE any router runs, so
 *    on the ASSEMBLED app a read-only role's WRITE is refused THERE,
 *    naming four roles, and only its READ is refused by the users guard.
 *    This is the finding's own subject — a narrowing layered on a coarser
 *    gate — so it is asserted rather than left implicit in a passing
 *    assertion that either layer would satisfy.
 * ==================================================================== */

/** `main.ts:225` `const WRITE_ROLES = ['SuperAdmin','TenantAdmin','Analyst','Operator']`. */
const GLOBAL_WRITE_REFUSAL = { error: 'Forbidden: SuperAdmin,TenantAdmin,Analyst,Operator required', code: 'FORBIDDEN' };

describe('the two layers answer differently, and neither is mistaken for the other', () => {
  const READ_ONLY = ['Auditor', 'Viewer'] as const;

  it("a read-only role's WRITE is refused by the GLOBAL gate on the assembled app, and by the users guard on the bare mount", async () => {
    const bare = mounts().find((m) => m.superSub.endsWith('sa-bare'))!;
    expect(bare, 'the bare mount is gone; the layer comparison below would be vacuous').toBeTruthy();

    for (const role of READ_ONLY) {
      // POSITIVE CONTROL for the attribution, in the same body: the BARE mount
      // has no global gate at all, so what it answers can only be the users
      // guard — and it is the single-role message. Without this, "four roles"
      // below could just be a vaguer form of the same refusal.
      const bareEmail = `${PREFIX}${uniq('layer')}.bare@test.local`;
      const onBare = await request(bare.server).post('/api/v1/users').set('Authorization', roleAuth(role)).send({ email: bareEmail, password: 'Be052bGuard123!', role: 'Viewer' });
      expect(onBare.body, `${role}: on the bare mount the only gate is the users guard's`).toEqual(GUARD_REFUSAL);

      const appEmail = `${PREFIX}${uniq('layer')}.app@test.local`;
      const onApp = await request(app).post('/api/v1/users').set('Authorization', roleAuth(role)).send({ email: appEmail, password: 'Be052bGuard123!', role: 'Viewer' });
      expect(onApp.status, `${role}: a write must be refused on the assembled app`).toBe(403);
      expect(
        onApp.body,
        `${role}: on the assembled app the WRITE is refused by main.ts's global gate (four roles), not by the users guard`,
      ).toEqual(GLOBAL_WRITE_REFUSAL);

      // …and refused, not merely answered: three different accounts were
      // refused by two different layers and NONE of them may exist.
      for (const email of [bareEmail, appEmail]) {
        const row = await prisma.user.findUnique({ where: { email }, select: { id: true } });
        expect(row, `${role}: a refused POST /users must not have created ${email}`).toBeNull();
      }

      // And the reason the earlier group could be ambiguous at all: the global
      // gate would have refused a TenantAdmin's write too, so this is the case
      // that isolates the users guard on the assembled mount.
      const tenantEmail = `${PREFIX}${uniq('layer')}.tenant@test.local`;
      const tenant = await request(app).post('/api/v1/users').set('Authorization', roleAuth('TenantAdmin')).send({ email: tenantEmail, password: 'Be052bGuard123!', role: 'Viewer' });
      expect(tenant.status, 'TenantAdmin passes the global write gate, so a refusal there would be the users guard').toBe(403);
      expect(tenant.body, 'a TenantAdmin write is refused by the users guard, not by the global gate').toEqual(GUARD_REFUSAL);
      expect(await prisma.user.findUnique({ where: { email: tenantEmail }, select: { id: true } }), 'a refused POST /users must not have created the account').toBeNull();
    }
  }, 30000);

  it("a read-only role's READ is refused by the USERS guard on BOTH mounts — the global gate lets every GET through", async () => {
    // The inference the attribution rests on: `main.ts`'s gate is
    // `if (req.method === 'GET') return next()`, so a 403 on a READ can only be
    // a router's. If that shape changed, this test's claim would be false.
    for (const m of mounts()) {
      for (const role of READ_ONLY) {
        const r = await request(m.server).get('/api/v1/users').set('Authorization', roleAuth(role));
        expect(r.body, `${m.label} / ${role}: a read can only be refused by the users guard`).toEqual(GUARD_REFUSAL);
      }
    }
  }, 30000);
});
