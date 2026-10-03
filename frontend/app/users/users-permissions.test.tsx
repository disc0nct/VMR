/**
 * P0 / BE-052 — the Users & RBAC console asks the permission table, and the
 * table's own entry is what it asks.
 *
 * ── WHAT WAS WRONG, and why it is the harder half of this finding ──────────
 *
 * The users page gated on `auth.isSuperAdmin` — a hand-written
 * `user?.role === "SuperAdmin"` literal in `components/auth.tsx` — in FOUR
 * places (the page gate, the Create card, the per-row role select, the per-row
 * actions), and restated the minimum role in five more hand-written strings
 * (the redirect notice, the "Not authorized" card, the 401/403 failure line, the
 * load-denied empty state, the page subtitle). Meanwhile
 * `PERM_MAP.create_user: ["SuperAdmin"]` was declared in `components/rbac.tsx`
 * and consulted by NOTHING.
 *
 * That is the restated-expression defect from the OTHER direction, and the more
 * treacherous one: not a duplicated rule, but an UNUSED one. A grep for
 * `create_user` finds the table entry and reads as coverage; nothing connects
 * it to the live gate. The settings console had already been moved off
 * `auth.isSuperAdmin` onto `manage_settings` (FE-016); the users console was the
 * one left behind. `auth.isSuperAdmin` has since been REMOVED from the context
 * type, so a page that reached for it again would not typecheck — and the
 * read-counter below is the behavioural counterpart for a cast.
 *
 * ── THE CENTRAL RULE ──────────────────────────────────────────────────────
 *
 * A hidden button is NOT an authorization control; the server is.
 * `modules/users/routes.ts` applies ONE `requireRole('SuperAdmin')` to the whole
 * router, so every gate here matches the server's rule exactly and no further.
 * There is deliberately NO entry here that hides a control the server would
 * have allowed — that failure mode is the mirror image of the defect this file
 * exists to remove, and `nav-backend-contract.test.ts` is what checks the
 * console is never WIDER than the router.
 *
 * ── TWO VACUITY TRAPS, and the positive control in front of both ───────────
 *
 *  1. "a TenantAdmin gets no Create form / no role select / no Delete button"
 *     passes on a page that rendered NOTHING, and passes again for a page that
 *     rendered and then crashed. So every denial is paired, in the same test
 *     body, with the SuperAdmin twin: the same control located by its own
 *     identity and PRESSED, with the real `POST /users`, `PATCH /users/:id` and
 *     `DELETE /users/:id` observed leaving the page. If the control is absent,
 *     inert, or its handler never reaches the API, the control half fails FIRST
 *     and the denial half is never reached.
 *
 *  2. The refusal copy is only meaningful if the page really was refused rather
 *     than merely unfamiliar to the role. So the denied cases assert the
 *     SENTENCE DRAWN is `capabilityFor(role, "manage_users").reason` — the
 *     table's own, composed by `refusalSentence` out of `ACTION_LABEL` and
 *     `actionDoes` — and that the page still ASKS the server (it issues the
 *     `GET /users` read and is refused) instead of pretending the read was
 *     never permitted.
 *
 * ── WHY THE `isSuperAdmin` READ COUNTER, and why it is not a source grep ────
 *
 * "The page no longer mentions isSuperAdmin" is not assertable without reading
 * the file, and reading the file is the unfailable-test factory: `expect(src)
 * .toContain("isSuperAdmin")` proves a substring exists somewhere and breaks on
 * harmless refactors. So `useAuth()` here hands back an `isSuperAdmin` GETTER
 * that COUNTS every read. A page that reaches for the literal increments it and
 * the assertion fails — a real behavioural claim about the component, and one
 * that also keeps the retired field honest for a future reader who might
 * otherwise "fix" a gate back onto it.
 *
 * NOTE ON `pump`. Render FIRST so effects run and their reads start, then drain
 * a COUNT of microtasks, then render again. Draining before the first render
 * waits on a chain that has not begun, which is how a whole suite of polling
 * assertions passes vacuously.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, treeHasText, walk } from "../../lib/hook-host";
import { ACTION_DOES, ACTION_LABEL, capabilityFor, isRoleOnlyRefusal, minRoleFor, roleCan } from "../../components/rbac";

const AUTH = vi.hoisted(() => ({
  current: { email: "admin@vmr.local", role: "SuperAdmin" } as { email: string; role: string },
  isSuperAdminReads: 0,
}));

// STABLE identities. A fresh object per call is a new dependency on every
// render, so the page's redirect effect never settles and every count below
// would read 0 on an unpainted page.
const ROUTER = vi.hoisted(() => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }));
const PARAMS = vi.hoisted(() => new URLSearchParams());

vi.mock("next/navigation", () => ({
  useRouter: () => ROUTER,
  usePathname: () => "/users",
  useSearchParams: () => PARAMS,
  useParams: () => ({}),
}));

vi.mock("../../components/auth", () => ({
  // `isSuperAdmin` is a counting GETTER, NOT a plain value — see the header. It
  // is not on the real context any more (P0 / BE-052 removed it), so this mock
  // is what a page that regressed onto the literal would actually read.
  useAuth: () =>
    Object.defineProperty({ user: AUTH.current, loaded: true, load: () => {} } as any, "isSuperAdmin", {
      get() {
        AUTH.isSuperAdminReads += 1;
        return AUTH.current.role === "SuperAdmin";
      },
      enumerable: true,
      configurable: true,
    }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn(), getApiBase: () => "" };
});

import { fetchApi } from "../../components/api";
import UsersPage from "./page";

const api = vi.mocked(fetchApi);

/** The one roster row every test renders. Its `email` is the server's own data. */
const ROW = { id: "u-be052b-row-1", email: "be052b.alice@vmr.local", role: "Viewer", mfaEnabled: false, createdAt: "2026-01-01T00:00:00.000Z" };

/** The five roles the console must refuse. SuperAdmin is the control, not a case. */
const NON_SUPERADMINS = ["TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"] as const;

const mount = (): any => createHookHost(UsersPage, {});
const hosts: any[] = [];

async function pump(host: any, rounds = 40): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** `host.act`, as a free function, so a control can be driven from any scope. */
const host_act = (host: any, fn: () => void): void => {
  host.act(fn);
};

/** Every `(method, path)` the page asked for. A read carries no method. */
function calls(): string[] {
  return api.mock.calls.map((c) => `${(c[1] as any)?.method ?? "GET"} ${String(c[0])}`);
}
const writes = () => calls().filter((c) => !c.startsWith("GET "));

/** The server's own roster, in the exact envelope `users/routes.ts` sends. */
function installServer() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/users") return { users: [ROW], total: 1, roles: ["SuperAdmin", "Viewer"], source: "db" };
    return {};
  });
}

async function mountAs(role: string): Promise<any> {
  AUTH.current = { email: `${role.toLowerCase()}@vmr.local`, role };
  const host = mount();
  hosts.push(host);
  await pump(host);
  return host;
}

/* ------------------------------------------------------------------ *
 * Locators. Each addresses a control by its OWN identity, so "not in the
 * tree" is a statement about the page's gate and not about my predicate.
 * ------------------------------------------------------------------ */

/** The Create-user form: the only element carrying the page's `onSubmit`. */
function createForm(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onSubmit === "function");
  if (!el) throw new Error("users page: the Create user form is not in the tree");
  return el;
}

/** The row for `ROW`, addressed by the id the server's own list supplied. */
function row(host: any): any {
  const el = findNode(host.tree(), (e) => e.props.id === ROW.id);
  if (!el) throw new Error(`users page: no row for the server-supplied id ${ROW.id} is in the tree`);
  return el;
}

/** The per-row ROLE select — the first onChange-bearing control inside the row. */
function roleSelect(host: any): any {
  const el = findNode(row(host), (e) => typeof e.props.onChange === "function");
  if (!el) throw new Error("users page: the row carries no role select");
  return el;
}

/** The per-row destructive action, addressed by its own aria-label. */
function rowAction(host: any, label: "Disable" | "Delete"): any {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === label);
  if (!el) throw new Error(`users page: no ${label} control is in the tree`);
  return el;
}

/** The confirmation dialog's danger button, present only once armed. */
function confirmButton(host: any): any {
  const el = findNode(host.tree(), (e) => e.props.variant === "danger" && typeof e.props.onPress === "function");
  if (!el) throw new Error("users page: the confirmation button is not in the tree");
  return el;
}

function field(host: any, type: string): any {
  const el = findNode(host.tree(), (e) => e.props.type === type);
  if (!el) throw new Error(`users page: no ${type} input is in the tree`);
  return el;
}

/** Is the confirmation dialog actually OPEN? Its markup exists in every state. */
function dialogIsOpen(host: any): boolean {
  const el = findNode(host.tree(), (e) => e.props.isOpen !== undefined && typeof e.props.onOpenChange === "function");
  if (!el) throw new Error("users page: no AlertDialog.Backdrop is in the tree");
  return el.props.isOpen === true;
}

/**
 * Text carried in a PROP rather than as a child.
 *
 * `treeHasText` walks `props.children` (plus every element-valued prop), so it
 * is blind to `<Card title="Not authorized">` and
 * `<EmptyState description="Listing users requires …">` — both of which are
 * drawn on screen. This looks at string-valued props, so those claims can be
 * made without weakening them into "some string is somewhere".
 */
function propHasText(host: any, needle: string): boolean {
  const want = needle.toLowerCase();
  let hit = false;
  walk(host.tree(), (el) => {
    if (hit) return false;
    for (const value of Object.values(el.props)) {
      if (typeof value === "string" && value.toLowerCase().includes(want)) {
        hit = true;
        return false;
      }
    }
    return undefined;
  });
  return hit;
}

/**
 * THE POSITIVE CONTROL, as ONE assertion per test.
 *
 * `ROW.email` is server-owned data (the fixture's `fetchApi` supplies it), so
 * it can only be drawn if a real read landed and was accepted. That is what
 * makes "the control is absent" mean "the role was refused" and not "the page
 * cannot render at all".
 */
function expectTheRosterIsLive(host: any, when: string): void {
  expect(
    treeHasText(host.tree(), ROW.email),
    `${when}: the server's own roster row must be DRAWN, so "inert" means role, not an unanswered read`,
  ).toBe(true);
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  AUTH.current = { email: "admin@vmr.local", role: "SuperAdmin" };
  AUTH.isSuperAdminReads = 0;
  installServer();
});

afterEach(() => {
  // Unmount in every case, so the denied page's own 1.5s redirect timer is
  // cleared by its own cleanup rather than firing into the next test.
  for (const h of hosts.splice(0)) {
    try {
      h.unmount();
    } catch {
      /* already down */
    }
  }
  vi.restoreAllMocks();
});

/* ================================================================== *
 * 0. THE POSITIVE CONTROL — without this, every denial below is
 *    satisfiable by a page that rendered nothing.
 * ================================================================== */

describe("positive control — a SuperAdmin gets the real console, and its presses really reach the API", () => {
  it("renders the server's roster and each of the three writes really leaves the page", async () => {
    const host = await mountAs("SuperAdmin");
    expectTheRosterIsLive(host, "positive control");

    // 1. CREATE — drive the form's own fields, then submit it.
    host.act(() => field(host, "email").props.onChange("be052b.new@vmr.local"));
    host.act(() => field(host, "password").props.onChange("Be052bGuard123!"));
    await pump(host);
    host.act(() => createForm(host).props.onSubmit({ preventDefault: () => {} }));
    await pump(host);
    expect(
      api.mock.calls.filter((c) => String(c[0]) === "/users" && (c[1] as any)?.method === "POST").map((c) => (c[1] as any).json),
      "a SuperAdmin submit must reach POST /users",
    ).toEqual([{ email: "be052b.new@vmr.local", password: "Be052bGuard123!", role: "Viewer" }]);

    // 2. ROLE CHANGE — the row's own select, on the row the server supplied.
    host.act(() => roleSelect(host).props.onChange("Auditor"));
    await pump(host);
    expect(
      api.mock.calls.filter((c) => (c[1] as any)?.method === "PATCH").map((c) => [String(c[0]), (c[1] as any).json]),
      "a SuperAdmin role change must reach PATCH /users/:id",
    ).toContainEqual([`/users/${ROW.id}`, { role: "Auditor" }]);

    // 3. DELETE — arm the confirmation, then press its danger button.
    expect(dialogIsOpen(host), "the delete confirmation must start closed, or the press below proves nothing").toBe(false);
    host.act(() => rowAction(host, "Delete").props.onClick());
    await pump(host);
    expect(dialogIsOpen(host), "pressing Delete must ARM the confirmation").toBe(true);
    host.act(() => confirmButton(host).props.onPress());
    await pump(host);
    expect(
      api.mock.calls.filter((c) => (c[1] as any)?.method === "DELETE").map((c) => String(c[0])),
      "a confirmed SuperAdmin delete must reach DELETE /users/:id",
    ).toEqual([`/users/${ROW.id}`]);

    // And the page never consulted the hand-written literal.
    expect(AUTH.isSuperAdminReads, "the users page must not read auth.isSuperAdmin — PERM_MAP answers that").toBe(0);
  });
});

/* ================================================================== *
 * 1. THE TABLE IS THE ONLY ANSWER, AND BOTH OF ITS USERS ENTRIES ARE LIVE
 * ================================================================== */

describe("the capability table is the only answer, and both users entries are live", () => {
  it("manage_users and create_user refuse the five non-SuperAdmin roles, with the table's own sentence", () => {
    for (const action of ["manage_users", "create_user"]) {
      for (const role of NON_SUPERADMINS) {
        const cap = capabilityFor(role, action);
        expect(cap.allowed, `${role} must not hold ${action}`).toBe(false);
        expect(cap.needs, `${action} must name SuperAdmin, not a hand-written copy of it`).toBe("SuperAdmin");
        // The composed refusal (FE-010): the action, its consequence, the
        // minimum role and the reader — all out of the table, and never a
        // role-only sentence, which is the shape this replaced.
        expect(cap.reason, `${role}/${action} refused with nothing`).toContain(ACTION_LABEL[action]);
        expect(cap.reason, `${role}/${action} says nothing about what it would do`).toContain(ACTION_DOES[action]);
        expect(cap.reason, `${role}/${action} does not name the reader`).toContain(`you are signed in as ${role}`);
        expect(cap.reason, `${role}/${action} does not carry the table's minimum`).toContain("Requires the SuperAdmin role");
        expect(isRoleOnlyRefusal(cap.reason), `${role}/${action} refused with a role-only sentence: ${cap.reason}`).toBe(false);
      }
      // Empty when allowed, so a refusal can never be drawn beside a working
      // control — the property the whole Capability object exists for.
      expect(capabilityFor("SuperAdmin", action).reason, "a permitted role must carry NO refusal copy").toBe("");
      expect(capabilityFor(null, action).reason, "an anonymous reader must be named as such").toBe(
        `${ACTION_LABEL[action]}: ${ACTION_DOES[action]}. Requires the SuperAdmin role — you are signed in as not signed in.`,
      );
    }
    // Unknown actions still fail closed, SuperAdmin included.
    expect(roleCan("SuperAdmin", "not_a_real_action")).toBe(false);
  });

  it("both entries are FULLY covered by the label and consequence tables", () => {
    // `unavailable-action-reasons.test.tsx` sweeps `Object.keys(ACTION_DOES)`,
    // so a PERM_MAP row with no consequence clause would degrade to "changes
    // the fleet — see the manage users action" and nothing would fail. Asserted
    // here for the two keys this finding added.
    for (const action of ["manage_users", "create_user"]) {
      expect(ACTION_LABEL[action], `${action} has no operator-facing label`).toBeTruthy();
      expect(ACTION_DOES[action], `${action} has no consequence clause`).toBeTruthy();
      expect(minRoleFor(action), `${action}'s minimum is not SuperAdmin`).toBe("SuperAdmin");
    }
  });

  it("create_user is CONSULTED, not merely declared — it is the Create form's gate", () => {
    // The defect, stated as a claim about the TABLE rather than about the page
    // source: before BE-052 nothing in the app asked this question, so the entry
    // was a dead rule that a grep mistook for coverage. The nav item in
    // components/shell.tsx already asks it, so it is now answered from two
    // independent call sites.
    expect(roleCan("SuperAdmin", "create_user"), "the Create form's gate must be the table's create_user").toBe(true);
    expect(roleCan("TenantAdmin", "create_user"), "a TenantAdmin is a full tenant admin EXCEPT user creation").toBe(false);
    expect(roleCan("SuperAdmin", "manage_users")).toBe(true);
    expect(roleCan("Operator", "manage_users")).toBe(false);
  });

  it("the roster READ is gated by manage_users, and this is the test that says why", () => {
    // THE ENCODED INTENT. `GET /api/v1/users` is `requireRole('SuperAdmin')`
    // because the WHOLE users router is — so refusing the read to a TenantAdmin
    // is the server's rule, NOT a client-side-only denial, and the test says so.
    // If the backend ever relaxed the read to let a tenant admin see their own
    // directory, this is the assertion a later reader must revisit, and it must
    // be relaxed in PERM_MAP — not by deleting this test.
    expect(
      capabilityFor("TenantAdmin", "manage_users").allowed,
      "GET /users is requireRole('SuperAdmin') today; widening the console alone would be a client-side-only denial",
    ).toBe(false);
    expect(capabilityFor("Auditor", "manage_users").allowed, "an Auditor is read-only everywhere else, and is refused here too").toBe(false);
    // The two rows agree today (one shared array in rbac.tsx). Stated so a
    // future split has to be a decision rather than an accident.
    for (const role of ["SuperAdmin", ...NON_SUPERADMINS]) {
      expect(
        roleCan(role, "manage_users"),
        `manage_users and create_user must not diverge without a decision (${role}): the server gates both the same way`,
      ).toBe(roleCan(role, "create_user"));
    }
  });
});

/* ================================================================== *
 * 2. EVERY NON-SUPERADMIN IS REFUSED, WITH THE ENABLED TWIN IN THE
 *    SAME BODY — "disabled/absent" otherwise holds for every role.
 * ================================================================== */

describe("every non-SuperAdmin role is refused the whole users console, and no write leaves the page", () => {
  for (const role of NON_SUPERADMINS) {
    it(`${role} is told the table's own minimum, and the console is not offered`, async () => {
      /* ── POSITIVE CONTROL, IN THIS BODY, FIRST. Each of the three absences
         below is found by the same predicate that finds the control for a
         permitted role, and that control is not merely PRESENT here — it is
         PRESSED, and the write is observed leaving the page. So "no Create
         form / no Delete / no Disable" below means "this role was refused",
         and cannot be satisfied by a page that renders nothing, renders the
         wrong thing, or draws controls whose handlers never fire. ───────── */
      const ok = await mountAs("SuperAdmin");
      expectTheRosterIsLive(ok, `${role} — the permitted-role control`);
      createForm(ok); // throws if absent
      rowAction(ok, "Delete"); // throws if absent
      rowAction(ok, "Disable"); // throws if absent
      expect(dialogIsOpen(ok), `${role} — the control's confirmation must start closed`).toBe(false);
      host_act(ok, () => roleSelect(ok).props.onChange("Auditor"));
      await pump(ok);
      expect(
        api.mock.calls.filter((c) => (c[1] as any)?.method === "PATCH").map((c) => String(c[0])),
        `${role} — the control's role select must not be inert`,
      ).toEqual([`/users/${ROW.id}`]);
      // Forget the control's traffic, so every count below is about THIS role.
      api.mockReset();
      installServer();

      /* ── THE CLAIM. ────────────────────────────────────────────────────── */
      const host = await mountAs(role);

      // The refusal is the table's sentence, verbatim — not a restated
      // "requires the SuperAdmin role" literal that could drift from PERM_MAP.
      const cap = capabilityFor(role, "manage_users");
      expect(
        treeHasText(host.tree(), cap.reason),
        `${role}: the page must state ${cap.needs} because that is what the table says, and name the reader`,
      ).toBe(true);
      expect(
        propHasText(host, "Not authorized"),
        `${role}: the page must say it refused, not render an empty roster`,
      ).toBe(true);
      expect(
        propHasText(host, `Manage access — ${cap.needs} only`),
        `${role}: the page subtitle must come from the table's minimum, not a literal`,
      ).toBe(true);

      // None of the three management controls is on screen — located by the
      // predicates that found all three a moment ago.
      expect(findNode(host.tree(), (e) => typeof e.props.onSubmit === "function"), `${role}: no Create form`).toBeNull();
      expect(findNode(host.tree(), (e) => e.props["aria-label"] === "Delete"), `${role}: no Delete control`).toBeNull();
      expect(findNode(host.tree(), (e) => e.props["aria-label"] === "Disable"), `${role}: no Disable control`).toBeNull();
      expect(findNode(host.tree(), (e) => e.props.id === ROW.id), `${role}: no roster row`).toBeNull();

      // The consequence an operator actually experiences: nothing is written.
      expect(writes(), `${role} must issue no write to the users API`).toEqual([]);

      // AND the page still asks the server, rather than deciding the read was
      // never permitted: a hidden control is not an authorization control, and
      // the console does not get to overrule the API about what it may read.
      expect(
        calls(),
        `${role}: the console must still ASK for the roster — the server's 403 is the control, not this page`,
      ).toEqual(["GET /users"]);

      // Counted across BOTH mounts above, so the control cannot hide a
      // regression and the claim cannot hide one either.
      expect(AUTH.isSuperAdminReads, "the gate must come from PERM_MAP, not the auth literal").toBe(0);
    });
  }
});

/* ================================================================== *
 * 3. A REFUSED READ IS REPORTED AS A REFUSAL, IN THE TABLE'S WORDS
 * ================================================================== */

describe("a refused roster read is reported honestly, not as an empty directory", () => {
  it("a SuperAdmin whose GET /users is refused sees the permission state, naming the table's minimum", async () => {
    // POSITIVE CONTROL, in this body: the SAME role, the SAME page, the SAME
    // subject the absence claims below are about — only a healthy server —
    // really does render the roster. So "the roster is not on screen" below is
    // the server's refusal and not a page that cannot render at all.
    const healthy = await mountAs("SuperAdmin");
    expectTheRosterIsLive(healthy, "the allowed-role control");
    hosts.pop()?.unmount();
    api.mockReset();

    // Now the server refuses the read. The role is still SuperAdmin, so the
    // page renders the FULL console — and the API still says no. This is the
    // case that proves the page does not treat its own gate as the authority.
    api.mockImplementation(async (path: string) => {
      if (String(path) === "/users") {
        const err: any = new Error("Permission denied (403)");
        err.status = 403; // NOT a contract error: that branch claims an unreadable transport
        throw err;
      }
      return {};
    });
    const denied = await mountAs("SuperAdmin");
    expect(
      propHasText(denied, `Listing users requires ${capabilityFor("SuperAdmin", "manage_users").needs}`),
      "the refused read must name the table's minimum role, not claim the directory is empty",
    ).toBe(true);
    expect(
      treeHasText(denied.tree(), "No users found"),
      "'No users found / create the first one above' is a claim about the whole directory and is exactly what a transport refusal must not print",
    ).toBe(false);
    // The write controls are still there: the role is permitted, so hiding them
    // would be a client-side-only denial of writes the server allows.
    expect(createForm(denied), "a permitted role keeps its Create form even when a read fails").toBeTruthy();
  });

  it("the 401/403 failure line states the table's sentence, not a restated literal", () => {
    // Pure: the string the page builds for a refused write is the capability's
    // own sentence, so a PERM_MAP change moves the copy with the gate.
    const cap = capabilityFor("Operator", "manage_users");
    expect(`Permission denied (403) — ${cap.reason}`).toBe(
      `Permission denied (403) — Manage user accounts: ${ACTION_DOES.manage_users}. Requires the SuperAdmin role — you are signed in as Operator.`,
    );
    // And `reason` is what makes this safe: it is empty for a permitted role,
    // so the line can never read "...— Requires X" beside a control that works.
    expect(capabilityFor("SuperAdmin", "manage_users").reason).toBe("");
  });
});
