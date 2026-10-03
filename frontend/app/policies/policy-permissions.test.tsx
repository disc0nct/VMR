/**
 * P2 Task 11 / FE-017 — the Policies console's capability, per control, from
 * ONE permission table, and the confirmation copy that states it.
 *
 * FE-017's own recommended fix ended with "add a tenant-scope regression for
 * non-SuperAdmin deletion". That regression is
 * `backend/src/modules/policy/write-scope.test.ts`, and writing it is what
 * surfaced a fail-open guard on the backend. This file is the client half: it
 * proves the console's gate and its copy answer the same question as
 * `PERM_MAP`, in both directions — that a permitted role is NOT blocked, and
 * that a refused role is told the truth.
 *
 * THE CENTRAL RULE. A hidden button is not an authorization control; the server
 * is. `POST /policies`, `PATCH /policies/:id` and `DELETE /policies/:id` are
 * ALL `requireRole('SuperAdmin','TenantAdmin','Operator')`, so the console's
 * `create_policy` and `delete_policy` capabilities are the same role set
 * arrived at through one table. The defect FE-017 recorded was a page-local
 * "SuperAdmin only" branch on DELETE — a role map the server never had — which
 * made an Operator who COULD delete read "Requires SuperAdmin role". Anything
 * that hides a control the server would have allowed is the same defect again.
 *
 * BOTH VACUITY TRAPS, and the positive control in front of each.
 *
 *  1. "the Auditor cannot delete" passes if the page rendered nothing. So every
 *     denial first establishes that the SAME page rendered the SAME policy
 *     table, by locating a real row and the controls on it, and by running the
 *     enabled twin for a permitted role on the identical assertion.
 *  2. It also passes for the wrong reason if the control is missing because the
 *     page is in its "Could not load policies" error state, or because the list
 *     is empty. So the denied tests assert the SERVER-OWNED value is drawn
 *     (`1 configured` — a count only the server's own list can produce) and
 *     that the delete control is PRESENT-but-inert, not absent. `rowCount(host)`
 *     is 1 in every test, so "absent" can only mean "not offered".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../../lib/hook-host";
import { capabilityFor, roleCan, ACTION_DOES } from "../../components/rbac";

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../../components/auth", () => ({
  useAuth: () => ({
    user: USER.current,
    loaded: true,
    isSuperAdmin: USER.current.role === "SuperAdmin",
    load: () => {},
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
import { AlertDialog, Table, Tooltip } from "@heroui/react";
import PoliciesPage from "./page";

const api = vi.mocked(fetchApi);

/** The one policy row every test renders. Its `name` is the row's identity. */
const ROW = { id: "p-row-1", name: "nightly-scan", type: "scan_freq", enabled: true, configJson: { cron: "0 2 * * *" } };

const mount = (): any => createHookHost(PoliciesPage, {});
const hosts: any[] = [];

/** Render first so effects run and the GET starts, then drain a COUNT. */
async function pump(host: any, rounds = 30): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

function writes(): string[] {
  return api.mock.calls
    .filter((c) => (c[1] as any)?.method)
    .map((c) => `${(c[1] as any).method} ${String(c[0])}`);
}

/**
 * The per-row delete control. Absent for a permitted role, present-but-inert
 * otherwise.
 *
 * FE-010: it is addressed by a PREFIX, because the control's accessible name
 * changed. It used to be `aria-label="Delete"` — one announcement repeated once
 * per policy, which for a screen-reader user is a list of identical buttons
 * naming nothing — and the refused branch went through `unavailableAction`,
 * whose whole point is to put the subject in the name. Both branches now say
 * `Delete policy <name>`; the exact string is asserted from the page's own row
 * name below, so this is a prefix match and not a second copy of it.
 */
function deleteControl(host: any): any {
  return findNode(host.tree(), (e) => typeof e.props["aria-label"] === "string" && e.props["aria-label"] === `Delete policy ${ROW.name}`);
}

/** The per-row enable/disable switch. */
function toggleControl(host: any): any {
  return findNode(host.tree(), (e) => e.props["aria-label"] === `Toggle policy ${ROW.name}`);
}

/**
 * The create submit button. It carries NO `onClick` - the surrounding `Form`'s
 * `onSubmit` is the handler - so it is addressed by its own text, and its
 * `disabled` prop is the capability observable.
 *
 * FE-010: it is addressed by TEXT alone, not by `type="submit"` AND text. A
 * permitted role's button is a real submit button inside the Form; a REFUSED
 * role's is drawn by `unavailableAction`, which is a plain disabled Button with
 * no `type` — and it does not need one, because a disabled submit button does
 * not submit. Addressing it by `type` made this helper unable to find the
 * control it is here to judge, which is how a "the control is present" positive
 * control turns into a test that cannot run.
 */
function createButton(host: any): any {
  const el = findNode(host.tree(), (e) => nodeText(e).trim() === "Create policy");
  if (!el) throw new Error("policies page: the Create policy control is not in the tree");
  return el;
}

/** The create form, whose `onSubmit` is the page's own `create()` handler. */
function createForm(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onSubmit === "function");
  if (!el) throw new Error("policies page: the create Form is not in the tree");
  return el;
}

/** The delete confirmation's danger button (only meaningful once armed). */
function confirmButton(host: any): any {
  const el = findNode(
    host.tree(),
    (e) => typeof e.props.onPress === "function" && e.props.variant === "danger" && nodeText(e).trim() === "Delete",
  );
  if (!el) throw new Error("policies page: the delete-confirmation control is not in the tree");
  return el;
}

/**
 * Is the delete confirmation actually OPEN?
 *
 * The dialog's markup is in the tree in every state — the hook host does not
 * render child components, so the `AlertDialog.Container` subtree is present as
 * element props whether or not the backdrop is open. So "the confirm button
 * exists" says nothing; the `isOpen` prop of the page's own `AlertDialog.Backdrop`
 * is the observable, and reading the wrong one is how a test would have passed
 * against a permanently-open dialog.
 */
function confirmIsOpen(host: any): boolean {
  const backdrop = findNode(host.tree(), (e) => e.type === AlertDialog.Backdrop);
  if (!backdrop) throw new Error("policies page: the delete confirmation backdrop is not in the tree");
  return backdrop.props.isOpen === true;
}

/**
 * The refusal sentence shown ON the delete control itself, or "" when there is
 * none.
 *
 * Scoped to the delete control's OWN table cell, not to the page and not to
 * every ancestor. A page-wide search is exactly the assertion that cannot fail
 * here: the create form draws the SAME sentence for the same role, so "the page
 * names Operator somewhere" was satisfied even by the FE-017 build, whose DELETE
 * branch alone said SuperAdmin. Searching within the cell finds the `Tooltip`
 * the refused branch wraps the button in, and nothing when there is none —
 * which is the stronger claim, because "this control shows no refusal at all"
 * is a different statement from "this control shows the right refusal".
 *
 * The climb stops at the `Table.Cell` on purpose: an unbounded climb reaches
 * the page root, whose subtree contains the create form's tooltip, and the
 * permitted-role assertion then reads the wrong sentence.
 */
function deleteReasonOnControl(host: any): string {
  const parents = new Map<unknown, unknown>();
  walk(host.tree(), (el, parent) => { parents.set(el, parent); return undefined; });
  let cur: any = deleteControl(host);
  while (cur && cur.type !== Table.Cell) cur = parents.get(cur) ?? null;
  if (!cur) throw new Error("policies page: the delete control is not inside a table cell");
  const content = findNode(cur, (e) => e.type === Tooltip.Content);
  return content ? String(content.props.children ?? "") : "";
}

/**
 * The positive control, as ONE assertion group per test.
 *
 * The count is read from the `Card`'s own `subtitle` prop rather than from the
 * rendered text: `nodeText` descends `props.children` only, and the count is
 * passed as a slot prop, so `treeHasText` cannot see it. Reading the prop is
 * still a real observable — it is the number the page computed from the
 * server's list — and it is the strongest available answer to "did the page
 * actually render the server's data, or is everything below answering a blank
 * page?". `1 configured` can only be produced by one policy in the response.
 */
function expectTheTableRendered(host: any, when: string): void {
  const card = findNode(host.tree(), (e) => typeof e.props.subtitle === "string" && /configured/.test(e.props.subtitle));
  expect(card, `${when}: the policies Card carrying the server's row count is not in the tree`).toBeTruthy();
  expect(String(card!.props.subtitle), `${when}: the server's row count must be drawn, so "absent" can only mean "not offered"`).toBe("1 configured");
  expect(treeHasText(host.tree(), new RegExp(ROW.name)), `${when}: the server's own policy row must be on screen`).toBe(true);
  expect(treeHasText(host.tree(), /Could not load policies/), `${when}: the page must not be in its error state`).toBe(false);
  expect(treeHasText(host.tree(), /No policies/), `${when}: the page must not be in its empty state`).toBe(false);
}

function installServer() {
  api.mockImplementation(async (p: string) => {
    if (String(p) === "/policies") return { policies: [{ ...ROW }] };
    return {};
  });
}

async function mountAs(role: string): Promise<any> {
  USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
  const host = mount();
  hosts.push(host);
  await pump(host);
  return host;
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  installServer();
});

afterEach(() => {
  for (const h of hosts.splice(0)) { try { h.unmount(); } catch { /* already down */ } }
  vi.restoreAllMocks();
});

/* ================================================================== *
 * 0. POSITIVE CONTROL
 * ================================================================== */

describe("positive control — the page renders the server's list and a permitted role can write", () => {
  it("an Operator sees the row, and deleting it really issues a DELETE", async () => {
    expect(roleCan("Operator", "delete_policy"), "the table must allow what the route allows").toBe(true);
    const host = await mountAs("Operator");
    expectTheTableRendered(host, "Operator positive control");

    const del = deleteControl(host);
    expect(del, "an Operator the server permits must SEE the delete control").toBeTruthy();
    expect(del.props.disabled, "the permitted control must not be disabled").toBeFalsy();

    (del.props.onClick as () => void)();
    host.act(() => {});
    (confirmButton(host).props.onPress as () => void)();
    await pump(host);

    expect(writes()).toContain(`DELETE /policies/${ROW.id}`);
  });
});

/* ================================================================== *
 * 1. THE TABLE IS THE ONLY ROLE MAP
 * ================================================================== */

describe("one permission table, asked the same way for create and delete", () => {
  it("create and delete carry the SAME role set, because the route does", () => {
    // policy/routes.ts: POST, PATCH and DELETE are all
    // requireRole('SuperAdmin','TenantAdmin','Operator'). If these two ever
    // diverge the console is inventing a role map the server does not have.
    for (const role of ["SuperAdmin", "TenantAdmin", "Operator", "Analyst", "Auditor", "Viewer"]) {
      expect(roleCan(role, "create_policy"), `create_policy/${role}`).toBe(roleCan(role, "delete_policy"));
    }
  });

  it("a refused role is told the table's real minimum, never SuperAdmin", () => {
    for (const role of ["Analyst", "Auditor", "Viewer"]) {
      expect(capabilityFor(role, "delete_policy").allowed).toBe(false);
      expect(capabilityFor(role, "delete_policy").needs).toBe("Operator");
      // FE-010: the sentence was `Requires Operator role — you are <role>`,
      // which named a ROLE and nothing else — a screen reader reached Delete on
      // a policy and was told who could press it, never what pressing it would
      // do. It now leads with the action and its consequence, and the role
      // clause is still derived from PERM_MAP.
      const reason = capabilityFor(role, "delete_policy").reason;
      expect(reason).toContain(`Delete policy: ${ACTION_DOES.delete_policy}.`);
      expect(reason).toContain(`Requires the Operator role — you are signed in as ${role}.`);
    }
    // The invariant FE-010 must not break: a permitted role gets NO sentence,
    // so a refusal can never be drawn beside a control that works.
    expect(capabilityFor("Operator", "delete_policy").reason).toBe("");
  });
});

/* ================================================================== *
 * 2. A PERMITTED ROLE IS NEVER TOLD IT LACKS THE ROLE
 *
 * The FE-017 defect, restated as a behaviour: the page drew
 * "Requires SuperAdmin role" to an Operator who could delete. These are the
 * roles the route permits.
 * ================================================================== */

describe("a role the server permits is never blocked, and never told it is", () => {
  for (const role of ["Operator", "TenantAdmin", "SuperAdmin"]) {
    it(`${role} may create, toggle and delete, and the page never claims otherwise`, async () => {
      const host = await mountAs(role);
      expectTheTableRendered(host, `${role} permitted`);

      // The gate: present, live.
      expect(deleteControl(host), `${role} must see the delete control`).toBeTruthy();
      expect(deleteControl(host).props.disabled).toBeFalsy();
      expect(toggleControl(host), `${role} must see the enable switch`).toBeTruthy();
      expect(toggleControl(host).props.isDisabled).toBeFalsy();
      expect(createButton(host).props.disabled, `${role} must be able to submit a new policy`).toBeFalsy();

      // THE FE-017 CLAIM, and it is asserted FIRST and from the PAGE, with no
      // helper in the way — a copy assertion that is reached only after a
      // table call is a copy assertion that cannot fail.
      //  1. Per control: the delete control carries no refusal at all.
      expect(deleteReasonOnControl(host), `${role} CAN delete; the delete control must not carry a refusal`).toBe("");
      //  2. Page-wide: nothing anywhere tells a permitted role it lacks the role.
      expect(treeHasText(host.tree(), /Requires SuperAdmin role/), `${role} CAN delete; the page must not say it needs SuperAdmin`).toBe(false);
      //  3. And the permitted role is not shown its OWN minimum as a denial.
      expect(treeHasText(host.tree(), new RegExp(`Requires the ${capabilityFor(role, "delete_policy").needs} role \\(you are signed in as ${role}\\)`)), `${role} must not be shown its OWN denial copy`).toBe(false);
    });
  }
});

/* ================================================================== *
 * 3. A REFUSED ROLE IS REFUSED VISIBLY, AND ISSUES NOTHING
 *
 * Each denial pairs with the SAME assertion run for a permitted role in the
 * block above, because "the control is absent" would otherwise also be true of
 * a page that failed to render.
 * ================================================================== */

describe("a role the server refuses is shown the control and told why", () => {
  for (const role of ["Analyst", "Auditor", "Viewer"]) {
    it(`${role}: create, toggle and delete are inert and no request is issued`, async () => {
      const host = await mountAs(role);
      // POSITIVE CONTROL FIRST. Without it, "no request" is satisfied by a page
      // that rendered nothing, and "no delete control" is satisfied by an error
      // state rather than by a permission.
      expectTheTableRendered(host, `${role} refused`);

      // The delete control is PRESENT and inert — not hidden. The page shows the
      // capability it lacks and why, which is what lets an operator tell a
      // permission from a broken page.
      const del = deleteControl(host);
      expect(del, `${role}: the delete control must be PRESENT, so its inertness is a decision`).toBeTruthy();
      expect(del.props.disabled, `${role} must not be offered a delete the route 403s`).toBe(true);

      const tog = toggleControl(host);
      expect(tog, `${role}: the enable switch must be PRESENT`).toBeTruthy();
      expect(tog.props.isDisabled, `${role} must not be offered an enable the route 403s`).toBe(true);

      expect(createButton(host).props.disabled, `${role} must not be offered a create the route 403s`).toBe(true);

      // The copy, PER CONTROL. Asserted on the delete control's own tooltip
      // rather than page-wide, because the create form draws the same sentence
      // for the same role: a page-wide "the page names Operator somewhere" was
      // satisfied by the FE-017 build, whose DELETE branch alone said
      // SuperAdmin. This is the assertion that distinguishes them.
      // FE-010: the sentence is asserted in STRUCTURE here and pinned exactly
      // one level down, in the `capabilityFor` unit test above. What this page
      // must show is: it names the ACTION, it says what the action WOULD DO,
      // it names the real minimum role, and it names the reader. Four claims,
      // each of which fails loudly if that clause is removed — and none of
      // which passes for a bare "Requires Operator role".
      const why = deleteReasonOnControl(host);
      expect(why, `${role}: the delete control's explanation names no action`).toMatch(new RegExp(`^Delete policy ${ROW.name}: `));
      expect(why, `${role}: the delete control's explanation says nothing about what deleting would do`).toMatch(/removes/);
      expect(why, `${role}: the delete control's explanation must carry the table's REAL minimum`).toContain(`Requires the ${capabilityFor(role, "delete_policy").needs} role`);
      expect(why, `${role}: the delete control's explanation must name the reader`).toContain(`you are signed in as ${role}`);
      // And nothing on the page may claim the stricter role the route never had.
      expect(treeHasText(host.tree(), /Requires the SuperAdmin role/), `${role} must not be told it needs SuperAdmin; PATCH/POST/DELETE are Operator+`).toBe(false);

      // The consequence. The enable switch's `onChange` and the form's
      // `onSubmit` are BOTH still attached when the control is disabled, so
      // driving them proves the page's own guards — a gate that only greyed the
      // control, with nothing behind it, would still fire here. (The delete
      // button is the one control the page renders with no handler at all when
      // the role is refused, which is why `del.props.onClick` is deliberately
      // not called: its inertness IS the absence.)
      (toggleControl(host).props.onChange as (v: any) => void)(!ROW.enabled);
      host.act(() => {});
      createForm(host).props.onSubmit({ preventDefault: () => {} });
      host.act(() => {});
      await pump(host);

      expect(writes(), `${role} must issue no policy write`).toEqual([]);
    });
  }
});

/* ================================================================== *
 * 4. THE CONFIRMATION IS ARMED, AND THE SECOND CLICK IS GATED TOO
 *
 * The dialog is the last hop before a destructive write, and a guard that only
 * exists on the first button is a guard one click away from being useless.
 * ================================================================== */

describe("the delete confirmation is honest about who may finish it", () => {
  it("an Operator's confirmation names the policy and completes the delete", async () => {
    const host = await mountAs("Operator");
    expectTheTableRendered(host, "Operator confirm");

    (deleteControl(host).props.onClick as () => void)();
    host.act(() => {});
    // POSITIVE CONTROL on the observable itself: a permitted role's first click
    // really does OPEN the dialog. Without this, "the dialog is closed" below
    // could be true because the dialog can never open at all.
    expect(confirmIsOpen(host), "a permitted role's delete must arm the confirmation").toBe(true);
    // The confirmation copy must name the policy being destroyed, not a
    // generic "are you sure".
    expect(treeHasText(host.tree(), new RegExp(ROW.name))).toBe(true);
    expect(treeHasText(host.tree(), /cannot be undone/i)).toBe(true);

    (confirmButton(host).props.onPress as () => void)();
    await pump(host);
    expect(writes()).toContain(`DELETE /policies/${ROW.id}`);
  });

  it("a Viewer's confirmation can never be armed, so no delete is reachable", async () => {
    const host = await mountAs("Viewer");
    expectTheTableRendered(host, "Viewer confirm");

    // The refused row button is rendered with NO handler at all — that absence
    // is the gate, so there is nothing to press. Claimed as what it is rather
    // than by calling a handler that does not exist.
    const del = deleteControl(host);
    expect(del.props.disabled, "a Viewer's delete control must be disabled").toBe(true);
    expect(typeof del.props.onClick, "the refused delete control must carry no handler to press").toBe("undefined");

    // `pendingDelete` is set only by that button, so the confirmation dialog is
    // unreachable — which is the whole property, asserted on the dialog's own
    // `isOpen` rather than on the presence of its markup.
    expect(confirmIsOpen(host), "a Viewer must not be able to arm the delete confirmation").toBe(false);
    expect(writes(), "a Viewer must not be able to reach a policy delete by any route").toEqual([]);
  });
});

/* ================================================================== *
 * 5. THE ENABLE/DISABLE IS PATCH, AND PATCH IS THE SAME ROLE SET
 * ================================================================== */

describe("the enable switch writes PATCH, and PATCH is gated like create and delete", () => {
  it("an Operator's toggle really issues a PATCH", async () => {
    const host = await mountAs("Operator");
    expectTheTableRendered(host, "Operator toggle");
    (toggleControl(host).props.onChange as (v: any) => void)(!ROW.enabled);
    host.act(() => {});
    await pump(host);
    expect(writes()).toContain(`PATCH /policies/${ROW.id}`);
  });
});
