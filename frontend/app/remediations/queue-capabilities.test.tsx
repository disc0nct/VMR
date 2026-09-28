/**
 * FE-040 — the remediation queue's nine actions, one gate each, and the
 * minimum each one names is the SERVER's.
 *
 * ── The defect ───────────────────────────────────────────────────────────
 *
 * `app/remediations/page.tsx:115` read:
 *
 *   const canAct = can("approve"); // Operator+ approves/dispatches/verifies/rolls back
 *
 * ONE predicate for NINE controls whose server minimums are three different
 * values, and a comment naming a fourth. The ledger refused to guess the
 * direction, so this file establishes it, control by control, from the routes
 * the table mirrors:
 *
 *   control            route                                 gate on the server
 *   Approve            POST /:id/approve         (:1659)     global WRITE_ROLES -> Analyst
 *   Reject             POST /:id/reject          (:1805)     global WRITE_ROLES -> Analyst
 *   Dispatch now       POST /:id/schedule        (:2812)     global WRITE_ROLES -> Analyst
 *   Cancel task        cancelTaskById           (:1829)     in-route bulkRoleOrder -> OPERATOR
 *   Verify             POST /:id/verify          (:3517)     global WRITE_ROLES -> Analyst
 *   Rollback           POST /:id/rollback        (:3255)     global WRITE_ROLES -> Analyst
 *   Retry              POST /:id/retry           (:3439)     global WRITE_ROLES -> Analyst
 *   Resolve fallback   POST /:id/fallback-resolve (:4015)   in-route bulkRoleOrder -> OPERATOR
 *   the bulk bar       POST /remediations/bulk   (:1957)     in-route bulkRoleOrder -> OPERATOR
 *
 * So the single gate was wrong in BOTH directions at once:
 *
 *   TOO WIDE   an Analyst was offered Cancel task, Resolve fallback and the
 *              whole bulk bar as LIVE controls, and each one is a 403
 *              (`Forbidden: Operator+ required ...`). `cancelTaskById`'s own
 *              comment says the console hides that button from an Analyst;
 *              it did not, so the server's stated premise was false.
 *   TOO NARROW every refusal drawn in the cell said "Requires Operator role",
 *              including for the six Analyst+ actions, so a read-only
 *              operator was told to go and ask for a role one tier above the
 *              one that would actually have worked.
 *
 * ── Why this file can fail ────────────────────────────────────────────────
 *
 * The role matrix is read off the page's REAL element tree through the hooks
 * host, per control, per status, per role. Nothing is asserted about the
 * source. Three things stop a green run from meaning nothing:
 *
 *   1. A POSITIVE CONTROL per case: the page painted the host, the target
 *      column and the task row, and every control the matrix names was found
 *      on the tree BEFORE anything is claimed about whether it is live.
 *   2. A MIXED-TIER status. `scheduled` offers Dispatch now (Analyst) AND
 *      Cancel task (Operator), so a single-role page cannot satisfy this
 *      file: an Analyst must see one live control and one refused one in the
 *      SAME cell. That is the shape a single predicate cannot express, and it
 *      is what makes the old code's collapse visible rather than arguable.
 *   3. The expectations are DERIVED from `roleCan`/`minRoleFor`, never
 *      transcribed, so a change to PERM_MAP is a change to both sides and a
 *      hand-written "Operator" cannot survive here as it did on the page.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Button as HeroButton, Tooltip } from "@heroui/react";
import { MIN_ROLE_FOR, isRoleOnlyRefusal, minRoleFor, roleCan } from "../../components/rbac";
import { Button as UiButton } from "../../components/ui";
import { informationalTargets, accessibleName, controlsIn, isClosedOverlay, owningTooltip, tooltipReason, unexplainedControls } from "../../lib/a11y-model";
import { createHookHost, installDomStub, nodeText, treeHasText, walk } from "../../lib/hook-host";
import { QueryParamsReader } from "../../lib/filter-query";

/* ------------------------------------------------------------------ *
 * Harness — the same shape as components/remediation-fallback.test.ts
 * ------------------------------------------------------------------ */

const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/remediations",
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) { nav.lastUrl = nav.url; nav.sp = new URLSearchParams(nav.url); }
    return nav.sp;
  },
}));
const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {}, can: (a: string) => roleCan(USER.current.role, a) }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));
vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi, fetchRaw } from "../../components/api";
import RemediationsPage from "./page";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

const CONTROLS: ReadonlySet<unknown> = new Set<unknown>([UiButton, HeroButton]);

const HOST = "WIN-EOL-01";
const TARGET = "openssl-3.0.14";
const DEVICE = { id: "dev-a", hostname: HOST, os: "Windows", osVersion: "2012 R2", osBuild: "7601", group: "fleet", lastHeartbeat: "2026-09-28T00:00:00.000Z" };

/** One task per status the queue renders a distinct action cell for. */
function task(id: string, status: string, over: Record<string, unknown> = {}) {
  return {
    id,
    action: "kb_update",
    status,
    deviceId: "dev-a",
    findingId: "f1",
    // `target` is `p.pkg || p.kb || ...`, so `pkg` is what lands in the Target
    // cell — and that cell is a `Tooltip.Content`, which is the one part of a
    // row this host can read end to end. It is the row's positive control.
    paramsJson: JSON.stringify({ pkg: TARGET }),
    resultJson: JSON.stringify({ exitCode: 0, stdout: "done" }),
    createdAt: "2026-09-28T00:00:00.000Z",
    updatedAt: "2026-09-28T00:00:00.000Z",
    ...over,
  };
}

const LOCATE_FAILURE = { exitCode: 1, stdout: "Unable to locate package 'openssl'" };

const QUEUE = [
  task("t-pending", "pending_approval"),
  task("t-sched", "scheduled"),
  task("t-run", "dispatched", { updatedAt: new Date(Date.now() - 600_000).toISOString() }),
  task("t-succ", "success"),
  task("t-ver", "verified"),
  task("t-fail", "failed", { resultJson: JSON.stringify(LOCATE_FAILURE) }),
];

function stub() {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p === "/devices") return { devices: [DEVICE], total: 1, online: 1, offline: 0, source: "db" };
    if (p.startsWith("/remediations/counts")) return { counts: {}, total: QUEUE.length };
    if (p.startsWith("/remediations?")) return { tasks: QUEUE, total: QUEUE.length };
    if (p.startsWith("/remediations/digest")) return {};
    if (p.startsWith("/settings")) return { auto_remediation_enabled: "true" };
    if (p.startsWith("/findings")) return { findings: [{ id: "f1", vulnerability: { cveId: "CVE-2026-0001" } }], total: 1 };
    return {};
  });
}

/** Render FIRST, drain microtasks, render again — see lib/hook-host.ts. */
async function pump(host: any, rounds = 20): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

let host: any = null;
beforeEach(() => {
  installDomStub();
  nav.url = "";
  localStorage.clear();
  raw.mockReset();
  raw.mockResolvedValue({ ok: true, status: 200, json: async () => ({}), text: async () => "" } as any);
  api.mockReset();
  stub();
});
afterEach(() => { host?.unmount(); host = null; });

async function mountAs(role: string) {
  USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
  host = createHookHost(RemediationsPage as any, {} as any, { seam: QueryParamsReader });
  await pump(host);
  return host;
}

/** The FIRST control the page drew under this accessible name, on the real tree. */
function controlNamed(tree: unknown, name: string): any {
  return controlNamedAll(tree, name)[0] ?? null;
}

/**
 * EVERY control under this accessible name. A queue row draws several
 * "Approve"s and "Dispatch"es (one per task status on screen), so a
 * single-match helper would let one row's answer stand for the page's.
 *
 * Two details that are both measured rather than assumed, because each one
 * made this file assert about things that are not on the page:
 *
 *  - Named by `accessibleName` — `aria-label` when there is one, else the
 *    control's own text — because the two halves of this page use both: the
 *    row actions are icon-only and carry an `aria-label`, while the bulk
 *    bar's four buttons carry visible text and no label at all. Matching on
 *    `aria-label` alone found the rows and missed the bar entirely.
 *  - Collected through the shared `controlsIn`, which PRUNES CLOSED OVERLAYS.
 *    The queue's cancel / rollback / reject confirmations are Modals whose
 *    buttons carry the same names as the row actions behind them ("Cancel
 *    task" is a confirm button), and this host does not mount child
 *    components — so a closed dialog's controls are in the element tree and
 *    are NOT in the document. A raw walk counted them, and a row's live
 *    "Cancel task" was reported disabled because the confirm dialog nobody
 *    opened had a disabled "Cancel task" in it.
 */
function controlNamedAll(tree: unknown, name: string): any[] {
  return controlsIn(tree, CONTROLS).filter((el) => accessibleName(el) === name);
}

/** Every `Tooltip.Content`'s text on the page, closed overlays pruned. */
function allTooltipTexts(tree: unknown): string[] {
  const out: string[] = [];
  walk(tree, (el) => {
    if (isClosedOverlay(el)) return false;
    if (el.type === Tooltip.Content) out.push(nodeText(el).trim());
    return undefined;
  });
  return out;
}

function isDisabled(el: any): boolean {
  return el.props.isDisabled === true || el.props.disabled === true;
}

/** The sentence the page drew beside this control, or "" when it drew none. */
function drawnReason(tree: unknown, el: any): string {
  const tip = el ? owningTooltip(tree, el) : null;
  return tip ? tooltipReason(tip) : "";
}

function countTriggers(tree: unknown): number {
  let n = 0;
  walk(tree, (el) => {
    if (isClosedOverlay(el)) return false;
    if (el.type === Tooltip.Trigger) n++;
    return undefined;
  });
  return n;
}

function findFirst(tree: unknown, pred: (el: any) => boolean): any {
  let hit: any = null;
  walk(tree, (el) => {
    if (hit) return false;
    if (pred(el)) { hit = el; return undefined; }
    return undefined;
  });
  return hit;
}

/**
 * Select every rendered row the way the table's own "select all" does — by
 * calling the `onSelectionChange` the page registered, with the RAC "all"
 * sentinel it explicitly handles. The bulk bar is therefore drawn BY the page
 * rather than forced into the tree by hand, so a bar that stopped being drawn
 * on selection fails here instead of being assumed.
 */
function selectAllOnPage(h: any): void {
  const table = findFirst(h.tree(), (el: any) => typeof el.props?.onSelectionChange === "function" && el.props?.selectionMode === "multiple");
  expect(table, "the queue drew no selectable table").toBeTruthy();
  h.act(() => table.props.onSelectionChange("all"));
}

/**
 * The selection strip — the row that carries the "N selected" label — so the
 * bulk bar can be judged on its own.
 *
 * Scoping matters here and the test would pass for the wrong reason without
 * it: the QUEUE ROWS also draw controls named "Approve", "Reject" and
 * "Dispatch", and for an Analyst those are LIVE (`approve` is Analyst+). An
 * unscoped "is any 'Approve' live?" check therefore fails on the row control
 * while the bulk control — the one the 403 is about — is correctly refused.
 * The bar is located by the label the page itself renders, not by a selector
 * transcribed from the markup.
 */
function selectionStrip(h: any): any {
  const label = findFirst(h.tree(), (el) => /^\d+ selected$/.test(nodeText(el).trim()));
  expect(label, "the selection strip did not appear after selecting every row").toBeTruthy();
  const parents = new Map<any, any>();
  walk(h.tree(), (el, parent) => { parents.set(el, parent ?? null); return undefined; });
  const strip = parents.get(label) ?? null;
  expect(strip, "the selection strip has no parent to scope the bar to").toBeTruthy();
  return strip;
}

/* ------------------------------------------------------------------ *
 * The control -> PERM_MAP key mapping the matrix rests on
 * ------------------------------------------------------------------ */

type Row = { control: string; action: string };

/**
 * Every action the queue offers, with the PERM_MAP key that must decide it.
 * The keys' minimums are asserted against the server-derived values in the
 * first test, so this list cannot grow a row whose minimum is wrong.
 */
const ACTIONS: Row[] = [
  { control: "Approve", action: "approve" },
  { control: "Reject", action: "reject_remediation" },
  // MIXED TIER on the `scheduled` row: Analyst may dispatch, Operator must cancel.
  { control: "Dispatch now", action: "dispatch" },
  { control: "Cancel task", action: "cancel_remediation" },
  { control: "Verify", action: "verify_remediation" },
  { control: "Rollback", action: "rollback" },
  { control: "Retry", action: "retry_remediation" },
  { control: "Resolve fallback", action: "resolve_fallback" },
];

const ROLES = ["Viewer", "Auditor", "Analyst", "Operator", "TenantAdmin", "SuperAdmin"];

describe("FE-040 — the queue's minimums are the SERVER's, and each control asks for its own", () => {
  it("the table records the minimum each route actually enforces, and they are NOT all the same", () => {
    // The two tiers the eight controls fall into, from the routes named in
    // the file header. Asserted as EXACT values so a row drifting to
    // "everything is Operator" — the shape the old single gate implied —
    // fails here rather than being normalised away.
    expect(minRoleFor("approve"), "POST /:id/approve has no in-route check").toBe("Analyst");
    expect(minRoleFor("reject_remediation"), "POST /:id/reject has no in-route check").toBe("Analyst");
    expect(minRoleFor("dispatch"), "POST /:id/schedule has no in-route check").toBe("Analyst");
    expect(minRoleFor("verify_remediation"), "POST /:id/verify has no in-route check").toBe("Analyst");
    expect(minRoleFor("retry_remediation"), "POST /:id/retry has no in-route check").toBe("Analyst");
    expect(minRoleFor("rollback"), "POST /:id/rollback has no in-route check; the Operator+ row was the wrong mirror").toBe("Analyst");
    expect(minRoleFor("cancel_remediation"), "cancelTaskById is gated by an in-route bulkRoleOrder check").toBe("Operator");
    expect(minRoleFor("resolve_fallback"), "POST /:id/fallback-resolve is gated by an in-route bulkRoleOrder check").toBe("Operator");
    expect(minRoleFor("bulk_remediation"), "POST /remediations/bulk is gated by an in-route bulkRoleOrder check").toBe("Operator");

    // POSITIVE CONTROL for the matrix: the two tiers really do separate, so
    // it is not all-true or all-false. These counts ARE the claim.
    const analystTier = ["approve", "dispatch", "rollback", "verify_remediation", "retry_remediation", "reject_remediation"]
      .filter((a) => roleCan("Analyst", a));
    const operatorTierOnly = ["cancel_remediation", "resolve_fallback", "bulk_remediation"]
      .filter((a) => roleCan("Analyst", a));
    expect(analystTier.length, "the Analyst tier is not Analyst-wide").toBe(6);
    expect(operatorTierOnly, "an Analyst may take an Operator-only action — the too-wide direction").toEqual([]);
    expect(roleCan("Auditor", "approve"), "a read-only role may approve — the too-narrow direction").toBe(false);
  });

  for (const role of ROLES) {
    it(`as ${role}: every one of the eight actions is live or refused, and the refusal names ITS OWN minimum`, async () => {
      const h = await mountAs(role);
      const tree = h.tree();

      /* POSITIVE CONTROL 1: the page painted its own fixture. Without it,
         "no control was offered" and "the control was refused" are the same
         sentence, and the whole matrix below would be satisfied by a page
         that threw on line 1 of its effect. */
      expect(treeHasText(tree, new RegExp(HOST)), "the queue painted no host").toBe(true);
      expect(treeHasText(tree, new RegExp(TARGET.replace(/\./g, "\\."))), "the queue painted no task target").toBe(true);

      /* POSITIVE CONTROL 2, per action: the control IS on the tree. */
      const painted = [...new Set(controlNamesOn(tree))];
      for (const row of ACTIONS) {
        expect(controlNamedAll(tree, row.control).length, `the queue drew no "${row.control}" control (painted: ${painted.join(" | ")})`)
          .toBeGreaterThan(0);
      }

      /* THE CLAIM: live iff the table permits, and the refusal sentence
         carries that action's OWN minimum, not a neighbouring one's. */
      for (const row of ACTIONS) {
        for (const el of controlNamedAll(tree, row.control)) {
          const permitted = roleCan(role, row.action);
          if (permitted) {
            expect(isDisabled(el), `${role} may ${row.action}, so "${row.control}" is drawn disabled`).toBe(false);
            continue;
          }
          expect(isDisabled(el), `${role} may NOT ${row.action}, so "${row.control}" must be drawn disabled`).toBe(true);
          const why = drawnReason(tree, el);
          expect(why, `"${row.control}" is refused with nothing to read`).not.toBe("");
          expect(isRoleOnlyRefusal(why), `"${row.control}" is explained by a role alone: ${why}`).toBe(false);
          expect(why, `"${row.control}" does not carry the table's minimum (${minRoleFor(row.action)}): ${why}`)
            .toContain(`Requires the ${minRoleFor(row.action)} role`);
          expect(why, `"${row.control}" does not name the reader: ${why}`).toContain(`you are signed in as ${role}`);
          expect(why, `"${row.control}" is explained by a sentence about a DIFFERENT action: ${why}`)
            .toMatch(new RegExp(`^${row.control.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}:`));
        }
      }

      /* And no refusal is drawn for a permission the reader ALREADY has.
         `capabilityFor` returns `reason: ""` while an action is allowed, so
         a sentence naming one of this role's own actions would be the defect
         `rbac.tsx` exists to prevent: a refusal beside a working control.
         The refusal head is `<Control>: <does>`, and an informational tooltip
         carries the bare control name, so the two are told apart by shape
         rather than by guessing. */
      const said = allTooltipTexts(tree);
      for (const row of ACTIONS) {
        if (!roleCan(role, row.action)) continue;
        const head = new RegExp(`^${row.control.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}:`);
        expect(said.filter((s) => head.test(s)), `${role} may ${row.action}, and the page still draws a refusal for it`).toEqual([]);
      }

      /* The sentence is EXPLAINED, not merely present: nothing disabled on
         this page may be unexplained, per the shared model. */
      expect(unexplainedControls(tree, CONTROLS), "a disabled queue control has no reachable reason").toEqual([]);
    });
  }

  it("MIXED TIER: an Analyst gets a LIVE Dispatch now and a REFUSED Cancel task, because the row offers both", async () => {
    const h = await mountAs("Analyst");
    const tree = h.tree();

    // …and the Analyst is refused SOMETHING here, so the live Dispatch below
    // is not "everything is enabled on this page".
    const cancels = controlNamedAll(tree, "Cancel task");
    expect(cancels.length, "no Cancel task control on the dispatched row").toBeGreaterThan(0);
    for (const el of cancels) {
      expect(isDisabled(el), "an Analyst may not cancel live remediation, so Cancel task is LIVE").toBe(true);
    }
    const dispatches = controlNamedAll(tree, "Dispatch now");
    expect(dispatches.length, "no Dispatch now control on the scheduled row").toBeGreaterThan(0);
    for (const el of dispatches) {
      expect(isDisabled(el), "an Analyst MAY dispatch a scheduled task, so Dispatch now is refused").toBe(false);
    }
    // And the mirror-image tier: an Operator's Rollback must be live too,
    // because the route carries no in-route check.
    for (const el of controlNamedAll(tree, "Rollback")) {
      expect(isDisabled(el), "an Analyst may roll back; Rollback is drawn disabled").toBe(false);
    }
  });

  it("an Auditor is refused every action, and the sentences are not one sentence", async () => {
    const h = await mountAs("Auditor");
    const tree = h.tree();
    expect(treeHasText(tree, new RegExp(HOST)), "the queue painted no host for an Auditor").toBe(true);
    const reasons = ACTIONS
      .map((row) => ({ row, why: drawnReason(tree, controlNamed(tree, row.control)) }))
      .filter((r) => r.why !== "");
    // POSITIVE CONTROL: the refused role really was refused everything.
    expect(reasons.length, `only ${reasons.length} of ${ACTIONS.length} actions carried a refusal`).toBe(ACTIONS.length);
    // "Requires Operator role" on six Analyst+ actions AND on two Operator+
    // ones is the defect: a read-only operator learns nothing about which
    // role would help, and eight identical sentences teach a screen reader
    // nothing at all.
    const distinct = new Set(reasons.map((r) => r.why));
    expect(distinct.size, `${reasons.length} refusals in only ${distinct.size} distinct sentences: ${[...distinct].join(" | ")}`)
      .toBeGreaterThan(1);
    for (const { row, why } of reasons) {
      expect(why, `"${row.control}" carries no minimum`).toContain(`Requires the ${minRoleFor(row.action)} role`);
    }
    // And every informational tooltip on the page still announces something,
    // cross-checked against a count taken by a different walk.
    const targets = informationalTargets(tree, CONTROLS);
    const independently = countTriggers(tree);
    expect(targets.length, `the sweep saw ${targets.length} targets but an independent walk found ${independently}`).toBe(independently);
    for (const t of targets) expect(t.pageKind, `"${t.name}" is named but its explanation is ${t.pageKind}`).toBe("text");
  });

  it("the bulk bar is gated on POST /remediations/bulk (Operator+), not on `approve` (Analyst+)", async () => {
    // The defect's clearest single case: an Analyst was handed four live bulk
    // buttons, and the endpoint answers 403 `Operator+ required for bulk
    // remediation ops` for all four.
    const analyst = await mountAs("Analyst");
    expect(treeHasText(analyst.tree(), new RegExp(TARGET.replace(/\./g, "\\."))), "the queue painted no task target").toBe(true);
    // POSITIVE CONTROL 1: the bar is NOT drawn while nothing is selected, for
    // any role. So the selection below is what makes it appear, and its
    // absence here is a fact about the selection rather than about the gate.
    expect(controlNamed(analyst.tree(), "Bulk actions"), "the bulk bar is drawn with nothing selected").toBeNull();

    selectAllOnPage(analyst);
    await pump(analyst);
    // The bar is judged INSIDE the selection strip, because the queue rows
    // draw controls with the same three names and two of those are live for an
    // Analyst. See `selectionStrip`.
    const bar = selectionStrip(analyst);
    const refusedBar = drawnReason(bar, controlNamed(bar, "Bulk actions"));
    expect(refusedBar, "an Analyst was offered the bulk bar as live controls").toMatch(/Requires the Operator role/);
    expect(refusedBar, "the bulk refusal does not name the action").toMatch(/^Bulk actions: /);
    // `POST /remediations/bulk` is ONE capability, so the refused shape
    // replaces the bar rather than greying four buttons: an Analyst must not
    // be able to press any verb of it.
    for (const verb of ["Approve", "Reject", "Dispatch", "Delete"]) {
      expect(controlNamedAll(bar, verb).length, `an Analyst can still press a bulk "${verb}"`).toBe(0);
    }
    analyst.unmount();

    const op = await mountAs("Operator");
    expect(treeHasText(op.tree(), new RegExp(TARGET.replace(/\./g, "\\."))), "the queue painted no task target for an Operator").toBe(true);
    selectAllOnPage(op);
    await pump(op);
    // POSITIVE CONTROL 2: the permitted role really is offered the bar, so
    // the refusal above is not a page that never draws it.
    const opBar = selectionStrip(op);
    expect(controlNamed(opBar, "Bulk actions"), "an Operator is still shown the refused bar").toBeNull();
    for (const verb of ["Approve", "Reject", "Dispatch", "Delete"]) {
      const els = controlNamedAll(opBar, verb);
      expect(els.length, `an Operator's bulk bar drew no "${verb}" button`).toBe(1);
      expect(isDisabled(els[0]), `an Operator may run a bulk ${verb}`).toBe(false);
    }
  });
});

function controlNamesOn(tree: unknown): string[] {
  return controlsIn(tree, CONTROLS).map((el) => accessibleName(el));
}

describe("FE-040 — the mapping the matrix rests on", () => {
  it("every action the matrix names exists in MIN_ROLE_FOR", () => {
    for (const action of [...ACTIONS.map((a) => a.action), "bulk_remediation"]) {
      expect(MIN_ROLE_FOR[action], `${action} is not in PERM_MAP; the page cannot be gated on a key the table does not have`).toBeTruthy();
    }
  });
  it("the eight controls are eight DIFFERENT rows, so no single predicate can answer for them all", () => {
    const keys = new Set(ACTIONS.map((a) => a.action));
    expect(keys.size, `only ${keys.size} distinct PERM_MAP keys for ${ACTIONS.length} actions`).toBe(ACTIONS.length);
  });
});
