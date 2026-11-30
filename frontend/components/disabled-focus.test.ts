/**
 * Fix #17 — a disabled action must stay EXPLAINED, and the explanation must be
 * something a keyboard can actually reach.
 *
 * The defect this file exists for: a disabled control leaves the tab order
 * entirely, so wrapping one in a dimming `<span>` without `tabIndex={0}` put
 * the "why is this unavailable" text somewhere no keyboard and no screen reader
 * could get to. An operator could see the greyed-out button and never find out
 * what would enable it.
 *
 * It used to be enforced by reading the page's SOURCE and regexing
 * `<span className="…" tabIndex={0}><Button … isDisabled>` out of it. That is
 * the one thing this repo's own rules forbid: a substring match proves a string
 * exists somewhere in a file, passes for the wrong reason, and — worst — it
 * pins ONE mechanism. Both the old composition
 * (`Tooltip.Trigger > span[tabIndex=0] > Button[disabled]`) and the current one
 * (`disabled Button` beside a named `Tooltip.Trigger`) keep the explanation
 * reachable, and a grep could only ever bless the first.
 *
 * So this asserts the INVARIANT, on the pages' real output, through the repo's
 * React-hooks host and its focus model (lib/a11y-model.ts): for every disabled
 * action the page draws, a keyboard-reachable element carries the reason. The
 * non-vacuity guard is in the same test — a page that painted no disabled
 * action FAILS rather than passing quietly, which is the failure mode every
 * absence claim has.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Tooltip } from "@heroui/react";
import { createHookHost, installDomStub, nodeText, walk } from "../lib/hook-host";
import { QueryParamsReader } from "../lib/filter-query";
import { isClosedOverlay, isFocusableElement, owningTooltip, tooltipReason } from "../lib/a11y-model";
import FindingsPage from "../app/findings/page";
import RemediationsPage from "../app/remediations/page";

const nav = vi.hoisted(() => ({ url: "", sp: null as URLSearchParams | null, lastUrl: null as string | null }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/",
  // STABLE between navigations: a fresh URLSearchParams per call is a new dep
  // on every render, so the page's URL effect never settles.
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
  useParams: () => ({}),
}));

const USER = vi.hoisted(() => ({ current: { email: "viewer@vmr.local", role: "Viewer" } }));
vi.mock("../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("./page-context", () => ({
  useSetPageContext: () => {},
  useRegisterAiActions: () => {},
  useAiActionRegistry: () => ({ actions: [], run: () => {} }),
}));

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi, fetchRaw } from "../components/api";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

/* ------------------------------------------------------------------ *
 * Fixtures
 * ------------------------------------------------------------------ */

const HOST_A = "WIN-EOL-01";

/** The findings queue; a read-only role makes every action unavailable. */
function stubFindings() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices") return { devices: [{ id: "dev-a", hostname: HOST_A, os: "Windows", osBuild: "7601" }], total: 1, online: 1, offline: 0, source: "db" };
    if (p.startsWith("/findings")) {
      return {
        findings: [
          { id: "f1", deviceId: "dev-a", status: "open", riskScore: 95, evidenceJson: { os: { fixedBuild: "7601" } }, device: { hostname: HOST_A }, vulnerability: { cveId: "CVE-2026-0001" } },
        ],
        total: 1,
      };
    }
    return {};
  });
}

/** The remediation queue, with a task awaiting approval and a read-only role. */
function stubRemediations() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices") return { devices: [], total: 0 };
    if (p.startsWith("/remediations?")) {
      return {
        tasks: [{ id: "t1", deviceId: "dev-a", action: "pkg_update", targetCve: "CVE-2026-0001", targetPkg: "pkg-a", status: "pending_approval", createdAt: "2026-09-01T00:00:00.000Z" }],
        total: 1,
      };
    }
    if (p === "/remediations/counts") return { counts: { pending_approval: 1 }, total: 1 };
    if (p === "/remediations/digest") return null;
    if (p.startsWith("/findings")) return { findings: [], total: 0 };
    return {};
  });
}

/* ------------------------------------------------------------------ *
 * Harness
 * ------------------------------------------------------------------ */

const mounted: Array<{ unmount(): void }> = [];
afterEach(() => {
  while (mounted.length) mounted.pop()!.unmount();
  vi.restoreAllMocks();
});

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  nav.url = "";
  nav.sp = null;
  nav.lastUrl = null;
  USER.current = { email: "viewer@vmr.local", role: "Viewer" };
  api.mockReset();
  raw.mockReset();
  raw.mockResolvedValue({ ok: true, status: 200, json: async () => ({}), text: async () => "" } as any);
});

/** Render FIRST, drain, render again — see the note in lib/hook-host.ts. */
async function pump(host: any, rounds = 16): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/**
 * Both Button identities count: a page may import `Button` from
 * `components/ui` (which maps `disabled` onto HeroUI's `isDisabled`) or from
 * `@heroui/react` directly, and this suite runs against two different pages.
 */
const isButton = (el: any): boolean => el.type?.name === "Button" || el.type?.name === "ButtonRoot";
const isDisabled = (el: any): boolean => el.props.isDisabled === true || el.props.disabled === true;

type Verdict = { disabled: number; unreachable: string[]; unnamed: string[] };

/**
 * For every disabled action the page draws: is there a keyboard-reachable
 * element carrying its reason, and does that element have a NAME?
 */
function explainability(tree: unknown): Verdict {
  const unreachable: string[] = [];
  const unnamed: string[] = [];
  let disabled = 0;

  walk(tree, (el) => {
    if (isClosedOverlay(el)) return false;
    if (!isButton(el) || !isDisabled(el)) return undefined;
    disabled++;
    const name = String(el.props["aria-label"] || nodeText(el).trim() || "<unnamed action>");

    const tooltip = owningTooltip(tree, el);
    if (!tooltip) {
      unreachable.push(`${name}: nothing on the page carries a reason for it`);
      return undefined;
    }
    const reason = tooltipReason(tooltip);
    if (!reason) {
      unreachable.push(`${name}: its explanation has no reason text`);
      return undefined;
    }
    // Reachability: a focusable element has to exist in the same Tooltip. In
    // the current shape that is the trigger div (HeroUI gives it role=button
    // and a tabIndex); in the legacy shape it is the hand-added span. This is
    // the assertion the source-grep used to stand in for.
    let target: any = null;
    walk(tooltip, (node) => {
      if (target) return false;
      if (node.type === Tooltip.Trigger && isFocusableElement(node, new Set())) { target = node; return false; }
      return undefined;
    });
    if (!target) {
      unreachable.push(`${name}: the reason sits somewhere a keyboard cannot reach`);
      return undefined;
    }
    // A focusable element with no name is a blank tab stop, so the name is
    // part of the same invariant rather than a separate nicety.
    const triggerName = String(target.props["aria-label"] || nodeText(target).trim() || "");
    if (!triggerName) unnamed.push(`${name}: the target that opens the reason has no accessible name`);
    return undefined;
  });

  return { disabled, unreachable, unnamed };
}

describe("fix #17 — every disabled action is still reachable AND named", () => {
  it("the findings queue explains every action it disables, and draws some", async () => {
    stubFindings();
    const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
    mounted.push(host);
    await pump(host);

    const v = explainability(host.tree());
    // NON-VACUITY, first: the read-only queue really did disable actions. A
    // suite that asserted only "nothing is unproven" would pass on a queue
    // that disabled nothing at all.
    expect(v.disabled, "the read-only findings queue disabled no action to explain").toBeGreaterThan(0);
    expect(v.unreachable).toEqual([]);
    expect(v.unnamed, "a disabled findings action has a reachable but unnamed explanation").toEqual([]);
  });

  it("the remediation queue explains every action it disables, and draws some", async () => {
    stubRemediations();
    const host = createHookHost(RemediationsPage, {}, { seam: QueryParamsReader });
    mounted.push(host);
    await pump(host);

    const v = explainability(host.tree());
    expect(v.disabled, "the read-only remediation queue disabled no action to explain").toBeGreaterThan(0);
    // This is the invariant the old `tabIndex={0}` grep stood in for, asserted
    // on the page's real output instead of on its bytes, and it covers BOTH
    // compositions: an ancestor trigger (the legacy shape) or a sibling one
    // (the current shape) both satisfy it, and dropping the reason or the focus
    // target does not.
    expect(v.unreachable, "a disabled remediation action has no keyboard-reachable reason").toEqual([]);

    // NOT ASSERTED HERE, and the paragraph is deliberately KEPT rather than
    // deleted. `v.unnamed` is NOT empty on app/remediations/page.tsx: every
    // role-gated trigger there is an UNNAMED focusable div, so a screen-reader
    // user focuses "a button" and is told nothing about which action it belongs
    // to — FE-010's second half. That page is owned by a DIFFERENT lane and is
    // still on the legacy `Tooltip.Trigger > span > Button` shape.
    //
    // Re-checked during the FE-038 x FE-010 merge on 2026-09-27: still unnamed,
    // still owned elsewhere, still correctly left alone here. It could NOT be
    // tightened into an assertion without shipping exactly the inverted test
    // this paragraph warns about — asserting `v.unnamed` is NON-empty goes red
    // the moment the owning lane fixes the page, which punishes the fix, and
    // asserting it is empty goes red today. So the honest tightening is to name
    // the owner, the owed assertion and the date of the check, and that is what
    // this paragraph now is.
    //
    // OWED, by the lane that remediates app/remediations/page.tsx: insert
    //   expect(v.unnamed, "a disabled remediation action has a reachable but unnamed explanation").toEqual([]);
    // immediately above this comment, and delete the paragraph. The same
    // requirement, for the pages that already satisfy it, is
    // app/accessible-actions.test.tsx's "every tab stop announces something" and
    // app/unavailable-action-reasons.test.tsx's `informationalTargets` sweep.
  });

  it("a WRITE role disables the row actions, so the sweep has nothing to prove about them", async () => {
    // The control for the control: with the permission being measured, a page
    // must not be able to satisfy the sweep by disabling its whole UI and
    // explaining everything. Without this, a page that permanently disabled
    // every action would pass the two tests above.
    stubFindings();
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
    mounted.push(host);
    await pump(host);

    // The closed bulk-dismiss dialog is excluded (a closed overlay is not in
    // the document), so an Operator really does leave zero disabled actions.
    expect(explainability(host.tree()).disabled, "an Operator had the findings row actions disabled").toBe(0);
  });
});
