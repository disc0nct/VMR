/**
 * FE-010, the rest of the console — an unavailable or informational action says
 * WHICH action and WHAT it would do, not just which role may take it.
 *
 * ── The defect ───────────────────────────────────────────────────────────
 *
 * Ten controls across these pages refused with two words: "Requires Operator+"
 * / "Requires Analyst+". A role is a fact about the READER, not a reason. A
 * screen-reader user focusing a Verify button, a Roll back button and a
 * Dispatch button heard three variations of the same non-answer and learned
 * nothing about what any of them would have done to the host. `rbac.tsx` now
 * composes ONE refusal sentence that leads with the action and its consequence;
 * this file is the gate that keeps every page using it.
 *
 * Two quieter halves of the same finding, both only visible in the rendered
 * tree, which is why a source grep never finds them:
 *
 *   - HeroUI's `Tooltip.Trigger` renders its OWN `div role="button"` with a
 *     tabIndex (@heroui/react/dist/components/tooltip/tooltip.js). A trigger
 *     that wraps nothing and is NAMED NOTHING is a blank tab stop. The audit
 *     log, the evidence diff and the fleet-status chips had four, five and
 *     three of those. `lib/a11y-model.ts` reads them off the tree.
 *   - A DISABLED control that is itself the Tooltip's trigger — the shape
 *     `unavailable-action.tsx` documents as correct for an ENABLED control —
 *     fires no pointer event and takes no focus, so HeroUI never opens the
 *     explanation it is the trigger for. The policies "Create policy" button
 *     and the EOL "Export CSV" button were both in that state.
 *
 * ── Why none of these assertions can pass vacuously ──────────────────────
 *
 * Every test opens with a POSITIVE CONTROL observed on the SAME tree it then
 * makes an absence claim about:
 *
 *   - the page painted its own fixture text, read out of the rendered tree;
 *   - the sweep is cross-checked against the number of `Tooltip.Trigger`
 *     elements actually in that tree, so a shrinking target list cannot hide
 *     a page that stopped drawing its explanations;
 *   - for every page with unavailable actions, each one is named, found in the
 *     tree, and confirmed DISABLED before anything is claimed about it — and
 *     for the pages with none, the count is asserted to be zero, so "nothing
 *     is wrong" is never a vacuous pass;
 *   - for the derived sentences, the SAME `capabilityFor`/`reasonText` call is
 *     asserted to produce the right text in the same body.
 *
 * None of these holds of a page that threw before its first render, of a
 * fixture that painted no rows, or of a tree that came back empty.
 *
 * ── Why the table sweep iterates the GATE ────────────────────────────────
 *
 * It used to iterate `Object.keys(ACTION_DOES)` — the human-readable
 * description of what each action does, which is NOT the gate. The gate is
 * `PERM_MAP`, and a capability that has a row there and no row in ACTION_DOES
 * is exactly the drift this file exists to prevent: `actionDoes` then answers
 * its fallback, "changes the fleet — see the <action> action", so the console
 * tells a reader the action would change the fleet and nothing else.
 *
 * That was not hypothetical. `posture_remediate` and the four `view_*` page
 * gates were all in that state, and the Posture page is LIVE: every refused
 * control on it painted the fallback sentence. Nor could the sweep see a clause
 * for a capability that does not exist — a fabricated `not_a_real_capability`
 * row in both tables left this whole gate green at 60 files / 905 tests. The
 * sweep now iterates `MIN_ROLE_FOR` (derived from PERM_MAP), the coverage test
 * set-compares both tables against it in BOTH directions, and a self-test
 * proves the comparison notices a hole and an orphan on the live tables.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Link from "next/link";
import { Button as HeroButton, Switch, Table, Tooltip } from "@heroui/react";
import { ACTION_DOES, ACTION_LABEL, MIN_ROLE_FOR, capabilityFor, isRoleOnlyRefusal, minRoleFor, roleCan } from "../components/rbac";
import * as a11y from "../lib/a11y-model";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../lib/hook-host";
import { QueryParamsReader } from "../lib/filter-query";
import { reasonText } from "../lib/unavailable-action";
import { Button as UiButton } from "../components/ui";

/* ------------------------------------------------------------------ *
 * Shared mocks — the harness has no context tracking and no network.
 * Identical to app/accessible-actions.test.tsx, including the STABLE
 * searchParams: a fresh URLSearchParams per call is a new dep on every
 * render, so the page's URL effect never settles and every count below
 * would read 0 on an unpainted page.
 * ------------------------------------------------------------------ */

const nav = vi.hoisted(() => ({ url: "", sp: null as URLSearchParams | null, lastUrl: null as string | null, deviceId: "dev-1" }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/",
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
  useParams: () => ({ id: nav.deviceId }),
}));

const USER = vi.hoisted(() => ({ current: { email: "viewer@vmr.local", role: "Viewer" } }));
vi.mock("../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {}, can: (a: string) => roleCan(USER.current.role, a) }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../components/page-context", () => ({
  useSetPageContext: () => {},
  useRegisterAiActions: () => {},
  useAiActionRegistry: () => ({ actions: [], run: () => {} }),
}));

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi, fetchRaw } from "../components/api";
import Dashboard from "./page";
import FindingsPage from "./findings/page";
import AuditPage from "./audit/page";
import DevicesPage, { QueryReader as DevicesQueryReader } from "./devices/page";
import DevicePage from "./devices/[id]/page";
import PoliciesPage from "./policies/page";
import SettingsPage, { Toggle as SettingsToggle } from "./settings/page";
import EolPage from "./eol/page";
import { EvidenceDiff } from "../components/evidence-diff";
import { EnrollWizard } from "../components/enroll-wizard";
import { DeleteDeviceButton } from "../components/delete-device";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

/* ------------------------------------------------------------------ *
 * Fixtures — the shapes the backend actually sends
 * ------------------------------------------------------------------ */

const HOST_A = "WIN-EOL-01";
const HOST_B = "LIN-EOL-02";
const CVE_A = "CVE-2026-0001";
const CVE_B = "CVE-2026-0002";

const device = (id: string, hostname: string) => ({
  id,
  hostname,
  os: "Windows",
  osVersion: "2012 R2",
  osBuild: "7601",
  group: "fleet",
  lastHeartbeat: "2026-09-26T00:00:00.000Z",
  lifecycle: { state: "eol", daysSinceEol: 210, osBuild: "7601" },
});

const finding = (id: string, cve: string, over: Record<string, unknown> = {}) => ({
  id,
  deviceId: "dev-a",
  status: "open",
  riskScore: 95,
  evidenceJson: { os: { fixedBuild: "7601", fullBuild: "7600" } },
  device: { hostname: HOST_A, os: "windows", osBuild: "7601" },
  vulnerability: { cveId: cve, cvss: 9.8, description: "remote code execution" },
  ...over,
});

function ok<T>(v: T) { return { ok: true, status: 200, json: async () => v, text: async () => JSON.stringify(v) } as any; }

/** Dashboard + the EOL page: the same lifecycle reads. */
function stubLifecycle(devices?: any[], exceptions: any[] = []) {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p === "/devices") return devices
      ? { devices, total: devices.length, online: devices.filter((d) => d.online !== false).length, offline: devices.filter((d) => d.online === false).length, source: "db" }
      : { devices: [device("dev-a", HOST_A), device("dev-b", HOST_B)], total: 2, online: 1, offline: 1, source: "db" };
    if (p.startsWith("/lifecycle/summary")) return { fleetPctEol: 100, meanDaysPastEol: 210, kevOnEol: 0, exceptionCoverage: 0, byState: { eol: 2 }, generatedAt: "2026-09-26T00:00:00.000Z" };
    if (p.startsWith("/lifecycle/horizons?within=")) return [];
    if (p === "/lifecycle/exceptions") return { exceptions };
    if (p === "/lifecycle/feed") return { updatedAt: "2026-09-26T00:00:00.000Z", status: "ok", detail: "ok", rows: 0, products: {}, staleProducts: [], runId: "lf_0" };
    if (p.startsWith("/findings")) return { findings: [finding("f1", CVE_A)], total: 1 };
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    return {};
  });
}

/** The findings queue. */
function stubFindings() {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p === "/devices") return { devices: [device("dev-a", HOST_A)], total: 1, online: 1, offline: 0, source: "db" };
    if (p.startsWith("/findings")) return { findings: [finding("f1", CVE_A), finding("f2", CVE_B, { evidenceJson: { os: { fixedBuild: "*" }, pkg: {} } })], total: 2 };
    if (p.startsWith("/lifecycle/summary")) return { fleetPctEol: 0, meanDaysPastEol: 0, kevOnEol: 0, exceptionCoverage: 0, byState: {}, generatedAt: "2026-09-26T00:00:00.000Z" };
    if (p.startsWith("/lifecycle/horizons?within=")) return [];
    return {};
  });
}

/** The audit log — one event whose payload can be expanded. */
function stubAudit() {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p === "/audit/verify") return { valid: true, length: 1, degraded: false, brokenAt: null, reason: null };
    if (p.startsWith("/audit")) return {
      events: [{ id: "e1", action: "finding.triaged", actorId: "operator@vmr.local", targetType: "finding", targetId: CVE_A, createdAt: "2026-09-26T00:00:00.000Z", hashChain: "abc123def4567890", beforeJson: { status: "open" }, afterJson: { status: "triaged" } }],
      total: 1,
    };
    return {};
  });
}

/** The fleet list, with one host carrying every informational chip. */
function stubDevices() {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p.startsWith("/devices")) return {
      devices: [{ ...device("dev-a", HOST_A), online: true, heartbeatAgeSeconds: 4, provisionHealth: { kind: "winget", consecutiveFailures: 3 }, pendingReboot: { flag: true, since: "2026-09-25T00:00:00.000Z" } }],
      total: 1, online: 1, offline: 0,
    };
    return {};
  });
}

/** One device's detail page. */
function stubDevice() {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p === "/devices/dev-1") return { id: "dev-1", hostname: HOST_A, os: "Windows", osBuild: "10.0.19045", online: true, lastHeartbeat: "2026-09-26T00:00:00.000Z" };
    if (p.startsWith("/devices/dev-1/posture")) return null;
    if (p.startsWith("/posture/devices/")) return { audits: [] };
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    if (p.startsWith("/findings?")) return { findings: [finding("f1", CVE_A)], total: 1 };
    if (p.startsWith("/agent/evidence")) return null;
    return {};
  });
}

/** The policies console. */
function stubPolicies() {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p === "/policies") return { policies: [{ id: "pol1", name: "Weekend freeze", type: "maintenance_window", enabled: true, configJson: { group: "servers" } }] };
    return {};
  });
}

/** The settings console. */
function stubSettings() {
  api.mockImplementation(async (p0: string) => {
    const p = String(p0);
    if (p === "/settings") return { settings: { auto_remediation_enabled: "true", kev_two_approvals: "true", maintenance_windows: "true" } };
    if (p === "/agent/managers/manifest") return { winget: { version: "1.2.3", sizeBytes: 10 } };
    if (p === "/agent/packages/manifest") return { retained: true, apps: {} };
    if (p.includes("trivy")) return { stagedVersion: "0.60.0", dbSeed: { sizeBytes: 1024, modifiedAt: "2026-09-01T00:00:00.000Z" }, binaries: {}, latest: null, updateAvailable: false };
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
  nav.deviceId = "dev-1";
  USER.current = { email: "viewer@vmr.local", role: "Viewer" };
  api.mockReset();
  raw.mockReset();
  raw.mockResolvedValue(ok({}));
});

const mount = (Component: any, props: any = {}, seam: unknown = QueryParamsReader): any => {
  const host = createHookHost(Component, props, { seam });
  mounted.push(host);
  return host;
};

/**
 * Render FIRST so effects run and their reads start, THEN drain microtasks,
 * THEN render again so the resolved state is painted.
 *
 * Draining before the first render waits on a chain that has not begun, and
 * every count below then reads 0 — which is how a whole file of "the control is
 * not in the tab order" assertions goes green over a page that painted nothing.
 * A COUNT of drains, never a duration.
 */
async function pump(host: any, rounds = 16): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

const CONTROLS: ReadonlySet<unknown> = new Set<unknown>([UiButton, HeroButton, Link, Switch]);
const { accessibleName, controlsIn, isDisabledElement, owningTooltip, tabOrder, tooltipReason, unexplainedControls, informationalTargets } = a11y;

type Reason = { action: string; reason: string };

/**
 * Every disabled control the page drew, with the reason that explains it —
 * read off the tree, so the per-page tests assert on one uniform shape instead
 * of each re-deriving `owningTooltip`/`tooltipReason`.
 */
function reasonsOn(tree: unknown): Reason[] {
  const out: Reason[] = [];
  for (const el of controlsIn(tree, CONTROLS)) {
    if (!isDisabledElement(el)) continue;
    const tip = owningTooltip(tree, el);
    if (!tip) continue;
    out.push({ action: accessibleName(el), reason: tooltipReason(tip) });
  }
  return out;
}

/** The refusal filed under a control name (prefix match, so a subject is fine). */
function reasonFor(tree: unknown, controlName: string): Reason | null {
  return reasonsOn(tree).find((r) => r.action === controlName || r.action.startsWith(controlName)) ?? null;
}

/** How many `Tooltip.Trigger` elements the page really drew. */
function triggerCount(tree: unknown): number {
  let n = 0;
  walk(tree, (el) => { if (el.type === Tooltip.Trigger) n++; return undefined; });
  return n;
}

/**
 * An INDEPENDENT count of focusable non-controls, written from the primitives
 * rather than by calling `informationalTargets`.
 *
 * This is the non-vacuity cross-check for the sweep: if the two disagree, the
 * sweep is silently skipping something. `informationalTargets` is the thing
 * under test, so counting with it would be circular.
 */
function rawFocusableNonControls(tree: unknown, controlTypes: ReadonlySet<unknown>): number {
  let n = 0;
  walk(tree, (el) => {
    if (a11y.isClosedOverlay(el)) return false;
    if (a11y.isDisabledElement(el)) return undefined;
    if (controlTypes.has(el.type)) return undefined;
    if (el.type === Tooltip.Trigger) n++;
    return undefined;
  });
  return n;
}

/**
 * An INDEPENDENT count of focusable wrappers that contain a control, written
 * from the primitives rather than by calling `nestedControlOffenders`.
 *
 * The same non-vacuity cross-check the `informationalTargets` sweep uses, and
 * it earns its place: the per-page sweep below asserted "no disabled control
 * is unexplained" across eight routes, but the COMPOSITION half of FE-010 —
 * no control nested inside a focusable wrapper — was only ever checked on four
 * hand-picked components. Re-adding the pre-fix shape
 * `<Tooltip.Trigger><span tabIndex={0}><Button disabled/></span>` to the
 * findings page's bulk bar left all 41 tests in this file green, because a
 * Tooltip with a `Tooltip.Content` beside it is a perfectly good explanation
 * and the sweep had no opinion about the wrapper.
 */
function rawNestedControlCount(tree: unknown, controlTypes: ReadonlySet<unknown>): number {
  let n = 0;
  walk(tree, (el) => {
    if (a11y.isClosedOverlay(el)) return false;
    const wrapper = el.type === Tooltip.Trigger
      || (typeof el.props.tabIndex === "number" && el.props.tabIndex >= 0);
    if (!wrapper) return undefined;
    let inner = 0;
    walk(el, (node) => {
      if (node === el) return undefined;
      if (controlTypes.has(node.type)) inner++;
      return undefined;
    });
    n += inner;
    return undefined;
  });
  return n;
}

/** A significant word the reason must share with the control it explains. */
function namesTheAction(action: string, reason: string): boolean {
  const said = reason.toLowerCase();
  return action.toLowerCase().split(/[^a-z0-9+]+/).filter((w) => w.length > 3).some((w) => said.includes(w));
}

/**
 * The keys of `keys` that `table` does not cover — the WHOLE of the
 * label/clause coverage claim, as one expression.
 *
 * It is a named function rather than an inline `filter` because a comparison
 * that reports [] for everything would make "nothing is uncovered" true
 * forever, and that is the failure this file already shipped once: the sweep
 * iterated ACTION_DOES and therefore never compared it to PERM_MAP at all. The
 * companion self-test punches a hole in a COPY of the real table and adds a
 * fabricated key, and requires this to notice both.
 */
function uncovered(keys: readonly string[], table: Record<string, unknown>): string[] {
  return keys.filter((k) => !table[k]);
}

/* ------------------------------------------------------------------ *
 * The derived sentence, pinned ONCE, on its own.
 *
 * Every page below depends on this shape, so if the derivation changes the
 * per-page tests should say so once, loudly, here — rather than each of them
 * re-stating the template and drifting.
 * ------------------------------------------------------------------ */

describe("FE-010 — the composed refusal names the action, not just the role", () => {
  it("reads as '<Action>: <consequence>. Requires the <Role> role (…)'", () => {
    // POSITIVE CONTROL: the derivation is exercised for a refused role, so the
    // template below is compared against a sentence that was actually composed
    // rather than against nothing.
    const cap = capabilityFor("Viewer", "delete_policy");
    expect(cap.allowed, "the fixture role must be refused delete_policy").toBe(false);
    expect(cap.reason).toBe(`Delete policy: ${ACTION_DOES.delete_policy}. Requires the Operator role — you are signed in as Viewer.`);
    // And the shape a page gets when the head comes from the control's own
    // name, which is the composition `unavailableAction` uses.
    expect(reasonText("Delete policy Weekend freeze", cap))
      .toBe(`Delete policy Weekend freeze: ${ACTION_DOES.delete_policy}. Requires the Operator role — you are signed in as Viewer.`);
  });

  it("is EMPTY for a permitted role, so a refusal cannot be drawn beside a working control", () => {
    // The invariant FE-010 must not break, asserted on BOTH sides: the permitted
    // role has no sentence at all…
    expect(capabilityFor("Operator", "delete_policy").reason).toBe("");
    expect(capabilityFor("SuperAdmin", "manage_settings").reason).toBe("");
    // …and the refused role's sentence is non-empty, so the two assertions
    // above are not both passing because the composition stopped running.
    expect(capabilityFor("Viewer", "manage_settings").reason.length).toBeGreaterThan(40);
    // Same invariant through the page-shaped composition.
    expect(reasonText("Reset settings", capabilityFor("SuperAdmin", "manage_settings"))).toBe(`Reset settings: ${ACTION_DOES.manage_settings}.`);
    expect(reasonText("Reset settings", capabilityFor("Viewer", "manage_settings"))).toContain("Requires the SuperAdmin role");
  });

  it("the two tables cover PERM_MAP in BOTH directions, so a capability cannot ship uncovered", () => {
    /* WHY THIS IS A SEPARATE TEST, AND WHY IT HAD TO BE ADDED.
     *
     * The sweep below used to iterate `Object.keys(ACTION_DOES)` — the
     * DESCRIPTION table, not the GATE. That made it structurally blind to the
     * one drift this file exists to prevent: a capability in PERM_MAP with no
     * clause, or a clause describing a capability that does not exist. Neither
     * end of that comparison was ever made, and the drift was not
     * hypothetical: PERM_MAP carried five rows (`posture_remediate` and the four
     * `view_*` page gates) that ACTION_DOES did not, and `posture_remediate` is
     * LIVE — the Posture page painted the fallback sentence, "changes the fleet
     * — see the posture remediate action", instead of naming what the action
     * would have done.
     *
     * PROOF THAT THE OLD SWEEP COULD NOT SEE IT (the positive control, run
     * before the fix): add a fabricated capability to ACTION_LABEL and
     * ACTION_DOES with no PERM_MAP row behind it — `not_a_real_capability:
     * "Do a thing nobody can do"` — and the WHOLE frontend gate stayed green,
     * 60 files / 905 tests / exit 0. A description of a permission nobody holds
     * passed every gate in the repo.
     *
     * `MIN_ROLE_FOR` is read rather than PERM_MAP itself because it is DERIVED
     * from PERM_MAP (`Object.fromEntries(Object.entries(PERM_MAP)…)`), so its
     * key set IS the gate's key set by construction and this test cannot fall
     * out of step with a row added to the table.
     */
    const gate = Object.keys(MIN_ROLE_FOR);
    // Direction 1 — the one the old sweep could not see. A capability with no
    // label and no clause degrades to `actionDoes`'s fallback string, and a
    // reader is told the action "changes the fleet".
    expect(uncovered(gate, ACTION_LABEL), "PERM_MAP rows with no operator-facing label").toEqual([]);
    expect(uncovered(gate, ACTION_DOES), "PERM_MAP rows with no consequence clause").toEqual([]);
    // Direction 2 — the fabricated-capability direction the positive control
    // exercised. A label and a clause for a permission nobody holds is a second
    // answer to a question PERM_MAP does not answer. `roleCan` fails it closed
    // so the sentence would never be drawn, but it is still a table row that
    // reads as a permission and is not one.
    expect(uncovered(Object.keys(ACTION_DOES), MIN_ROLE_FOR), "ACTION_DOES describes capabilities PERM_MAP does not grant").toEqual([]);
    expect(uncovered(Object.keys(ACTION_LABEL), MIN_ROLE_FOR), "ACTION_LABEL names capabilities PERM_MAP does not grant").toEqual([]);
  });

  it("SELF-TEST — the coverage comparison sees a gap in either direction, on the LIVE tables", () => {
    /* Without this, the four empty-array expectations above could all be true
     * because the comparison had stopped comparing: a predicate that returned
     * [] for everything would report "nothing uncovered" forever, and that is
     * the exact failure the sweep had already made once. So the comparison is
     * run here against the REAL tables with a hole punched in one and a
     * fabricated capability added to the other — the two mutations the old
     * sweep demonstrably could not see — and required to notice both.
     */
    const gate = Object.keys(MIN_ROLE_FOR);
    // POSITIVE CONTROL: the gate read is not empty and not degenerate, so the
    // mutations below have somewhere to land.
    expect(gate.length, "PERM_MAP exposes no capabilities, so this self-test proves nothing").toBeGreaterThan(10);
    expect(Object.keys(ACTION_DOES).length, "ACTION_DOES is empty, so the orphan direction proves nothing").toBeGreaterThan(10);

    // Direction 1: remove one clause from a COPY and the comparison must name it.
    const holed: Record<string, string> = { ...ACTION_DOES };
    const victim = gate[gate.length - 1];
    delete holed[victim];
    expect(uncovered(gate, holed), "the comparison cannot see a removed consequence clause, so it proves nothing").toEqual([victim]);
    // …and the real table has no such hole, which is the claim under test.
    expect(uncovered(gate, ACTION_DOES), "the live comparison disagrees with itself between these two lines").toEqual([]);

    // Direction 2: the fabricated capability the old sweep swallowed. This is
    // the positive control, re-run as a permanent assertion.
    const fabricated: Record<string, string> = { ...ACTION_DOES, not_a_real_capability: "does a thing nobody can do" };
    expect(uncovered(Object.keys(fabricated), MIN_ROLE_FOR), "the comparison cannot see a clause for a capability that does not exist").toEqual(["not_a_real_capability"]);
    expect(uncovered(Object.keys(ACTION_DOES), MIN_ROLE_FOR), "the live comparison disagrees with itself between these two lines").toEqual([]);
  });

  it("is never role-only, for any action in the table, for any refused role", () => {
    // A table-wide sweep, so a NEW action added to PERM_MAP cannot ship with a
    // reason that names nobody and nothing. The positive control is the count
    // of actions actually exercised — a sweep over an empty table would pass.
    //
    // THE ITERATION IS OVER THE GATE. This was `Object.keys(ACTION_DOES)`, so
    // the sweep's universe was the description table and a PERM_MAP row the
    // description had never heard of was never visited — which is how
    // `posture_remediate` stayed live while painting the fallback sentence. It
    // reads MIN_ROLE_FOR, which rbac.tsx derives from PERM_MAP, so the row set
    // and the sentence set cannot come apart.
    const actions = Object.keys(MIN_ROLE_FOR);
    expect(actions.length, "the gate table is empty, so this sweep proves nothing").toBeGreaterThan(10);
    const roles = ["Analyst", "Auditor", "Viewer", null];
    let refused = 0;
    for (const action of actions) {
      expect(ACTION_LABEL[action], `${action} has no operator-facing label`).toBeTruthy();
      for (const role of roles) {
        const cap = capabilityFor(role, action);
        if (cap.allowed) continue;
        refused++;
        expect(cap.reason, `${action}/${role} refused with nothing`).not.toBe("");
        expect(isRoleOnlyRefusal(cap.reason), `${action}/${role} refused with a role-only sentence: ${cap.reason}`).toBe(false);
        // Names the action: the head carries the operator's word for it.
        expect(cap.reason, `${action}/${role} names no action`).toContain(ACTION_LABEL[action]);
        // Names the consequence: the clause is the table's, verbatim.
        expect(cap.reason, `${action}/${role} says nothing about what the action would do`).toContain(ACTION_DOES[action]);
        // Names the minimum role, and it is the TABLE's minimum, not a literal.
        expect(cap.reason, `${action}/${role} does not carry the table's minimum`).toContain(`Requires the ${minRoleFor(action)} role`);
      }
    }
    // Non-vacuity: the sweep actually exercised refusals, and it exercised them
    // for the newly-covered rows specifically — a table whose new rows were all
    // permitted for these four roles would pass the count on the old rows alone.
    const coveredByThisFix = ["posture_remediate", "view_lifecycle", "view_policies", "view_integrations", "view_settings", "lifecycle_exception"];
    for (const action of coveredByThisFix) {
      expect(actions, `${action} is not in the sweep's universe at all`).toContain(action);
      const cap = capabilityFor("Viewer", action);
      expect(cap.allowed, `${action} is permitted to a Viewer, so the sweep refuses nothing for it`).toBe(false);
      expect(cap.reason, `${action} refused to a Viewer with the fallback sentence`).not.toContain("changes the fleet");
    }
    expect(refused, "the sweep refused nobody, so it proved nothing").toBeGreaterThan(10);
  });

  it("catches the two spellings the console used, and does not flag a real reason", () => {
    // The predicate is the gate, so it gets its own test: it must reject both
    // historical shapes and must NOT reject a sentence that is about the
    // subject, or every genuine "no patch exists" reason would be a false
    // positive and the gate would be switched off.
    expect(isRoleOnlyRefusal("Requires Operator+")).toBe(true);
    expect(isRoleOnlyRefusal("Requires Operator role — you are Viewer")).toBe(true);
    expect(isRoleOnlyRefusal("Requires the SuperAdmin role — you are signed in as TenantAdmin.")).toBe(true);
    expect(isRoleOnlyRefusal("OS upgrade: no patch exists for CVE-2026-0001 — this build is end of life.")).toBe(false);
    expect(isRoleOnlyRefusal("Export CSV: the current view has no end-of-life rows.")).toBe(false);
    expect(isRoleOnlyRefusal("")).toBe(false);
  });

  it("the `reopen` entry the findings queue needed describes a real permission", () => {
    // `reopen` was added to PERM_MAP so the Reopen button's refusal stops being
    // a hand-written string. It must be a REAL entry, or the addition trades
    // one hand-written answer for a wrong one: unknown actions fail closed, so
    // a missing entry would deny a role the route permits.
    expect(minRoleFor("reopen")).toBe("Analyst");
    expect(roleCan("Analyst", "reopen")).toBe(true);
    expect(roleCan("Auditor", "reopen")).toBe(false);
    // And it must not have moved anyone: the findings queue gated Reopen on
    // `can("triage")` before this, so the two must agree for every role.
    for (const role of ["SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"]) {
      expect(roleCan(role, "reopen"), `${role}: reopen and triage must agree`).toBe(roleCan(role, "triage"));
    }
  });
});

/* ------------------------------------------------------------------ *
 * Per page. Every case: positive controls first, then the absence claim.
 * ------------------------------------------------------------------ */

type PageCase = {
  route: string;
  file: string;
  Component: any;
  stub: () => void;
  /**
   * The role this page is probed as. Most are read-only; the audit trail is
   * `view_audit`, which a Viewer does not hold, and the settings page needs a
   * non-SuperAdmin rather than a Viewer for the same reason.
   */
  role: string;
  /** Text only this page's own fixture can put on screen. */
  painted: RegExp;
  /** A control this page really disables, by accessible name. */
  unavailable: string[];
  /** Tooltip targets this page MUST draw, so "none are unnamed" is not vacuous. */
  minTargets: number;
  seam?: unknown;
  props?: any;
};

const CASES: PageCase[] = [
  { route: "/", file: "app/page.tsx", Component: Dashboard, stub: () => stubLifecycle(), role: "Viewer", painted: new RegExp(HOST_A), unavailable: [`Remediate knowledge base for ${CVE_A} on ${HOST_A}`], minTargets: 2 },
  { route: "/findings", file: "app/findings/page.tsx", Component: FindingsPage, stub: stubFindings, role: "Viewer", painted: new RegExp(HOST_A), unavailable: [`Triage ${CVE_A} on ${HOST_A}`, `Remediate knowledge base for ${CVE_A} on ${HOST_A}`], minTargets: 0 },
  { route: "/audit", file: "app/audit/page.tsx", Component: AuditPage, stub: stubAudit, role: "Auditor", painted: new RegExp(CVE_A), unavailable: [], minTargets: 4 },
  { route: "/devices", file: "app/devices/page.tsx", Component: DevicesPage, stub: stubDevices, role: "Viewer", painted: new RegExp(HOST_A), unavailable: [], minTargets: 3, seam: DevicesQueryReader },
  { route: "/devices/[id]", file: "app/devices/[id]/page.tsx", Component: DevicePage, stub: stubDevice, role: "Viewer", painted: new RegExp(HOST_A), unavailable: ["Rescan now", "Rollback", "Reboot", "Refresh", "Snapshot"], minTargets: 1 },
  { route: "/policies", file: "app/policies/page.tsx", Component: PoliciesPage, stub: stubPolicies, role: "Viewer", painted: /Weekend freeze/, unavailable: ["Create policy", "Delete policy Weekend freeze"], minTargets: 0 },
  { route: "/settings", file: "app/settings/page.tsx", Component: SettingsPage, stub: stubSettings, role: "Auditor", painted: /Preview what would be created/, unavailable: ["Reset settings", "Reset fleet data", "Preview what would be created", "Trigger all"], minTargets: 0, seam: SettingsToggle },
  { route: "/eol", file: "app/eol/page.tsx", Component: EolPage, stub: () => stubLifecycle(), role: "Viewer", painted: new RegExp(HOST_A), unavailable: [`Request an exception for ${HOST_A}`], minTargets: 0 },
];

describe("FE-010 — every unavailable action on a page says which action and what it would do", () => {
  for (const c of CASES) {
    it(`${c.route}: no disabled control is unexplained, and none is explained by a role alone`, async () => {
      c.stub();
      USER.current = { email: `${c.role.toLowerCase()}@vmr.local`, role: c.role };
      const host = mount(c.Component, c.props ?? {}, c.seam);
      await pump(host);

      /* ── POSITIVE CONTROL 1: the page painted its OWN fixture. Without it,
         "nothing is unexplained" would be true of a page that threw on line 1
         of its effect, or whose read 404'd and drew an empty state. ───── */
      expect(treeHasText(host.tree(), c.painted), `${c.route}: the page painted nothing recognisable (want ${c.painted})`).toBe(true);

      const tree = host.tree();
      const all = reasonsOn(tree);

      /* ── POSITIVE CONTROL 2, per case. A page that disables nothing has
         nothing to be unexplained about, and saying so must be an ASSERTION
         (this count is zero) rather than a vacuous "no offenders" — otherwise
         a page that stopped gating anything would quietly pass. ────────── */
      if (c.unavailable.length === 0) {
        expect(all, `${c.route}: this case claims the page has no unavailable action, but found ${all.length}`).toEqual([]);
      } else {
        expect(all.length, `${c.route}: the page disabled nothing to explain`).toBeGreaterThan(0);
        for (const want of c.unavailable) {
          const el = controlsIn(tree, CONTROLS).find((x) => accessibleName(x) === want);
          expect(el, `${c.route}: no control named "${want}" is on screen (painted: ${controlsIn(tree, CONTROLS).map(accessibleName).slice(0, 12).join(" | ")})`).toBeTruthy();
          expect(isDisabledElement(el!), `${c.route}: "${want}" is drawn but is NOT disabled`).toBe(true);
        }
      }

      /* ── THE CLAIM: nothing disabled is unexplained, and nothing is
         explained by a sentence whose only subject is a role. ───────────── */
      expect(unexplainedControls(tree, CONTROLS), `${c.route} has a disabled control with no reachable reason`).toEqual([]);
      for (const r of all) {
        expect(r.reason, `${c.route}: "${r.action}" is drawn with an EMPTY explanation`).not.toBe("");
        expect(isRoleOnlyRefusal(r.reason), `${c.route}: "${r.action}" is explained by a role alone — "${r.reason}"`).toBe(false);
        // Names the action: the sentence SHARES a significant word with the
        // control it belongs to, which is the shape `unavailableAction`
        // composes (`<control's own name>: <consequence>. …`). "Requires
        // Operator+" shares nothing with any control.
        expect(namesTheAction(r.action, r.reason), `${c.route}: "${r.action}" is explained by "${r.reason}", which names no part of the action`).toBe(true);
      }

      /* ── And no control is nested inside a focusable wrapper. FE-010's other
         half, and it is a SEPARATE claim from the one above: a control that
         has a perfectly good explanation still costs the keyboard two tab
         stops and a phantom `role="button"` when its Tooltip.Trigger wraps it
         instead of sitting beside it. Cross-checked against an independent
         count, so the offender list cannot be short because the scan is. ── */
      const wrappers = a11y.nestedControlOffenders(tree, CONTROLS);
      const independently = rawNestedControlCount(tree, CONTROLS);
      expect(wrappers, `${c.route} nests a control inside a focusable wrapper: ${wrappers.join(", ")}`).toEqual([]);
      expect(wrappers.length, `${c.route}: the composition scan saw ${wrappers.length} nested controls but an independent walk found ${independently}`).toBe(independently);
    });
  }
});

describe("FE-010 — no informational tooltip is a blank tab stop", () => {
  for (const c of CASES) {
    it(`${c.route}: every focusable non-control announces what it explains`, async () => {
      c.stub();
      // A WRITE role wherever the page has one, so the sweep is about the
      // informational chips rather than about the unavailable-action triggers.
      const role = c.role === "Viewer" ? "Operator" : c.role;
      USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
      const host = mount(c.Component, c.props ?? {}, c.seam);
      await pump(host);

      const tree = host.tree();
      /* ── POSITIVE CONTROL 1: this page really did paint. ─────────────── */
      expect(treeHasText(tree, c.painted), `${c.route}: the page painted nothing recognisable`).toBe(true);

      const targets = informationalTargets(tree, CONTROLS);
      /* ── POSITIVE CONTROL 2: the sweep is CROSS-CHECKED against an
         independent count of focusable non-controls, so a shrinking target
         list cannot hide a page that stopped drawing its explanations, and
         each page is held to a floor, so "none are unnamed" over an empty
         list is not what is being claimed. ─────────────────────────────── */
      const independently = rawFocusableNonControls(tree, CONTROLS);
      expect(targets.length, `${c.route}: the sweep saw ${targets.length} focusable non-controls but an independent walk found ${independently} — the sweep is skipping some`).toBe(independently);
      expect(targets.length, `${c.route}: drew ${targets.length} focusable tooltip targets, expected at least ${c.minTargets}`).toBeGreaterThanOrEqual(c.minTargets);

      const unnamed = targets.filter((t) => !t.named);
      expect(unnamed.map((t) => JSON.stringify(t.page)), `${c.route} has a focusable tooltip target that announces nothing`).toEqual([]);

      /* ── And every target carries a real reason, so naming did not replace
         explaining with silence. ───────────────────────────────────────── */
      for (const t of targets) {
        expect(t.page, `${c.route}: the target "${t.name}" is named but explains nothing`).not.toBe("");
      }
    });
  }
});

/* ------------------------------------------------------------------ *
 * The specific findings, named — so a future edit that reverts one of them
 * fails HERE and not only in a sweep.
 * ------------------------------------------------------------------ */

describe("FE-010 — the dashboard's two Remediate buttons each say something different", () => {
  it("one is about a Windows update, the other about dispatching a task", async () => {
    // TWO findings, so BOTH branches of the row's action cell are drawn: an OS
    // finding (which routes through a Windows update) and a package finding
    // (which dispatches a task). One finding only ever exercises one branch,
    // and the whole point of this finding is that the two differ.
    api.mockImplementation(async (p0: string) => {
      const p = String(p0);
      if (p === "/devices") return { devices: [device("dev-a", HOST_A), device("dev-b", HOST_B)], total: 2, online: 1, offline: 1, source: "db" };
      if (p.startsWith("/findings")) return { findings: [finding("f1", CVE_A), finding("f2", CVE_B, { evidenceJson: { packages: [{ name: "openssl" }] }, evidenceKind: "package", evidencePkg: "openssl" })], total: 2 };
      if (p.startsWith("/lifecycle/summary")) return { fleetPctEol: 0, meanDaysPastEol: 0, kevOnEol: 0, exceptionCoverage: 0, byState: {}, generatedAt: "2026-09-26T00:00:00.000Z" };
      if (p.startsWith("/lifecycle/horizons?within=")) return [];
      if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
      return {};
    });
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(Dashboard);
    await pump(host);

    // POSITIVE CONTROL: both rows are on screen…
    expect(treeHasText(host.tree(), new RegExp(HOST_A)), "the dashboard painted no host").toBe(true);
    expect(treeHasText(host.tree(), new RegExp(CVE_A)), "the dashboard painted no OS finding").toBe(true);
    expect(treeHasText(host.tree(), new RegExp(CVE_B)), "the dashboard painted no package finding").toBe(true);
    // …and BOTH refusals are drawn, under the two names their buttons carry.
    // MERGED (FE-038 x FE-010): the KB control's accessible NAME is a merge
    // decision, and the resolved one is Side A's spelled-out
    // "Remediate knowledge base for <cve> on <host>". Two reasons, both about
    // the name rather than the reason: (1) "KB…" puts an ellipsis glyph in an
    // accessible name, and (2) it must be the SAME string the disabled branch
    // draws, which is `unavailableAction({label: "Remediate knowledge base
    // for", subject})` — one name per row action is the FE-010 invariant, and
    // the two branches naming a control differently is the defect. The CLAIM
    // below is unchanged: each refusal is found under its own control's name,
    // and the two sentences differ.
    const kb = reasonFor(host.tree(), `Remediate knowledge base for ${CVE_A} on ${HOST_A}`);
    const direct = reasonFor(host.tree(), `Remediate ${CVE_B} on ${HOST_A}`);
    expect(kb, "the dashboard drew no Remediate KB refusal").toBeTruthy();
    expect(direct, "the dashboard drew no Remediate refusal").toBeTruthy();
    expect(kb!.action, "the KB refusal is filed under the wrong control").toBe(`Remediate knowledge base for ${CVE_A} on ${HOST_A}`);
    expect(direct!.action, "the direct refusal is filed under the wrong control").toBe(`Remediate ${CVE_B} on ${HOST_A}`);

    // The two used to differ ONLY by the word "Operator" while doing completely
    // different things to the host; now each names its own consequence.
    expect(kb!.reason).toMatch(/installs Windows build 7601 on WIN-EOL-01/);
    expect(direct!.reason).toMatch(/dispatches a [A-Za-z ]*task to WIN-EOL-01/);
    expect(kb!.reason).not.toBe(direct!.reason);
    // Both still carry the derived role clause, from the key the gate uses.
    for (const r of [kb!, direct!]) {
      expect(isRoleOnlyRefusal(r.reason), `"${r.reason}" is role-only`).toBe(false);
      expect(r.reason).toContain(`Requires the ${minRoleFor("dispatch")} role`);
    }
  });

  it("an EOL OS gets a reason about the PATCH, not about a role", async () => {
    api.mockImplementation(async (p0: string) => {
      const p = String(p0);
      if (p === "/devices") return { devices: [device("dev-a", HOST_A)], total: 1, online: 1, offline: 0, source: "db" };
      if (p.startsWith("/findings")) {
        return { findings: [finding("f9", "CVE-2026-9999", { evidenceJson: { os: { fixedBuild: "*" } }, device: { hostname: HOST_A, os: "windows", osBuild: "7601" } })], total: 1 };
      }
      if (p.startsWith("/lifecycle/summary")) return { fleetPctEol: 0, meanDaysPastEol: 0, kevOnEol: 0, exceptionCoverage: 0, byState: {}, generatedAt: "2026-09-26T00:00:00.000Z" };
      if (p.startsWith("/lifecycle/horizons?within=")) return [];
      if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
      return {};
    });
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(Dashboard);
    await pump(host);

    // POSITIVE CONTROL: the unpatchable row really is on screen…
    expect(treeHasText(host.tree(), /CVE-2026-9999/), "the dashboard painted no unpatchable finding").toBe(true);
    // …and it really is disabled, even for a WRITE role, because the cause is
    // the subject rather than the reader. A test that only ran as a Viewer
    // would pass here for the wrong reason.
    const osUpgrade = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x).startsWith("OS upgrade"));
    expect(osUpgrade, "the dashboard drew no OS upgrade control for the unpatchable row").toBeTruthy();
    expect(isDisabledElement(osUpgrade!), "an Operator's OS upgrade control is not disabled on an EOL build").toBe(true);

    const why = reasonFor(host.tree(), "OS upgrade")!;
    expect(why, "the unpatchable OS upgrade has no reason").toBeTruthy();
    // Names the action and says what is actually true, rather than naming a role.
    expect(why.reason).toMatch(/^OS upgrade/);
    expect(why.reason).toMatch(/no patch exists for CVE-2026-9999/);
    expect(why.reason).toMatch(/end of life/);
    expect(why.reason, "a patch-shaped refusal must NOT blame the reader's role").not.toMatch(/Requires the/);
  });
});

describe("FE-010 — the findings queue's refusals are per-subject, not per-role", () => {
  it("Triage, Remediate and Reopen each say what they would do to THAT finding", async () => {
    stubFindings();
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(FindingsPage);
    await pump(host);

    // POSITIVE CONTROL: the queue painted its two rows…
    expect(treeHasText(host.tree(), new RegExp(HOST_A)), "the queue painted no host").toBe(true);
    const all = reasonsOn(host.tree());
    expect(all.length, "the read-only queue disabled nothing to explain").toBeGreaterThan(2);

    // Every refusal names the finding it is about. Two rows on ONE host means
    // a host-only sentence would repeat verbatim, and a role-only sentence
    // would not name either.
    for (const r of all) {
      expect(r.reason, `"${r.action}" is explained by nothing`).not.toBe("");
      expect(r.reason, `"${r.action}" does not name a CVE`).toMatch(/CVE-2026-000[12]/);
    }
    // And the refusals are distinguishable from one another.
    const texts = new Set(all.map((r) => r.reason));
    expect(texts.size, `every refusal is the same sentence: ${[...texts].join(" | ")}`).toBe(all.length);
    // Nothing role-only anywhere on the page.
    for (const r of all) expect(isRoleOnlyRefusal(r.reason), `"${r.reason}" names only a role`).toBe(false);
    // The composition really is derived: same role, same action, same clause.
    expect(reasonText(`Triage ${CVE_A} on ${HOST_A}`, capabilityFor("Viewer", "triage", `records your triage decision on ${CVE_A} on ${HOST_A}, which is what starts its remediation clock and its SLA`)))
      .toBe(all.find((r) => r.action === `Triage ${CVE_A} on ${HOST_A}`)!.reason);
  });

  it("a WRITE role leaves the row actions enabled, and nothing is refused for a role it holds", async () => {
    // The control for the control: without it, a queue that permanently
    // disabled every action and explained everything would satisfy the test
    // above. The permission being measured is what makes this meaningful.
    stubFindings();
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(FindingsPage);
    await pump(host);

    expect(treeHasText(host.tree(), new RegExp(HOST_A)), "the queue painted no host").toBe(true);
    const triage = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x) === `Triage ${CVE_A} on ${HOST_A}`);
    expect(triage, "an Operator has no Triage control on the row").toBeTruthy();
    expect(isDisabledElement(triage!), "an Operator's Triage control is disabled").toBe(false);
    expect(reasonsOn(host.tree()).filter((r) => /Requires the/.test(r.reason)), "a write role was shown a permission refusal").toEqual([]);
  });
});

describe("FE-010 — the EOL pending exception is gated on the LIFECYCLE gate, not the remediation one", () => {
  /* WHY THIS TEST EXISTS, AND WHY THE ANSWER IS NOT THE OBVIOUS ONE.
   *
   * `app/eol/page.tsx` used to read
   *
   *     const canApprove = can("approve"); // Operator+ — matches backend WRITE_ROLES
   *
   * The comment was RIGHT and the code was WRONG. `PERM_MAP.approve` is
   * Analyst+ — that is the remediation queue's approve route. But both controls
   * this line gated are `POST /lifecycle/exceptions` and
   * `POST /lifecycle/exceptions/:id/approve`, and lifecycle carries its OWN
   * `WRITE_ROLES` (backend/src/modules/lifecycle/routes.ts:287 —
   * SuperAdmin/TenantAdmin/Operator, NO Analyst) which both routes sit behind.
   * The route manifest already calls them "(Operator+)" (:41, :42).
   *
   * So an Analyst was offered a LIVE Approve on a pending accepted-risk
   * exception — a signed action to accept an unsupported host — and a 403 from
   * the server. The console was WIDER than the server, which is the mirror
   * image of the defect this whole table exists to prevent.
   *
   * The brief for this lane expected "an Analyst gets a live control, a Viewer
   * does not". That expectation is FALSE against the server, so this test pins
   * the true answer: an OPERATOR gets the live control, an ANALYST does not,
   * and a Viewer does not. `nav-backend-contract.test.ts` is the other half —
   * it set-compares the row against the two route registrations themselves, so
   * the mirror cannot rot if the backend moves.
   */
  const PENDING = {
    id: "exc-1",
    deviceId: "dev-a",
    state: "accepted-risk",
    owner: "analyst@vmr.local",
    expiresAt: "2026-12-01T00:00:00.000Z",
    daysLeft: 42,
    active: false,
    expired: false,
  };
  const mountEolAs = async (role: string) => {
    stubLifecycle(undefined, [PENDING]);
    USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
    const host = mount(EolPage);
    await pump(host);
    return host;
  };
  /** The live Approve the page draws when the role holds the lifecycle gate. */
  const liveApprove = (tree: unknown) =>
    controlsIn(tree, CONTROLS).find((x) => accessibleName(x) === "Approve" && !isDisabledElement(x));
  /** The pending row is on screen — `nodeText` walks `props.children` only. */
  const paintedRow = (host: any) => treeHasText(host.tree(), /analyst@vmr\.local/);

  it("an Operator gets the live control and the write leaves the page; an Analyst and a Viewer get the derived refusal", async () => {
    /* ── POSITIVE CONTROL, IN THIS BODY, FIRST. Same page, same fixture, same
       assertions' only difference is the role. Without it, "an Analyst is
       refused" would also be true of a page that offered nobody anything.
       The painted text is the exception's OWN `owner`, which exists only
       inside the pending-approvals card — `nodeText` walks `props.children`
       and not a Card's `title` prop, so the card's own heading is not text
       here and the row's subject is. ─────────────────────────────────────── */
    const operator = await mountEolAs("Operator");
    expect(paintedRow(operator), "the EOL page painted no pending exception row").toBe(true);
    expect(treeHasText(operator.tree(), new RegExp(HOST_A)), "the pending row painted no host").toBe(true);
    const approve = liveApprove(operator.tree());
    expect(approve, "an Operator was refused the lifecycle exception the server lets them approve").toBeTruthy();
    // …and pressing it really writes. This is what makes the negative half
    // below a claim about a gate rather than about a page that renders nothing.
    operator.act(() => approve!.props.onClick());
    await pump(operator);
    expect(
      api.mock.calls.map((c) => `${(c[1] as { method?: string } | undefined)?.method ?? "GET"} ${c[0]}`),
      "an Operator's Approve never reached POST /lifecycle/exceptions/exc-1/approve",
    ).toContain("POST /lifecycle/exceptions/exc-1/approve");

    /* ── THE NEGATIVE CLAIM. An Analyst is write-tier everywhere the backend's
       GLOBAL gate decides, and is still refused HERE — which is the whole
       point, and is why the assertion is not `minRoleFor("approve")`. ─────── */
    const analyst = await mountEolAs("Analyst");
    expect(paintedRow(analyst), "the Analyst run painted no pending exception row").toBe(true);
    expect(liveApprove(analyst.tree()), "an Analyst was offered a live Approve on a route lifecycle gates to Operator").toBeFalsy();
    // The refusal is on the control, it is the table's own composed sentence,
    // and it names the LIFECYCLE minimum rather than the remediation one.
    const why = reasonFor(analyst.tree(), "Approve exception for");
    expect(why, "the refused Analyst Approve carries no reason at all").toBeTruthy();
    expect(isRoleOnlyRefusal(why!.reason), `"${why!.reason}" names only a role`).toBe(false);
    expect(why!.reason, "the refusal does not carry the lifecycle minimum").toContain(`Requires the ${minRoleFor("lifecycle_exception")} role`);
    expect(why!.reason, "the refusal names the remediation minimum instead of the lifecycle one").not.toContain(`Requires the ${minRoleFor("approve")} role`);
    expect(why!.reason, "the refusal does not name the reader").toContain("you are signed in as Analyst");
    // The same table row, quoted whole rather than by substring, so a hand-written
    // sentence at the call site cannot pass this.
    expect(why!.reason).toBe(
      `Approve exception for ${HOST_A}: records the exception against ${HOST_A} and stops the fleet report counting it as an unapproved end-of-life host. ` +
        `Requires the ${minRoleFor("lifecycle_exception")} role — you are signed in as Analyst.`,
    );

    /* ── THE SECOND CALL SITE. `canApprove` gates two controls, not one, and
       they are drawn by two different branches of the render — the pending-
       approvals card's Approve above, and the inventory row's "Request an
       exception" here. Both POST to `/lifecycle/exceptions*`, so both were
       403-ing for an Analyst, and a test that only reached the first would
       have left the second as a live control beside a proven-dead twin. ────── */
    const requestName = `Request an exception for ${HOST_A}`;
    expect(
      controlsIn(operator.tree(), CONTROLS).map(accessibleName),
      "an Operator was refused the row's request-an-exception control",
    ).toContain(requestName);
    expect(reasonFor(operator.tree(), "Request an exception for"), "an Operator was shown a permission refusal on the row control").toBeNull();
    expect(controlsIn(analyst.tree(), CONTROLS).map(accessibleName), "the Analyst's row draws no request control at all").toContain(requestName);
    const rowWhy = reasonFor(analyst.tree(), "Request an exception for");
    expect(rowWhy, "the Analyst's refused row control carries no reason").toBeTruthy();
    expect(rowWhy!.reason, "the row refusal does not carry the lifecycle minimum").toContain(`Requires the ${minRoleFor("lifecycle_exception")} role`);
    expect(rowWhy!.reason, "the row refusal names the reader").toContain("you are signed in as Analyst");

    /* ── And the truly read-only role, so "refused" is not a one-role fact: the
       console also refuses the row's Request-an-exception control to an
       Operator's counterpart role, and a Viewer sees neither. ────────────── */
    const viewer = await mountEolAs("Viewer");
    expect(paintedRow(viewer), "the Viewer run painted no pending exception row").toBe(true);
    expect(liveApprove(viewer.tree()), "a Viewer was offered a live Approve").toBeFalsy();
    const viewerWhy = reasonFor(viewer.tree(), "Approve exception for");
    expect(viewerWhy, "the refused Viewer Approve carries no reason").toBeTruthy();
    expect(viewerWhy!.reason).toContain(`Requires the ${minRoleFor("lifecycle_exception")} role`);
    expect(viewerWhy!.reason).toContain("you are signed in as Viewer");
  });
});

describe("FE-010 — the EOL page explains a disabled Export CSV", () => {
  it("with a reason about the DATA, because a disabled <button> never opens its own tooltip", async () => {
    // An EMPTY fleet: the button's disabled cause is the data, not the reader.
    stubLifecycle([]);
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(EolPage);
    await pump(host);

    /* POSITIVE CONTROL, and it is the whole point of this test: a WRITE role
       drew the disabled Export CSV at all. The defect was invisible to a props
       scan because the control's composition is correct — the Button IS the
       Tooltip's trigger — and it is only unreachable because a disabled
       <button> fires no pointer and takes no focus, so HeroUI never opens the
       tooltip it is the trigger for. */
    const exportCsv = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x) === "Export CSV");
    expect(exportCsv, "the EOL page drew no Export CSV control for a write role").toBeTruthy();
    expect(isDisabledElement(exportCsv!), "Export CSV is not disabled on an empty fleet").toBe(true);

    const why = reasonFor(host.tree(), "Export CSV");
    expect(why, "the disabled Export CSV carries no reason at all").toBeTruthy();
    expect(why!.reason, "the Export CSV reason says nothing").not.toBe("");
    // Names the action and the actual cause — the view, not the reader.
    expect(why!.reason).toMatch(/^Export CSV: /);
    expect(why!.reason).toMatch(/no end-of-life rows/);
    expect(isRoleOnlyRefusal(why!.reason)).toBe(false);
    // And nothing on the page claims the role is the reason.
    expect(why!.reason).not.toMatch(/Requires the/);
  });
});

describe("FE-010 — the audit log's four cell targets are all named", () => {
  it("each announces which column it explains, and carries a reason behind it", async () => {
    stubAudit();
    USER.current = { email: "auditor@vmr.local", role: "Auditor" };
    const host = mount(AuditPage);
    await pump(host);

    // POSITIVE CONTROL: the row is on screen…
    expect(treeHasText(host.tree(), /finding\.triaged/), "the audit page painted no event").toBe(true);
    // …and the cell-level targets really are focusable non-controls. All four
    // were UNNAMED before this change, which is a blank tab stop each.
    const targets = informationalTargets(host.tree(), CONTROLS);
    expect(targets.length, `the audit page drew ${targets.length} focusable tooltip targets, expected 4`).toBe(4);
    const unnamed = targets.filter((t) => !t.named);
    expect(unnamed, `the audit page has ${unnamed.length} unnamed tab stops`).toEqual([]);
    // Every one of them has a real reason behind it, so naming did not replace
    // explaining with silence.
    for (const t of targets) {
      expect(t.page, `the target "${t.name}" was named but explains nothing`).not.toBe("");
    }
    // And they are distinguishable: four identical names would be as useless as
    // four blank ones.
    expect(new Set(targets.map((t) => t.name)).size, "two audit targets share a name").toBe(targets.length);
  });
});

describe("FE-010 — the evidence diff's five informational targets are all named", () => {
  it("names the method, the two package paths and the attestation", async () => {
    const host = mount(EvidenceDiff, {
      prePath: "sha256:aaa111",
      postPath: "sha256:bbb222",
      preJson: { software: { name: "openssl", version: "3.0.2" }, method: "trivy", checkedAt: "2026-09-26T00:00:00.000Z" },
      postJson: { software: { name: "openssl", version: "3.0.14" }, verification: "ok" },
      attestationSig: "ed25519:sig123",
      hashValid: true,
    });
    await pump(host);

    // POSITIVE CONTROL: the component really drew the evidence it was handed —
    // the two paths and the signature are its own props, read back off the tree.
    expect(treeHasText(host.tree(), /aaa111/), "the evidence diff painted no BEFORE hash").toBe(true);
    expect(treeHasText(host.tree(), /sig123/), "the evidence diff painted no attestation").toBe(true);
    const targets = informationalTargets(host.tree(), CONTROLS);
    // All five were UNNAMED before this change, which is a blank tab stop each.
    expect(targets.length, `the evidence diff drew ${targets.length} focusable tooltip targets, expected 5`).toBe(5);
    expect(targets.filter((t) => !t.named), "the evidence diff has an unnamed tab stop").toEqual([]);
    for (const t of targets) expect(t.page, `"${t.name}" is named but explains nothing`).not.toBe("");
  });
});

describe("FE-010 — the enrollment wizard's New token says what minting a token DOES", () => {
  it("and the reveal/mask toggle is one focus stop, not two", async () => {
    api.mockImplementation(async (p: string) => (String(p) === "/agent/server-urls" ? { urls: [{ url: "http://10.0.0.5:3001", ip: "10.0.0.5", iface: "eth0" }] } : {}));
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(EnrollWizard, { compact: true });
    await pump(host);

    // POSITIVE CONTROL: the wizard drew and it really refused to mint.
    expect(treeHasText(host.tree(), /New token/), "the wizard painted no New token control").toBe(true);
    const why = reasonFor(host.tree(), "New token");
    expect(why, "the wizard's New token carries no reason").toBeTruthy();
    expect(why!.reason).toMatch(/^New token: /);
    expect(why!.reason, "the refusal does not say what a token would do").toMatch(/lets a new host join this console/);
    expect(isRoleOnlyRefusal(why!.reason)).toBe(false);

    // The reveal/mask toggle was `Tooltip.Trigger > Button`: two focus stops
    // for one action, the outer announcing a button that pressed Enter on
    // nothing. The composition invariant is asserted through the shared model,
    // so this is a claim about the real element tree and not about the source.
    const wrappers = a11y.nestedControlOffenders(host.tree(), CONTROLS);
    expect(wrappers, `the wizard nests a control inside a trigger: ${wrappers.join(", ")}`).toEqual([]);
  });
});

/**
 * The server address the operator picks must reach the SCRIPT, not just the
 * command's host. The wizard used to build `.../install.ps1` with no query, so
 * the installer fell back to the server's configured origin: on this box a
 * leftover `SERVER_URL=http://192.168.1.130:3001` (the previous Ethernet lease)
 * rewrote every install after a move to Wi-Fi, and the agent enrolled against
 * an address the host no longer had. `?serverUrl=` is the operator's explicit
 * choice and outranks the configured origin.
 */
describe("enrollment wizard — the picked address is what the installer bakes", () => {
  afterEach(() => { try { localStorage.removeItem("vmr-server-url"); } catch {} });

  it("carries ?serverUrl= for the chosen LAN address in the Windows command", async () => {
    // Windows only: install-win7.ps1 and install.sh interpolate the SAME
    // `bakeParam` constant but are not painted under the default platform tab,
    // so a claim about them from this tree would be a claim about nothing.
    try { localStorage.removeItem("vmr-server-url"); } catch {}
    const wifi = "http://172.20.10.3:3001";
    api.mockImplementation(async (p: string) => {
      if (String(p) === "/agent/server-urls") {
        return {
          urls: [wifi, "http://192.168.1.130:3001"],
          addresses: [
            { url: wifi, ip: "172.20.10.3", iface: "Wi-Fi" },
            { url: "http://192.168.1.130:3001", ip: "192.168.1.130", iface: "configured" },
          ],
          primary: wifi,
          widening: true,
          port: 3001,
        };
      }
      if (String(p) === "/auth/enroll-token") return { enrollToken: "tok-abc" };
      return {};
    });
    USER.current = { email: "op@vmr.local", role: "Operator" };
    const host = mount(EnrollWizard, { compact: true });
    await pump(host);

    const tree = host.tree();
    // POSITIVE CONTROL: the option the operator sees is LABELLED. The old
    // defect rendered `()` here because the wizard read `ip`/`iface` off plain
    // strings; the address regex alone would pass from the install URL, so the
    // label itself is what this asserts.
    expect(treeHasText(tree, /172\.20\.10\.3 \(Wi-Fi\)/), "the picker drew an unlabelled address option").toBe(true);
    expect(treeHasText(tree, /install\.ps1/), "the wizard painted no install command").toBe(true);
    // The token renders MASKED by design, so the command's own presence is the
    // control here, plus the detected address below.

    const encoded = encodeURIComponent(wifi);
    expect(treeHasText(tree, new RegExp(`install\\.ps1\\?serverUrl=${encoded.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)),
      "the windows command does not pass the picked server address to the installer").toBe(true);

    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
  });

  it("does not re-select the stale configured address a previous visit stored", async () => {
    // The reported scenario, second half: the operator opened the wizard BEFORE
    // the Ethernet -> Wi-Fi move, so `vmr-server-url` holds the old lease. That
    // address is still IN the list (as the pinned `configured` entry), so a
    // "still valid" check keeps it and re-bakes the dead address — the symptom
    // reproduces for the one user who reported it.
    const wifi = "http://172.20.10.3:3001";
    const stale = "http://192.168.1.130:3001";
    try { localStorage.setItem("vmr-server-url", stale); } catch {}
    api.mockImplementation(async (p: string) => {
      if (String(p) === "/agent/server-urls") {
        return {
          urls: [wifi, stale],
          addresses: [
            { url: wifi, ip: "172.20.10.3", iface: "Wi-Fi" },
            { url: stale, ip: "192.168.1.130", iface: "configured" },
          ],
          primary: wifi,
          widening: true,
          port: 3001,
        };
      }
      if (String(p) === "/auth/enroll-token") return { enrollToken: "tok-abc" };
      return {};
    });
    USER.current = { email: "op@vmr.local", role: "Operator" };
    const host = mount(EnrollWizard, { compact: true });
    await pump(host);

    const tree = host.tree();
    // POSITIVE CONTROL: the command was painted at all, so the absence below is
    // an absence inside a rendered one-liner rather than an empty tree.
    expect(treeHasText(tree, /install\.ps1/), "the wizard painted no install command").toBe(true);
    expect(treeHasText(tree, new RegExp(`install\\.ps1\\?serverUrl=${encodeURIComponent(wifi).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)),
      "the command did not carry the live Wi-Fi address").toBe(true);
    expect(treeHasText(tree, new RegExp(`serverUrl=${encodeURIComponent(stale).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)),
      "the command still bakes the stale configured lease").toBe(false);

    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
  });

  it("a pinned deployment offers no custom address and bakes only its own origin", async () => {
    // `widening:false` + a single `configured` entry is what a production
    // deployment answers. Offering "Other… (type manually)" there invites a
    // submission the backend refuses with `400 BOOTSTRAP_ORIGIN_CONFLICT`.
    try { localStorage.removeItem("vmr-server-url"); } catch {}
    const pinned = "https://vmr.example.com:8443";
    api.mockImplementation(async (p: string) => {
      if (String(p) === "/agent/server-urls") {
        return {
          urls: [pinned],
          addresses: [{ url: pinned, ip: "vmr.example.com", iface: "configured" }],
          primary: pinned,
          widening: false,
          port: 3001,
        };
      }
      if (String(p) === "/auth/enroll-token") return { enrollToken: "tok-abc" };
      return {};
    });
    USER.current = { email: "op@vmr.local", role: "Operator" };
    const host = mount(EnrollWizard, { compact: true });
    await pump(host);

    const tree = host.tree();
    // POSITIVE CONTROL: the pinned origin and a command were both painted, so
    // the absence below is an absence inside a rendered picker — not an empty
    // tree where nothing could have appeared either way.
    expect(treeHasText(tree, /vmr\.example\.com:8443/), "the wizard painted no pinned origin").toBe(true);
    expect(treeHasText(tree, /install\.ps1/), "the wizard painted no install command").toBe(true);
    expect(treeHasText(tree, /Other… \(type manually\)/), "a pinned deployment still offers a custom address").toBe(false);
    const encoded = encodeURIComponent(pinned).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    expect(treeHasText(tree, new RegExp(`install\\.ps1\\?serverUrl=${encoded}`)),
      "the command did not bake the pinned origin").toBe(true);

    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
  });
});

describe("FE-010 — the delete-device dialog's two buttons are one focus stop each", () => {
  it("and the trigger is not wrapped in a phantom button", async () => {
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(DeleteDeviceButton, { deviceId: "dev-a", hostname: HOST_A, online: true, findingCount: 3 });
    await pump(host);

    // POSITIVE CONTROL: the component drew its trigger button by name.
    const remove = controlsIn(host.tree(), CONTROLS).find((x) => /^Remove/.test(accessibleName(x)));
    expect(remove, "delete-device drew no Remove control").toBeTruthy();
    // The confirm dialog is CLOSED, so its buttons are not in the document and
    // must not be counted — this is what `isClosedOverlay` is for, and getting
    // it wrong here would make the count below a claim about the tab order of
    // a dialog nobody opened.
    expect(controlsIn(host.tree(), CONTROLS).map(accessibleName)).not.toContain("Force delete now");
    // So the only control on screen is the real one, with no wrapper around it.
    expect(a11y.nestedControlOffenders(host.tree(), CONTROLS), "a control is nested inside a tooltip trigger").toEqual([]);
    // And the explanation says what removal DOES, not what the button is called.
    const tip = owningTooltip(host.tree(), remove!);
    expect(tip, "the Remove control has no explanation").toBeTruthy();
    expect(tooltipReason(tip)).toMatch(/uninstall itself/);
  });

  it("with the dialog OPEN, Force delete explains what it costs and stays a single stop", async () => {
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(DeleteDeviceButton, { deviceId: "dev-a", hostname: HOST_A, online: true, findingCount: 3 });
    await pump(host);

    // Drive the page's own control the way a click would, rather than forcing
    // the dialog open by hand.
    const remove = controlsIn(host.tree(), CONTROLS).find((x) => /^Remove/.test(accessibleName(x)));
    expect(remove, "delete-device drew no Remove control").toBeTruthy();
    host.act(() => remove.props.onClick());
    await pump(host);

    // POSITIVE CONTROL: the dialog is genuinely open, so the Force delete
    // control below is in the DOCUMENT and not pruned as a closed overlay.
    const force = controlsIn(host.tree(), CONTROLS).find((x) => /Force delete/.test(accessibleName(x)));
    expect(force, "opening the dialog revealed no Force delete control").toBeTruthy();
    const tip = owningTooltip(host.tree(), force!);
    expect(tip, "Force delete has no tooltip").toBeTruthy();
    const why = tooltipReason(tip);
    expect(why, "Force delete explains nothing").not.toBe("");
    // Says what it COSTS, which is the thing an operator is being asked to
    // decide in a dialog whose other button says the same two words.
    expect(why).toMatch(/re-enroll/);
    // Still one focus stop, and the trigger is not wrapped around it.
    expect(tabOrder(host.tree(), CONTROLS).filter((s) => /Force delete/.test(s.name)).length, "Force delete is more than one tab stop").toBe(1);
    expect(a11y.nestedControlOffenders(host.tree(), CONTROLS), "a control is nested inside a tooltip trigger").toEqual([]);
  });
});

describe("FE-010 — the fleet list's filter chips are one stop each and say WHICH filter", () => {
  it("clearing the OS filter is reachable once, named, and not a phantom button", async () => {
    stubDevices();
    nav.url = "?os=windows";
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(DevicesPage, {}, DevicesQueryReader);
    await pump(host);

    // POSITIVE CONTROL: the filter row is on screen and the chip is a real
    // control. The three chips used to read "linux ✕ / fleet ✕ / online ✕",
    // which is three identical announcements, and each was wrapped in a
    // Tooltip.Trigger — a phantom button around a real one.
    expect(treeHasText(host.tree(), /Filtered by/), "the devices page painted no filter row").toBe(true);
    const chip = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x) === "Clear the windows OS filter");
    expect(chip, "the devices page drew no OS filter chip (painted: " + controlsIn(host.tree(), CONTROLS).map(accessibleName).slice(0, 10).join(" | ") + ")").toBeTruthy();

    // The defect: a trigger wrapping a control. Read off the tree, not the source.
    expect(a11y.nestedControlOffenders(host.tree(), CONTROLS), "the devices page nests a control inside a tooltip trigger").toEqual([]);
    // One focus stop for one action, and the explanation is behind it.
    expect(tabOrder(host.tree(), CONTROLS).filter((s) => s.name === "Clear the windows OS filter").length, "the filter chip is more than one tab stop").toBe(1);
    const tip = owningTooltip(host.tree(), chip!);
    expect(tip, "the filter chip has no explanation").toBeTruthy();
    expect(tooltipReason(tip)).toBe("Clear OS filter");
  });
});

describe("FE-010 — the device page's six header buttons each carry their own consequence", () => {
  it("six refusals, six different sentences, all naming the action", async () => {
    stubDevice();
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(DevicePage);
    await pump(host);

    // POSITIVE CONTROL: the page painted the device AND refused every header
    // action. All six used to say exactly two words.
    expect(treeHasText(host.tree(), new RegExp(HOST_A)), "the device page painted no host").toBe(true);
    for (const want of ["Rescan now", "Remediate", "Rollback", "Refresh", "Snapshot", "Reboot"]) {
      expect(controlsIn(host.tree(), CONTROLS).some((x) => accessibleName(x) === want), `the device page drew no "${want}" control`).toBe(true);
    }

    const all = reasonsOn(host.tree());
    expect(all.length, "the read-only device page disabled nothing to explain").toBeGreaterThan(4);
    // Six DIFFERENT sentences. This is the finding in one assertion: three
    // identical "Requires Operator+" strings teach a screen reader nothing, so
    // a page full of them is indistinguishable from a page with no reasons.
    const distinct = new Set(all.map((r) => r.reason));
    expect(distinct.size, `the device page draws ${all.length} refusals in only ${distinct.size} distinct sentences: ${[...distinct].join(" | ")}`).toBe(all.length);
    // Each names the action it belongs to, in the operator's words.
    for (const r of all) {
      expect(r.reason, `"${r.action}" is explained by nothing`).not.toBe("");
      expect(isRoleOnlyRefusal(r.reason), `"${r.action}" is explained by a role alone: ${r.reason}`).toBe(false);
      expect(namesTheAction(r.action, r.reason), `"${r.action}" is explained by "${r.reason}", which names no part of the action`).toBe(true);
    }
    // Positive control for the composition itself: the head is the CONTROL's
    // own name, so the page and this assertion cannot drift apart.
    const clause = "asks this host's agent to run a vulnerability scan now, and applies the result to the findings queue";
    expect(reasonText("Rescan now", capabilityFor("Viewer", "approve", clause)))
      .toBe(all.find((r) => r.action === "Rescan now")!.reason);
    // And the same clause under a different control name gives a different head,
    // which is why six buttons stop saying the same two words.
    expect(reasonText("Reboot", capabilityFor("Viewer", "approve", clause))).toContain("Reboot:");
  });
});

describe("FE-010 — the settings page's refusals name the action, per control", () => {
  it("Reset settings and Reset fleet data say DIFFERENT things", async () => {
    stubSettings();
    USER.current = { email: "auditor@vmr.local", role: "Auditor" };
    const host = mount(SettingsPage, {}, SettingsToggle);
    await pump(host);

    // POSITIVE CONTROL: the page painted, and both buttons are drawn disabled
    // for a non-SuperAdmin. A page that hid one of them would satisfy an
    // emptiness assertion.
    expect(treeHasText(host.tree(), /Preview what would be created/), "the settings page painted no Remediation card").toBe(true);
    for (const want of ["Reset settings", "Reset fleet data", "Preview what would be created", "Trigger all"]) {
      const el = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x) === want);
      expect(el, `the settings page drew no "${want}" control`).toBeTruthy();
      expect(isDisabledElement(el!), `"${want}" is drawn for an Auditor but is not disabled`).toBe(true);
    }
    // The two reset buttons: two sentences. "Requires SuperAdmin role" said the
    // same two words to both, and the difference between "resets three flags"
    // and "deletes the fleet" is the entire reason an operator reads it.
    const a = reasonFor(host.tree(), "Reset settings")!;
    const b = reasonFor(host.tree(), "Reset fleet data")!;
    expect(a.reason).toMatch(/auto-remediation/);
    expect(b.reason).toMatch(/permanently deletes/);
    expect(a.reason, "both reset buttons draw one sentence").not.toBe(b.reason);
    // The two other refusals, which used to be a `title` attribute on a
    // disabled <button> — never shown — plus a visible sentence no keyboard
    // could reach. Each carries ITS OWN table's minimum: the preview and the
    // fleet scan are Operator+ routes, not platform settings, and naming the
    // wrong role is the drift this file exists to stop.
    const preview = reasonFor(host.tree(), "Preview what would be created")!;
    const trigger = reasonFor(host.tree(), "Trigger all")!;
    expect(preview.reason).toMatch(/without creating them/);
    expect(trigger.reason).toMatch(/every enrolled host/);
    for (const [r, action] of [[a, "manage_settings"], [b, "manage_settings"], [preview, "preview_auto_remediation"], [trigger, "trigger_scan"]] as const) {
      expect(isRoleOnlyRefusal(r.reason), `"${r.reason}" names only a role`).toBe(false);
      expect(r.reason, `${action}: the sentence does not carry the table's minimum`).toContain(`Requires the ${minRoleFor(action)} role`);
      expect(r.reason, `${action}: the sentence does not name the reader`).toContain("you are signed in as Auditor");
    }
  });

  it("a SuperAdmin gets the WORKING control, with no refusal drawn beside it", async () => {
    // The other side of the empty-reason invariant, on the page itself: the
    // permitted role must be offered the real button, not a disabled one with
    // a sentence explaining why it is disabled when it is not.
    stubSettings();
    USER.current = { email: "root@vmr.local", role: "SuperAdmin" };
    const host = mount(SettingsPage, {}, SettingsToggle);
    await pump(host);

    expect(treeHasText(host.tree(), /Preview what would be created/), "the settings page painted no Remediation card").toBe(true);
    for (const want of ["Reset settings", "Reset fleet data", "Preview what would be created", "Trigger all"]) {
      const el = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x) === want);
      expect(el, `a SuperAdmin has no "${want}" control`).toBeTruthy();
      expect(isDisabledElement(el!), `a SuperAdmin's "${want}" is drawn disabled`).toBe(false);
    }
    // And no permission refusal anywhere on the page for this role.
    expect(reasonsOn(host.tree()).filter((r) => /Requires the/.test(r.reason)), "a SuperAdmin was shown a permission refusal").toEqual([]);
  });

  it("a settings SWITCH explains itself with the table's sentence, reached by keyboard", async () => {
    stubSettings();
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const page = mount(SettingsPage, {}, SettingsToggle);
    await pump(page);

    // POSITIVE CONTROL: the page drew this row, and drew it as a Toggle
    // carrying THIS label. A `Toggle` holds its label as a prop, not as
    // children, so a text search can never see it.
    expect(treeHasText(page.tree(), /Preview what would be created/), "settings painted no Remediation card").toBe(true);
    const row = findNode(page.tree(), (el) => el.type === SettingsToggle && el.props.label === "Auto-remediation");
    expect(row, "settings drew no Toggle for Auto-remediation").toBeTruthy();

    const control = mount(SettingsToggle, row!.props as any);
    await pump(control);
    const sw = findNode(control.tree(), (el) => el.type === Switch);
    expect(sw, "the page's own switch drew no Switch control").toBeTruthy();
    expect(isDisabledElement(sw!), "an Operator's Auto-remediation switch is not disabled").toBe(true);

    const names = tabOrder(control.tree(), CONTROLS).map((s) => s.name);
    expect(names, "a disabled switch is in the tab order").not.toContain("Auto-remediation");
    expect(names.filter((n) => n === "Why Auto-remediation is unavailable").length, "the disabled switch has no reachable explanation").toBe(1);
    // The reason is the page's own derived sentence: it names the action.
    const tip = findNode(control.tree(), (el) => el.type === Tooltip);
    expect(tip, "the explanation target has no tooltip behind it").toBeTruthy();
    expect(nodeText(findNode(tip!, (el) => el.type === Tooltip.Content)!).trim())
      .toBe(capabilityFor("Operator", "manage_settings").reason);
  });
});

describe("FE-010 — the policies console: the shape and the sentence, both derived", () => {
  it("the disabled Delete sits beside a named reason, not inside a trigger", async () => {
    stubPolicies();
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(PoliciesPage);
    await pump(host);

    // POSITIVE CONTROL: the row is on screen and the control is really drawn
    // disabled, so "nothing is unexplained" is a claim about a real control.
    expect(treeHasText(host.tree(), /Weekend freeze/), "the policies page painted no policy").toBe(true);
    const del = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x) === "Delete policy Weekend freeze");
    expect(del, "the policies page drew no disabled Delete control").toBeTruthy();
    expect(isDisabledElement(del!), "the refused Delete is not disabled").toBe(true);

    expect(a11y.nestedControlOffenders(host.tree(), CONTROLS), "a control is nested inside a tooltip trigger").toEqual([]);
    expect(unexplainedControls(host.tree(), CONTROLS), "a disabled control has no reachable reason").toEqual([]);

    const why = reasonFor(host.tree(), "Delete policy")!;
    expect(why.reason).toMatch(/^Delete policy Weekend freeze: removes "Weekend freeze"/);
    expect(isRoleOnlyRefusal(why.reason)).toBe(false);
  });

  it("the disabled Create has a reason too — a disabled <button> opens no tooltip of its own", async () => {
    // The other half of the same defect on this page: `Create policy` was made
    // the Tooltip's own trigger (the correct composition for an ENABLED
    // control), which means a DISABLED one never opens the tooltip explaining
    // it. This asserts the repair, and it is the assertion that would have
    // caught the shape rule being applied without the reachability half.
    stubPolicies();
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(PoliciesPage);
    await pump(host);

    // POSITIVE CONTROL: the form is on screen and the control is disabled.
    expect(treeHasText(host.tree(), /Create policy/), "the policies page painted no Create form").toBe(true);
    const create = controlsIn(host.tree(), CONTROLS).find((x) => accessibleName(x) === "Create policy");
    expect(create, "the policies page drew no Create policy control").toBeTruthy();
    expect(isDisabledElement(create!), "a refused Create policy is not disabled").toBe(true);

    // It is a DISABLED control, so it is out of the tab order…
    expect(tabOrder(host.tree(), CONTROLS).map((s) => s.name), "a disabled Create policy is in the tab order").not.toContain("Create policy");
    // …and the reason is reachable under its OWN name, which is what
    // `unavailableReason`/`unavailableAction` draw and what a Tooltip.Trigger
    // wrapping the button did not.
    const names = tabOrder(host.tree(), CONTROLS).map((s) => s.name);
    expect(names.filter((n) => n === "Why Create policy is unavailable").length, "the disabled Create has no reachable explanation").toBe(1);
    const why = reasonFor(host.tree(), "Create policy")!;
    expect(why.reason).toMatch(/^Create policy: /);
    expect(why.reason).toMatch(/fleet/);
    expect(isRoleOnlyRefusal(why.reason)).toBe(false);
  });
});
