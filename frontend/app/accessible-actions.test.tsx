/**
 * FE-007 / FE-010 — the actions on the console are reachable.
 *
 * Two defects, both confirmed against the code rather than assumed:
 *
 * FE-010, "tooltip trigger composition". HeroUI v3's `Tooltip.Trigger` is not
 * a wrapper you can point at a control. `node_modules/@heroui/react/dist/
 * components/tooltip/tooltip.js` renders its OWN `div` carrying `role="button"`
 * and whatever `tabIndex` `useFocusable` gives it (0 unless disabled). The
 * documented contract is therefore: an INTERACTIVE trigger is the real control
 * placed straight under `<Tooltip>` (RAC's `TooltipTrigger` publishes the
 * trigger props through `FocusableProvider` and the RAC button consumes them via
 * `useFocusable`); a NON-interactive trigger is what `Tooltip.Trigger` itself
 * is. Every action on these pages used a THIRD shape -
 * `Tooltip.Trigger > span tabIndex={0} > Button` - which is three focus stops
 * for one action, a `role=button` div with no handler on it, and an
 * `aria-label` on the wrapper while the real button's name came from its
 * content. A pointer could reach the button; a keyboard met a phantom button
 * first, and the explanation's own tab stop moved.
 *
 * FE-007, "the EOL table's header/cell contract". The lifecycle table's last
 * column was headed `Actions` and held exactly one action, the findings link,
 * while the request-an-exception action sat inside the Exception cell with no
 * header of its own. A column header is the only thing that tells a screen
 * reader which column a control belongs to.
 *
 * ── Why these assertions cannot pass vacuously ─────────────────────────────
 *
 * Every claim here about ABSENCE (no trigger wraps a control, no focusable
 * wrapper sits around one, a disabled control is not a tab stop) is paired, in
 * the SAME test, with a POSITIVE count observed first: the page really did
 * paint controls, and at least one of them really is in the computed tab
 * order. "No focus trap" asserted on its own would also hold if the page had
 * rendered nothing at all. The tab ORDER is asserted too, because "both are
 * reachable" and "they are reachable in the order the page draws them" are
 * different claims and only the second one is what a keyboard user feels.
 *
 * The harness is `lib/hook-host.ts`, the one React-hooks host this repo has
 * (no jsdom, no @testing-library): it runs the REAL page with real hook
 * semantics and hands back the page's real element tree, so the observables
 * below are the page's own output. Child components are left unrendered, which
 * is why the tab-order model below states the HeroUI behaviour it relies on
 * with a pointer to the installed source rather than asserting it silently.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Link from "next/link";
import { Button as HeroButton, Switch, Table, Tooltip } from "@heroui/react";
import * as a11y from "../lib/a11y-model";
import { createHookHost, childrenOf, findNode, installDomStub, nodeText, treeHasText, walk } from "../lib/hook-host";
import { QueryParamsReader } from "../lib/filter-query";
import { minRoleFor } from "../components/rbac";
import { Button as UiButton } from "../components/ui";

/* ------------------------------------------------------------------ *
 * Shared mocks — the harness has no context tracking and no network.
 * `components/api` is mocked the way app/p2-batch.test.tsx does it: the
 * real module with `fetchApi` replaced, so the pages' own read contracts
 * (requireArrayField, describeApiFailure) still run for real.
 * ------------------------------------------------------------------ */

const nav = vi.hoisted(() => ({ url: "", deviceId: "dev-1", sp: null as URLSearchParams | null, lastUrl: null as string | null }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/",
  // STABLE between navigations: a fresh URLSearchParams per call is a new dep
  // on every render, so the page's URL effect re-fires forever and the host
  // reports "did not settle" instead of a count.
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
  useParams: () => ({ id: nav.deviceId }),
}));

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../components/auth", () => ({
  // STABLE identity: a fresh object per call changes dep arrays and re-fires
  // every load effect, which would make a "did it paint?" count a race.
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {} }),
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

import { fetchApi } from "../components/api";
import EolPage from "./eol/page";
import FindingsPage from "./findings/page";
import SettingsPage, { Toggle as SettingsToggle } from "./settings/page";
import PosturePage from "./posture/page";
import DevicePage from "./devices/[id]/page";

const api = vi.mocked(fetchApi);

/* ------------------------------------------------------------------ *
 * Fixtures — the shapes the backend actually sends
 * ------------------------------------------------------------------ */

const HOST_A = "WIN-EOL-01";
const HOST_B = "LIN-EOL-02";
const CVE_A = "CVE-2026-0001";

const device = (id: string, hostname: string) => ({
  id,
  hostname,
  os: "Windows",
  osVersion: "2012 R2",
  group: "fleet",
  lastHeartbeat: "2026-09-26T00:00:00.000Z",
  lifecycle: { state: "eol", daysSinceEol: 210, osBuild: "7601" },
});

/** Lifecycle inventory: two EOL hosts, so per-row names are provably distinct. */
function stubEolRoutes() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices") return { devices: [device("dev-a", HOST_A), device("dev-b", HOST_B)], total: 2, online: 0, offline: 2, source: "db" };
    if (p === "/lifecycle/summary") return { fleetPctEol: 100, meanDaysPastEol: 210, kevOnEol: 0, exceptionCoverage: 0, byState: { eol: 2 }, generatedAt: "2026-09-26T00:00:00.000Z" };
    if (p.startsWith("/lifecycle/horizons?within=")) return [];
    if (p === "/lifecycle/exceptions") return { exceptions: [] };
    if (p === "/lifecycle/feed") return { updatedAt: "2026-09-26T00:00:00.000Z", status: "ok", detail: "ok", rows: 0, products: {}, staleProducts: [], runId: "lf_0" };
    return {};
  });
}

/** One finding on HOST_A with a patchable OS fix, and one with none. */
const FINDINGS = [
  { id: "f1", deviceId: "dev-a", status: "open", riskScore: 95, device: { hostname: HOST_A, os: "windows", osBuild: "7601" }, evidenceJson: { os: { fixedBuild: "7601", fullBuild: "7600" } }, vulnerability: { cveId: CVE_A, cvss: 9.8 } },
  { id: "f2", deviceId: "dev-a", status: "open", riskScore: 70, device: { hostname: HOST_A, os: "windows", osBuild: "7601" }, evidenceJson: { os: { fixedBuild: "*" } }, vulnerability: { cveId: "CVE-2026-0002", cvss: 7.5 } },
];

function stubFindingsRoutes() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices") return { devices: [device("dev-a", HOST_A)], total: 1, online: 1, offline: 0, source: "db" };
    if (p.startsWith("/findings")) return { findings: FINDINGS, total: FINDINGS.length };
    if (p.startsWith("/lifecycle/summary")) return { fleetPctEol: 0, meanDaysPastEol: 0, kevOnEol: 0, exceptionCoverage: 0, byState: {}, generatedAt: "2026-09-26T00:00:00.000Z" };
    if (p.startsWith("/lifecycle/horizons?within=")) return [];
    return {};
  });
}

function stubSettingsRoutes() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/settings") return { settings: { auto_remediation_enabled: "true", kev_two_approvals: "true", maintenance_windows: "true" } };
    if (p === "/agent/managers/manifest") return { winget: { version: "1.2.3", sizeBytes: 10 } };
    if (p === "/agent/packages/manifest") return { retained: true, apps: {} };
    if (p.includes("trivy")) return { stagedVersion: "0.60.0", dbSeed: { sizeBytes: 1024, modifiedAt: "2026-09-01T00:00:00.000Z" }, binaries: {}, latest: null, updateAvailable: false };
    return {};
  });
}

function stubPostureRoutes() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/posture/devices")) return {
      devices: [{ deviceId: "dev-a", hostname: HOST_A, score: 91, grade: "A", tool: "lynis", toolVersion: "3.0", lastAuditAt: "2026-09-25T00:00:00.000Z", failedCount: 1, warnedCount: 2 }],
      skipped: [],
    };
    if (p.startsWith("/posture/remediations")) return { remediations: [] };
    if (p.startsWith("/posture/findings")) return {
      findings: [{ findingId: "pf1", deviceId: "dev-a", hostname: HOST_A, checkId: "SSH-1234", title: "Permit root login", status: "open", catalogued: true, cisId: "CIS-1.1" }],
      total: 1,
    };
    if (p === "/devices") return { devices: [device("dev-a", HOST_A)], total: 1, online: 1, offline: 0, source: "db" };
    return {};
  });
}

function stubDeviceRoutes() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices/dev-1") return { id: "dev-1", hostname: HOST_A, os: "Windows", osBuild: "10.0.19045" };
    if (p.startsWith("/devices/dev-1/posture")) return null;
    if (p.startsWith("/posture/devices/")) return { audits: [] };
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    if (p.startsWith("/findings?")) return { findings: [{ id: "f1", status: "open", riskScore: 95, evidenceJson: { os: { fixedBuild: "7601" } }, vulnerability: { cveId: CVE_A } }], total: 1 };
    return {};
  });
}

/* ------------------------------------------------------------------ *
 * Harness plumbing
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
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  api.mockReset();
});

const mount = (Component: any, seam: unknown = QueryParamsReader): any => {
  // QueryParamsReader is the production URL seam and the hook host runs it for
  // real: without it the Findings page never learns its query state and issues
  // no read at all, so every count below would read zero on an unpainted page.
  const host = createHookHost(Component, {}, { seam });
  mounted.push(host);
  return host;
};

/**
 * Render FIRST so effects run and their reads start, THEN let the microtask
 * queue drain, THEN render again so the resolved state is painted.
 *
 * Draining before the first render waits on a chain that has not begun, and
 * every count below then reads 0 — which is exactly how a whole file of
 * "the control is not in the tab order" assertions goes green over a component
 * that painted nothing.
 */
async function pump(host: any, rounds = 16): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/* ------------------------------------------------------------------ *
 * The tab-order model
 *
 * Every rule below is traceable to installed code, not to a guess:
 *   - `Tooltip.Trigger` is focusable: @heroui/react tooltip.js sets
 *     `role: "button"` and spreads `useFocusable`'s props, which always carry
 *     `tabIndex: 0` for a non-disabled trigger.
 *   - a Button renders a native <button>, a Link a native <a>, a Switch a
 *     focusable [role=switch] — all natively in the tab order.
 *   - a DISABLED control leaves the tab order entirely. That is the reason
 *     the unavailable actions need a separate explanation target at all, and
 *     it is why counting the disabled button as reachable would be a lie.
 * ------------------------------------------------------------------ */

/**
 * The component identities that render a REAL control on these pages: a Button
 * from `components/ui` (which maps `disabled` onto HeroUI's `isDisabled`) and
 * one imported straight from `@heroui/react` are different identities and the
 * pages use both, plus `next/link` and HeroUI's `Switch`.
 *
 * Everything else about focus lives in `lib/a11y-model.ts` — the one place
 * that knows what HeroUI's Tooltip.Trigger does to a div, what a disabled
 * control does to the tab order, and why a closed dialog contributes nothing.
 * Two suites need those rules and a restated copy is how an invariant forks.
 */
const CONTROLS: ReadonlySet<unknown> = new Set<unknown>([UiButton, HeroButton, Link, Switch]);

const isControl = (el: any): boolean => CONTROLS.has(el.type);

const { accessibleName, controlsIn, isDisabledElement, nestedControlOffenders, tabOrder } = a11y;

type TabStop = a11y.TabStop;

type Sweep = {
  controls: number;
  tabStops: TabStop[];
  reachableControls: number;
  /** A trigger or focusable wrapper with a control inside it. */
  wrappers: string[];
  /** A tab stop the operator would meet with nothing announced. */
  unnamed: string[];
};

/**
 * The whole FE-010 sweep, with the positive counts that keep the absence
 * claims from passing on an empty page.
 */
function sweep(tree: unknown): Sweep {
  const stops = tabOrder(tree, CONTROLS);
  const unnamed: string[] = [];
  for (const stop of stops) {
    if (!stop.name) unnamed.push(stop.control ? `<control ${nodeText(stop.el).trim() || "no text"}>` : "<unnamed non-control>");
  }
  return {
    controls: controlsIn(tree, CONTROLS).length,
    tabStops: stops,
    reachableControls: stops.filter((s) => s.control).length,
    wrappers: nestedControlOffenders(tree, CONTROLS),
    unnamed,
  };
}

const indexOfStop = (stops: TabStop[], name: string): number => stops.findIndex((s) => s.name === name);

/* ------------------------------------------------------------------ *
 * FE-007 — the EOL table's header/cell contract
 * ------------------------------------------------------------------ */

const eolHeader = (tree: unknown) => findNode(tree, (el) => el.type === Table.Header);

/**
 * One header label.
 *
 * A sortable column hands the browser a render PROP
 * (`{({sortDirection}) => <Table.SortableColumnHeader…>Host</…>}`), so calling
 * it is what the browser does — the label is genuinely not readable without
 * it. The call is a plain function over plain data, and it is the page's own
 * output either way.
 */
function columnLabel(col: any): string {
  const child = col.props.children;
  if (typeof child === "function") {
    return nodeText(child({ sortDirection: "ascending" })).trim();
  }
  return nodeText(child).trim();
}

const eolBodyRow = (tree: unknown) => findNode(tree, (el) => el.type === Table.Body && !!el.props.children);

describe("FE-007 — the EOL table's headers describe the cells under them", () => {
  it("declares one header per body cell, and the last one names its single action", async () => {
    stubEolRoutes();
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(EolPage);
    await pump(host);

    // POSITIVE CONTROL, first: the page painted the table and its rows. Every
    // count below is about rows that exist.
    const body = eolBodyRow(host.tree());
    expect(body, "the EOL page rendered no table body").toBeTruthy();
    const row = findNode(body!, (el) => el.type === Table.Row);
    expect(row, "the EOL table body rendered no row").toBeTruthy();
    const headers = childrenOf(eolHeader(host.tree())).filter((c: any) => c && c.type === Table.Column);
    const cells = childrenOf(row).filter((c: any) => c && c.type === Table.Cell);
    expect(headers.length, "the EOL table declared no columns").toBeGreaterThan(3);
    expect(cells.length, "the EOL row rendered no cells").toBeGreaterThan(3);

    // The defect: a header count that does not match the body is how a
    // screen reader ends up reading a control under the wrong column, and an
    // action with no header of its own is an action nothing points at.
    expect(cells.length, "the EOL header/cell contract is out of step").toBe(headers.length);

    // The last column holds exactly ONE action — the findings link — so it is
    // headed "Findings", not a generic "Actions" that promises a category the
    // cell never delivers.
    expect(columnLabel(headers[headers.length - 1])).toBe("Findings");
    expect(headers.map(columnLabel)).not.toContain("Actions");
  });

  it("puts the request action in the Exception column and gives it the host's name", async () => {
    stubEolRoutes();
    const host = mount(EolPage);
    await pump(host);

    const header = eolHeader(host.tree());
    const headers = childrenOf(header).filter((c: any) => c && c.type === Table.Column);
    const exceptionIndex = headers.map(columnLabel).indexOf("Exception");
    expect(exceptionIndex, "the EOL table has no Exception column to hold the request action").toBeGreaterThanOrEqual(0);

    const body = eolBodyRow(host.tree());
    const row = findNode(body!, (el) => el.type === Table.Row)!;
    const cells = childrenOf(row).filter((c: any) => c && c.type === Table.Cell);
    const exceptionCell = cells[exceptionIndex];
    expect(exceptionCell, "the Exception column has no cell").toBeTruthy();

    // The action lives where its header says it does…
    const request = findNode(exceptionCell, (el) => isControl(el) && /exception/i.test(accessibleName(el)));
    expect(request, `the Exception column holds no request control (cell: ${nodeText(exceptionCell).trim()})`).toBeTruthy();
    // …and it names WHICH host, because the fleet is 60 rows of the same icon.
    expect(accessibleName(request!)).toContain(HOST_A);
  });

  it("gives every per-row link the host it belongs to, and there are two of them", async () => {
    stubEolRoutes();
    const host = mount(EolPage);
    await pump(host);

    const names = controlsIn(host.tree(), CONTROLS)
      .filter((el) => el.type === Link || isControl(el))
      .map(accessibleName)
      .filter((n) => /findings/i.test(n));

    // POSITIVE CONTROL: the fixture painted two hosts, so at least one name per
    // host and per link kind must exist. Without this, "every name mentions a
    // host" would also hold if the page rendered a single unnamed link.
    expect(names.length, "the EOL page rendered no per-row findings links").toBeGreaterThanOrEqual(2);
    const kev = names.filter((n) => /known-exploited/i.test(n));
    const all = names.filter((n) => /all findings/i.test(n));
    expect(kev.length, "no row offered a KEV findings link").toBeGreaterThan(0);
    expect(all.length, "no row offered an all-findings link").toBeGreaterThan(0);
    // A KEV link and an all-findings link exist per host, and they must be
    // distinguishable from each other — "View KEV findings" 60 times over is
    // the same defect as an unnamed one.
    expect(new Set(kev).size, "the KEV links are indistinguishable from each other").toBe(kev.length);
    for (const n of [...kev, ...all]) {
      expect(n, `link "${n}" names no host at all`).toMatch(new RegExp(`${HOST_A}|${HOST_B}`));
    }
    // Both hosts are on screen, so both must be individually identifiable —
    // otherwise the fleet is one undifferentiated list of "Findings" links.
    expect(kev.concat(all).join(" "), "one of the two hosts has no identifiable link").toContain(HOST_A);
    expect(kev.concat(all).join(" "), "one of the two hosts has no identifiable link").toContain(HOST_B);
  });
});

/* ------------------------------------------------------------------ *
 * FE-010 — the composition sweep, per page
 * ------------------------------------------------------------------ */

type PageCase = {
  route: string;
  role: string;
  stub: () => void;
  /** Text that proves THIS page's fixture painted, not some other tree. */
  painted: RegExp;
  Component: any;
  /**
   * The ONE child component the host is also allowed to run. The host cannot
   * mount children, so a page whose controls live inside a page-local component
   * (the Settings `Toggle`) is opaque without it.
   */
  seam?: unknown;
};

/**
 * Every case is probed with a role that CAN act and a role that CANNOT, because
 * the two draw different compositions: the enabled control sits straight under
 * `<Tooltip>`, the unavailable one is a disabled control plus a named
 * explanation. A sweep run against only one of them checks half the contract
 * and passes for the wrong reason.
 */
const CASES: PageCase[] = [
  { route: "/eol", role: "Operator", stub: stubEolRoutes, painted: new RegExp(HOST_A), Component: EolPage },
  { route: "/eol (read-only)", role: "Viewer", stub: stubEolRoutes, painted: new RegExp(HOST_A), Component: EolPage },
  { route: "/findings", role: "Operator", stub: stubFindingsRoutes, painted: new RegExp(HOST_A), Component: FindingsPage },
  { route: "/findings (read-only)", role: "Viewer", stub: stubFindingsRoutes, painted: new RegExp(HOST_A), Component: FindingsPage },
  { route: "/settings", role: "SuperAdmin", stub: stubSettingsRoutes, painted: /Preview what would be created/, Component: SettingsPage, seam: SettingsToggle },
  { route: "/settings (read-only)", role: "Operator", stub: stubSettingsRoutes, painted: /Preview what would be created/, Component: SettingsPage, seam: SettingsToggle },
  { route: "/posture", role: "Operator", stub: stubPostureRoutes, painted: new RegExp(HOST_A), Component: PosturePage },
  { route: "/posture (read-only)", role: "Viewer", stub: stubPostureRoutes, painted: new RegExp(HOST_A), Component: PosturePage },
  { route: "/devices/[id]", role: "Operator", stub: stubDeviceRoutes, painted: new RegExp(HOST_A), Component: DevicePage },
  { route: "/devices/[id] (read-only)", role: "Viewer", stub: stubDeviceRoutes, painted: new RegExp(HOST_A), Component: DevicePage },
];

describe("FE-010 — no action is a control inside a control", () => {
  for (const c of CASES) {
    it(`${c.route}: no tooltip trigger or focusable wrapper sits around a control`, async () => {
      c.stub();
      USER.current = { email: `${c.role.toLowerCase()}@vmr.local`, role: c.role };
      const host = mount(c.Component, c.seam);
      await pump(host);

      // POSITIVE CONTROL, before any absence claim: this page's own fixture
      // painted, and it painted controls, and at least one of those controls is
      // actually a tab stop. "No trigger wraps a button" is trivially true of a
      // page that rendered nothing, and is also true of a page whose buttons
      // are all disabled — which is why the reachability count is asserted too.
      expect(treeHasText(host.tree(), c.painted), `${c.route}: the page painted nothing recognisable`).toBe(true);
      const s = sweep(host.tree());
      expect(s.controls, `${c.route}: the page rendered no controls to check`).toBeGreaterThan(0);
      expect(s.tabStops.length, `${c.route}: nothing on the page takes keyboard focus at all`).toBeGreaterThan(0);
      expect(s.reachableControls, `${c.route}: not one control is keyboard-reachable`).toBeGreaterThan(0);

      expect(s.wrappers, `${c.route} has a control nested inside a trigger/wrapper`).toEqual([]);
    });

    it(`${c.route}: every tab stop announces something`, async () => {
      c.stub();
      USER.current = { email: `${c.role.toLowerCase()}@vmr.local`, role: c.role };
      const host = mount(c.Component, c.seam);
      await pump(host);

      const s = sweep(host.tree());
      // Non-vacuity: the tab sequence is walked and it is not empty, so the
      // absence claim below is about real stops rather than a real absence.
      expect(s.tabStops.length, `${c.route}: the page has no tab stops to name`).toBeGreaterThan(0);
      expect(s.unnamed, `${c.route} has a tab stop with no accessible name`).toEqual([]);
    });
  }
});

/* ------------------------------------------------------------------ *
 * The tab ORDER, and the one control that must NOT be in it
 *
 * Reachability on its own is half the claim. What a keyboard user feels is
 * that the action they are on comes in the order the page draws it, and that
 * the control they CANNOT press is not sitting in the sequence pretending to
 * be it.
 * ------------------------------------------------------------------ */

describe("FE-010 — the EOL row's actions are in the tab order the row draws", () => {
  it("a write role gets all three row links, named, in the row's own order", async () => {
    stubEolRoutes();
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(EolPage);
    await pump(host);

    const kevName = `View known-exploited findings for ${HOST_A}`;
    const requestName = `Request an exception for ${HOST_A}`;
    const findingsName = `View all findings for ${HOST_A}`;

    // POSITIVE CONTROL: all three controls are really on screen.
    const controls = controlsIn(host.tree(), CONTROLS).map(accessibleName);
    for (const n of [kevName, requestName, findingsName]) {
      expect(controls, `the row never painted "${n}" (painted: ${controls.join(" | ")})`).toContain(n);
    }

    // …and all three are in the tab sequence, in the order the row draws them:
    // KEV column, then Exception column, then the Findings column.
    const stops = tabOrder(host.tree(), CONTROLS);
    const kev = indexOfStop(stops, kevName);
    const request = indexOfStop(stops, requestName);
    const findings = indexOfStop(stops, findingsName);
    expect(kev, `"${kevName}" is not a tab stop`).toBeGreaterThanOrEqual(0);
    expect(request, `"${requestName}" is not a tab stop`).toBeGreaterThanOrEqual(0);
    expect(findings, `"${findingsName}" is not a tab stop`).toBeGreaterThanOrEqual(0);
    expect(kev, "the KEV link does not come before the request action").toBeLessThan(request);
    expect(request, "the request action does not come before the findings link").toBeLessThan(findings);
  });

  it("a read-only role: the request CONTROL leaves the tab order and its explanation takes its place", async () => {
    stubEolRoutes();
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(EolPage);
    await pump(host);

    const requestName = `Request an exception for ${HOST_A}`;
    const whyName = `Why ${requestName} is unavailable`;

    // POSITIVE CONTROL, both halves, BEFORE the absence claim: the disabled
    // control really is drawn, and so is its explanation. Without the first,
    // "the control is not in the tab order" would also be true of a page that
    // stopped drawing it; without the second, it would be true of a page that
    // stopped explaining it — which is the bug fix #17 was filed for.
    const controls = controlsIn(host.tree(), CONTROLS).map(accessibleName);
    expect(controls, "the read-only row painted no request control at all").toContain(requestName);
    const disabled = findNode(host.tree(), (el) => isControl(el) && accessibleName(el) === requestName)!;
    expect(isDisabledElement(disabled), "the read-only request control is not actually disabled").toBe(true);
    const stops = tabOrder(host.tree(), CONTROLS);
    const names = stops.map((s) => s.name);
    expect(names, "the read-only row painted no explanation target").toContain(whyName);

    // THE ABSENCE CLAIM: a disabled control is not in the tab order. A browser
    // skips it, so a test that counted it would be claiming reachability the
    // keyboard does not have.
    expect(names, "a disabled request control is in the tab order").not.toContain(requestName);
    // …and the sibling links beside it still are, so this is not "nothing is
    // focusable here" wearing a disguise.
    expect(names).toContain(`View all findings for ${HOST_A}`);
  });
});

describe("FE-010 — the Settings switches are one stop each, and stay explained", () => {
  const SETTING_LABEL = "Auto-remediation";

  /**
   * The settings page's real switch, running with the props the page ITSELF
   * gave it.
   *
   * The hook host runs the page and the page-local `Toggle` is an opaque
   * element in the page's output (a component boundary it cannot cross), and
   * its own `seam` slot exists to run a component for its EFFECTS — the
   * rendered tree is discarded there. So the fixture is read back out of the
   * page's real output rather than hand-written: if the page stops passing
   * `disabled`, or passes a different `reason`, this reads the change, and a
   * hand-written copy would quietly keep testing the old contract.
   */
  async function renderThePagesOwnSwitch(role: string): Promise<any> {
    stubSettingsRoutes();
    USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
    const page = mount(SettingsPage);
    await pump(page);

    // POSITIVE CONTROL: the page really drew this row, and drew it as a Toggle
    // carrying THIS label. (A `Toggle` holds its label as a prop, not as
    // children, so a text search can never see it — the element is the only
    // honest way to ask.)
    expect(treeHasText(page.tree(), /Preview what would be created/), "settings painted no Remediation card").toBe(true);
    const row = findNode(page.tree(), (el) => el.type === SettingsToggle && el.props.label === SETTING_LABEL);
    expect(row, `settings drew no Toggle for "${SETTING_LABEL}"`).toBeTruthy();

    const control = createHookHost(SettingsToggle, row!.props as any);
    mounted.push(control);
    await pump(control);
    return control;
  }

  it("a SuperAdmin's switch is the only tab stop for that setting", async () => {
    const host = await renderThePagesOwnSwitch("SuperAdmin");

    const stops = tabOrder(host.tree(), CONTROLS);
    const named = stops.filter((s) => s.name === SETTING_LABEL);
    // One switch, one stop. It used to be a role="button" Tooltip.Trigger div
    // PLUS the switch, so eight settings switches were sixteen Tab presses and
    // half of them landed on a button that activated nothing.
    expect(named.length, `"${SETTING_LABEL}" is ${named.length} tab stops, not 1`).toBe(1);
    // The switch is a real, enabled control (positive control for the claim
    // that the count above is a count of REACHABLE things).
    const sw = findNode(host.tree(), (el) => el.type === Switch);
    expect(sw, "the page's own switch drew no Switch control").toBeTruthy();
    expect(isDisabledElement(sw!), "a SuperAdmin's switch is drawn disabled").toBe(false);
  });

  it("an Operator's switch leaves the tab order and one named explanation takes its place", async () => {
    const host = await renderThePagesOwnSwitch("Operator");

    // POSITIVE CONTROL, both halves, BEFORE the absence claim: the switch is
    // drawn, and it is drawn DISABLED. Without the first, "the switch is not in
    // the tab order" would also hold of a page that stopped drawing it; without
    // the second, of a page that stopped explaining it — the defect fix #17 was
    // filed for.
    const sw = findNode(host.tree(), (el) => el.type === Switch);
    expect(sw, `the page drew no "${SETTING_LABEL}" switch`).toBeTruthy();
    expect(isDisabledElement(sw!), "the read-only switch is not actually disabled").toBe(true);

    const stops = tabOrder(host.tree(), CONTROLS);
    const names = stops.map((s) => s.name);
    // The switch is out of the tab order: a browser skips a disabled control,
    // so counting it would claim reachability the keyboard does not have.
    expect(names, "a disabled settings switch is in the tab order").not.toContain(SETTING_LABEL);
    // …and exactly ONE named target explains it, sitting beside the switch.
    const why = names.filter((n) => n === `Why ${SETTING_LABEL} is unavailable`);
    expect(why.length, "the disabled switch has no keyboard-reachable explanation").toBe(1);
    // The reason is that Tooltip's own content, so the name is not a label
    // with nothing behind it. The content is a SIBLING of the trigger under
    // the Tooltip root, which is where HeroUI puts it.
    const root = findNode(host.tree(), (el) => el.type === Tooltip)!;
    const content = findNode(root, (el) => el.type === Tooltip.Content);
    expect(content, "the explanation target has no reason behind it").toBeTruthy();
    // FE-010: the sentence is now "<Action>: <consequence>. Requires the
    // <Role> role — you are signed in as <role>.", so the role clause carries
    // the article. The claim here is unchanged and still the point: the reason
    // behind the explanation target is the page's own, drawn from the shared
    // permission table rather than composed by this page.
    expect(nodeText(content!).trim(), "the reason behind the explanation is not the page's own").toMatch(/Requires the SuperAdmin role/);
    // The same words are on screen, so a sighted operator is not told something
    // the explanation target does not say. (FE-010 added the article, so this
    // matches the composed sentence rather than a bare role name.)
    expect(treeHasText(host.tree(), /Requires the SuperAdmin role/)).toBe(true);
  });
});

describe("FE-010 — the findings queue names the host on every row action", () => {
  it("a write role: the row actions are named for the host, and each is one stop", async () => {
    stubFindingsRoutes();
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(FindingsPage);
    await pump(host);

    expect(treeHasText(host.tree(), new RegExp(HOST_A)), "the findings queue painted no host").toBe(true);
    const names = tabOrder(host.tree(), CONTROLS).map((s) => s.name);
    // Every action the queue offers names the finding it acts on. A bare
    // "Remediate" repeated for every row is an announcement that identifies
    // nothing — and naming only the HOST would still repeat, because one host
    // routinely carries dozens of open findings.
    const actions = names.filter((n) => /^(Triage|Remediate|Remediate knowledge base|Evidence)/.test(n));
    expect(actions.length, "the queue offered no row actions to name").toBeGreaterThan(0);
    for (const n of actions) {
      expect(n, `row action "${n}" does not name the host it acts on`).toContain(HOST_A);
    }
    // Both findings in the fixture are on the SAME host, so a host-only name
    // would repeat verbatim: the CVE is what tells the rows apart.
    expect(actions.join(" "), "no row action named a finding by its CVE").toMatch(/CVE-2026-0001/);
    expect(actions.join(" "), "no row action named a finding by its CVE").toMatch(/CVE-2026-0002/);
    // No two row actions share a name, so the operator can tell them apart.
    expect(new Set(actions).size, `row actions repeat a name: ${actions.join(" | ")}`).toBe(actions.length);
  });

  it("a read-only role: the queue still explains every unavailable action once", async () => {
    stubFindingsRoutes();
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(FindingsPage);
    await pump(host);

    const s = sweep(host.tree());
    // POSITIVE CONTROL: the read-only queue really did draw the unavailable
    // actions and their explanations, so the wrapper check below is a claim
    // about a composition that exists rather than about a page that is empty.
    expect(s.controls, "the read-only findings queue painted no controls").toBeGreaterThan(0);
    const stops = tabOrder(host.tree(), CONTROLS);
    const whys = stops.filter((x) => /^Why /.test(x.name));
    expect(whys.length, "the read-only queue explained nothing").toBeGreaterThan(0);
    for (const w of whys) {
      expect(w.name, `explanation "${w.name}" does not name the action or host it is about`).toContain(HOST_A);
    }
    expect(s.wrappers, "the read-only findings queue nests a control inside a trigger").toEqual([]);
  });
});

describe("FE-010 — the posture page names the check and host behind each row action", () => {
  it("a write role: Remediate is named for the check and the host", async () => {
    stubPostureRoutes();
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = mount(PosturePage);
    await pump(host);

    expect(treeHasText(host.tree(), /SSH-1234/), "the posture page painted no check").toBe(true);
    const names = tabOrder(host.tree(), CONTROLS).map((s) => s.name);
    const remediate = names.filter((n) => /^Remediate /.test(n));
    // POSITIVE CONTROL: the page really offered the row action…
    expect(remediate.length, "the posture page offered no Remediate action").toBeGreaterThan(0);
    // …and it says which check on which host, which is the only thing that
    // distinguishes one row's control from the next.
    for (const n of remediate) {
      expect(n, `"${n}" does not name the check`).toContain("SSH-1234");
      expect(n, `"${n}" does not name the host`).toContain(HOST_A);
    }
  });

  it("a read-only role is told which row is read-only and what would unlock it", async () => {
    stubPostureRoutes();
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount(PosturePage);
    await pump(host);

    expect(treeHasText(host.tree(), /SSH-1234/), "the read-only posture page painted no check").toBe(true);
    // The bare "read-only" span it used to paint was the same word in every
    // row's Actions cell and named neither the row nor the way out.
    expect(treeHasText(host.tree(), /read-only SSH-1234 on WIN-EOL-01/)).toBe(true);
    // The minimum is read from the table rather than spelled out here, because
    // the hand-written "requires Operator+" this used to assert was FALSE:
    // every POST the posture page makes is a plain write-gated POST, so the
    // server's minimum is an ANALYST (see PERM_MAP.posture_remediate). A
    // literal here is a fourth copy of the same fact; `minRoleFor` cannot drift.
    // "the" is part of the composed clause, not decoration: the sentence is
    // built by `refusalSentence` in components/rbac.tsx, so a pattern that
    // omits the article is a copy of a spelling rather than of the rule.
    expect(treeHasText(host.tree(), new RegExp(`Requires the ${minRoleFor("posture_remediate")} role`))).toBe(true);
  });
});
