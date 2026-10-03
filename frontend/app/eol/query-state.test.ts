/**
 * EOL query-state behaviour (P2 Task 8).
 *
 * Same contract as /findings and /remediations, asserted against the REAL page
 * component through the hook host: the URL is the source of truth and it
 * REPLACES the filter set, so a route transition cannot leave a state filter
 * applied. See lib/hook-host.ts for what the host does and does not reproduce.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, walk } from "../../lib/hook-host";
import { QueryParamsReader } from "../../lib/filter-query";

const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/eol",
  // Stable identity between navigations, a new object per navigation.
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
}));

const USER = { email: "analyst@vmr.local", role: "Analyst" };
vi.mock("../../components/auth", () => ({
  // Stable identities: a fresh user object per call would change useRole/auth
  // dep arrays on every render and re-fire the page's load effect.
  useAuth: () => ({ user: USER, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../../components/api";
import EolPage from "./page";

const api = vi.mocked(fetchApi);
const mount = (): any => createHookHost(EolPage, {}, { seam: QueryParamsReader });

async function pump(host: any, rounds = 8): Promise<void> {
  // RENDER FIRST, drain, render again: effects only start inside a render pass,
  // so draining before the first render waits on a chain that has not begun
  // (AGENTS.md - this cost nine silently-passing tests elsewhere in the repo).
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The state Select, identified by the label it renders. */
function stateSelect(host: any) {
  return findNode(host.tree(), (e) => e.props["aria-label"] === "Filter by lifecycle state");
}
/** The selected lifecycle state, read off the page's own control. */
const selectedState = (host: any): string => {
  const el = stateSelect(host);
  if (!el) throw new Error("eol page: state select not found in the rendered tree");
  const v = String(el.props.value ?? "");
  return v === "__all" ? "" : v;
};

/** The summary stat the page paints from /lifecycle/summary. */
const meanDaysPastEol = (host: any): unknown =>
  findNode(host.tree(), (e) => e.props.label === "Mean days past EOL")?.props.value;

/** Drive the state Select, the way a click would. */
function setState(host: any, value: string) {
  const el = stateSelect(host);
  if (!el) throw new Error("eol page: state select not found in the rendered tree");
  host.act(() => (el.props.onChange as (v: string) => void)(value));
}

/**
 * The hostnames the inventory table actually painted, IN ORDER.
 *
 * The state filter and the column sort are both CLIENT-side on this page, so
 * "the filter changed the request" is not available as evidence: there is no
 * second request to inspect. The painted rows are the only honest observable,
 * and a test that claimed "no host is shown" without first showing a host
 * would pass on a table that rendered nothing.
 */
function paintedHosts(host: any): string[] {
  const out: string[] = [];
  walk(host.tree(), (el: any) => {
    const href = el.props.href;
    if (typeof href === "string" && href.startsWith("/devices/")) out.push(nodeText(el));
    return undefined;
  });
  return out;
}

/** The inventory table's own sort handler (client-side, over the loaded rows). */
function inventoryTable(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onSortChange === "function" && e.props["aria-label"] === "Lifecycle inventory");
  if (!el) throw new Error("eol page: the lifecycle inventory table was not rendered");
  return el;
}

/** The inventory Card's subtitle - the page's own statement of the scope. */
const inventorySubtitle = (host: any): string => {
  const el = findNode(host.tree(), (e) => e.props.title === "Lifecycle inventory");
  if (!el) throw new Error("eol page: the lifecycle inventory card was not rendered");
  return String(el.props.subtitle ?? "");
};

/** A device the page's /devices read answers with. */
function device(id: string, hostname: string, state: string, daysSinceEol: number) {
  return { id, hostname, os: "windows", osVersion: "10", lifecycle: { state, daysSinceEol } };
}

/**
 * Install a fleet + a lifecycle bundle for one test.
 *
 * A fixed fleet is what makes a "real zero" claim decidable: the same hosts, one
 * state that two of them report and one that none of them do.
 */
function installFleet(devices: any[]) {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices") return { devices };
    if (p === "/lifecycle/summary") return { meanDaysPastEol: 111, byState: {} };
    if (p === "/lifecycle/horizons") return [];
    if (p === "/lifecycle/exceptions") return { exceptions: [] };
    if (p === "/lifecycle/feed") return null;
    return {};
  });
}

beforeEach(() => {
  nav.url = "";
  nav.lastUrl = null;
  nav.sp = null;
  installDomStub();
  localStorage.clear();
  api.mockReset();
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices") return { devices: [] };
    if (p === "/lifecycle/summary") return { byState: {} };
    if (p === "/lifecycle/horizons") return [];
    if (p === "/lifecycle/exceptions") return { exceptions: [] };
    if (p === "/lifecycle/feed") return null;
    return {};
  });
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("eol URL query state fully replaces the route filters", () => {
  it("applies ?state= from the URL on mount", async () => {
    nav.url = "state=approaching_eol";
    const host = mount();
    await pump(host);
    expect(selectedState(host)).toBe("approaching_eol");
  });

  it("clears the state filter when the route transitions to a bare query", async () => {
    nav.url = "state=approaching_eol";
    const host = mount();
    await pump(host);
    expect(selectedState(host)).toBe("approaching_eol");

    // Same-route navigation to a bare /eol: the previous route's filter must
    // not survive just because the new URL is silent about it.
    nav.url = "";
    host.render();
    await pump(host);

    expect(selectedState(host)).not.toBe("approaching_eol");
    expect(selectedState(host)).toBe("");
  });

  it("replaces one lifecycle state with another instead of merging", async () => {
    nav.url = "state=approaching_eol";
    const host = mount();
    await pump(host);
    nav.url = "state=eol_grace";
    host.render();
    await pump(host);
    expect(selectedState(host)).toBe("eol_grace");
  });

  it("ignores a state outside the whitelist rather than filtering to it", async () => {
    nav.url = "state=not_a_lifecycle_state";
    const host = mount();
    await pump(host);
    expect(selectedState(host)).toBe("");
  });

  it("does not re-request the whole lifecycle bundle when the filter is cleared", async () => {
    nav.url = "state=eol_reached";
    const host = mount();
    await pump(host);
    const before = api.mock.calls.length;
    nav.url = "";
    host.render();
    await pump(host);
    // The lifecycle bundle is orthogonal to the client-side state filter, so
    // clearing it must not trigger a refetch storm.
    expect(api.mock.calls.length).toBe(before);
  });
});

describe("eol slow-response guard", () => {
  it("drops an earlier load that resolves after a newer one", async () => {
    const deferreds: Record<string, Array<(v: any) => void>> = {};
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p === "/devices" || p === "/lifecycle/summary") {
        return new Promise((resolve) => {
          (deferreds[p] ||= []).push(resolve);
        });
      }
      if (p === "/lifecycle/horizons") return [];
      if (p === "/lifecycle/exceptions") return { exceptions: [] };
      if (p === "/lifecycle/feed") return null;
      return {};
    });

    const host = mount();
    await pump(host);
    const slowDevices = deferreds["/devices"][0];
    const slowSummary = deferreds["/lifecycle/summary"][0];
    expect(slowDevices).toBeTypeOf("function");

    // Second load (manual refresh) while the first is still in flight.
    const refresh = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && typeof e.props.loading === "boolean");
    (refresh?.props.onClick as (() => void) | undefined)?.();
    await pump(host);
    expect(deferreds["/devices"].length).toBe(2);

    // Newer generation lands first, then the stale one resolves last. The
    // observable is the "Mean days past EOL" stat, which comes straight off
    // /lifecycle/summary. The stat is painted through countOrDash, so the
    // painted value is a DISPLAY STRING ("1111") and an unanswered count is
    // "—" rather than a bare 0. The guard's discriminating power is unaffected:
    // if the stale response were applied the painted value would be "2222".
    deferreds["/lifecycle/summary"][1]({ meanDaysPastEol: 1111 });
    deferreds["/devices"][1]({ devices: [] });
    await pump(host);
    expect(meanDaysPastEol(host)).toBe("1111");

    slowSummary({ meanDaysPastEol: 2222 });
    slowDevices({ devices: [] });
    await pump(host);

    expect(meanDaysPastEol(host)).toBe("1111");
  });
});

/* ================================================================== *
 * FE-022: a control that changes the table must change the TABLE
 * ================================================================== *
 *
 * The EOL state filter and the column sort are BOTH client-side over the rows
 * /devices answered with, so there is no second request to inspect: a control
 * that changed nothing at all would be indistinguishable from a working one
 * unless the PAINTED ROWS are compared. Every test below therefore paints a
 * known set of hostnames first (the positive control) and only then claims an
 * absence or a different order.
 */

describe("eol the state Select changes the PAINTED roster", () => {
  const FLEET = [
    device("dev-eol-1", "HOST-EOL-1", "eol", 400),
    device("dev-eol-2", "HOST-EOL-2", "eol", 120),
    device("dev-sup-1", "HOST-SUP-1", "supported", -900),
  ];

  it("swaps the roster in and out and names the state it is showing", async () => {
    installFleet(FLEET);
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the table rendered, with the default at-risk scope.
    expect(paintedHosts(host), "the lifecycle inventory rendered no hosts at all").toEqual(["HOST-EOL-1", "HOST-EOL-2"]);
    expect(inventorySubtitle(host)).toContain("Hosts at or near end of life");

    setState(host, "supported");
    await pump(host);

    // The state the Select holds is NOT the evidence; the rows are.
    expect(selectedState(host)).toBe("supported");
    expect(paintedHosts(host), "the state Select did not change the painted roster").toEqual(["HOST-SUP-1"]);
    expect(inventorySubtitle(host), "the card does not name the state it is showing").toContain("Hosts in state");

    // Back to the default scope: the two at-risk hosts return, and the
    // supported one leaves.
    setState(host, "__all");
    await pump(host);
    expect(paintedHosts(host)).toEqual(["HOST-EOL-1", "HOST-EOL-2"]);
  });

  it("proves a REAL ZERO as a PAIR: a state two hosts report beside one none does", async () => {
    // One fixed fleet, one test, both halves. A "no hosts in this state" claim
    // on its own would pass on a table that rendered nothing at all.
    installFleet(FLEET);
    const host = mount();
    await pump(host);

    // Half 1 - the non-empty half, in the SAME test: this is what makes the zero
    // below a statement about the fleet instead of about the render.
    setState(host, "eol");
    await pump(host);
    expect(paintedHosts(host)).toEqual(["HOST-EOL-1", "HOST-EOL-2"]);

    // Half 2 - the zero half. `eol_grace` is a real lifecycle state (it is in
    // the strip's own option list) that this fleet reports for nobody.
    setState(host, "eol_grace");
    await pump(host);
    expect(selectedState(host)).toBe("eol_grace");
    expect(paintedHosts(host), "a state no host reports painted a row anyway").toEqual([]);
    const empty = findNode(host.tree(), (e) => e.props.title === 'No hosts in "Grace period"');
    if (!empty) throw new Error(`a real zero did not render the named empty state`);
    expect(nodeText(empty.props.description)).toMatch(/clear the filter/i);
  });
});

describe("eol the column sort changes the painted order with no request at all", () => {
  it("reorders the roster the same set of hosts", async () => {
    // Worst-first is the default, so the 900-day host leads. Its NAME sorts
    // last, so "sort by host, ascending" is guaranteed to invert the order
    // rather than coincidentally reproduce it.
    installFleet([
      device("dev-worst", "HOST-SORT-B", "eol", 900),
      device("dev-recent", "HOST-SORT-A", "eol", 10),
    ]);
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: both hosts are on screen before anything is clicked, so
    // "the order flipped" cannot be satisfied by a table that lost a row.
    expect(paintedHosts(host)).toEqual(["HOST-SORT-B", "HOST-SORT-A"]);
    const requestsBefore = api.mock.calls.length;

    host.act(() => (inventoryTable(host).props.onSortChange as (d: any) => void)({ column: "host", direction: "ascending" }));
    await pump(host);

    // The DERIVED state moved, and the reason it could is that this sort never
    // needed a request - so a change here cannot be a re-request in disguise.
    expect(paintedHosts(host), "the sort did not reorder the painted rows").toEqual(["HOST-SORT-A", "HOST-SORT-B"]);
    expect(api.mock.calls.length, "a client-side sort issued a request").toBe(requestsBefore);
  });
});
