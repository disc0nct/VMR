/**
 * Findings filter-state behaviour (P2 Task 8).
 *
 * These drive the REAL page component (app/findings/page.tsx) through a hook
 * host, so every assertion is on behaviour the browser would produce: the real
 * request URLs the page issues, the real values its own controls hold, and the
 * real text it renders. Nothing here asserts on source text.
 *
 * Why a hook host instead of @testing-library/react: this workspace has no DOM
 * in vitest (no jsdom / happy-dom / testing-library installed, `environment`
 * defaults to node) and adding a DOM stack is outside this task's file scope.
 * See lib/hook-host.ts for exactly what it does and does not reproduce.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { controlForLabel, createHookHost, findNode, hasText, installDomStub, nodeText, walk } from "../../lib/hook-host";
import { QueryParamsReader, SEARCH_DEBOUNCE_MS } from "../../lib/filter-query";

// Mutable router state, read by the mocked useSearchParams. vi.hoisted runs
// before the (hoisted) vi.mock factory, so the closure is safe.
const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/findings",
  // Stable identity between navigations, a new object per navigation - the
  // contract QueryParamsReader's effect deps rely on.
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
}));

vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: { email: "analyst@vmr.local", role: "Analyst" }, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../components/page-context", () => ({
  useSetPageContext: () => {},
  useRegisterAiActions: () => {},
  useAiActionRegistry: () => ({ actions: [], run: () => {} }),
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../../components/api";
import FindingsPage from "./page";

const api = vi.mocked(fetchApi);
const mount = (): any => createHookHost(FindingsPage, {}, { seam: QueryParamsReader });

/* ---------------------------------------------------------------- helpers */

function finding(id: string, hostname: string, cve: string, riskScore = 55) {
  return {
    id,
    deviceId: `dev-${id}`,
    status: "open",
    riskScore,
    firstSeen: "2026-01-01T00:00:00.000Z",
    device: { hostname, os: "linux", osBuild: "1" },
    vulnerability: { cve, pkg: `pkg-${id}`, severity: "high" },
  };
}

const emptyResult = async () => ({ findings: [], total: 0 });

/** Every /findings request the page has issued, oldest first. */
function findingsRequests(): string[] {
  return api.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/findings?"));
}
const lastRequest = (): string => findingsRequests()[findingsRequests().length - 1] ?? "";

/**
 * Drain the microtask queue the mocked fetch resolves on, then repaint.
 *
 * RENDER FIRST, drain, render again. Effects only start inside a render pass,
 * so draining before the first render waits on a chain that has not begun - and
 * any assertion about painted data then passes vacuously (AGENTS.md records
 * this costing nine silently-passing tests in this repo).
 */
async function pump(host: any, rounds = 8): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function advance(host: any, ms: number): Promise<void> {
  host.render();
  await vi.advanceTimersByTimeAsync(ms);
  // The debounce commit changes state; the EFFECT that issues the request only
  // runs on a render, so render again before draining, then render once more
  // for the response.
  host.render();
  for (let i = 0; i < 16; i++) await Promise.resolve();
  host.render();
}

/** The page's own search box, found by the name it renders with. */
function searchBox(host: any) {
  const el = findNode(host.tree(), (e) => e.props.name === "q");
  if (!el) throw new Error("findings page: search control not found in the rendered tree");
  return el;
}
const searchValue = (host: any) => String(searchBox(host).props.value ?? "");
const typeQuery = (host: any, value: string) =>
  host.act(() => (searchBox(host).props.onChange as (v: string) => void)(value));

/** Drive the risk-band Select through its visible label, like a click would. */
function setSeverity(host: any, value: string) {
  const el = controlForLabel(host.tree(), "Risk band");
  if (!el) throw new Error("findings page: risk band control not found");
  host.act(() => (el.props.onChange as (v: string) => void)(value));
}
/** Drive the risk Slider through its aria-label. */
function setRiskMin(host: any, value: number) {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === "Risk min");
  if (!el) throw new Error("findings page: risk slider not found");
  host.act(() => (el.props.onChange as (v: number) => void)(value));
}

/** The Device filter Select, addressed by the option list it renders. */
function deviceSelect(host: any): any {
  const el = findNode(host.tree(), (e) => e.props.placeholder === "All devices");
  if (!el) throw new Error("findings page: the Device filter was not rendered");
  return el;
}
/** The options the Device filter is offering, read off its own option list. */
function deviceOptions(host: any): string[] {
  const out: string[] = [];
  walk(deviceSelect(host), (el: any) => {
    if (typeof el.props.textValue === "string") out.push(el.props.textValue);
    return undefined;
  });
  return out;
}

/**
 * The status STRIP - the real `Tabs.List` the page renders for it - and the
 * status ids it actually offers.
 *
 * Two Tabs live on this page (the status strip and the Grouped/All view
 * toggle) and both carry `onSelectionChange`, so "the Tabs element" is not an
 * address. The strip is addressed by the `aria-label="Status"` list the page
 * renders, which is also the positive control: `renderedStatusTabs` THROWS
 * when the strip is absent, and `selectStatus` REFUSES an id the strip does not
 * offer. Without that, every "the filter did not apply" claim in this file
 * could pass because the control was never on screen.
 */
function statusList(host: any): any {
  const list = findNode(host.tree(), (e) => e.props["aria-label"] === "Status");
  if (!list) throw new Error("findings page: the status filter strip was not rendered");
  return list;
}
function renderedStatusTabs(host: any): string[] {
  const out: string[] = [];
  walk(statusList(host), (el: any) => {
    if (typeof el.props.id === "string") out.push(el.props.id);
    return undefined;
  });
  return out;
}
function statusStripFor(host: any, tabId: string): any {
  const parents = new Map<any, any>();
  walk(host.tree(), (el: any, parent: any) => { parents.set(el, parent); return undefined; });
  let cur: any = statusList(host);
  while (cur && typeof cur.props.onSelectionChange !== "function") cur = parents.get(cur) ?? null;
  if (!cur) throw new Error("findings page: the status strip is not inside a Tabs with a selection handler");
  return cur;
}
const selectStatus = (host: any, id: string) => {
  const offered = renderedStatusTabs(host);
  if (!offered.includes(id)) {
    throw new Error(`findings page: the status strip offers [${offered.join(", ")}], not "${id}"`);
  }
  host.act(() => (statusStripFor(host, id).props.onSelectionChange as (k: string) => void)(id));
};

/** The findings Table.Content - the element that owns `onSortChange`. */
function findingsTable(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onSortChange === "function" && e.props["aria-label"] === "Findings");
  if (!el) throw new Error("findings page: the findings table was not rendered");
  return el;
}
const sortBy = (host: any, column: string, direction: "ascending" | "descending") =>
  host.act(() => (findingsTable(host).props.onSortChange as (d: any) => void)({ column, direction }));

/**
 * The shared `Pager` element the page renders, and the window it is HANDED.
 *
 * `Pager` is a child component, so the hook host does not run it and its own
 * "Showing 1-15 of 20" summary is not in this element tree (that string is
 * asserted against the REAL component in components/findings-pager.test.ts).
 * What IS here is the page's derived page state - the props the shared Pager
 * will paint - plus the page's own footer line, which is plain markup. Both
 * are the page's real output, and a control that changed neither is a
 * decoration.
 */
function pagerEl(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onPage === "function" && typeof e.props.onPageSize === "function");
  if (!el) throw new Error("findings page: the pager was not rendered");
  return el;
}
const pagerWindow = (host: any) => {
  const el = pagerEl(host);
  return {
    page: Number(el.props.page),
    totalPages: Number(el.props.totalPages),
    pageSize: Number(el.props.pageSize),
    total: Number(el.props.total),
  };
};
const goToPage = (host: any, n: number) => host.act(() => (pagerEl(host).props.onPage as (p: number) => void)(n));
const setRowsPerPage = (host: any, n: number) =>
  host.act(() => (pagerEl(host).props.onPageSize as (s: number) => void)(n));

/** The header copy the page states (PageHeader is a child component). */
const headerSubtitle = (host: any): string => {
  const card = findNode(host.tree(), (e) => e.props.title === "Findings");
  if (!card) throw new Error("findings page: the PageHeader was not rendered");
  return String(card.props.subtitle ?? "");
};
/** The footer's row/count line, read off the page's own element. */
const footerLine = (host: any): string => {
  const el = findNode(host.tree(), (e) => /\(page \d+\/\d+\)/.test(nodeText(e)) && String(e.type) === "span");
  if (!el) throw new Error("findings page: the footer count line was not rendered");
  return nodeText(el);
};
/** The "Sorted ..." line the page prints under the pager. */
const sortLine = (host: any): string => {
  const el = findNode(host.tree(), (e) => nodeText(e).startsWith("Sorted "));
  if (!el) throw new Error("findings page: the sort-state line was not rendered");
  return nodeText(el);
};
const emptyState = (host: any) => findNode(host.tree(), (e) => e.props.title === "No findings");
const errorState = (host: any) =>
  findNode(host.tree(), (e) => typeof e.props.message === "string" && e.props.message.includes("Failed to load findings"));

/**
 * A findings backend that answers per REQUEST rather than with one fixed list.
 *
 * Every "does the visible table follow the control" assertion needs a server
 * that would really filter, otherwise a page that ignored the control and
 * repainted the same rows would pass. `pick` receives the page's own query and
 * returns what that query should see; the helper then honours `limit`/`offset`
 * so paging is real.
 */
function installFleet(pick: (q: URLSearchParams) => { rows: any[]; stats?: any; scopedStats?: any }) {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/findings?")) {
      const q = new URL(`http://fixture${p}`).searchParams;
      const spec = pick(q);
      const all = spec.rows;
      const limit = Number(q.get("limit") ?? all.length);
      const offset = Number(q.get("offset") ?? 0);
      return { findings: all.slice(offset, offset + limit), total: all.length, stats: spec.stats, scopedStats: spec.scopedStats };
    }
    if (p === "/devices") return { devices: [] };
    return {};
  });
}

/** A row with a real package identity, so the Package column is not all dashes. */
function fleetRow(id: string, hostname: string, extra: Record<string, unknown> = {}) {
  return {
    ...finding(id, hostname, `CVE-2026-${id.replace(/\D/g, "")}`),
    evidenceJson: { software: { name: `pkg-${id}`, version: "1.0.0" } },
    ...extra,
  };
}

/* ------------------------------------------------------------------ setup */

beforeEach(() => {
  nav.url = "";
  nav.lastUrl = null;
  nav.sp = null;
  installDomStub();
  api.mockReset();
  api.mockImplementation(async (path: string) => {
    if (String(path).startsWith("/findings?")) return emptyResult();
    if (String(path) === "/devices") return { devices: [] };
    return {};
  });
  localStorage.clear();
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

/* ------------------------------------------------------------------ tests */

describe("findings search commits once per debounce interval", () => {
  it("turns a 13-keystroke burst into exactly one request carrying the final query", async () => {
    const host = mount();
    await pump(host);
    const before = findingsRequests().length;

    // Type the burst the way a keyboard does: draft text grows one char at a
    // time and every keystroke restarts the debounce window. No clock movement
    // between keystrokes here - test 2 below covers a burst that spans more
    // than one debounce interval.
    let typed = "";
    for (const ch of "CVE-2026-1234") {
      typed += ch;
      typeQuery(host, typed);
    }

    // Nothing yet: the box is live but nothing has been committed.
    expect(searchValue(host)).toBe("CVE-2026-1234");
    expect(findingsRequests()).toHaveLength(before);

    await advance(host, SEARCH_DEBOUNCE_MS - 1);
    expect(findingsRequests()).toHaveLength(before);

    await advance(host, 1);
    const after = findingsRequests();
    expect(after).toHaveLength(before + 1);
    expect(after[after.length - 1]).toContain("q=CVE-2026-1234");
  });

  it("does not re-request when a keystroke is followed by another burst inside the same interval", async () => {
    const host = mount();
    await pump(host);
    const before = findingsRequests().length;
    typeQuery(host, "CVE-");
    await advance(host, 300);
    typeQuery(host, "CVE-2026");
    await advance(host, 300);
    expect(findingsRequests()).toHaveLength(before); // the timer restarted
    await advance(host, SEARCH_DEBOUNCE_MS);
    const after = findingsRequests();
    expect(after).toHaveLength(before + 1);
    expect(after[after.length - 1]).toContain("q=CVE-2026");
  });

  it("cancels the pending commit on unmount so a torn-down page never fires a trailing request", async () => {
    const host = mount();
    await pump(host);
    const before = findingsRequests().length;
    typeQuery(host, "CVE-2026-1234");
    host.unmount();
    await vi.advanceTimersByTimeAsync(SEARCH_DEBOUNCE_MS * 4);
    expect(findingsRequests()).toHaveLength(before);
  });
});

describe("findings effective risk/severity intersection", () => {
  it("uses the stricter lower bound so a risk floor is never widened away by the severity band", async () => {
    const host = mount();
    await pump(host);
    setSeverity(host, "High");
    await pump(host);
    expect(lastRequest()).toContain("risk_min=70");

    setRiskMin(host, 80);
    await pump(host);
    // High is 70-89: the 80 floor must survive, not be replaced by the band.
    expect(lastRequest()).toContain("risk_min=80");
    expect(lastRequest()).toContain("risk_max=89.999");
    expect(nodeText(findNode(host.tree(), (e) => e.props["data-testid"] === "findings-effective-risk"))).toContain("80-89");
  });

  it("keeps a Critical band's open ceiling when no floor is set", async () => {
    const host = mount();
    await pump(host);
    setSeverity(host, "Critical");
    await pump(host);
    expect(lastRequest()).toContain("risk_min=90");
    expect(lastRequest()).not.toContain("risk_max");
  });

  it("reports an impossible risk/severity pair instead of answering as if it matched nothing", async () => {
    const host = mount();
    await pump(host);
    setSeverity(host, "High"); // 70-89
    await pump(host);
    setRiskMin(host, 95); // floor above the ceiling
    await pump(host);
    const issued = findingsRequests().length;

    const notice = findNode(host.tree(), (e) => e.props["data-testid"] === "findings-impossible-risk");
    expect(notice).not.toBeNull();
    expect(nodeText(notice)).toMatch(/Impossible filter/i);
    expect(nodeText(notice)).toMatch(/95/);
    expect(nodeText(notice)).toMatch(/High/);

    // No request is issued for a filter that cannot match: the page must not
    // hand back the High band as though the risk floor did not exist.
    await advance(host, 5_000);
    expect(findingsRequests()).toHaveLength(issued);
    // And it must not read as a plain empty result set either.
    expect(hasText(host.tree(), /Impossible filter/i)).toBe(true);
  });

  it("resumes requesting once the impossible pair is resolved", async () => {
    const host = mount();
    await pump(host);
    setSeverity(host, "High");
    await pump(host);
    setRiskMin(host, 95);
    await pump(host);
    setRiskMin(host, 75);
    await pump(host);
    const last = lastRequest();
    expect(last).toContain("risk_min=75");
    expect(last).toContain("risk_max=89.999");
    expect(findNode(host.tree(), (e) => e.props["data-testid"] === "findings-impossible-risk")).toBeNull();
  });
});

describe("findings URL query state fully replaces the route filters", () => {
  it("applies the whole query set from the URL on the first request", async () => {
    nav.url = "status=open&severity=High&deviceId=dev-1&q=CVE-2026-1&kev=true&riskMin=80";
    const host = mount();
    await pump(host);

    expect(searchValue(host)).toBe("CVE-2026-1");
    const req = lastRequest();
    expect(req).toContain("status=open");
    expect(req).toContain("risk_min=80");
    expect(req).toContain("risk_max=89.999");
    expect(req).toContain("deviceId=dev-1");
    expect(req).toContain("kev=true");
    expect(req).toContain("q=CVE-2026-1");
  });

  it("clears every filter the new URL omits when the route transitions to a bare query", async () => {
    nav.url = "status=open&severity=High&deviceId=dev-1&q=CVE-2026-1&kev=true&riskMin=80";
    const host = mount();
    await pump(host);
    expect(lastRequest()).toContain("status=open");

    // Same-route navigation to a bare /findings (client-side link, back
    // button, or a hand-edited URL) must not inherit the previous filters.
    nav.url = "";
    host.render();
    await pump(host);

    expect(searchValue(host)).toBe("");
    expect(hasText(host.tree(), "Risk min: 0")).toBe(true);
    const req = lastRequest();
    expect(req).not.toContain("status=");
    expect(req).not.toContain("risk_min");
    expect(req).not.toContain("risk_max");
    expect(req).not.toContain("deviceId=");
    expect(req).not.toContain("kev=");
    expect(req).not.toContain("q=");
  });

  it("replaces rather than merges on a same-route status transition", async () => {
    nav.url = "status=open&severity=Critical";
    const host = mount();
    await pump(host);
    expect(lastRequest()).toContain("status=open");
    expect(lastRequest()).toContain("risk_min=90");

    nav.url = "status=verified";
    host.render();
    await pump(host);
    const req = lastRequest();
    expect(req).toContain("status=verified");
    // severity=Critical is gone, so risk_min must be back to the floor only.
    expect(req).not.toContain("risk_max");
    expect(req).not.toContain("risk_min=90");
  });

  it("ignores an unknown status/severity value rather than filtering to it", async () => {
    nav.url = "status=not_a_status&severity=Catastrophic";
    const host = mount();
    await pump(host);
    const req = lastRequest();
    expect(req).not.toContain("status=");
    expect(req).not.toContain("risk_min");
  });
});

describe("findings response generation guard", () => {
  it("drops a slow earlier response instead of painting it over a newer result set", async () => {
    // Two generations of /findings, resolved out of order.
    const deferreds: Array<(v: any) => void> = [];
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) {
        return new Promise((resolve) => deferreds.push(resolve));
      }
      if (p === "/devices") return { devices: [] };
      return {};
    });

    const host = mount();
    await pump(host);
    const slow = deferreds[0]; // generation A: still in flight
    expect(slow).toBeTypeOf("function");

    // Re-filter while A is outstanding: generation B starts.
    setSeverity(host, "High");
    await pump(host);
    expect(deferreds.length).toBe(2);
    const fresh = deferreds[1];

    // B lands first, then the stale A resolves last (out-of-order arrival).
    fresh({ findings: [finding("new", "HOST-NEW", "CVE-2026-9999")], total: 1 });
    await pump(host);
    expect(hasText(host.tree(), "HOST-NEW")).toBe(true);

    slow({ findings: [finding("old", "HOST-OLD", "CVE-2026-1111")], total: 1 });
    await pump(host);

    expect(hasText(host.tree(), "HOST-NEW")).toBe(true);
    expect(hasText(host.tree(), "HOST-OLD")).toBe(false);
  });
});

/* ================================================================== *
 * FE-022: a control that changes the request must change WHAT IS SHOWN
 * ================================================================== *
 *
 * Every test below establishes a POSITIVE CONTROL FIRST - a known row and a
 * known control proven present in the element tree - and only then claims an
 * absence or a change. "HOST-OPEN-1 is not on screen" is worthless if the page
 * rendered nothing, so each one first asserts that the OTHER row IS on screen
 * and that the control it drives was actually found (`statusStripFor` and
 * friends throw rather than return null, which fails the test).
 *
 * The page is driven against a server that really filters (`installFleet`), so
 * a page that re-requested but repainted the same rows cannot pass.
 */

describe("a findings filter control changes the ROWS, not only the request", () => {
  it("a status tab swaps the visible queue and the request together", async () => {
    installFleet((q) => ({
      rows: q.get("status") === "open"
        ? [fleetRow("open1", "HOST-OPEN-1"), fleetRow("open2", "HOST-OPEN-2")]
        : [fleetRow("all1", "HOST-ALL-1"), fleetRow("all2", "HOST-ALL-2")],
    }));
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the component rendered, and the rows it was given are
    // on screen. Without this, every assertion below would pass on an empty
    // table.
    expect(hasText(host.tree(), "HOST-ALL-1"), "the findings table rendered no rows at all").toBe(true);
    expect(hasText(host.tree(), "HOST-ALL-2")).toBe(true);
    expect(hasText(host.tree(), "HOST-OPEN-1")).toBe(false);

    selectStatus(host, "open");
    await pump(host);

    expect(lastRequest()).toContain("status=open");
    expect(hasText(host.tree(), "HOST-OPEN-1"), "the Open tab did not repaint the table").toBe(true);
    expect(hasText(host.tree(), "HOST-ALL-1"), "the Open tab left the previous filter's rows on screen").toBe(false);
  });

  it("the debounced search repaints the table from the new response", async () => {
    installFleet((q) => ({
      rows: q.get("q") === "CVE-2026-7" ? [fleetRow("hit7", "HOST-HIT-7")] : [fleetRow("all1", "HOST-ALL-1")],
    }));
    const host = mount();
    await pump(host);
    expect(hasText(host.tree(), "HOST-ALL-1"), "no baseline row on screen").toBe(true);

    typeQuery(host, "CVE-2026-7");
    await advance(host, SEARCH_DEBOUNCE_MS);

    expect(lastRequest()).toContain("q=CVE-2026-7");
    expect(hasText(host.tree(), "HOST-HIT-7"), "the committed query did not repaint the table").toBe(true);
    expect(hasText(host.tree(), "HOST-ALL-1")).toBe(false);
  });

  it("a severity band repaints the table as well as restating the window", async () => {
    // The band reaches the wire as the effective `risk_min`/`risk_max` window,
    // not as a `severity=` param - that is the point of the shared window.
    installFleet((q) => ({
      rows: q.get("risk_min") === "70" ? [fleetRow("hi1", "HOST-HIGH-1")] : [fleetRow("all1", "HOST-ALL-1")],
    }));
    const host = mount();
    await pump(host);
    expect(hasText(host.tree(), "HOST-ALL-1"), "no baseline row on screen").toBe(true);

    setSeverity(host, "High");
    await pump(host);

    expect(lastRequest()).toContain("risk_min=70");
    expect(nodeText(findNode(host.tree(), (e) => e.props["data-testid"] === "findings-effective-risk"))).toContain("70-89");
    expect(hasText(host.tree(), "HOST-HIGH-1"), "the severity band did not repaint the table").toBe(true);
    expect(hasText(host.tree(), "HOST-ALL-1")).toBe(false);
  });
});

describe("findings pagination shows a DIFFERENT row set per page", () => {
  // 20 distinct host/package rows, so the grouped view collapses to 20 rows and
  // the default pageSize of 15 leaves a real second page.
  const rows = Array.from({ length: 20 }, (_, i) =>
    fleetRow(String(i + 1), i < 15 ? `HOST-P1-${String(i + 1).padStart(2, "0")}` : `HOST-P2-${String(i + 1).padStart(2, "0")}`),
  );

  it("page 2 renders page-2 rows and drops page-1 rows", async () => {
    installFleet(() => ({ rows }));
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL, in four parts: the table rendered page 1's rows, the
    // footer named page 1 of 2, the pager was handed a real two-page window,
    // and page 2's first row is NOT on screen. A test that skipped any of these
    // would pass on a page that rendered nothing.
    expect(hasText(host.tree(), "HOST-P1-01"), "page 1 rendered no rows").toBe(true);
    expect(hasText(host.tree(), "HOST-P1-15")).toBe(true);
    expect(footerLine(host)).toContain("Rows 1–15");
    expect(footerLine(host)).toContain("20 findings");
    expect(footerLine(host)).toContain("page 1/2");
    expect(pagerWindow(host)).toEqual({ page: 1, totalPages: 2, pageSize: 15, total: 20 });
    expect(hasText(host.tree(), "HOST-P2-16"), "page 2's rows were already on page 1").toBe(false);

    goToPage(host, 2);
    await pump(host);

    expect(hasText(host.tree(), "HOST-P2-16"), "page 2 did not render its own rows").toBe(true);
    expect(hasText(host.tree(), "HOST-P2-20")).toBe(true);
    expect(pagerWindow(host).page).toBe(2);
    expect(footerLine(host)).toContain("Rows 16–20");
    expect(footerLine(host)).toContain("20 findings");
    expect(footerLine(host)).toContain("page 2/2");
    expect(hasText(host.tree(), "HOST-P1-01"), "page 2 still shows page 1's rows").toBe(false);
  });

  it("the rows-per-page control changes the painted window", async () => {
    installFleet(() => ({ rows }));
    const host = mount();
    await pump(host);
    // POSITIVE CONTROL: the 15-row window, its pager props, and the row that
    // the wider window will bring into view.
    expect(footerLine(host)).toContain("Rows 1–15");
    expect(pagerWindow(host)).toEqual({ page: 1, totalPages: 2, pageSize: 15, total: 20 });
    expect(hasText(host.tree(), "HOST-P1-01")).toBe(true);
    expect(hasText(host.tree(), "HOST-P2-20"), "the twentieth row is not page 1's to show").toBe(false);

    setRowsPerPage(host, 25);
    await pump(host);

    expect(pagerWindow(host), "the row window did not follow the page-size control")
      .toEqual({ page: 1, totalPages: 1, pageSize: 25, total: 20 });
    expect(footerLine(host)).toContain("Rows 1–20");
    // 20 rows is more than 15, so the last page-2 row is now on screen: the
    // control did not merely relabel the same fifteen rows.
    expect(hasText(host.tree(), "HOST-P2-20"), "the wider window did not bring the twentieth row on screen").toBe(true);
  });
});

describe("findings sort is page state the URL can set AND clear", () => {
  const rows = [fleetRow("s1", "HOST-S-1"), fleetRow("s2", "HOST-S-2")];

  it("applies ?sort=&dir= from the URL instead of announcing the default order", async () => {
    installFleet(() => ({ rows }));
    nav.url = "sort=sla&dir=asc";
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the table rendered, and the page states SOME order.
    expect(hasText(host.tree(), "HOST-S-1"), "the findings table rendered no rows").toBe(true);
    expect(sortLine(host)).not.toBe("");
    expect(lastRequest(), "the deep link's sort was dropped from the request").toContain("sort=sla");
    expect(lastRequest()).toContain("dir=asc");
    expect(sortLine(host), "the page did not state the order the URL asked for").toContain("Sorted sla asc");
  });

  it("a header click restates the order, and a later bare URL clears it", async () => {
    installFleet(() => ({ rows }));
    const host = mount();
    await pump(host);
    // POSITIVE CONTROL: the default order is the one on screen to begin with.
    expect(sortLine(host)).toContain("KEV-first");
    expect(lastRequest()).not.toContain("sort=");

    sortBy(host, "risk", "descending");
    await pump(host);
    expect(lastRequest()).toContain("sort=risk");
    expect(lastRequest()).toContain("dir=desc");
    expect(sortLine(host)).toContain("Sorted risk desc");

    // Same-route navigation to a query that says nothing about the order must
    // REPLACE the sort, exactly like every other filter: the URL is this page's
    // deep-link contract, and a footer announcing an order the URL does not
    // carry is the FE-022 shape in a label.
    nav.url = "kev=true";
    host.render();
    await pump(host);

    expect(lastRequest()).not.toContain("sort=");
    expect(sortLine(host), "a dropped ?sort= left the previous order announced").toContain("KEV-first");
    // And the rows are still on screen - the clear did not blank the table.
    expect(hasText(host.tree(), "HOST-S-1")).toBe(true);
  });

  it("honours a ?sort= the table can show and refuses one it cannot, in the SAME parse", async () => {
    installFleet(() => ({ rows }));
    const host = mount();

    // Half 1 - `sla` IS a rendered column, so the parse applies it. This half
    // is what makes the test a proof rather than a guard: with the sort/dir keys
    // left out of the parser, this request carries no `sort=` and the footer
    // still announces the default order.
    nav.url = "sort=sla&dir=asc";
    host.render();
    await pump(host);
    expect(hasText(host.tree(), "HOST-S-1"), "the findings table rendered no rows").toBe(true);
    expect(lastRequest(), "a ?sort= the table CAN show was dropped from the request").toContain("sort=sla");
    expect(lastRequest()).toContain("dir=asc");
    expect(sortLine(host)).toContain("Sorted sla asc");

    // Half 2 - `firstSeen` is a real server sort key but the table renders no
    // such column, so the console must not announce an order it cannot
    // highlight. The order from half 1 is REPLACED, not merged.
    nav.url = "sort=firstSeen&dir=desc";
    host.render();
    await pump(host);
    expect(hasText(host.tree(), "HOST-S-1"), "the findings table rendered no rows").toBe(true);
    expect(sortLine(host), "the page announced a sort it has no column for").not.toContain("firstSeen");
    expect(lastRequest(), "a ?sort= with no column still reached the wire").not.toContain("sort=");
  });
});

describe("findings header: a STOCK does not move with the filter, a FLOW does", () => {
  // The same fleet, two scopes. `stats` is the whole platform and is what the
  // header leads with; `scopedStats` is the filtered slice.
  const STATS = { total: 400, kevCount: 12, critical: 3, overdue: 40 };
  const SCOPED: Record<string, { total: number; kevCount: number; critical: number; overdue: number }> = {
    open: { total: 2, kevCount: 1, critical: 1, overdue: 0 },
    "": { total: 400, kevCount: 12, critical: 3, overdue: 40 },
  };

  it("keeps the global totals identical across a filter and adds a labelled scoped count", async () => {
    installFleet((q) => ({
      rows: q.get("status") === "open" ? [fleetRow("o1", "HOST-OPEN-1")] : [fleetRow("a1", "HOST-ALL-1")],
      stats: STATS,
      scopedStats: SCOPED[q.get("status") ?? ""],
    }));
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the header exists, states the global stock, and is NOT
    // yet claiming a filtered scope (nothing is filtered).
    const before = headerSubtitle(host);
    expect(before).toContain("Global queue");
    expect(before).toContain("400 total");
    expect(before).toContain("12 KEV");
    expect(before).toContain("40 overdue");
    expect(before).not.toContain("matching these filters");
    expect(hasText(host.tree(), "HOST-ALL-1"), "the findings table rendered no rows").toBe(true);

    selectStatus(host, "open");
    await pump(host);

    const after = headerSubtitle(host);
    // The STOCK is byte-identical: a stock scoped to a shorter window would
    // understate the risk the operator is accountable for, so it must not move.
    expect(after.replace(/ · matching these filters:.*$/, "")).toBe(before);
    // The FLOW appears, is labelled as filtered, and is the server's number -
    // not a count recomputed over the rows this page happened to load.
    const scoped = after.slice(after.indexOf("matching these filters:"));
    expect(scoped).toContain("matching these filters: 2 findings");
    expect(scoped).toContain("1 highest-risk");
    expect(scoped).toContain("0 overdue");
    // ...and the global 40 did not leak into it.
    expect(scoped).not.toContain("40");

    // Clearing the filter removes the flow and leaves the stock untouched.
    selectStatus(host, "All");
    await pump(host);
    const cleared = headerSubtitle(host);
    expect(cleared).toBe(before);
    expect(hasText(host.tree(), "HOST-ALL-1"), "the queue did not come back when the filter cleared").toBe(true);
  });
});

describe("findings: a body that is not the contract is an ERROR, not an empty queue", () => {
  it("an explicit empty list is a real zero; a missing list is a failure", async () => {
    // Phase 1 - the contract, honoured: an EMPTY LIST is a real answer.
    installFleet(() => ({ rows: [] }));
    const host = mount();
    await pump(host);
    expect(emptyState(host), "an empty list did not render the real empty state").not.toBeNull();
    expect(errorState(host), "an empty list was reported as a failed read").toBeNull();
    // POSITIVE CONTROL for phase 2: the page IS rendering the table branch, and
    // it distinguishes the two states - so phase 2 cannot pass by accident.
    expect(headerSubtitle(host)).toContain("Global queue");

    // Phase 2 - the same route answering 2xx with a body that carries no
    // `findings` list at all. The old `j.findings || []` painted "No findings",
    // which is a clean healthy fleet, for a response that was never delivered.
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) return { total: 0 };
      if (p === "/devices") return { devices: [] };
      return {};
    });
    selectStatus(host, "open");
    await pump(host);

    expect(emptyState(host), "a body with no findings list still rendered the empty state").toBeNull();
    expect(errorState(host), "a body with no findings list did not surface an error").not.toBeNull();
  });

  it("a response with no count says so instead of printing the previous filter's number", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) {
        if (p.includes("status=open")) return { findings: [fleetRow("o1", "HOST-OPEN-1")] }; // no total
        return { findings: [fleetRow("a1", "HOST-ALL-1")], total: 7 };
      }
      if (p === "/devices") return { devices: [] };
      return {};
    });
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the count IS painted when the body carries one.
    expect(hasText(host.tree(), "HOST-ALL-1"), "the findings table rendered no rows").toBe(true);
    expect(footerLine(host)).toContain("7 findings");

    selectStatus(host, "open");
    await pump(host);

    expect(errorState(host), "a body with no total did not surface an error").not.toBeNull();
    expect(footerLine(host), "the previous filter's count was painted beside the new filter's read")
      .toContain("count unavailable");
    expect(footerLine(host)).not.toContain("7 findings");
  });

  it("a /devices body with no list is an error, not a silently empty Device filter", async () => {
    // The device dropdown and the group list ARE filter controls. An unreadable
    // /devices used to leave both quietly empty, so "All devices" offered no
    // options and the operator had no way to tell a broken read from a fleet
    // with one device. This is the FE-022 shape in a control: it renders as a
    // working filter and filters nothing.
    //
    // Two hosts, one test, because /devices is read once at mount: a second
    // mount is the only way to change what that one read answers, and mounting
    // separately is also what keeps the positive control (a good body really
    // does populate the filter) inside the same test as the negative.
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) return { findings: [], total: 0 };
      if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-D1", group: "servers" }] };
      return {};
    });
    const good = mount();
    await pump(good);

    // POSITIVE CONTROL: with a real list the filter really does offer the fleet,
    // and a good body is not reported as a failure. ("All devices" is the
    // no-filter sentinel the Select always renders.)
    expect(errorState(good), "a good /devices body was reported as a failure").toBeNull();
    expect(deviceOptions(good), "the Device filter offered no options from a good body").toEqual(["All devices", "HOST-D1"]);

    // The same route answering 2xx with a body carrying no `devices` list.
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) return { findings: [], total: 0 };
      if (p === "/devices") return {};
      return {};
    });
    const bad = mount();
    await pump(bad);

    expect(errorState(bad), "a body with no devices list did not surface an error").not.toBeNull();
    // The filter is left offering only its sentinel: a control that LOOKS
    // usable and can filter nothing. Before the fix this was silent.
    expect(deviceOptions(bad)).toEqual(["All devices"]);
  });
});
