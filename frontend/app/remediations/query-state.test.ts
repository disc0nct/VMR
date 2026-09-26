/**
 * Remediations query-state behaviour (P2 Task 8).
 *
 * Same contract as /findings and /eol, asserted against the REAL page component
 * through the hook host. The remediations page used to read
 * `window.location.search` once inside a mount-only effect, so a same-route
 * query change never applied at all and a dropped param never cleared. These
 * tests drive the real status tabs through real route transitions.
 * See lib/hook-host.ts for what the host does and does not reproduce.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, hasText, installDomStub, walk } from "../../lib/hook-host";
import { QueryParamsReader } from "../../lib/filter-query";

const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/remediations",
  // Stable identity between navigations, a new object per navigation.
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
}));

const USER = { email: "operator@vmr.local", role: "Operator" };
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
import RemediationsPage from "./page";

const api = vi.mocked(fetchApi);
const mount = (): any => createHookHost(RemediationsPage, {}, { seam: QueryParamsReader });

async function pump(host: any, rounds = 8): Promise<void> {
  // RENDER FIRST, drain, render again: effects only start inside a render pass,
  // so draining before the first render waits on a chain that has not begun
  // (AGENTS.md - this cost nine silently-passing tests elsewhere in the repo).
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The status Tabs, read off the page's own selected tab. */
const selectedTab = (host: any): string => {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === "Status filter");
  if (!el) throw new Error("remediations page: status tabs not found in the rendered tree");
  const tabs = findNode(host.tree(), (e) => typeof e.props.onSelectionChange === "function");
  return String(tabs?.props.selectedKey ?? "");
};

/** /remediations requests the page issued, oldest first. */
const queueRequests = (): string[] =>
  api.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/remediations?"));
const lastQueueRequest = (): string => queueRequests().at(-1) ?? "";

/** The status Tabs, addressed by the strip the page renders. */
function statusStrip(host: any): any {
  // This page has exactly ONE Tabs (the status strip), so the handler is the
  // address. `renderedStatusTabs` below is the positive control: it THROWS when
  // the strip is absent and REFUSES a tab the strip does not offer, so a
  // "the tab did not change the queue" claim can never pass because the
  // control was never on screen.
  const el = findNode(host.tree(), (e) => typeof e.props.onSelectionChange === "function");
  if (!el) throw new Error("remediations page: the status filter strip was not rendered");
  return el;
}
/** The status ids the strip actually offers - the positive control. */
function renderedStatusTabs(host: any): string[] {
  const out: string[] = [];
  walk(statusStrip(host), (el: any) => {
    if (typeof el.props.id === "string") out.push(el.props.id);
    return undefined;
  });
  if (!out.length) throw new Error("remediations page: the status strip rendered no tabs");
  return out;
}
const selectStatusTab = (host: any, id: string) => {
  const offered = renderedStatusTabs(host);
  if (!offered.includes(id)) throw new Error(`remediations page: the strip offers [${offered.join(", ")}], not "${id}"`);
  host.act(() => (statusStrip(host).props.onSelectionChange as (k: string) => void)(id));
};

/** The queue table's own sort handler (server-owned order, mirrored on the wire). */
function queueTable(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onSortChange === "function" && typeof e.props["aria-label"] === "string" && /task/i.test(String(e.props["aria-label"])));
  if (!el) throw new Error("remediations page: the queue table was not rendered");
  return el;
}
const emptyQueueState = (host: any) =>
  findNode(host.tree(), (e) => e.props.title === "No remediation tasks yet");
const queueErrorState = (host: any) =>
  findNode(host.tree(), (e) => typeof e.props.message === "string" && e.props.message.includes("Failed to load remediations"));
/** The page total the queue's pager is handed, or null when no pager is shown. */
const pagerTotal = (host: any): number | null => {
  const el = findNode(host.tree(), (e) => typeof e.props.onPage === "function" && typeof e.props.onPageSize === "function");
  if (!el) return null;
  return Number(el.props.total);
};

/** A remediation task row with a hostname the table will paint. */
function task(id: string, deviceId: string, status: string) {
  return { id, deviceId, targetCve: "CVE-2026-0000", targetPkg: "pkg", action: "pkg_update", status, createdAt: "2026-01-01T00:00:00.000Z" };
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
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    if (p === "/remediations/counts") return { counts: {} };
    if (p === "/remediations/digest") return null;
    if (p === "/devices") return { devices: [] };
    if (p === "/findings") return { findings: [] };
    if (p === "/settings") return { settings: {} };
    return {};
  });
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("remediations URL query state fully replaces the route filters", () => {
  it("applies ?status= from the URL on mount", async () => {
    nav.url = "status=pending_approval";
    const host = mount();
    await pump(host);
    expect(selectedTab(host)).toBe("pending_approval");
    expect(queueRequests().at(-1)).toContain("status=pending_approval");
  });

  it("applies a same-route query change, which the old mount-only read missed entirely", async () => {
    const host = mount();
    await pump(host);
    expect(selectedTab(host)).toBe("All");

    // Dashboard kanban -> this page, already mounted (client-side navigation).
    nav.url = "status=scheduled";
    host.render();
    await pump(host);

    expect(selectedTab(host)).toBe("scheduled");
    expect(queueRequests().at(-1)).toContain("status=scheduled");
  });

  it("clears the status tab when the route transitions to a bare query", async () => {
    nav.url = "status=pending_approval";
    const host = mount();
    await pump(host);
    expect(selectedTab(host)).toBe("pending_approval");

    nav.url = "";
    host.render();
    await pump(host);

    expect(selectedTab(host)).toBe("All");
    expect(queueRequests().at(-1)).not.toContain("status=");
  });

  it("replaces one status tab with another instead of merging", async () => {
    nav.url = "status=pending_approval";
    const host = mount();
    await pump(host);
    nav.url = "status=failed";
    host.render();
    await pump(host);
    expect(selectedTab(host)).toBe("failed");
  });

  it("maps the legacy dispatched/executing links onto the combined in-progress tab", async () => {
    nav.url = "status=dispatched";
    const host = mount();
    await pump(host);
    expect(selectedTab(host)).toBe("in_progress");

    nav.url = "status=executing";
    host.render();
    await pump(host);
    expect(selectedTab(host)).toBe("in_progress");
  });

  it("ignores a status outside the tab list rather than filtering the queue to it", async () => {
    nav.url = "status=not_a_status";
    const host = mount();
    await pump(host);
    expect(selectedTab(host)).toBe("All");
    expect(queueRequests().at(-1)).not.toContain("status=");
  });
});

describe("remediations response generation guard", () => {
  it("drops the slow earlier tick instead of painting old rows over fresh ones", async () => {
    const deferreds: Array<(v: any) => void> = [];
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) return new Promise((resolve) => deferreds.push(resolve));
      if (p === "/remediations/counts") return { counts: {} };
      if (p === "/remediations/digest") return null;
      if (p === "/devices") return { devices: [{ id: "dev-new", hostname: "HOST-NEW" }, { id: "dev-old", hostname: "HOST-OLD" }] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      return {};
    });

    const host = mount();
    await pump(host);
    const slow = deferreds[0];
    expect(slow).toBeTypeOf("function");

    // A status switch starts a newer generation while the first is in flight.
    nav.url = "status=failed";
    host.render();
    await pump(host);
    expect(deferreds.length).toBe(2);

    const task = (id: string, deviceId: string) => ({
      id, deviceId, targetCve: "CVE-2026-0000", targetPkg: "pkg",
      action: "pkg_update", status: "failed", createdAt: "2026-01-01T00:00:00.000Z",
    });

    // Newer generation lands first; the stale one resolves last.
    deferreds[1]({ tasks: [task("t-new", "dev-new")], total: 1 });
    await pump(host);
    expect(hasText(host.tree(), "HOST-NEW")).toBe(true);

    slow({ tasks: [task("t-old", "dev-old")], total: 1 });
    await pump(host);

    // The painted queue is still the newer generation's.
    expect(hasText(host.tree(), "HOST-NEW")).toBe(true);
    expect(hasText(host.tree(), "HOST-OLD")).toBe(false);
  });
});

/* ================================================================== *
 * FE-022: a control that changes the request must change WHAT IS SHOWN
 * ================================================================== *
 *
 * `selectedTab` above reads the CONTROL's own state, which is exactly the thing
 * FE-022 got wrong twice: a control that records a selection and leaves the
 * table alone looks identical from the control's side. These tests therefore
 * assert on the PAINTED QUEUE, and each one first paints a known task so that
 * a later "this host is gone" can only mean the table changed.
 */

describe("remediations the status tab changes the PAINTED queue", () => {
  it("swaps the rows in and out", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) {
        return p.includes("status=failed")
          ? { tasks: [task("t-f", "dev-f", "failed")], total: 1 }
          : { tasks: [task("t-a1", "dev-a1", "scheduled"), task("t-a2", "dev-a2", "scheduled")], total: 2 };
      }
      if (p === "/remediations/counts") return { counts: { scheduled: 2, failed: 1 }, total: 3 };
      if (p === "/remediations/digest") return null;
      if (p === "/devices") return { devices: [{ id: "dev-a1", hostname: "HOST-A1" }, { id: "dev-a2", hostname: "HOST-A2" }, { id: "dev-f", hostname: "HOST-F" }] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      return {};
    });
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the queue rendered two rows and the strip offers the tab
    // the test is about to press. Without the first, "the failed row is gone"
    // would pass on an empty table; without the second, the press would be a
    // control the page never offered.
    expect(hasText(host.tree(), "HOST-A1"), "the queue rendered no rows at all").toBe(true);
    expect(hasText(host.tree(), "HOST-A2")).toBe(true);
    expect(renderedStatusTabs(host)).toContain("failed");

    selectStatusTab(host, "failed");
    await pump(host);

    expect(lastQueueRequest()).toContain("status=failed");
    expect(hasText(host.tree(), "HOST-F"), "the Failed tab did not repaint the queue").toBe(true);
    expect(hasText(host.tree(), "HOST-A1"), "the Failed tab left the All window on screen").toBe(false);

    // And back: the All tab restores both scheduled rows and drops the failed one.
    selectStatusTab(host, "All");
    await pump(host);
    expect(hasText(host.tree(), "HOST-A1"), "the All tab did not bring the queue back").toBe(true);
    expect(hasText(host.tree(), "HOST-A2")).toBe(true);
    expect(hasText(host.tree(), "HOST-F")).toBe(false);
  });
});

describe("remediations sort is page state the URL can set AND clear", () => {
  const stub = async (path: string) => {
    const p = String(path);
    if (p.startsWith("/remediations?")) return { tasks: [task("t-1", "dev-1", "scheduled")], total: 1 };
    if (p === "/remediations/counts") return { counts: {}, total: 1 };
    if (p === "/remediations/digest") return null;
    if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-Q-1" }] };
    if (p === "/findings") return { findings: [] };
    if (p === "/settings") return { settings: {} };
    return {};
  };

  it("applies ?sort=&dir= from the URL", async () => {
    api.mockImplementation(stub);
    nav.url = "sort=status&dir=asc";
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the queue rendered.
    expect(hasText(host.tree(), "HOST-Q-1"), "the queue rendered no rows at all").toBe(true);
    expect(lastQueueRequest(), "the deep link's sort was dropped from the request").toContain("sort=status");
    expect(lastQueueRequest()).toContain("dir=asc");
  });

  it("a header click sets the order and a later bare URL clears it", async () => {
    api.mockImplementation(stub);
    const host = mount();
    await pump(host);
    // POSITIVE CONTROL: the default order is what the wire is carrying.
    expect(hasText(host.tree(), "HOST-Q-1"), "the queue rendered no rows at all").toBe(true);
    expect(lastQueueRequest()).not.toContain("sort=");

    host.act(() => (queueTable(host).props.onSortChange as (d: any) => void)({ column: "created", direction: "descending" }));
    await pump(host);
    expect(lastQueueRequest()).toContain("sort=created");
    expect(lastQueueRequest()).toContain("dir=desc");

    // A same-route transition to a query that says nothing about the order
    // REPLACES it, like every other filter on this page.
    nav.url = "status=scheduled";
    host.render();
    await pump(host);

    expect(lastQueueRequest(), "a dropped ?sort= left the previous order on the wire").not.toContain("sort=");
    expect(lastQueueRequest()).toContain("status=scheduled");
    expect(hasText(host.tree(), "HOST-Q-1"), "clearing the sort blanked the queue").toBe(true);
  });
});

describe("remediations: a body that is not the contract is an ERROR, not an empty queue", () => {
  it("an explicit empty list is a real zero; a missing list is a failure", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
      if (p === "/remediations/counts") return { counts: {}, total: 0 };
      if (p === "/remediations/digest") return null;
      if (p === "/devices") return { devices: [] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      return {};
    });
    const host = mount();
    await pump(host);

    // Half 1 - the contract honoured: an EMPTY LIST is a real answer, and it
    // gets the real empty state. This half is what makes half 2 a statement
    // about the RESPONSE rather than about the render.
    expect(emptyQueueState(host), "an empty list did not render the real empty state").not.toBeNull();
    expect(queueErrorState(host), "an empty list was reported as a failed read").toBeNull();

    // Half 2 - the same route answering 2xx with a body carrying no `tasks` list.
    // The old `t.tasks || []` painted "No remediation tasks yet" - a clean,
    // healthy platform - for a response that was never delivered.
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?") && p.includes("status=scheduled")) return { total: 0 };
      if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
      if (p === "/remediations/counts") return { counts: {}, total: 0 };
      if (p === "/remediations/digest") return null;
      if (p === "/devices") return { devices: [] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      return {};
    });
    selectStatusTab(host, "scheduled");
    await pump(host);

    expect(emptyQueueState(host), "a body with no tasks list still rendered the empty state").toBeNull();
    expect(queueErrorState(host), "a body with no tasks list did not surface an error").not.toBeNull();
  });

  it("pages on the SERVER total, and treats a missing total as unknown rather than the window", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      // One row on screen, 812 on the platform: the pager must be told 812.
      if (p.startsWith("/remediations?")) {
        if (p.includes("status=failed")) return { tasks: [task("t-f", "dev-f", "failed")] }; // no total
        return { tasks: [task("t-1", "dev-1", "scheduled")], total: 812 };
      }
      if (p === "/remediations/counts") return { counts: { scheduled: 800, failed: 12 }, total: 812 };
      if (p === "/remediations/digest") return null;
      if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-R-1" }, { id: "dev-f", hostname: "HOST-R-F" }] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      return {};
    });
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: the queue rendered, and the pager is fed the server's
    // 812 rather than the ONE row this page happens to hold. The old
    // `(t.tasks || []).length` fallback made that number 1 whenever a body
    // arrived without a total, so this assertion is the FE-023 shape moved onto
    // the pager.
    expect(hasText(host.tree(), "HOST-R-1"), "the queue rendered no rows at all").toBe(true);
    expect(queueErrorState(host)).toBeNull();
    expect(pagerTotal(host), "the pager is not paging on the server's total").toBe(812);

    selectStatusTab(host, "failed");
    await pump(host);

    expect(queueErrorState(host), "a body with no total did not surface an error").not.toBeNull();
    expect(pagerTotal(host), "the previous tab's total was still driving the pager").not.toBe(812);
  });
});
