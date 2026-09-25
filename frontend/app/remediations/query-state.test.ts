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
import { createHookHost, findNode, hasText, installDomStub } from "../../lib/hook-host";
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
