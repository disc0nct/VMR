/**
 * EOL query-state behaviour (P2 Task 8).
 *
 * Same contract as /findings and /remediations, asserted against the REAL page
 * component through the hook host: the URL is the source of truth and it
 * REPLACES the filter set, so a route transition cannot leave a state filter
 * applied. See lib/hook-host.ts for what the host does and does not reproduce.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub } from "../../lib/hook-host";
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
