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
import { controlForLabel, createHookHost, findNode, hasText, installDomStub, nodeText } from "../../lib/hook-host";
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

/** Drain the microtask queue the mocked fetch resolves on, then repaint. */
async function pump(host: any, rounds = 8): Promise<void> {
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function advance(host: any, ms: number): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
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

/** Drive the severity Select through its visible label, like a click would. */
function setSeverity(host: any, value: string) {
  const el = controlForLabel(host.tree(), "Severity");
  if (!el) throw new Error("findings page: severity control not found");
  host.act(() => (el.props.onChange as (v: string) => void)(value));
}
/** Drive the risk Slider through its aria-label. */
function setRiskMin(host: any, value: number) {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === "Risk min");
  if (!el) throw new Error("findings page: risk slider not found");
  host.act(() => (el.props.onChange as (v: number) => void)(value));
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
