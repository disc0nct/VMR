/**
 * The shared Pager the findings page (and the audit page) render.
 *
 * Fix #13: the findings page used to duplicate this component's page-window
 * helper line-for-line. P2 Task 8 extended the one-implementation rule to the
 * filter/query-state contract, so the debounce, the full-replace URL parse and
 * the effective risk/severity window live in `lib/filter-query.ts`.
 *
 * WHY THIS FILE IS BEHAVIOURAL, NOT A SOURCE SCAN
 * -----------------------------------------------
 * A previous version of the P2 half of this file asserted that
 * `app/findings/page.tsx` CONTAINED the strings "useDraftQuery",
 * "parseQueryState" and friends, and did NOT match /High:\s*\[70/. That is the
 * "assert on source text" shape AGENTS.md calls out: it proves a substring is
 * somewhere in a file, passes for the wrong reason, and breaks on a harmless
 * refactor - and three of those four greps could not fail at all if the debounce
 * were removed (the import would have to be removed with it).
 *
 * What actually decides the contract is BEHAVIOUR, and it is asserted here:
 *   - the REAL `Pager` component paints the shared `pageWindow` and the shared
 *     "Showing a-b of N" copy, for both a short and a long queue;
 *   - the REAL findings page hands that same Pager a window that follows its own
 *     page and page-size controls, and the rows it paints follow too
 *     (app/findings/filter-state.test.ts owns the row-level half; this file
 *     owns the Pager's own half).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { childrenOf, createHookHost, findNode, installDomStub, nodeText, walk } from "../lib/hook-host";
import { Pager, pageWindow } from "./pager";
import { QueryParamsReader } from "../lib/filter-query";

// The findings page only renders a Pager with rows in it, so this file needs the
// same seam/mock set the page's own query-state suite uses. Deliberately kept
// minimal: the assertions here are about the pager window, not about filtering.
const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/findings",
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
}));

const USER = { email: "analyst@vmr.local", role: "Analyst" };
vi.mock("./auth", () => ({
  useAuth: () => ({ user: USER, loaded: true }),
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

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "./api";
import FindingsPage from "../app/findings/page";

const api = vi.mocked(fetchApi);

function row(id: number) {
  return {
    id: `f${id}`,
    deviceId: `dev-${id}`,
    status: "open",
    riskScore: 55,
    firstSeen: "2026-01-01T00:00:00.000Z",
    device: { hostname: `HOST-P-${String(id).padStart(2, "0")}`, os: "linux", osBuild: "1" },
    vulnerability: { cveId: `CVE-2026-${1000 + id}`, severity: "medium" },
    evidenceJson: { software: { name: `pkg-${id}`, version: "1.0.0" } },
  };
}

/** 40 rows: two and a half default pages, and a long enough window to ellipsise. */
const FLEET = Array.from({ length: 40 }, (_, i) => row(i + 1));

async function pump(host: any, rounds = 8): Promise<void> {
  // RENDER FIRST, drain, render again: effects only start inside a render pass,
  // so draining before the first render waits on a chain that has not begun.
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/**
 * The page numbers the REAL Pager painted, in document order.
 *
 * A number is the INNERMOST element whose whole text is digits - anchoring on
 * "innermost" keeps the count right, because the number also appears in the
 * link's ancestors.
 */
function paintedPageNumbers(pagerTree: unknown): string[] {
  const out: string[] = [];
  walk(pagerTree, (el: any) => {
    if (childrenOf(el).some((c) => c && typeof c === "object")) return undefined;
    const text = nodeText(el).trim();
    if (!/^\d+$/.test(text)) return undefined;
    out.push(text);
    return false;
  });
  return out;
}

/**
 * How many page ENTRIES the pager rendered, gaps included.
 *
 * `Pagination.Ellipsis` is a HeroUI component with no children in this
 * element tree, so a gap paints no text of its own - which is exactly why
 * counting numbers alone would let a pager that silently dropped its gaps pass.
 * The entry list is located from the Previous control outwards: Previous sits in
 * the first `Pagination.Item`, and that item's parent is the page list, whose
 * children are [Prev, ...window, Next].
 */
function paintedPageEntryCount(pagerTree: unknown): number {
  const parents = new Map<any, any>();
  walk(pagerTree, (el: any, parent: any) => { parents.set(el, parent); return undefined; });
  const prev = findNode(pagerTree, (e: any) => e.props["aria-label"] === "Previous page");
  if (!prev) throw new Error(`Pager: the Previous control was not rendered`);
  const prevItem = parents.get(prev);
  const list = prevItem ? parents.get(prevItem) : null;
  if (!list) throw new Error(`Pager: could not locate the page list around the Previous control`);
  return childrenOf(list).filter((c: any) => c && typeof c === "object" && typeof c.props === "object").length - 2;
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
    if (p.startsWith("/findings?")) {
      const q = new URL(`http://fixture${p}`).searchParams;
      const limit = Number(q.get("limit") ?? FLEET.length);
      const offset = Number(q.get("offset") ?? 0);
      return { findings: FLEET.slice(offset, offset + limit), total: FLEET.length };
    }
    if (p === "/devices") return { devices: [] };
    return {};
  });
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("the shared Pager paints the shared window", () => {
  it("shows the shared pageWindow for a short queue, with no gaps", () => {
    const host = createHookHost(Pager, { page: 2, totalPages: 3, pageSize: 15, total: 40, onPage: () => {}, onPageSize: () => {} });
    host.render();
    // POSITIVE CONTROL for the entry-count assertion used below: a short queue
    // has exactly as many entries as it has numbers, because nothing is elided.
    expect(pageWindow(2, 3)).toEqual([1, 2, 3]);
    expect(paintedPageEntryCount(host.tree())).toBe(3);
    expect(paintedPageNumbers(host.tree())).toEqual(["1", "2", "3"]);
  });

  it("shows the shared pageWindow for a long queue, gaps included", () => {
    const host = createHookHost(Pager, { page: 10, totalPages: 20, pageSize: 15, total: 300, onPage: () => {}, onPageSize: () => {} });
    host.render();
    const expected = pageWindow(10, 20);
    // POSITIVE CONTROL: the shared helper really does produce gaps here, so the
    // entry-count assertion below is not satisfied by a pager that never elides.
    expect(expected.filter((n) => n === "…")).toHaveLength(2);
    expect(expected).toHaveLength(9);

    // Every number the pager painted, in order, is the shared window's.
    expect(paintedPageNumbers(host.tree())).toEqual(expected.filter((n) => n !== "…").map(String));
    // ...and it rendered an entry for each gap too. Counting numbers alone would
    // pass on a pager that quietly stopped eliding.
    expect(paintedPageEntryCount(host.tree())).toBe(expected.length);
  });

  it("states the window it is showing, from the numbers it was handed", () => {
    // A private copy of the copy string would drift; the shared one is asserted
    // against the props the caller passed, not against a literal the test repeats.
    const host = createHookHost(Pager, { page: 2, totalPages: 3, pageSize: 15, total: 40, onPage: () => {}, onPageSize: () => {} });
    host.render();
    const summary = findNode(host.tree(), (e) => /^Showing /.test(nodeText(e).trim()));
    if (!summary) throw new Error(`Pager: the "Showing ..." summary was not rendered`);
    expect(nodeText(summary).trim()).toBe("Showing 16–30 of 40");
  });

  it("reports a zero total as 0–0 rather than 1–15", () => {
    const host = createHookHost(Pager, { page: 1, totalPages: 1, pageSize: 15, total: 0, onPage: () => {}, onPageSize: () => {} });
    host.render();
    const summary = findNode(host.tree(), (e) => /^Showing /.test(nodeText(e).trim()));
    if (!summary) throw new Error(`Pager: the "Showing ..." summary was not rendered`);
    expect(nodeText(summary).trim()).toBe("Showing 0–0 of 0");
  });
});

describe("the findings page hands that same Pager a window its controls move", () => {
  const pagerEl = (host: any): any => {
    const el = findNode(host.tree(), (e) => typeof e.props.onPage === "function" && typeof e.props.onPageSize === "function");
    if (!el) throw new Error("findings page: the pager was not rendered");
    return el;
  };
  const window = (host: any) => {
    const el = pagerEl(host);
    return { page: Number(el.props.page), totalPages: Number(el.props.totalPages), pageSize: Number(el.props.pageSize), total: Number(el.props.total) };
  };

  it("follows the page control and paints that page's own rows", async () => {
    const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
    await pump(host);

    // POSITIVE CONTROL: 40 rows over the default page size of 15 is three
    // pages, page 1 is painted, and page 2's first row is NOT on screen.
    expect(window(host)).toEqual({ page: 1, totalPages: 3, pageSize: 15, total: 40 });
    expect(nodeText(host.tree())).toContain("HOST-P-01");
    expect(nodeText(host.tree())).not.toContain("HOST-P-16");

    host.act(() => (pagerEl(host).props.onPage as (p: number) => void)(2));
    await pump(host);

    expect(window(host).page).toBe(2);
    expect(nodeText(host.tree())).toContain("HOST-P-16");
    expect(nodeText(host.tree())).not.toContain("HOST-P-01");
  });

  it("follows the rows-per-page control", async () => {
    const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
    await pump(host);
    // POSITIVE CONTROL: the 15-row window is what the page starts with.
    expect(window(host)).toEqual({ page: 1, totalPages: 3, pageSize: 15, total: 40 });

    host.act(() => (pagerEl(host).props.onPageSize as (s: number) => void)(50));
    await pump(host);

    expect(window(host)).toEqual({ page: 1, totalPages: 1, pageSize: 50, total: 40 });
    // The wider window really did bring the tail of the queue on screen.
    expect(nodeText(host.tree())).toContain("HOST-P-40");
  });
});
