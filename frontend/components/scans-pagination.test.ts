/**
 * The scans page consumes server pagination, as a BEHAVIOURAL contract.
 *
 * Round-6 regression: `/scans` previously fetched one unbounded page and then
 * silently rendered only the first 10 rows while the API reported 53 total. The
 * page must ask the server for a window, drive the shared Pager off the server's
 * `total`, and paint the whole window it was given.
 *
 * WHY THIS IS NOT A SOURCE SCAN. The previous version of this file read
 * `app/scans/page.tsx` and asserted it contained "/scans?${", "limit", "offset",
 * did not contain "slice(0, 10)", matched `const \[page, setPage\] = useState`,
 * contained "(targetPage - 1) * targetPageSize" and "Math.ceil(total /
 * pageSize)", imported the Pager, contained "total={total}", and contained
 * "total > 0".
 *
 * Every one of those is a substring claim, and the file's own comment block
 * quotes the same words back at the reader — the round-6 comment above names the
 * `limit`/`offset` params and the `total`, and the `slice(0, 10)` it forbade is
 * discussed in the comment that replaced it. Measured: delete the `limit` and
 * `offset` params from the request builder and all eight assertions stay green
 * while the page silently renders the whole set and hides 38 scans. That is the
 * defect class AGENTS.md calls out, and a count of occurrences is not a
 * substitute for a request.
 *
 * So every claim below is made against something the page DID: the request it
 * issued (read from the mocked API, as a real URL), the props it handed the
 * Pager, and the rows it painted. The "no silent 10-row cap" claim in
 * particular becomes what it was always about — how many rows are actually on
 * screen — because a reintroduced client-side truncation of 10 shows up as ten
 * rendered rows against a 53-row total.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, walk } from "../lib/hook-host";
import { Pager } from "./pager";
import { ErrorState, RefreshButton } from "./ui";

const USER = vi.hoisted(() => ({ current: { email: "analyst@vmr.local", role: "Analyst" } }));
vi.mock("./auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {}, refresh: () => {} }),
  usePathname: () => "/scans",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "./api";
import ScansPage from "../app/scans/page";

const api = vi.mocked(fetchApi);

/** 53 rows exist; the endpoint only ever returns the requested window. */
const TOTAL = 53;
const scan = (i: number) => ({
  id: `s-${i}`,
  deviceId: `dev-${i}`,
  status: i % 3 === 0 ? "failed" : "completed",
  startedAt: `2026-01-${String((i % 28) + 1).padStart(2, "0")}T00:00:00.000Z`,
  reportHash: `hash-${i}`,
});

const ALL = Array.from({ length: TOTAL }, (_, i) => scan(i + 1));

/** A server that honours limit/offset, which is the whole point. */
function server(totalRows: number) {
  return async (path: string) => {
    const p = String(path);
    if (p.startsWith("/scans")) {
      const q = new URL(`http://fixture${p}`).searchParams;
      const limit = Number(q.get("limit") ?? totalRows);
      const offset = Number(q.get("offset") ?? 0);
      const all = Array.from({ length: totalRows }, (_, i) => scan(i + 1));
      return { scans: all.slice(offset, offset + limit), total: totalRows } as any;
    }
    if (p === "/devices") {
      return { devices: all_devices() } as any;
    }
    return {} as any;
  };
}
const all_devices = () =>
  ALL.map((s) => ({ id: s.deviceId, hostname: `HOST-${s.deviceId}` }));

const mount = (): any => createHookHost(ScansPage, {});

async function pump(host: any, rounds = 12): Promise<void> {
  // RENDER FIRST, drain, render again: effects only start inside a render pass,
  // so draining before the first render waits on a chain that has not begun and
  // every effect assertion passes vacuously.
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The page's own requests to /scans, oldest first. */
const scansRequests = (): string[] =>
  api.mock.calls.map((c) => String(c[0])).filter((p) => p.startsWith("/scans"));

function pager(tree: unknown): any {
  const el = findNode(tree, (e) => e.type === Pager);
  if (!el) throw new Error("scans page: no Pager rendered");
  return el;
}
const hasPager = (tree: unknown): boolean => !!findNode(tree, (e) => e.type === Pager);

/**
 * The heading of the empty state the page rendered, if any.
 *
 * `EmptyState` is a component and this host does not render child components, so
 * its heading is not in the tree's text — it is the `title` PROP the page handed
 * it. Reading the prop is reading what the page produced (the heading the
 * operator will see), which is not the same as grepping the page's source for
 * the same word.
 */
function emptyStateTitle(tree: unknown): string | null {
  let out: string | null = null;
  walk(tree, (el: any) => {
    if (typeof el.props?.title === "string" && el.props?.description) out = el.props.title;
    return undefined;
  });
  return out;
}

/**
 * The scan rows actually on screen, identified by the device link each one
 * carries. A row the page did not paint has no link, so this counts painted
 * rows rather than data rows.
 */
function paintedDeviceLinks(tree: unknown): string[] {
  const out: string[] = [];
  walk(tree, (el: any) => {
    const href = el.props?.href;
    if (typeof href === "string" && /^\/devices\/dev-/.test(href)) out.push(href);
    return undefined;
  });
  return out;
}

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  api.mockReset();
  USER.current = { email: "analyst@vmr.local", role: "Analyst" };
  api.mockImplementation(server(TOTAL) as any);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the scans page asks the server for one window at a time", () => {
  it("requests the current window, not the whole history", async () => {
    const host = mount();
    await pump(host);

    expect(scansRequests()[0], "the first request must already carry a window").toBe("/scans?limit=15&offset=0");
  });

  it("turning the page re-requests that window from the server", async () => {
    const host = mount();
    await pump(host);
    // POSITIVE CONTROL: the pager is on screen and built from the SERVER total,
    // so "moving the page" below is moving a real control and not a no-op.
    expect(hasPager(host.tree())).toBe(true);
    expect(pager(host.tree()).props.total).toBe(TOTAL);
    expect(pager(host.tree()).props.totalPages).toBe(4);

    host.act(() => pager(host.tree()).props.onPage(2));
    await pump(host);

    expect(scansRequests()).toEqual(["/scans?limit=15&offset=0", "/scans?limit=15&offset=15"]);
    expect(pager(host.tree()).props.page).toBe(2);
  });

  it("changing the page size re-requests the new window and returns to page 1", async () => {
    const host = mount();
    await pump(host);
    host.act(() => pager(host.tree()).props.onPage(3));
    await pump(host);

    host.act(() => pager(host.tree()).props.onPageSize(50));
    await pump(host);

    expect(scansRequests().at(-1)).toBe("/scans?limit=50&offset=0");
    expect(pager(host.tree()).props.page).toBe(1);
    expect(pager(host.tree()).props.totalPages).toBe(2);
  });
});

describe("the scans page paints the window it was given (no silent row cap)", () => {
  it("paints every row of the window, not a hard-coded first page", async () => {
    const host = mount();
    await pump(host);

    // 53 rows exist and the endpoint returned 15. Ten would be the regression
    // this file exists for, and it is now a COUNT of rendered rows.
    const painted = paintedDeviceLinks(host.tree());
    expect(painted, "the 15-row window must all be on screen").toHaveLength(15);
    expect(painted[0]).toBe("/devices/dev-1");
    expect(painted.at(-1)).toBe("/devices/dev-15");
    // The rows past the window are genuinely not painted, so the count above is
    // a window and not "everything".
    expect(nodeText(host.tree())).not.toContain("HOST-dev-16");
  });

  it("the pager counts the SERVER total, so the unreachable pages are still offered", async () => {
    const host = mount();
    await pump(host);
    const p = pager(host.tree());

    // A pager built from the size of the window would offer one page and hide 38
    // scans. Both numbers come from the props the page handed it.
    expect(p.props.total).toBe(53);
    expect(p.props.totalPages).toBe(4);
    expect(p.props.pageSize).toBe(15);
  });

  it("a wider page size brings the tail of the history on screen", async () => {
    const host = mount();
    await pump(host);
    host.act(() => pager(host.tree()).props.onPageSize(50));
    await pump(host);

    const painted = paintedDeviceLinks(host.tree());
    expect(painted, "50 rows exist in a 50-row window").toHaveLength(50);
    expect(painted.at(-1)).toBe("/devices/dev-50");
  });
});

describe("the scans page actions activate through the press path (fix #5)", () => {
  // The fourth half of the onPress contract lives here rather than in
  // remediation-action.test.ts, because this file already mounts this page
  // against a real server. Two mounts of one page in two files is two harnesses
  // for one claim, and the second one is the one that rots.
  //
  // A control wired only to `onClick` has NO `onPress` prop, so the press lookup
  // below throws with a reason — which is the failure a spelling check could
  // never produce.
  it("pressing Refresh re-requests the window", async () => {
    const host = mount();
    await pump(host);
    const before = scansRequests().length;
    expect(before, "the page must have loaded at least once").toBeGreaterThan(0);

    const refresh = findNode(host.tree(), (e) => e.type === RefreshButton) as any;
    if (!refresh) throw new Error("scans page: the refresh control was not rendered");
    expect(refresh.props.onClick, "the refresh control must not be wired to raw onClick").toBeUndefined();
    if (typeof refresh.props.onPress !== "function") {
      throw new Error(`the refresh control has no onPress; it carries [${Object.keys(refresh.props).join(", ")}]`);
    }

    host.act(() => (refresh.props.onPress as () => void)());
    await pump(host);

    expect(scansRequests().length, "pressing Refresh must re-request the window").toBeGreaterThan(before);
  });

  it("pressing Retry on a failed load re-requests the window", async () => {
    // The failure path has to be provoked to have a Retry control at all, so
    // the api mock rejects /scans for this one test.
    api.mockImplementation((async (path: string) => {
      if (String(path).startsWith("/scans")) throw new Error("API down");
      return {} as any;
    }) as any);

    const host = mount();
    await pump(host);
    // POSITIVE CONTROL: the error state — and therefore a real Retry control —
    // is on screen.
    const retry = findNode(host.tree(), (e) => e.type === ErrorState) as any;
    if (!retry) throw new Error("scans page: no error state rendered for a failing load");
    if (typeof retry.props.onRetry !== "function") {
      throw new Error("the error state carries no onRetry, so Retry cannot do anything");
    }
    const failuresBefore = api.mock.calls.filter((c) => String(c[0]).startsWith("/scans")).length;
    expect(failuresBefore, "the page must have tried and failed at least once").toBeGreaterThan(0);

    host.act(() => (retry.props.onRetry as () => void)());
    await pump(host);

    expect(
      api.mock.calls.filter((c) => String(c[0]).startsWith("/scans")).length,
      "pressing Retry must re-request the window",
    ).toBeGreaterThan(failuresBefore);
  });
});

describe("the scans page hides the pager for a genuinely empty history", () => {
  it("no pager, and an empty state, when the server reports zero", async () => {
    api.mockImplementation(server(0) as any);
    const host = mount();
    await pump(host);

    expect(hasPager(host.tree()), "zero total must not render a pager").toBe(false);
    expect(emptyStateTitle(host.tree()), "an empty history must show the empty state").toBe("No scans yet");
  });

  it("a non-empty history DOES get a pager, so the first case is not vacuous", async () => {
    // The positive control, in the same shape as the case above: the difference
    // between the two runs is the server's total and nothing else, so "no pager"
    // above is a claim about the total and not about a component that never
    // renders a pager at all.
    const host = mount();
    await pump(host);

    expect(hasPager(host.tree())).toBe(true);
    expect(emptyStateTitle(host.tree()), "a populated history must not show the empty state").not.toBe("No scans yet");
  });
});
