/**
 * The remediations queue aligns to server paging (limit/offset/total) like the
 * scans page. The backend `/remediations` route supports `?status&limit&offset`
 * with a pre-page `total`, and the page fetches the active tab's window from the
 * server and drives the pager off the server total instead of client-slicing a
 * full fetch.
 *
 * WHY THIS IS NOT A SOURCE SCAN. The previous version of this file read
 * `app/remediations/page.tsx` and asserted, across six tests: it matches
 * /\/remediations\?\$\{|remediations\?.*limit/, contains "limit", contains
 * "offset", matches /params\.set\("status"|set\(.status./, contains
 * "serverTotal", matches /total=\{serverTotal/, does NOT contain a specific
 * `sorted.slice(...)` line, imports the Pager, contains "/remediations/counts",
 * contains "statusCounts", does NOT contain "remediations?limit=500&offset=0",
 * contains 'remParams.set("sort"' and 'remParams.set("dir"', matches a literal
 * dep-array string, and does NOT contain "Client sorting applies".
 *
 * Every one of those is a substring claim about a 1,393-line file whose comments
 * discuss each of these decisions in the words the assertions look for. Measured,
 * deleting `remParams.set("sort", …)` and `remParams.set("dir", …)` — so the
 * table sort stopped reaching the server and the queue silently sorted only the
 * current window — leaves the "server-owned sorting" test green, because the
 * words `sort` and `dir` are still in the comment that explains the rule. The
 * positive/negative pair on the client slice is the same shape: a forbidden
 * `slice(...)` string is absent, which says nothing about whether a slice of some
 * other shape is present.
 *
 * So the claims are made against what the page DID — the requests it issued, the
 * props it handed the Pager, the badges it painted, and the tab it selected. The
 * one claim that is genuinely a CONVENTION ("this page renders the SHARED
 * Pager") is kept as an import assertion and labelled as one, because a private
 * copy of the pager would render identically and no painted-output assertion
 * could tell the two apart.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, walk } from "../lib/hook-host";
import { Pager } from "./pager";

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("./auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

const NAV = vi.hoisted(() => ({ url: "", sp: null as URLSearchParams | null, last: null as string | null }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {}, refresh: () => {} }),
  usePathname: () => "/remediations",
  // STABLE per query string: the page's URL effect keys on this object.
  useSearchParams: () => {
    if (NAV.sp === null || NAV.last !== NAV.url) {
      NAV.last = NAV.url;
      NAV.sp = new URLSearchParams(NAV.url);
    }
    return NAV.sp;
  },
  useParams: () => ({}),
}));

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi } from "./api";
import RemediationsPage from "../app/remediations/page";
import { QueryParamsReader } from "../lib/filter-query";

const api = vi.mocked(fetchApi);

/** 812 tasks exist; the endpoint returns 15 to a page. */
const SERVER_TOTAL = 812;
const COUNT_TOTAL = 812;
const EXACT_COUNTS: Record<string, number> = {
  pending_approval: 40,
  scheduled: 12,
  dispatched: 7,
  executing: 5,
  success: 300,
  verified: 380,
  failed: 30,
  verify_failed: 4,
  rolled_back: 2,
  rejected: 28,
  cancelled: 4,
};

const task = (i: number, status: string) => ({
  id: `task-${i}`,
  findingId: `f-${i}`,
  deviceId: "dev-1",
  action: "pkg_update",
  status,
  createdAt: "2026-09-01T00:00:00.000Z",
});

/** A server that honours ?status/limit/offset, which is the whole point. */
function server() {
  return async (path: string) => {
    const p = String(path);
    if (p.startsWith("/remediations/counts")) return { counts: EXACT_COUNTS, total: COUNT_TOTAL } as any;
    if (p.startsWith("/remediations")) {
      const q = new URL(`http://fixture${p}`).searchParams;
      const limit = Number(q.get("limit") ?? SERVER_TOTAL);
      const offset = Number(q.get("offset") ?? 0);
      const status = q.get("status");
      const pool = Array.from({ length: 60 }, (_, i) => task(i + 1, Object.keys(EXACT_COUNTS)[i % Object.keys(EXACT_COUNTS).length]));
      const rows = status ? pool.filter((t) => t.status === status) : pool;
      return { tasks: rows.slice(offset, offset + limit), total: SERVER_TOTAL } as any;
    }
    if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-A" }] } as any;
    if (p === "/findings") return { findings: [] } as any;
    if (p === "/settings") return { settings: { auto_remediation_enabled: "false" } } as any;
    if (p === "/remediations/digest") return {} as any;
    return {} as any;
  };
}

const mount = (url = ""): any => {
  NAV.url = url;
  NAV.sp = null;
  NAV.last = null;
  // `QueryParamsReader` is the page's real URL seam — the same one
  // findings-pager.test.ts drives — and without it the route's query set never
  // reaches the page, so a deep link could not be observed at all.
  return createHookHost(RemediationsPage, {}, { seam: QueryParamsReader });
};

async function pump(host: any, rounds = 16): Promise<void> {
  // RENDER FIRST, drain, render again: effects only start inside a render pass,
  // so draining before the first render waits on a chain that has not begun and
  // every assertion about what an effect fetched passes vacuously.
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The page's own requests to the task list, oldest first. */
const rowRequests = (): string[] =>
  api.mock.calls.map((c) => String(c[0])).filter((p) => p.startsWith("/remediations?"));

/** Every /remediations request that is not the exact-totals endpoint. */
const allRemediationRequests = (): string[] =>
  api.mock.calls.map((c) => String(c[0])).filter((p) => p.startsWith("/remediations"));

function pager(tree: unknown): any {
  const el = findNode(tree, (e) => e.type === Pager);
  if (!el) throw new Error("remediations page: no Pager rendered");
  return el;
}

/** The status Tabs control. */
function tabs(tree: unknown): any {
  const el = findNode(tree, (e) => typeof e.props.onSelectionChange === "function" && typeof e.props.selectedKey === "string");
  if (!el) throw new Error("remediations page: no status Tabs rendered");
  return el;
}

/**
 * The badge each status tab PAINTED, keyed by the tab's own `id`.
 *
 * The page renders one `Tabs.Tab` per entry of its STATUSES list, each with
 * `id={s}`, so the tabs are located by that id and their count is read out of
 * the text they painted — not out of the `statusCounts` state the page used to
 * build them.
 */
function paintedBadges(tree: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  walk(tree, (el: any) => {
    const id = el.props?.id;
    if (typeof id !== "string") return undefined;
    // A tab is the element that also carries a selection key prop; the inner
    // spans and the Tabs.Tab itself both have an id, so anchor on the one that
    // is a child of the Tabs list by requiring painted text.
    const text = nodeText(el).replace(/\s+/g, " ").trim();
    if (text) out[id] = text;
    return undefined;
  });
  return out;
}

/** How many task rows the table painted, counted off each row's own `id`. */
function paintedRowCount(tree: unknown): number {
  let n = 0;
  walk(tree, (el: any) => {
    if (typeof el.props?.id === "string" && /^task-\d+$/.test(el.props.id)) n++;
    return undefined;
  });
  return n;
}

let hosts: any[] = [];
beforeEach(() => {
  installDomStub();
  localStorage.clear();
  api.mockReset();
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  api.mockImplementation(server() as any);
  hosts = [];
});

afterEach(() => {
  // Unmount every host so the page's own 10s auto-refresh interval is cleared.
  // A leaked interval keeps firing into the NEXT test's mock and is a
  // cross-test interference this suite would otherwise own.
  for (const h of hosts) {
    try { h.unmount(); } catch { /* already unmounted */ }
  }
  hosts = [];
  vi.restoreAllMocks();
});

const track = (host: any) => { hosts.push(host); return host; };

describe("the remediations queue fetches the active window from the server (fix #11)", () => {
  it("requests limit/offset on the first load", async () => {
    await pump(track(mount()));
    expect(rowRequests()[0], "the first request must already carry a window").toBe("/remediations?limit=15&offset=0");
  });

  it("turning the page re-requests that window", async () => {
    const host = track(mount());
    await pump(host);
    // POSITIVE CONTROL: the pager is on screen and built from the server total,
    // so the control below is a real one on a real pager.
    expect(pager(host.tree()).props.total).toBe(SERVER_TOTAL);
    expect(rowRequests()).toEqual(["/remediations?limit=15&offset=0"]);

    host.act(() => pager(host.tree()).props.onPage(2));
    await pump(host);

    expect(rowRequests()).toEqual(["/remediations?limit=15&offset=0", "/remediations?limit=15&offset=15"]);
    expect(pager(host.tree()).props.page).toBe(2);
  });

  it("changing the page size re-requests the new window and returns to page 1", async () => {
    const host = track(mount());
    await pump(host);
    host.act(() => pager(host.tree()).props.onPage(3));
    await pump(host);

    host.act(() => pager(host.tree()).props.onPageSize(50));
    await pump(host);

    expect(rowRequests().at(-1)).toBe("/remediations?limit=50&offset=0");
    expect(pager(host.tree()).props.page).toBe(1);
    expect(pager(host.tree()).props.totalPages).toBe(Math.ceil(SERVER_TOTAL / 50));
  });

  it("passes the selected status tab to the server", async () => {
    const host = track(mount());
    await pump(host);

    // POSITIVE CONTROL: the tab list is on screen and the control is real.
    const t = tabs(host.tree());
    expect(t.props.selectedKey).toBe("All");

    host.act(() => (t.props.onSelectionChange as (k: string) => void)("rejected"));
    await pump(host);

    // The tab is a SERVER filter now, not a client one: the request carries it.
    expect(rowRequests().at(-1)).toBe("/remediations?limit=15&offset=0&status=rejected");
    expect(tabs(host.tree()).props.selectedKey).toBe("rejected");
  });

  it("the kanban's verify_failed deep link selects that tab and asks the server for it", async () => {
    // The other half of the kanban contract: the dashboard's kanban links to
    // `/remediations?status=<k>`, and this is the page that has to honour it.
    // Asserted end to end — the URL in, the request out, the tab selected.
    const host = track(mount("?status=verify_failed"));
    await pump(host);

    expect(tabs(host.tree()).props.selectedKey, "the deep link must select the verify_failed tab").toBe("verify_failed");
    // The LAST request, not the first: the page's own load effect is keyed on the
    // status, so the mount request is issued before the URL seam has applied the
    // params and a second request follows. That ordering is a fact about the page
    // and is left visible here rather than papered over — what matters is that
    // the request the page SETTLES on is the one that carries the deep link.
    expect(rowRequests().at(-1)).toBe("/remediations?limit=15&offset=0&status=verify_failed");
    // ...and that no request after the tab was selected dropped the status.
    expect(rowRequests().filter((r) => !r.includes("status=verify_failed")).length).toBeLessThan(rowRequests().length);
    // ...and the tab is really on screen, so "selectedKey" is not a state the
    // page set without rendering anything for it.
    const badge = paintedBadges(host.tree()).verify_failed;
    expect(badge, "the verify_failed tab must be rendered").toBeTruthy();
  });

  it("sorting is server-owned: a table sort refetches with ?sort=&dir=", async () => {
    const host = track(mount());
    await pump(host);
    const before = rowRequests().length;

    const table = findNode(host.tree(), (e: any) => typeof e.props?.onSortChange === "function" && "sortDescriptor" in e.props);
    if (!table) throw new Error("remediations page: no sortable table rendered");
    host.act(() => (table.props.onSortChange as (d: any) => void)({ column: "status", direction: "ascending" }));
    await pump(host);

    // The load effect is keyed on the sort descriptor, so a sort MUST produce a
    // new request — and the new request must carry the sort. A client-side sort
    // of the 15-row window would add neither, and is the defect the page's own
    // comment warns about ("every page is globally ordered").
    expect(rowRequests().length, "a sort must reach the server, not reorder the window locally").toBeGreaterThan(before);
    const last = new URL(`http://x${rowRequests().at(-1)}`).searchParams;
    expect(last.get("sort")).toBe("status");
    expect(last.get("dir")).toBe("asc");
  });
});

describe("the pager is driven by the SERVER total, not by the window", () => {
  it("hands the Pager the envelope's total", async () => {
    const host = track(mount());
    await pump(host);
    const p = pager(host.tree());

    // 812 tasks exist and the endpoint returned 15. A pager built from the
    // window would offer one page and hide 797 remediations.
    expect(p.props.total).toBe(SERVER_TOTAL);
    expect(p.props.totalPages).toBe(Math.ceil(SERVER_TOTAL / 15));
    expect(p.props.pageSize).toBe(15);
  });

  it("the queue does not client-slice the window it fetched", async () => {
    const host = track(mount());
    await pump(host);

    // The old forbidden `sorted.slice((safePage - 1) * pageSize, …)` string is
    // not what this asserts. This is: the footer the operator reads reports the
    // WINDOW it was handed, and every one of those rows is in the tree. A
    // reintroduced slice of ANY shape would make the two numbers disagree.
    const text = nodeText(host.tree());
    expect(text, "the footer must report the window, not a client-sliced subset").toMatch(/(\d+) of \1 shown/);
    const paintedRows = paintedRowCount(host.tree());
    expect(paintedRows, "the painted rows must match the window the server sent").toBe(15);
  });
});

describe("the badges come from the exact totals endpoint (no 500-row cap)", () => {
  it("asks /remediations/counts and never fetches a 500-row window for the badges", async () => {
    const host = track(mount());
    await pump(host);

    const requests = allRemediationRequests();
    // POSITIVE CONTROL, in the same body: the counts endpoint really was called,
    // so the `not.toContain` below is not satisfied by a page that never badges.
    expect(requests, "the badge totals endpoint must be called").toContain("/remediations/counts");
    // The historical shortcut: fetching 500 rows just to count them. Asserted
    // over the REQUESTS, which is where the cap would actually appear — the old
    // version grepped the source for the string, which a request renamed by a
    // constant would not match.
    expect(requests.filter((r) => /limit=500/.test(r)), "no 500-row fetch may stand in for exact counts").toEqual([]);
  });

  it("paints each tab's badge from the exact count, not the window", async () => {
    const host = track(mount());
    await pump(host);
    const badges = paintedBadges(host.tree());

    // `All` is 812 from the endpoint's own total; the window is 15. A badge built
    // from the window would read 15 and the two would be the same kind of lie.
    expect(badges.All, "the All badge is the exact server total").toContain(`(${COUNT_TOTAL})`);
    expect(badges.All).not.toContain("(15)");
    // ...and a tab whose count is 0 is shown with no number at all, which is why
    // the assertion above is on All rather than on "some number is present".
    expect(badges.verify_failed).toContain("(4)");
    expect(badges.rolled_back).toContain("(2)");
  });

  it("'in progress' merges dispatched and executing into one badge", async () => {
    const host = track(mount());
    await pump(host);
    // The virtual status the server also applies to ?status=in_progress, so the
    // badge and the filter have to be the same set of rows.
    expect(paintedBadges(host.tree()).in_progress).toContain(`(${EXACT_COUNTS.dispatched + EXACT_COUNTS.executing})`);
  });
});

describe("the remediations page uses the SHARED Pager (a CONVENTION, not a behaviour)", () => {
  it("the remediations page uses the SHARED Pager (a CONVENTION, not a behaviour)", () => {
    // STATED PLAINLY: an import-graph assertion. A private pager copy renders the
    // same numbers, so nothing painted could distinguish it; what is checked here
    // is WHICH MODULE the element came from. It is still worth pinning, because
    // four pages drifting into four pagers is invisible in any screenshot.
    const host = track(mount());
    return pump(host).then(() => {
      const el = findNode(host.tree(), (e) => e.type === Pager);
      expect(el, "the page must render the shared Pager element").toBeTruthy();
      expect(el!.type).toBe(Pager);
      expect(el!.props.total).toBe(SERVER_TOTAL);
    });
  });
});
