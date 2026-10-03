/**
 * The devices list and server paging, asserted on what the page DID.
 *
 * Fix #10: the devices list adopts server limit/offset/total paging like the
 * scans page. The backend devices endpoint currently returns the full list +
 * `total` (no server window — the backend stream owns that), so the page sends
 * limit/offset (forwarded, future-proof) and prefers the server total, while
 * still slicing client-side (client os/tier/status filters require the full
 * set). See the contract comment in app/devices/page.tsx.
 *
 * WHY THIS IS NOT A SOURCE SCAN. The previous version of this file read
 * `app/devices/page.tsx` and asserted it contained "limit" and "offset", matched
 * /\/devices\?\$\{|URLSearchParams/, matched /d\.total|typeof d\.total/, contained
 * "serverTotal", and imported the Pager.
 *
 * The `limit` and `offset` assertions are the ones that cannot fail. The page
 * carries a long comment explaining that it forwards limit/offset "inertly" and
 * names `total`, and the count occurrences in the file are dominated by that
 * comment. Measured: delete `params.set("limit", …)` and
 * `params.set("offset", …)` from the request builder and all three of the old
 * tests stay green while the page silently stops sending a window.
 *
 * So the two are split by what they actually are, and labelled:
 *
 *   - The `limit`/`offset` claim is a CONTRACT about a real request, so it is
 *     asserted against the request the page issued (read from the mocked API as
 *     the exact URL the server would receive).
 *   - The "renders the SHARED Pager" claim is a CONVENTION, not behaviour: it
 *     says "this page does not keep a private pager of its own". That is a
 *     legitimate thing to check, and the honest way to check it is an import
 *     assertion — the element the page rendered IS the shared `Pager` function
 *     from components/pager — which is what that test now says it is. It cannot
 *     be made behavioural, because a private copy of the pager would render
 *     identically; it is a statement about the module graph, and it is labelled
 *     as one rather than dressed up as a rendering assertion.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, walk } from "../lib/hook-host";
import { Pager } from "./pager";

const USER = vi.hoisted(() => ({ current: { email: "analyst@vmr.local", role: "Analyst" } }));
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
  usePathname: () => "/devices",
  // STABLE identity per query string: QueryReader's effect deps are [sp, …], so
  // a fresh object every render would re-apply the params on every pass.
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
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "./api";
import DevicesPage, { QueryReader } from "../app/devices/page";

const api = vi.mocked(fetchApi);

/** 40 hosts: 12 linux, 28 windows. The server reports 137 exist in total. */
const SERVER_TOTAL = 137;
const device = (i: number) => ({
  id: `dev-${String(i).padStart(3, "0")}`,
  hostname: `HOST-${String(i).padStart(3, "0")}`,
  os: i <= 12 ? "linux" : "windows",
  osVersion: "1",
  group: "default",
  criticality: 3,
  certFingerprint: `c${i}`,
  lastSeen: "2026-09-01T00:00:00.000Z",
  online: i % 2 === 0,
});
const ALL = Array.from({ length: 40 }, (_, i) => device(i + 1));

function server() {
  return async (path: string) => {
    const p = String(path);
    if (p.startsWith("/devices")) {
      // Mirrors the real endpoint's documented behaviour: it ignores the window
      // and answers with the full list plus a pre-filter total.
      return { devices: ALL, total: SERVER_TOTAL } as any;
    }
    return {} as any;
  };
}

const mount = (url = ""): any => {
  NAV.url = url;
  NAV.sp = null;
  NAV.last = null;
  const host = createHookHost(DevicesPage, {}, { seam: QueryReader });
  return host;
};

async function pump(host: any, rounds = 14): Promise<void> {
  // RENDER FIRST, drain, render again: effects only start inside a render pass,
  // so draining before the first render waits on a chain that has not begun and
  // every assertion about what an effect fetched passes vacuously.
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The page's own requests to /devices, oldest first. */
const deviceRequests = (): string[] =>
  api.mock.calls.map((c) => String(c[0])).filter((p) => p.startsWith("/devices"));

function pager(tree: unknown): any {
  const el = findNode(tree, (e) => e.type === Pager);
  if (!el) throw new Error("devices page: no Pager rendered");
  return el;
}

/** The hostnames the page actually painted, in table order. */
function paintedHostnames(tree: unknown): string[] {
  const out: string[] = [];
  walk(tree, (el: any) => {
    const href = el.props?.href;
    if (typeof href === "string" && /^\/devices\/dev-/.test(href)) out.push(nodeText(el));
    return undefined;
  });
  return out;
}

/** The page's own refresh control. */
function refreshButton(tree: unknown): any {
  const el = findNode(tree, (e) => e.type === RefreshButtonType);
  if (!el) throw new Error("devices page: no RefreshButton rendered");
  return el;
}

// Resolved by identity from the module the page itself imports, so the lookup
// cannot drift from what the page renders.
const RefreshButtonType = (await import("./ui")).RefreshButton;

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  api.mockReset();
  USER.current = { email: "analyst@vmr.local", role: "Analyst" };
  api.mockImplementation(server() as any);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the devices page sends a server window (fix #10)", () => {
  it("requests limit/offset on the first load", async () => {
    const host = mount();
    await pump(host);

    // The default page size is 12, so the first window is offset 0.
    expect(deviceRequests()[0]).toBe("/devices?limit=12&offset=0");
  });

  it("the page size drives `limit` on the next request", async () => {
    const host = mount();
    await pump(host);
    // POSITIVE CONTROL: the pager is on screen and built from the loaded list,
    // so the page-size control below is a real control on a real pager.
    expect(pager(host.tree()).props.pageSize).toBe(12);

    host.act(() => pager(host.tree()).props.onPageSize(25));
    await pump(host);
    // A page-size change alone does not refetch (the load effect is keyed on the
    // search term), so the refresh control is what puts the new limit on the
    // wire — and it is a real button the page rendered.
    expect(deviceRequests()).toEqual(["/devices?limit=12&offset=0"]);

    host.act(() => refreshButton(host.tree()).props.onClick(true));
    await pump(host);

    expect(deviceRequests().at(-1), "the forwarded limit must follow the page size").toBe("/devices?limit=25&offset=0");
  });

  it("forwards the window inertly: a page turn re-slices locally and does not refetch", async () => {
    // The documented current contract, and it is a real one: the endpoint
    // ignores the window, so the page holds the full list and pages it itself.
    // Asserting it means a future backend change that DOES window this endpoint
    // has to change this test rather than find it quietly wrong.
    const host = mount();
    await pump(host);

    // POSITIVE CONTROL: all 40 hosts are loaded, 12 to a page, so page 2 exists
    // and holds different rows.
    expect(paintedHostnames(host.tree())).toHaveLength(12);
    expect(paintedHostnames(host.tree())[0]).toBe("HOST-001");

    host.act(() => pager(host.tree()).props.onPage(2));
    await pump(host);

    expect(deviceRequests(), "the page must not refetch on a page turn while the endpoint ignores the window").toEqual([
      "/devices?limit=12&offset=0",
    ]);
    const onPage2 = paintedHostnames(host.tree());
    expect(onPage2[0], "page 2 must paint page 2's rows").toBe("HOST-013");
    expect(onPage2).toHaveLength(12);
    expect(pager(host.tree()).props.page).toBe(2);
  });
});

describe("the devices page prefers the SERVER total", () => {
  it("counts against the envelope's total, not the length it was handed", async () => {
    // The count row is only rendered when a filter is active, and this page has
    // no visible filter control — the deep link is the only way in, which is why
    // QueryReader is exported and run as a seam.
    const host = mount("?os=linux");
    await pump(host);

    // POSITIVE CONTROL: the deep link really was applied, so the row below is
    // the count row and not some other text that happens to contain a number.
    const painted = paintedHostnames(host.tree());
    expect(painted, "the os deep link must actually narrow the table").toHaveLength(12);
    expect(painted.every((h) => Number(h.slice(5)) <= 12)).toBe(true);

    // 12 hosts match out of 137 the server says exist. The count an operator
    // reads is the one that has to be right, and "12 of 12" would be the bug.
    const text = nodeText(host.tree());
    expect(text, "the count must be the SERVER total, not the filtered length").toContain("12 of 137 hosts");
    expect(text).not.toContain("12 of 12 hosts");
  });

  it("falls back to the loaded length when the envelope carries no total", async () => {
    // The documented fallback (`serverTotal ?? devices.length`), pinned so the
    // two numbers can never be confused: an endpoint that stops sending `total`
    // must not print "12 of undefined".
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/devices")) return { devices: ALL } as any; // no `total`
      return {} as any;
    });
    const host = mount("?os=linux");
    await pump(host);

    // The documented fallback is `devices.length` — the LOADED count, i.e. all
    // 40 the endpoint returned without a `total` — not the filtered 12. Pinned
    // to the real fallback so the two numbers can never be confused: an
    // endpoint that stops sending `total` must print a real count, and must
    // never print "undefined" or silently claim the filtered 12 were the fleet.
    const text = nodeText(host.tree());
    expect(paintedHostnames(host.tree())).toHaveLength(12);
    expect(text, "without a server total the loaded length is the honest count").toContain("12 of 40 hosts");
    expect(text).not.toContain("undefined");
  });
});

describe("the devices page uses the SHARED Pager (a CONVENTION, not a behaviour)", () => {
  it("renders components/pager's Pager, not a private copy of it", async () => {
    // STATED PLAINLY: this is an import-graph assertion, and it cannot be made
    // behavioural. A private copy of the pager would render the same numbers, so
    // no painted-output assertion could tell the two apart — the thing being
    // checked is WHICH MODULE the page's element came from, and that is a
    // property of the module graph. It is still worth pinning: it is what stops
    // the scans/findings/posture pages and this one drifting into four pagers,
    // and the drift it prevents is invisible in any screenshot.
    const host = mount();
    await pump(host);

    const el = findNode(host.tree(), (e) => e.type === Pager);
    expect(el, "the page must render the shared Pager element").toBeTruthy();
    // Identity, not shape: `e.type === Pager` is the shared function itself.
    expect(el!.type).toBe(Pager);
    // The props the page handed it, so the assertion is about a rendered
    // element with real numbers on it and not an empty tag.
    expect(el!.props.pageSize).toBe(12);
    expect(el!.props.total).toBe(40);
    expect(el!.props.totalPages).toBe(4);
  });
});
