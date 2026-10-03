/**
 * Posture findings use ONE server-paged path (page/pageSize in the request,
 * the server's `total` drives the pager). The /posture/findings endpoint has
 * no ?q filter (the backend stream owns that), so an active search still asks
 * for the wide window (page=1, pageSize=500) and filters client-side — a
 * documented exception, not a silent second mode.
 *
 * This suite used to read the page's SOURCE TEXT and assert it contained
 * "page=" / "serverTotal" / "displayTotal=". That is the shape of check that
 * passed while the pager was wrong: a string is present whether or not the
 * pager uses it. It now drives the real page through the hook host and reads
 * the request it actually issued and the `Pager` element it actually rendered.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText } from "../lib/hook-host";
import { Pager } from "../components/pager";

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi } from "../components/api";
import PosturePage from "../app/posture/page";

const api = vi.mocked(fetchApi);

const row = (i: number) => ({
  findingId: `f-${i}`,
  deviceId: "dev-a",
  hostname: "HOST-A",
  checkId: `CHECK-${i}`,
  title: "a check",
  status: "warn",
  catalogued: true,
  auditedAt: "2026-09-01T00:00:00.000Z",
  remediation: null,
});

/** `totalRows` server rows, of which the endpoint returns only the window. */
function server(totalRows: number, windowRows: number) {
  return async (path: string) => {
    if (String(path).startsWith("/posture/findings")) {
      const m = /page=(\d+)&pageSize=(\d+)/.exec(String(path));
      const page = Number(m?.[1] ?? 1);
      const size = Number(m?.[2] ?? 20);
      const all = Array.from({ length: totalRows }, (_, i) => row(i + 1));
      return { findings: all.slice((page - 1) * size, page * size), total: totalRows, devices: [], skippedHosts: [] } as any;
    }
    if (String(path).startsWith("/posture/remediations")) return { remediations: [] } as any;
    return {} as any;
  };
}

const mount = (): any => createHookHost(PosturePage, {});

async function pump(host: any, rounds = 12): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The page's own request to /posture/findings, oldest first. */
const findingsRequests = (): string[] =>
  api.mock.calls.map((c) => String(c[0])).filter((p) => p.startsWith("/posture/findings"));

/** The shared Pager the page rendered below the findings card. */
function pager(tree: unknown): any {
  const el = findNode(tree, (e) => e.type === Pager);
  if (!el) throw new Error("posture page: no Pager rendered");
  return el;
}

const hasPager = (tree: unknown): boolean => !!findNode(tree, (e) => e.type === Pager);

const searchField = (tree: unknown): any => {
  const el = findNode(tree, (e) => e.props["aria-label"] === "Search findings");
  if (!el) throw new Error("posture page: no findings search field");
  return el;
};

beforeEach(() => {
  installDomStub();
  api.mockReset();
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  api.mockImplementation(server(137, 20) as any);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("posture findings are server-paged", () => {
  it("asks the server for a page window, not the whole set", async () => {
    const host = mount();
    await pump(host);

    expect(findingsRequests()[0]).toBe("/posture/findings?page=1&pageSize=20");
  });

  it("the pager is driven by the SERVER total, not by the size of the window", async () => {
    // 137 rows exist; the endpoint returned a 20-row window. A pager built
    // from the window would offer one page and hide 117 findings.
    const host = mount();
    await pump(host);

    expect(hasPager(host.tree()), "no pager for a 137-row result set").toBe(true);
    const p = pager(host.tree());
    expect(p.props.total).toBe(137);
    expect(p.props.totalPages).toBe(7);
    expect(p.props.page).toBe(1);
  });

  it("moving to page 2 re-requests page 2 of the same window", async () => {
    const host = mount();
    await pump(host);

    host.act(() => pager(host.tree()).props.onPage(2));
    await pump(host);

    expect(findingsRequests()).toEqual([
      "/posture/findings?page=1&pageSize=20",
      "/posture/findings?page=2&pageSize=20",
    ]);
    expect(pager(host.tree()).props.page).toBe(2);
  });

  it("changing the page size re-requests the new window and returns to page 1", async () => {
    const host = mount();
    await pump(host);
    host.act(() => pager(host.tree()).props.onPage(2));
    await pump(host);

    host.act(() => pager(host.tree()).props.onPageSize(50));
    await pump(host);

    expect(findingsRequests().at(-1)).toBe("/posture/findings?page=1&pageSize=50");
    expect(pager(host.tree()).props.page).toBe(1);
  });

  it("an active search switches to the documented wide window and pages the filtered set", async () => {
    // /posture/findings has no ?q, so a filtered view must ask for the wide
    // window once and page the FILTERED rows client-side — otherwise the
    // search would only ever see the current 20-row page.
    const host = mount();
    await pump(host);

    host.act(() => searchField(host.tree()).props.onChange("CHECK-7"));
    await pump(host);

    expect(findingsRequests().at(-1)).toBe("/posture/findings?page=1&pageSize=500");
    // The pager now counts what the operator can actually see.
    expect(pager(host.tree()).props.total).toBe(11); // CHECK-7 .. CHECK-71
    // Only a tenth of the window is on screen at a time.
    expect(nodeText(host.tree())).toContain("CHECK-7");
    expect(nodeText(host.tree())).not.toContain("CHECK-30");
  });
});
