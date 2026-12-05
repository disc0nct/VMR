import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub } from "./hook-host";
import { useRemediationsQuery } from "./remediations-query";

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi } from "../components/api";
const api = vi.mocked(fetchApi);
const captured: { query?: ReturnType<typeof useRemediationsQuery> } = {};
const getQuery = () => {
  if (!captured.query) throw new Error("remediations query harness has not rendered");
  return captured.query;
};
const syncAutoRem = vi.fn(async () => {});
const hosts: any[] = [];

function Harness() {
  captured.query = useRemediationsQuery({ syncAutoRem });
  return null;
}

async function pump(host: any, rounds = 20) {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

const task = (id: string, status: string) => ({ id, status, deviceId: "dev-1", action: "pkg_update", createdAt: "2026-01-01T00:00:00.000Z" });
const pool = [task("t1", "pending_approval"), task("t2", "scheduled"), task("t3", "failed")];

function server() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/remediations/counts")) return { counts: { pending_approval: 1, scheduled: 1, failed: 1 }, total: 3 };
    if (p.startsWith("/remediations?")) {
      const params = new URL(`http://fixture${p}`).searchParams;
      const status = params.get("status");
      const rows = status ? pool.filter((row) => row.status === status) : pool;
      const limit = Number(params.get("limit") ?? rows.length);
      const offset = Number(params.get("offset") ?? 0);
      return { tasks: rows.slice(offset, offset + limit), total: 3 };
    }
    if (p === "/remediations/digest") return {};
    if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-1" }] };
    if (p === "/findings") return { findings: [] };
    return {};
  });
}

const rowRequests = () => api.mock.calls.map(([path]) => String(path)).filter((path) => path.startsWith("/remediations?"));

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  api.mockReset();
  syncAutoRem.mockClear();
  server();
});

afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
  vi.restoreAllMocks();
});

describe("useRemediationsQuery", () => {
  it("requests the server window and derives pager state from its total", async () => {
    const host = createHookHost(Harness, {});
    hosts.push(host);
    await pump(host);
    expect(rowRequests()[0]).toBe("/remediations?limit=15&offset=0");
    expect(getQuery().serverTotal).toBe(3);
    expect(getQuery().totalPages).toBe(1);
    expect(getQuery().safePage).toBe(1);
    expect(getQuery().deviceName["dev-1"]).toBe("HOST-1");
    expect(syncAutoRem).toHaveBeenCalled();
    host.unmount();
  });

  it("maps legacy deep links to the combined in-progress tab", async () => {
    const host = createHookHost(Harness, {});
    hosts.push(host);
    host.render();
    getQuery().applyParams(new URLSearchParams("status=executing&sort=status&dir=desc"));
    await pump(host);
    expect(getQuery().statusFilter).toBe("in_progress");
    expect(getQuery().sortDescriptor).toEqual({ column: "status", direction: "descending" });
    expect(rowRequests().at(-1)).toContain("status=in_progress");
    expect(rowRequests().at(-1)).toContain("sort=status");
    expect(rowRequests().at(-1)).toContain("dir=desc");
    host.unmount();
  });

  it("moves page and page-size controls into the next server request", async () => {
    const host = createHookHost(Harness, {});
    hosts.push(host);
    await pump(host);
    host.act(() => getQuery().setPageSize(25));
    await pump(host);
    expect(rowRequests().at(-1)).toBe("/remediations?limit=25&offset=0");
    expect(getQuery().page).toBe(1);
    host.unmount();
  });

  it("merges dispatched and executing counts for the in-progress tab", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p === "/remediations/counts") return { counts: { dispatched: 7, executing: 5 }, total: 12 };
      if (p.startsWith("/remediations?")) return { tasks: [], total: 12 };
      if (p === "/remediations/digest") return {};
      if (p === "/devices") return { devices: [] };
      if (p === "/findings") return { findings: [] };
      return {};
    });
    const host = createHookHost(Harness, {});
    hosts.push(host);
    await pump(host);
    expect(getQuery().counts.in_progress).toBe(12);
    expect(getQuery().allCount).toBe(12);
    host.unmount();
  });
});
