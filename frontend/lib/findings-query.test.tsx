import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub } from "./hook-host";
import { SEARCH_DEBOUNCE_MS } from "./filter-query";
import { useFindingsQuery } from "./findings-query";

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../components/api";

const api = vi.mocked(fetchApi);
const captured: { query?: ReturnType<typeof useFindingsQuery> } = {};
const getQuery = () => {
  if (!captured.query) throw new Error("findings query harness has not rendered");
  return captured.query;
};

function Harness() {
  captured.query = useFindingsQuery();
  return null;
}

async function pump(host: any, rounds = 12) {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

function requests() {
  return api.mock.calls.map((c) => String(c[0])).filter((p) => p.startsWith("/findings?"));
}

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  api.mockReset();
  api.mockImplementation(async (path: string) => {
    if (String(path).startsWith("/findings?")) return { findings: [], total: 0 };
    if (String(path) === "/devices") return { devices: [] };
    return {};
  });
  vi.useFakeTimers();
});

afterEach(() => vi.useRealTimers());

describe("useFindingsQuery", () => {
  it("keeps the route defaults and waits for URL application before its first request", async () => {
    const host = createHookHost(Harness, {});
    await pump(host);

    expect(getQuery().filters).toEqual({ kev: false, riskMin: 0, group: "", status: "All" });
    expect(getQuery().page).toBe(1);
    expect(getQuery().pageSize).toBe(15);
    expect(getQuery().view).toBe("grouped");
    expect(requests()).toEqual([]);

    getQuery().applyParams(new URLSearchParams());
    await pump(host);
    expect(requests()).toEqual(["/findings?limit=500&offset=0"]);
    host.unmount();
  });

  it("replaces the complete filter and sort state from each URL", async () => {
    const host = createHookHost(Harness, {});
    host.render();
    getQuery().applyParams(new URLSearchParams("status=open&severity=High&deviceId=dev-1&q=CVE-2026-1&kev=true&riskMin=80&sort=sla&dir=desc"));
    await pump(host);

    expect(getQuery().filters.status).toBe("open");
    expect(getQuery().severityFilter).toBe("High");
    expect(getQuery().deviceFilter).toBe("dev-1");
    expect(getQuery().search.submitted).toBe("CVE-2026-1");
    expect(getQuery().filters.kev).toBe(true);
    expect(getQuery().filters.riskMin).toBe(80);
    expect(getQuery().sortDescriptor).toEqual({ column: "sla", direction: "descending" });
    expect(requests().at(-1)).toContain("risk_min=80");
    expect(requests().at(-1)).toContain("risk_max=89.999");
    expect(requests().at(-1)).toContain("sort=sla");
    expect(requests().at(-1)).toContain("dir=desc");

    getQuery().applyParams(new URLSearchParams());
    await pump(host);
    expect(getQuery().filters).toEqual({ kev: false, riskMin: 0, group: "", status: "All" });
    expect(getQuery().severityFilter).toBe("All");
    expect(getQuery().deviceFilter).toBe("");
    expect(getQuery().search.submitted).toBe("");
    expect(getQuery().sortDescriptor).toBeUndefined();
    expect(requests().at(-1)).toBe("/findings?limit=500&offset=0");
    host.unmount();
  });

  it("commits one search request after the debounce and cancels it on unmount", async () => {
    const host = createHookHost(Harness, {});
    host.render();
    getQuery().applyParams(new URLSearchParams());
    await pump(host);
    const before = requests().length;

    getQuery().search.setDraft("CVE-2026-1234");
    await pump(host);
    expect(requests()).toHaveLength(before);
    await vi.advanceTimersByTimeAsync(SEARCH_DEBOUNCE_MS);
    await pump(host);
    expect(requests()).toHaveLength(before + 1);
    expect(requests().at(-1)).toContain("q=CVE-2026-1234");

    getQuery().search.setDraft("CVE-2026-9999");
    host.unmount();
    await vi.advanceTimersByTimeAsync(SEARCH_DEBOUNCE_MS * 2);
    expect(requests()).toHaveLength(before + 1);
  });

  it("does not issue a request for an impossible risk/severity intersection", async () => {
    const host = createHookHost(Harness, {});
    host.render();
    getQuery().applyParams(new URLSearchParams("severity=High&riskMin=95"));
    await pump(host, 20);
    expect(getQuery().riskWindow.satisfiable).toBe(false);
    expect(getQuery().serverTotal).toBe(0);
    expect(getQuery().findings).toEqual([]);
    expect(requests()).toEqual([]);
    host.unmount();
  });
});
