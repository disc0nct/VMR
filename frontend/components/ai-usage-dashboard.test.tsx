import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Input, Modal } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk, type HookHost } from "../lib/hook-host";
import { isAiUsage, type AiUsageView } from "../lib/ai-types";

const fixture = vi.hoisted(() => ({
  role: "TenantAdmin",
  usage: null as any,
}));

vi.mock("./auth", () => ({
  useAuth: () => ({ user: { id: "user-1", email: "admin@vmr.local", role: fixture.role }, loaded: true, load: () => {} }),
  AuthProvider: ({ children }: any) => children,
}));
vi.mock("next/navigation", () => ({
  usePathname: () => "/settings",
  useRouter: () => ({ push() {}, replace() {}, prefetch() {} }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn(), fetchNoContent: vi.fn(), getApiBase: () => "http://localhost:3001/api/v1" };
});

import { fetchApi, fetchNoContent } from "./api";
import { AiUsageDashboard, usageRangeForPreset, validateUsageRange } from "./ai-usage-dashboard";

const api = vi.mocked(fetchApi);
const noContent = vi.mocked(fetchNoContent);
const close = vi.fn();
const NOW = () => new Date("2026-11-30T12:00:00.000Z");

function usageView(overrides: Partial<AiUsageView> = {}): AiUsageView {
  return {
    from: "2026-11-01",
    to: "2026-11-30",
    scope: "tenant",
    totals: {
      promptTokens: 1_210_000,
      completionTokens: 890_000,
      requests: 4,
      costMicroUsd: 1_234_567,
      pricedRequests: 2,
      unpricedRequests: 2,
      estimatedRequests: 1,
    },
    byDay: [
      { day: "2026-11-01", promptTokens: 700_000, completionTokens: 400_000, requests: 2, costMicroUsd: 800_000, unpricedRequests: 0 },
      { day: "2026-11-02", promptTokens: 510_000, completionTokens: 490_000, requests: 2, costMicroUsd: 434_567, unpricedRequests: 2 },
    ],
    byModel: [
      {
        provider: "openai",
        model: "fixture-chat-small",
        promptTokens: 1_100_000,
        completionTokens: 800_000,
        requests: 2,
        costMicroUsd: 1_234_567,
        unpricedRequests: 0,
        estimated: false,
      },
      {
        provider: "openai",
        model: "unpriced-model",
        promptTokens: 110_000,
        completionTokens: 90_000,
        requests: 2,
        costMicroUsd: null,
        unpricedRequests: 2,
        estimated: true,
      },
      {
        provider: "openai",
        model: "zero-rate-model",
        promptTokens: 0,
        completionTokens: 0,
        requests: 0,
        costMicroUsd: 0,
        unpricedRequests: 0,
        estimated: false,
      },
    ],
    byUser: [
      { userId: "user-1", userLabel: "admin@vmr.local", promptTokens: 1_000_000, completionTokens: 700_000, requests: 3, costMicroUsd: 1_000_000, unpricedRequests: 1 },
      { userId: "user-2", userLabel: "analyst@vmr.local", promptTokens: 210_000, completionTokens: 190_000, requests: 1, costMicroUsd: 234_567, unpricedRequests: 1 },
    ],
    prices: [{
      provider: "openai",
      model: "fixture-chat-small",
      promptRateMicroUsdPerMillion: 1_500_000,
      completionRateMicroUsdPerMillion: 2_500_000,
      updatedAt: "2026-11-29T10:00:00.000Z",
    }, {
      provider: "openai",
      model: "zero-rate-model",
      promptRateMicroUsdPerMillion: 0,
      completionRateMicroUsdPerMillion: 0,
      updatedAt: "2026-11-29T10:00:00.000Z",
    }],
    ...overrides,
  };
}

async function pump(host: HookHost<any>, rounds = 36): Promise<void> {
  host.render();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  host.render();
}

function mount(role = fixture.role, open = true): HookHost<any> {
  fixture.role = role;
  close.mockReset();
  const host = createHookHost(AiUsageDashboard, { open, onClose: close, now: NOW });
  hosts.push(host);
  return host;
}

function DashboardHarness({ clock, initiallyOpen }: { clock: () => Date; initiallyOpen: boolean }) {
  const [open, setOpen] = useState(initiallyOpen);
  return (
    <div>
      <button type="button" onClick={() => setOpen((value) => !value)}>toggle usage</button>
      <AiUsageDashboard open={open} onClose={() => setOpen(false)} now={clock} />
    </div>
  );
}

function mountHarness(clock: () => Date): HookHost<any> {
  const host = createHookHost(DashboardHarness, { clock, initiallyOpen: true }, { seams: [AiUsageDashboard] });
  hosts.push(host);
  return host;
}

function dashboardTree(host: HookHost<any>): any {
  return host.seamTree(AiUsageDashboard);
}

function toggleHarness(host: HookHost<any>): void {
  const toggle = findNode(host.tree(), (element) =>
    nodeText(element).trim() === "toggle usage" && typeof element.props.onClick === "function",
  );
  if (!toggle) throw new Error("No harness toggle");
  host.act(() => (toggle.props.onClick as () => void)());
}

function namedIn(root: unknown, label: string): any {
  const found = findNode(root, (element) =>
    (element.props["aria-label"] === label || nodeText(element).trim() === label) &&
    (typeof element.props.onPress === "function" || typeof element.props.onClick === "function"),
  );
  if (!found) throw new Error(`No control named ${label}`);
  return found;
}

function named(host: HookHost<any>, label: string): any {
  return namedIn(host.tree(), label);
}

function press(host: HookHost<any>, label: string): void {
  const control = named(host, label);
  host.act(() => {
    if (typeof control.props.onPress === "function") control.props.onPress();
    else (control.props.onClick as () => void)();
  });
}

function pressIn(host: HookHost<any>, root: unknown, label: string): void {
  const control = findNode(root, (element) =>
    (element.props["aria-label"] === label || nodeText(element).trim() === label) &&
    (typeof element.props.onPress === "function" || typeof element.props.onClick === "function"),
  );
  if (!control) throw new Error(`No control named ${label} in subtree`);
  host.act(() => {
    if (typeof control.props.onPress === "function") control.props.onPress();
    else (control.props.onClick as () => void)();
  });
}

function input(host: HookHost<any>, label: string): any {
  const found = findNode(host.tree(), (element) =>
    element.type === Input && element.props["aria-label"] === label,
  );
  if (!found) throw new Error(`No input named ${label}`);
  return found;
}

function inputIn(root: unknown, label: string): any {
  const found = findNode(root, (element) =>
    element.type === Input && element.props["aria-label"] === label,
  );
  if (!found) throw new Error(`No input named ${label}`);
  return found;
}

function type(host: HookHost<any>, label: string, value: string): void {
  const field = input(host, label);
  host.act(() => (field.props.onChange as (next: string) => void)(value));
}

function typeIn(host: HookHost<any>, root: unknown, label: string, value: string): void {
  const field = inputIn(root, label);
  host.act(() => (field.props.onChange as (next: string) => void)(value));
}

const usageRequests = () => api.mock.calls.filter(([path]) => String(path).startsWith("/ai/usage"));

let hosts: HookHost<any>[] = [];

beforeEach(() => {
  installDomStub();
  fixture.role = "TenantAdmin";
  fixture.usage = usageView();
  hosts = [];
  close.mockReset();
  api.mockReset();
  noContent.mockReset();
  noContent.mockResolvedValue({ ok: true } as any);
  api.mockImplementation(async (path: string) => {
    if (String(path).startsWith("/ai/usage")) return fixture.usage;
    throw new Error(`Unexpected API call ${path}`);
  });
});

afterEach(() => {
  for (const host of hosts.splice(0)) host.unmount();
  vi.restoreAllMocks();
});

describe("AI usage contract and ranges", () => {
  it("rejects the old rows shape and requires every aggregate field", () => {
    const valid = usageView();
    expect(isAiUsage(valid)).toBe(true);
    expect(isAiUsage({ month: "2026-11", scope: "tenant", totals: { promptTokens: 1, completionTokens: 2 }, rows: [] })).toBe(false);

    const requiredPaths: Array<[string, (value: any) => void]> = [
      ["from", (value) => { delete value.from; }],
      ["to", (value) => { delete value.to; }],
      ["scope", (value) => { delete value.scope; }],
      ["totals.promptTokens", (value) => { delete value.totals.promptTokens; }],
      ["totals.completionTokens", (value) => { delete value.totals.completionTokens; }],
      ["totals.requests", (value) => { delete value.totals.requests; }],
      ["totals.costMicroUsd", (value) => { delete value.totals.costMicroUsd; }],
      ["totals.pricedRequests", (value) => { delete value.totals.pricedRequests; }],
      ["totals.unpricedRequests", (value) => { delete value.totals.unpricedRequests; }],
      ["totals.estimatedRequests", (value) => { delete value.totals.estimatedRequests; }],
      ["byDay", (value) => { delete value.byDay; }],
      ["byDay[0].promptTokens", (value) => { delete value.byDay[0].promptTokens; }],
      ["byDay[0].completionTokens", (value) => { delete value.byDay[0].completionTokens; }],
      ["byDay[0].requests", (value) => { delete value.byDay[0].requests; }],
      ["byDay[0].costMicroUsd", (value) => { delete value.byDay[0].costMicroUsd; }],
      ["byDay[0].unpricedRequests", (value) => { delete value.byDay[0].unpricedRequests; }],
      ["byModel", (value) => { delete value.byModel; }],
      ["byModel[0].provider", (value) => { delete value.byModel[0].provider; }],
      ["byModel[0].model", (value) => { delete value.byModel[0].model; }],
      ["byModel[0].promptTokens", (value) => { delete value.byModel[0].promptTokens; }],
      ["byModel[0].completionTokens", (value) => { delete value.byModel[0].completionTokens; }],
      ["byModel[0].requests", (value) => { delete value.byModel[0].requests; }],
      ["byModel[0].costMicroUsd", (value) => { delete value.byModel[0].costMicroUsd; }],
      ["byModel[0].unpricedRequests", (value) => { delete value.byModel[0].unpricedRequests; }],
      ["byModel[0].estimated", (value) => { delete value.byModel[0].estimated; }],
      ["byUser", (value) => { delete value.byUser; }],
      ["byUser[0].userId", (value) => { delete value.byUser[0].userId; }],
      ["byUser[0].userLabel", (value) => { delete value.byUser[0].userLabel; }],
      ["byUser[0].promptTokens", (value) => { delete value.byUser[0].promptTokens; }],
      ["byUser[0].completionTokens", (value) => { delete value.byUser[0].completionTokens; }],
      ["byUser[0].requests", (value) => { delete value.byUser[0].requests; }],
      ["byUser[0].costMicroUsd", (value) => { delete value.byUser[0].costMicroUsd; }],
      ["byUser[0].unpricedRequests", (value) => { delete value.byUser[0].unpricedRequests; }],
      ["prices", (value) => { delete value.prices; }],
      ["prices[0].provider", (value) => { delete value.prices[0].provider; }],
      ["prices[0].model", (value) => { delete value.prices[0].model; }],
      ["prices[0].promptRateMicroUsdPerMillion", (value) => { delete value.prices[0].promptRateMicroUsdPerMillion; }],
      ["prices[0].completionRateMicroUsdPerMillion", (value) => { delete value.prices[0].completionRateMicroUsdPerMillion; }],
      ["prices[0].updatedAt", (value) => { delete value.prices[0].updatedAt; }],
    ];
    for (const [label, mutate] of requiredPaths) {
      const copy = JSON.parse(JSON.stringify(valid));
      mutate(copy);
      expect(isAiUsage(copy), `${label} must be required`).toBe(false);
    }
    expect(isAiUsage({ ...valid, byModel: [{ ...valid.byModel[0], costMicroUsd: 0 }] })).toBe(true);
    expect(isAiUsage({ ...valid, from: "2026-02-31" })).toBe(false);
    expect(isAiUsage({ ...valid, byModel: [{ ...valid.byModel[0], provider: " " }] })).toBe(false);
    expect(isAiUsage({ ...valid, byModel: [{ ...valid.byModel[0], model: "" }] })).toBe(false);
    expect(isAiUsage({ ...valid, byUser: [{ ...valid.byUser[0], userId: "" }] })).toBe(false);
    expect(isAiUsage({ ...valid, prices: [{ ...valid.prices[0], provider: "" }] })).toBe(false);
    expect(isAiUsage({ ...valid, prices: [{ ...valid.prices[0], model: " " }] })).toBe(false);
  });

  it("computes inclusive UTC preset ranges and rejects invalid custom ranges", () => {
    expect(usageRangeForPreset("month", NOW())).toEqual({ from: "2026-11-01", to: "2026-11-30" });
    expect(usageRangeForPreset("7d", NOW())).toEqual({ from: "2026-11-24", to: "2026-11-30" });
    expect(usageRangeForPreset("30d", NOW())).toEqual({ from: "2026-11-01", to: "2026-11-30" });
    expect(usageRangeForPreset("90d", NOW())).toEqual({ from: "2026-09-02", to: "2026-11-30" });
    expect(validateUsageRange("2026-11-01", "2026-11-30")).toBe("");
    expect(validateUsageRange("2026-11-30", "2026-11-01")).toContain("on or before");
    expect(validateUsageRange("2025-01-01", "2026-12-31")).toContain("366");
    expect(validateUsageRange("not-a-day", "2026-11-30")).toContain("valid from date");
    expect(validateUsageRange("2026-02-31", "2026-03-31")).toContain("valid from date");
  });

  it("requests the default month and switches presets with the right query", async () => {
    const host = mount();
    await pump(host);
    expect(usageRequests()[0]?.[0]).toBe("/ai/usage?from=2026-11-01&to=2026-11-30");

    press(host, "Last 7 days");
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-11-24&to=2026-11-30");

    press(host, "Last 90 days");
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-09-02&to=2026-11-30");
  });

  it("validates and applies a custom range", async () => {
    const host = mount();
    await pump(host);
    press(host, "Custom");
    await pump(host);
    type(host, "From date", "2026-11-30");
    type(host, "To date", "2026-11-01");
    press(host, "Apply");
    await pump(host);
    expect(treeHasText(host.tree(), "From date must be on or before the to date.")).toBe(true);
    expect(usageRequests()).toHaveLength(1);

    type(host, "From date", "2026-10-01");
    type(host, "To date", "2026-10-31");
    press(host, "Apply");
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-10-01&to=2026-10-31");
  });

  it("ignores a stale range response", async () => {
    const host = mount();
    await pump(host);
    const stale = usageView({
      from: "2026-11-24",
      to: "2026-11-30",
      totals: { ...usageView().totals, requests: 7 },
    });
    const fresh = usageView({
      from: "2026-11-01",
      to: "2026-11-30",
      totals: { ...usageView().totals, requests: 30 },
    });
    let resolveStale!: (value: unknown) => void;
    let resolveFresh!: (value: unknown) => void;
    let calls = 0;
    api.mockImplementation(((path: string) => {
      if (!String(path).startsWith("/ai/usage")) throw new Error(`Unexpected API call ${path}`);
      calls += 1;
      return new Promise<unknown>((resolve) => {
        if (calls === 1) resolveStale = resolve;
        else resolveFresh = resolve;
      });
    }) as typeof fetchApi);

    press(host, "Last 7 days");
    await pump(host);
    press(host, "Last 30 days");
    await pump(host);
    resolveFresh(fresh);
    await pump(host);
    expect(treeHasText(host.tree(), "30")).toBe(true);
    resolveStale(stale);
    await pump(host);
    expect(treeHasText(host.tree(), "30")).toBe(true);
    expect(findNode(host.tree(), (element) => element.props["data-ai-total"] === "requests" && nodeText(element).includes("7"))).toBeNull();
  });
});

describe("AI usage dashboard content", () => {
  it("renders totals, estimated cost, the unpriced warning, tables, and chart", async () => {
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "2.1M")).toBe(true);
    expect(treeHasText(host.tree(), "$1.23")).toBe(true);
    expect(treeHasText(host.tree(), "Estimated, not an invoice.")).toBe(true);
    expect(treeHasText(host.tree(), "1 model needs a rate")).toBe(true);
    const warning = findNode(host.tree(), (element) => element.props["data-ai-unpriced-warning"] === "true");
    expect(warning?.props["data-ai-unpriced-warning"]).toBe("true");
    expect(treeHasText(host.tree(), "No rate")).toBe(true);
    const zeroRow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:zero-rate-model");
    expect(nodeText(zeroRow)).toContain("$0.0000");
    expect(nodeText(zeroRow)).not.toContain("No rate");
    expect(treeHasText(host.tree(), "analyst@vmr.local")).toBe(true);
    expect(treeHasText(host.tree(), "UTC days · Requests counted from this release onward · Aggregate only — no prompt, answer, or transcript content.")).toBe(true);

    const chart = findNode(host.tree(), (element) => element.props["data-ai-usage-chart"] === "true");
    expect(chart?.props.role).toBe("img");
    expect(chart?.props["aria-label"]).toContain("Daily token usage chart");
    expect(findNode(host.tree(), (element) => element.props["aria-label"] === "Daily usage data")).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.props["data-ai-usage-bar"] === "prompt")).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.props["data-ai-usage-bar"] === "completion")).toBeTruthy();
  });

  it("renders historical token rows when requests are zero", async () => {
    fixture.usage = usageView({
      totals: {
        promptTokens: 1_200,
        completionTokens: 300,
        requests: 0,
        costMicroUsd: 0,
        pricedRequests: 0,
        unpricedRequests: 0,
        estimatedRequests: 0,
      },
      byDay: [{ day: "2026-11-01", promptTokens: 1_200, completionTokens: 300, requests: 0, costMicroUsd: 0, unpricedRequests: 1 }],
      byModel: [{
        provider: "openai",
        model: "legacy-model",
        promptTokens: 1_200,
        completionTokens: 300,
        requests: 0,
        costMicroUsd: null,
        unpricedRequests: 1,
        estimated: false,
      }],
      byUser: [],
      prices: [],
    });
    const host = mount("TenantAdmin");
    await pump(host);
    expect(treeHasText(host.tree(), "No AI usage recorded in this range.")).toBe(false);
    expect(treeHasText(host.tree(), "legacy-model")).toBe(true);
    expect(treeHasText(host.tree(), "No rate")).toBe(true);
    expect(treeHasText(host.tree(), "1 model needs a rate")).toBe(true);
    expect(findNode(host.tree(), (element) => element.props["data-ai-usage-chart"] === "true")).toBeTruthy();
  });

  it("shows only own-usage guidance without a tenant user table", async () => {
    fixture.usage = usageView({ scope: "user", byUser: [], prices: [] });
    const host = mount("Analyst");
    await pump(host);
    expect(treeHasText(host.tree(), "Only your usage is shown. Tenant administrators can see per-user aggregates.")).toBe(true);
    expect(findNode(host.tree(), (element) => element.props["aria-label"] === "Usage by user")).toBeNull();
  });

  it("caps the chart at the most recent 60 days without inventing days", async () => {
    const days = Array.from({ length: 65 }, (_, index) => ({
      day: new Date(Date.UTC(2026, 8, 1 + index)).toISOString().slice(0, 10),
      promptTokens: 100 + index,
      completionTokens: 50,
      requests: 1,
      costMicroUsd: 0,
      unpricedRequests: 0,
    }));
    fixture.usage = usageView({ from: "2026-09-01", to: "2026-11-30", byDay: days });
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Showing the most recent 60 days.")).toBe(true);
    const bars: string[] = [];
    walk(host.tree(), (element) => {
      if (element.props["data-ai-usage-day"]) bars.push(String(element.props["data-ai-usage-day"]));
      return undefined;
    });
    expect(bars).toHaveLength(60);
    expect(bars.at(-1)).toBe("2026-11-04");
  });

  it("renders loading, empty, error, and retry states", async () => {
    let resolveUsage!: (value: unknown) => void;
    api.mockImplementation(((path: string) => {
      if (!String(path).startsWith("/ai/usage")) throw new Error(`Unexpected API call ${path}`);
      return new Promise<unknown>((resolve) => { resolveUsage = resolve; });
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Loading AI usage")).toBe(true);
    resolveUsage(usageView({ totals: { ...usageView().totals, requests: 0, promptTokens: 0, completionTokens: 0, costMicroUsd: 0, pricedRequests: 0, unpricedRequests: 0, estimatedRequests: 0 }, byDay: [], byModel: [], byUser: [], prices: [] }));
    await pump(host);
    expect(treeHasText(host.tree(), "No AI usage recorded in this range.")).toBe(true);
  });

  it("shows a retryable error and recovers", async () => {
    let fail = true;
    api.mockImplementation((async (path: string) => {
      if (!String(path).startsWith("/ai/usage")) throw new Error(`Unexpected API call ${path}`);
      if (fail) throw Object.assign(new Error("usage read failed"), { status: 500 });
      return fixture.usage;
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "usage read failed")).toBe(true);
    fail = false;
    press(host, "Retry usage");
    await pump(host);
    expect(treeHasText(host.tree(), "Estimated, not an invoice.")).toBe(true);
  });

  it("closes through the Modal backdrop contract", async () => {
    const host = mount();
    await pump(host);
    const tree: any = host.tree();
    const backdrop = tree.type === Modal.Backdrop
      ? tree
      : findNode(host.tree(), (element) => element.type === Modal.Backdrop);
    expect(backdrop).toBeTruthy();
    host.act(() => (backdrop!.props.onOpenChange as (next: boolean) => void)(false));
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("keeps the 390px grid, scrollable tables, and dialog sizing", async () => {
    const host = mount();
    await pump(host);
    const dash = findNode(host.tree(), (element) => element.props["data-ai-usage-dashboard"] === "true");
    expect(dash?.props.className).toContain("space-y-4");
    const stats = findNode(host.tree(), (element) => typeof element.props.className === "string" && element.props.className.includes("grid-cols-2"));
    expect(stats).toBeTruthy();
    const modelTable = findNode(host.tree(), (element) => element.props["aria-label"] === "Usage by model");
    expect(modelTable).toBeTruthy();
    const dialog = findNode(host.tree(), (element) => element.props["aria-label"] === "AI usage and cost");
    expect(dialog).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.type === Modal.Dialog)).toBeTruthy();
  });
});

describe("AI usage modal lifecycle", () => {
  it("recomputes a fixed preset on reopen and keeps a chosen custom range", async () => {
    let clockValue = new Date("2026-11-30T23:30:00.000Z");
    const clock = () => clockValue;
    const host = mountHarness(clock);
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-11-01&to=2026-11-30");

    toggleHarness(host);
    await pump(host);
    clockValue = new Date("2026-12-01T00:30:00.000Z");
    toggleHarness(host);
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-12-01&to=2026-12-01");
    expect(namedIn(dashboardTree(host), "This month").props["aria-pressed"]).toBe(true);

    const tree = dashboardTree(host);
    pressIn(host, tree, "Custom");
    await pump(host);
    const from = inputIn(dashboardTree(host), "From date");
    const to = inputIn(dashboardTree(host), "To date");
    host.act(() => (from.props.onChange as (value: string) => void)("2026-10-01"));
    host.act(() => (to.props.onChange as (value: string) => void)("2026-10-31"));
    pressIn(host, dashboardTree(host), "Apply");
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-10-01&to=2026-10-31");

    toggleHarness(host);
    await pump(host);
    clockValue = new Date("2026-12-02T00:30:00.000Z");
    toggleHarness(host);
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-10-01&to=2026-10-31");
    expect(namedIn(dashboardTree(host), "Custom").props["aria-pressed"]).toBe(true);
  });

  it("clears the editor and both errors on close and reopens cleanly", async () => {
    api.mockImplementation((async (path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return fixture.usage;
      if (path === "/ai/pricing" && init?.method === "PUT") throw Object.assign(new Error("price save failed"), { status: 500 });
      throw new Error(`Unexpected API call ${path}`);
    }) as typeof fetchApi);
    const host = mountHarness(NOW);
    await pump(host);
    pressIn(host, dashboardTree(host), "Custom");
    await pump(host);
    const from = inputIn(dashboardTree(host), "From date");
    host.act(() => (from.props.onChange as (value: string) => void)("2026-12-01"));
    pressIn(host, dashboardTree(host), "Apply");
    await pump(host);
    expect(treeHasText(dashboardTree(host), "From date must be on or before the to date.")).toBe(true);

    pressIn(host, dashboardTree(host), "Set rate");
    await pump(host);
    typeIn(host, dashboardTree(host), "Prompt rate USD per 1M tokens", "3");
    typeIn(host, dashboardTree(host), "Completion rate USD per 1M tokens", "15");
    pressIn(host, dashboardTree(host), "Save");
    await pump(host);
    expect(treeHasText(dashboardTree(host), "Failed (500): price save failed")).toBe(true);

    pressIn(host, dashboardTree(host), "Close usage dashboard");
    await pump(host);

    toggleHarness(host);
    await pump(host);
    expect(findNode(dashboardTree(host), (element) => element.props["data-ai-price-editor"] === "true")).toBeNull();
    expect(treeHasText(dashboardTree(host), "Failed (500): price save failed")).toBe(false);
    expect(treeHasText(dashboardTree(host), "From date must be on or before the to date.")).toBe(false);
  });
});

describe("AI usage pricing", () => {
  it("lets an admin set a rate and reloads the current range", async () => {
    let pricingBody: unknown;
    api.mockImplementation(async (path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return fixture.usage;
      if (path === "/ai/pricing" && init?.method === "PUT") {
        pricingBody = init.json;
        return { ...fixture.usage.prices[0], ...init.json, promptRateMicroUsdPerMillion: 3_000_000, completionRateMicroUsdPerMillion: 15_000_000 };
      }
      throw new Error(`Unexpected API call ${path}`);
    });
    const host = mount("TenantAdmin");
    await pump(host);
    const row = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:unpriced-model");
    expect(row).toBeTruthy();
    const focus = vi.fn();
    const scrollIntoView = vi.fn();
    vi.spyOn(document, "getElementById").mockReturnValue({ focus, scrollIntoView } as any);
    press(host, "Set rate");
    await pump(host);
    await new Promise((resolve) => setTimeout(resolve, 0));
    await pump(host);
    expect(findNode(host.tree(), (element) => element.props["data-ai-price-editor"] === "true")).toBeTruthy();
    expect(input(host, "Prompt rate USD per 1M tokens").props.autoFocus).toBe(true);
    expect(input(host, "Prompt rate USD per 1M tokens").props.id).toBe("ai-price-prompt");
    expect(scrollIntoView).toHaveBeenCalled();
    expect(focus).toHaveBeenCalled();
    expect(treeHasText(host.tree(), "Rates are entered by an administrator. Costs are estimates, not an invoice.")).toBe(true);
    expect(treeHasText(host.tree(), "A model without a rate stays unpriced, never free.")).toBe(true);
    type(host, "Prompt rate USD per 1M tokens", "3");
    type(host, "Completion rate USD per 1M tokens", "15");
    press(host, "Save");
    await pump(host);
    expect(pricingBody).toEqual({
      provider: "openai",
      model: "unpriced-model",
      promptUsdPerMillion: 3,
      completionUsdPerMillion: 15,
    });
    expect(usageRequests().length).toBe(2);
    expect(findNode(host.tree(), (element) => element.props["data-ai-price-editor"] === "true")).toBeNull();
  });

  it("lets an admin remove an existing rate", async () => {
    let deleted: unknown;
    noContent.mockImplementation((async (path: string, init?: any) => {
      if (path === "/ai/pricing" && init?.method === "DELETE") {
        deleted = init.json;
        return { ok: true };
      }
      throw new Error(`Unexpected API call ${path}`);
    }) as typeof fetchNoContent);
    const host = mount("TenantAdmin");
    await pump(host);
    const fixtureRow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:fixture-chat-small");
    pressIn(host, fixtureRow, "Edit rate");
    await pump(host);
    expect(input(host, "Prompt rate USD per 1M tokens").props.value).toBe("1.5");
    expect(input(host, "Completion rate USD per 1M tokens").props.value).toBe("2.5");
    press(host, "Remove");
    await pump(host);
    expect(deleted).toEqual({ provider: "openai", model: "fixture-chat-small" });
    expect(findNode(host.tree(), (element) => element.props["data-ai-price-editor"] === "true")).toBeNull();
  });

  it("locks the range while a price save is pending and reloads the selected range", async () => {
    let resolvePut!: (value: unknown) => void;
    api.mockImplementation(((path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return Promise.resolve(fixture.usage);
      if (path === "/ai/pricing" && init?.method === "PUT") return new Promise<unknown>((resolve) => { resolvePut = resolve; });
      throw new Error(`Unexpected API call ${path}`);
    }) as typeof fetchApi);
    const host = mount("TenantAdmin");
    await pump(host);
    press(host, "Last 7 days");
    await pump(host);
    press(host, "Set rate");
    await pump(host);
    type(host, "Prompt rate USD per 1M tokens", "3");
    type(host, "Completion rate USD per 1M tokens", "15");
    press(host, "Save");
    await pump(host);

    expect(named(host, "This month").props.disabled).toBe(true);
    expect(named(host, "Custom").props.disabled).toBe(true);
    press(host, "This month");
    await pump(host);
    expect(named(host, "Last 7 days").props["aria-pressed"]).toBe(true);
    expect(named(host, "This month").props["aria-pressed"]).toBe(false);

    resolvePut({ ok: true });
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-11-24&to=2026-11-30");
    expect(findNode(host.tree(), (element) => element.props["data-ai-price-editor"] === "true")).toBeNull();
  });

  it("does not replace the editor or its error when a second rate is attempted mid-save", async () => {
    let rejectPut!: (error: unknown) => void;
    api.mockImplementation(((path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return Promise.resolve(fixture.usage);
      if (path === "/ai/pricing" && init?.method === "PUT") return new Promise<unknown>((_resolve, reject) => { rejectPut = reject; });
      throw new Error(`Unexpected API call ${path}`);
    }) as typeof fetchApi);
    const host = mount("TenantAdmin");
    await pump(host);
    press(host, "Set rate");
    await pump(host);
    type(host, "Prompt rate USD per 1M tokens", "3");
    type(host, "Completion rate USD per 1M tokens", "15");
    press(host, "Save");
    await pump(host);

    const fixtureRow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:fixture-chat-small");
    pressIn(host, fixtureRow, "Edit rate");
    await pump(host);
    expect(treeHasText(host.tree(), "Rate for openai / unpriced-model")).toBe(true);
    expect(treeHasText(host.tree(), "Rate for openai / fixture-chat-small")).toBe(false);
    expect(input(host, "Prompt rate USD per 1M tokens").props.value).toBe("3");

    rejectPut(Object.assign(new Error("pricing write failed"), { status: 500 }));
    await pump(host);
    expect(treeHasText(host.tree(), "Rate for openai / unpriced-model")).toBe(true);
    expect(treeHasText(host.tree(), "Failed (500): pricing write failed")).toBe(true);
    expect(named(host, "This month").props.disabled).toBe(false);
  });

  it("disables row and custom controls while a deferred save is pending", async () => {
    let resolvePut!: (value: unknown) => void;
    api.mockImplementation(((path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return Promise.resolve(fixture.usage);
      if (path === "/ai/pricing" && init?.method === "PUT") return new Promise<unknown>((resolve) => { resolvePut = resolve; });
      throw new Error(`Unexpected API call ${path}`);
    }) as typeof fetchApi);
    const host = mount("TenantAdmin");
    await pump(host);
    press(host, "Custom");
    await pump(host);
    type(host, "From date", "2026-11-01");
    type(host, "To date", "2026-11-15");
    press(host, "Apply");
    await pump(host);
    const unpricedRow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:unpriced-model");
    pressIn(host, unpricedRow, "Set rate");
    await pump(host);
    type(host, "Prompt rate USD per 1M tokens", "3");
    type(host, "Completion rate USD per 1M tokens", "15");
    press(host, "Save");
    await pump(host);

    expect(named(host, "This month").props.disabled).toBe(true);
    expect(input(host, "From date").props.disabled).toBe(true);
    expect(input(host, "To date").props.disabled).toBe(true);
    expect(named(host, "Apply").props.disabled).toBe(true);
    const rowNow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:unpriced-model");
    expect(findNode(rowNow, (element) => nodeText(element).trim() === "Set rate" && typeof element.props.onPress === "function")?.props.disabled).toBe(true);

    resolvePut({ ok: true });
    await pump(host);
    expect(usageRequests().at(-1)?.[0]).toBe("/ai/usage?from=2026-11-01&to=2026-11-15");
  });

  it("blocks close while a deferred PUT is pending so its failure is visible", async () => {
    let rejectPut!: (error: unknown) => void;
    api.mockImplementation(((path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return Promise.resolve(fixture.usage);
      if (path === "/ai/pricing" && init?.method === "PUT") return new Promise<unknown>((_resolve, reject) => { rejectPut = reject; });
      throw new Error(`Unexpected API call ${path}`);
    }) as typeof fetchApi);
    const host = mount("TenantAdmin");
    await pump(host);
    press(host, "Set rate");
    await pump(host);
    type(host, "Prompt rate USD per 1M tokens", "3");
    type(host, "Completion rate USD per 1M tokens", "15");
    press(host, "Save");
    await pump(host);

    press(host, "Close usage dashboard");
    expect(close).not.toHaveBeenCalled();
    expect(findNode(host.tree(), (element) => element.props["data-ai-price-editor"] === "true")).toBeTruthy();

    rejectPut(Object.assign(new Error("price save failed"), { status: 500 }));
    await pump(host);
    expect(treeHasText(host.tree(), "Failed (500): price save failed")).toBe(true);
    press(host, "Close usage dashboard");
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("blocks close and keeps the error for a deferred DELETE failure", async () => {
    let rejectDelete!: (error: unknown) => void;
    noContent.mockImplementation((() => new Promise<unknown>((_resolve, reject) => { rejectDelete = reject; })) as typeof fetchNoContent);
    const host = mount("TenantAdmin");
    await pump(host);
    const fixtureRow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:fixture-chat-small");
    pressIn(host, fixtureRow, "Edit rate");
    await pump(host);
    press(host, "Remove");
    await pump(host);

    expect(named(host, "This month").props.disabled).toBe(true);
    const rowNow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:fixture-chat-small");
    expect(findNode(rowNow, (element) => nodeText(element).trim() === "Edit rate" && typeof element.props.onPress === "function")?.props.disabled).toBe(true);
    press(host, "Close usage dashboard");
    expect(close).not.toHaveBeenCalled();

    rejectDelete(Object.assign(new Error("price delete failed"), { status: 500 }));
    await pump(host);
    expect(treeHasText(host.tree(), "Failed (500): price delete failed")).toBe(true);
    press(host, "Close usage dashboard");
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("shows an existing zero rate as 0 and saves zero explicitly", async () => {
    let pricingBody: unknown;
    api.mockImplementation(async (path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return fixture.usage;
      if (path === "/ai/pricing" && init?.method === "PUT") {
        pricingBody = init.json;
        return { ...fixture.usage.prices[1], ...init.json };
      }
      throw new Error(`Unexpected API call ${path}`);
    });
    const host = mount("TenantAdmin");
    await pump(host);
    const zeroRow = findNode(host.tree(), (element) => element.props["data-ai-usage-model"] === "openai:zero-rate-model");
    pressIn(host, zeroRow, "Edit rate");
    await pump(host);
    expect(input(host, "Prompt rate USD per 1M tokens").props.value).toBe("0");
    expect(input(host, "Completion rate USD per 1M tokens").props.value).toBe("0");
    press(host, "Save");
    await pump(host);
    expect(pricingBody).toEqual({
      provider: "openai",
      model: "zero-rate-model",
      promptUsdPerMillion: 0,
      completionUsdPerMillion: 0,
    });
  });

  it("keeps the editor open and shows a save failure", async () => {
    api.mockImplementation((async (path: string, init?: any) => {
      if (String(path).startsWith("/ai/usage")) return fixture.usage;
      if (path === "/ai/pricing" && init?.method === "PUT") throw Object.assign(new Error("pricing write failed"), { status: 500 });
      throw new Error(`Unexpected API call ${path}`);
    }) as typeof fetchApi);
    const host = mount("TenantAdmin");
    await pump(host);
    press(host, "Set rate");
    await pump(host);
    type(host, "Prompt rate USD per 1M tokens", "3");
    type(host, "Completion rate USD per 1M tokens", "15");
    press(host, "Save");
    await pump(host);
    expect(findNode(host.tree(), (element) => element.props["data-ai-price-editor"] === "true")).toBeTruthy();
    expect(treeHasText(host.tree(), "pricing write failed")).toBe(true);
  });

  it("hides every price action from a non-admin", async () => {
    const host = mount("Analyst");
    await pump(host);
    expect(findNode(host.tree(), (element) => nodeText(element).trim() === "Set rate")).toBeNull();
    expect(findNode(host.tree(), (element) => nodeText(element).trim() === "Edit rate")).toBeNull();
    expect(findNode(host.tree(), (element) => element.props["data-ai-price-editor"] === "true")).toBeNull();
    expect(treeHasText(host.tree(), "Swipe horizontally to see all columns.")).toBe(true);
    expect(treeHasText(host.tree(), "Swipe horizontally to see all rate columns.")).toBe(false);
    expect(treeHasText(host.tree(), "A model without a rate stays unpriced, never free.")).toBe(false);
  });
});
