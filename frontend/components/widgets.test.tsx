/**
 * Dashboard widgets — behavioural tests.
 *
 * WHAT THIS FILE WAS. Nine tests, forty-three `toContain` calls and five
 * `readFileSync` calls: essentially every assertion in it was a substring
 * search over the bytes of `components/widgets.tsx`, `app/page.tsx`,
 * `app/reports/page.tsx` and `app/globals.css`. That is the unfailable-test
 * class AGENTS.md names by name when it says this file is "the known liability
 * and do not add to it". A grep proves a string exists SOMEWHERE in a file, so
 * `expect(src).toContain("var(--bg-surface)")` stayed green while a widget
 * painted its chart with a hardcoded hex, and
 * `expect(txt).toMatch(/<div[^>]*role="status"…/)` stayed green if the
 * announcement were re-ordered into a comment. Nine green tests, zero
 * behavioural signal.
 *
 * THE RULE APPLIED HERE: assert the observable consequence, never the syntax
 * that produced it. A control is not announced because `aria-live` appears in
 * a file — it is announced because the element the component ACTUALLY returns
 * carries `role="status"` / `aria-live="polite"`, read off the real tree. A
 * style is not themed because `var(--bg-surface)` appears in a file — it is
 * themed because the class the component passes to its element names a CSS
 * custom property that the stylesheet actually resolves, in BOTH colour modes.
 * A control is not disabled because `isDisabled` appears in a file — it is
 * disabled because it renders with `isDisabled` and NO `onPress`, so pressing
 * it cannot call anything. A data shape is not supported because "burndown",
 * "open" and "closed" appear in a file — it is supported because the series the
 * chart receives is the mapped array, and clicking a point prints that week's
 * open/closed/riskAvg.
 *
 * HOW THE COMPONENTS ARE RUN. `lib/hook-host.ts` is the one React-hooks host
 * (there is no jsdom and no @testing-library in this workspace). It executes
 * the real component with real hook semantics and hands back the real,
 * unrendered element tree, so a handler on that tree is exactly the handler
 * the browser would call. Four widgets — `KpiCard`, `ComplianceFooter`,
 * `RemediationKanban` and `EvidenceDiff` — call no hooks at all, so they are
 * invoked directly and the returned tree is inspected; forcing them through
 * the host would install a dispatcher nothing ever uses and imply state that
 * does not exist. `components/api` is NOT mocked: `fetch` is stubbed with real
 * `Response` objects, so the response contract the widgets depend on is the
 * production one. The only module mocks are the app-router hooks (there is no
 * router in node) and the app's own session context (the hook host tracks no
 * context), and both are data providers, not behaviour under test.
 *
 * One environment limit worth recording, because it cost a test here and
 * because the two other suites that call `renderToString` only get away with it
 * by luck: `installDomStub()` (called by the first `createHookHost`) defines
 * `globalThis.window`, which makes react-aria believe it is in a browser. Its
 * `useFocusVisible` then reads `window.HTMLElement.prototype`, which the stub
 * does not provide, so `renderToString` of anything that reaches a
 * react-aria `Disclosure` — HeroUI `Accordion`, `Tooltip`, `ScrollShadow` —
 * throws `Cannot read properties of undefined (reading 'prototype')` AFTER any
 * hooked component has been mounted in the same file. It passes before. That is
 * an ordering hazard, not a widget defect, and the reason this file asserts
 * the EvidenceDiff WIRING (the props the widget hands the shared component)
 * while `components/evidence-diff.test.tsx` keeps owning what the shared
 * component renders.
 *
 * The same limit shapes three assertions here, and it is worth naming because
 * it is easy to write a test that silently proves nothing: the tree the host
 * hands back is UNRENDERED, so a widget that delegates to a sub-component
 * (`EolPosture` → `EmptyStateCompact`, `FindingStream` → `EmptyState`,
 * `EvidenceDiff` → the shared diff) has no inner text in the tree at all. Those
 * three are asserted on the PROPS the widget hands over, which is where the
 * copy and the wiring actually are. `nodeText` on such an element returns the
 * empty string, and any `toContain` over it would be a test that cannot fail.
 *
 * DELETED, NOT WEAKENED — and where the behaviour now lives.
 *   - "reports/page.tsx has period selector 7d/30d/90d, burndown, distribution
 *     donut/bar, compliance hash, bundle verify sha256". Every one of those
 *     claims is already covered BEHAVIOURALLY, by driving the real page
 *     through the hook host: `app/reports/period-contract.test.tsx` (the
 *     period control, the server's window, the compliance/CSV/bundle artifacts)
 *     and `app/reports/export-scope.test.tsx` + `app/already-fixed-pages.test.tsx`
 *     (the "Bundle verify" control, its disabled states and the sha256 it
 *     shows). A duplicate grep over a file those suites execute adds no signal.
 *   - "globals.css … not.toContain('audit-widget')" and
 *     "not.toContain('bg-slate1')". Both assert the ABSENCE of dead CSS. An
 *     absence-of-a-string has no behavioural form, and its positive form —
 *     "the `.audit-widget` rules exist and something uses them" — is precisely
 *     what this file must not assert. What replaced it is the positive half:
 *     the alias tokens still resolve (below), and no widget emits a removed
 *     legacy utility.
 *
 * The four greps that became the theme tests are the only ones that read a
 * stylesheet, and they read it as a PARSED TOKEN GRAPH rather than as text:
 * `--slate1` must resolve, in `:root` and in `html.dark`, to the same concrete
 * colour as `--bg-surface`, and the `@theme` mapping that gives Tailwind its
 * `bg-slate1` utility must point at the same token. `expect(txt).toContain(
 * "--slate1")` passes when `--slate1: var(--undefined-thing)` is defined, when
 * it is defined twice with different values, and when the only occurrence is
 * the word inside a comment. The resolution check fails on all three.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AreaChart, BarChart, PieChart, ResponsiveContainer } from "recharts";
import Link from "next/link";
import { Button } from "@heroui/react";

import { createHookHost, installDomStub, nodeText, treeHasText } from "../lib/hook-host";
import { EmptyState } from "./ui";
import { evidenceDiffProps } from "../lib/evidence-view";
import {
  ComplianceFooter, EolPosture, EvidenceDiff, FindingStream, KevCountdown, KpiCard,
  OsMix, RemediationKanban, RiskBurndown, SeverityMix,
} from "./widgets";

/* ------------------------------------------------------------------ *
 * The only two mocks, and why each is a data provider
 * ------------------------------------------------------------------ */

// There is no app router in node. `push` is recorded so the click-to-filter
// behaviour of the chart widgets can be asserted on a REAL navigation.
const PUSHED: string[] = [];
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: (to: string) => { PUSHED.push(to); }, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

// The hook host tracks no context (see lib/hook-host.ts) and `useAuth` refuses
// to run outside its provider, so the session is supplied here. The role is
// mutable because FindingStream's Remediate control is gated on it.
const USER = vi.hoisted(() => ({ current: { email: "analyst@vmr.local", role: "Analyst" } as { email: string; role: string } }));
vi.mock("./auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin", can: () => true, load: () => {}, logout: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

import Dashboard from "../app/page";

/* ------------------------------------------------------------------ *
 * Hosts, transport, fixtures
 * ------------------------------------------------------------------ */

type El = { type: unknown; props: Record<string, any> };

const mounted: Array<{ unmount(): void }> = [];
afterEach(() => {
  // Unmount in afterEach, not at the end of the test: the components under
  // test own real cleanups (Dashboard's 30s poller, EolPosture's
  // AbortController) and leaving them registered leaks a live timer.
  while (mounted.length) mounted.pop()!.unmount();
  vi.unstubAllGlobals();
  PUSHED.length = 0;
});

const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200, headers: { "content-type": "application/json" } });

/** Mount a widget that uses hooks, and give back the real tree it rendered. */
function mount<P extends object>(Component: (p: P) => unknown, props: P) {
  const host = createHookHost(Component, props);
  mounted.push(host);
  return { host, tree: host.render() };
}

/**
 * RENDER FIRST, then drain, then render again — see the header.
 *
 * The drain is a bounded count of MACROTASK boundaries (`setTimeout 0`), not a
 * duration and not `await Promise.resolve()`: `fetchApi` awaits a real
 * `fetch` and then `res.json()`, and a bare microtask drain does not reliably
 * get past that — with it, `EolPosture` was still on its skeleton on one run
 * and resolved on the next, which is a flaky assertion, not a passing one.
 */
async function pump(host: { render(): unknown }, rounds = 12): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) {
    await new Promise<void>((r) => { setTimeout(r, 0); });
    // Render after EVERY drain, not once at the end: state written by a fetch
    // that settles during drain 9 has to be visible to the render that follows
    // it, or the tree handed back is still the skeleton and the assertion is
    // reading a component that never finished loading.
    host.render();
  }
}

const PAST = "2000-01-01T00:00:00.000Z";
const FUTURE = "2099-01-01T00:00:00.000Z";

const BURNDOWN = [
  { week: "S1", open: 10, closed: 2, riskAvg: 72 },
  { week: "S2", open: 8, closed: 5, riskAvg: 64 },
  { week: "S3", open: 5, closed: 9, riskAvg: 48 },
];

const finding = (over: Record<string, any> = {}) => ({
  id: "f-1",
  deviceId: "dev-1",
  hostname: "web-07",
  riskScore: 92,
  status: "open",
  slaDue: FUTURE,
  vulnerability: { cveId: "CVE-2026-1", description: "Remote code execution in the parser", kev: true },
  ...over,
});

/* ------------------------------------------------------------------ *
 * Tree helpers
 *
 * `eachElement` is used instead of the hook host's own `walk` for one reason:
 * a component that returns a SINGLE element is invisible to a children-only
 * walk. FindingStream's empty branch IS an `<EmptyState>`, KevCountdown's card
 * IS a `<Link>`, KpiCard's output IS a `<Card className=…>` — and every
 * assertion about those three has to be able to see the root.
 * ------------------------------------------------------------------ */

function isEl(node: unknown): node is El {
  return !!node && typeof node === "object" && (node as El).props !== undefined && "type" in (node as object);
}

function eachElement(node: unknown, visit: (el: El) => void, depth = 0): void {
  if (depth > 14 || node == null || typeof node !== "object") return;
  if (Array.isArray(node)) { for (const v of node) eachElement(v, visit, depth + 1); return; }
  if (!isEl(node)) return;
  visit(node);
  for (const key of Object.keys(node.props)) {
    if (key === "key" || key === "ref") continue;
    eachElement(node.props[key], visit, depth + 1);
  }
}

/** The first element matching `pred`, the ROOT included. */
function findIn(root: unknown, pred: (el: El) => boolean): El | null {
  let hit: El | null = null;
  eachElement(root, (el) => { if (!hit && pred(el)) hit = el; });
  return hit;
}

const elementsOfType = <T,>(root: unknown, type: unknown): T[] => {
  const out: T[] = [];
  eachElement(root, (el) => { if (el.type === type) out.push(el as unknown as T); });
  return out;
};

const chartOf = (tree: unknown, type: unknown) => findIn(tree, (el) => el.type === type);

/** The live region a screen reader announces, read off the real tree. */
const liveRegion = (tree: unknown) => findIn(tree, (el) => el.props.role === "status" && el.props["aria-live"] === "polite");

function classNamesOf(node: unknown): string[] {
  const out: string[] = [];
  eachElement(node, (el) => { if (typeof el.props.className === "string") out.push(el.props.className); });
  return out;
}

/** Every `/remediations?status=` column link, in render order. */
function kanbanColumns(tree: unknown): Array<{ status: string; href: string; text: string }> {
  const out: Array<{ status: string; href: string; text: string }> = [];
  eachElement(tree, (el) => {
    const href = el.props.href;
    if (el.type === Link && typeof href === "string" && href.startsWith("/remediations?status=")) {
      out.push({ status: href.slice("/remediations?status=".length), href, text: nodeText(el) });
    }
  });
  return out;
}

/* ================================================================== *
 * 1. Every widget is a component that renders, not an export name
 * ================================================================== */

describe("the widget module — each export renders what an operator reads", () => {
  const CASES: Array<[string, () => unknown, string]> = [
    ["RiskBurndown", () => mount(RiskBurndown, { burndown: BURNDOWN }).tree, "RISK BURNDOWN"],
    ["KevCountdown", () => mount(KevCountdown, { nextKev: null }).tree, "KEV COUNTDOWN"],
    ["FindingStream", () => mount(FindingStream, { findings: [finding()] }).tree, "PRIORITIZED FINDINGS"],
    ["RemediationKanban", () => RemediationKanban({ tasks: [] }), "REMEDIATION — KANBAN"],
    ["SeverityMix", () => mount(SeverityMix, { findings: [finding({ riskScore: 95 })] }).tree, "RISK MIX"],
    ["OsMix", () => mount(OsMix, { devices: [{ os: "Windows Server 2022" }] }).tree, "OS MIX"],
    ["ComplianceFooter", () => ComplianceFooter({ summary: { compliance: { cisScore: 88, slaCompliance: 96 }, source: "db" } }), "Compliance"],
    ["KpiCard", () => KpiCard({ label: "RISK SCORE", value: "51", trend: "▲ 4", accent: "vermilion", foot: "source: db" }), "RISK SCORE"],
  ];

  it.each(CASES)("%s renders its own heading, not an empty box", (name, render, heading) => {
    const text = nodeText(render());
    expect(text.length, `${name} rendered no operator-visible text at all`).toBeGreaterThan(0);
    expect(text, name).toContain(heading);
  });

  it("EvidenceDiff hands the shared component a real element rather than nothing", () => {
    // `EvidenceDiff` delegates: its own output IS the shared component's
    // element, so there is no widget chrome to assert on here. The wiring is
    // asserted below; the shared component's own rendering is owned by
    // components/evidence-diff.test.tsx.
    const tree = EvidenceDiff({ evidence: { preHash: "sha256:aaa", postHash: "sha256:bbb", preJson: { v: "1" }, postJson: { v: "2" } } });
    expect(isEl(tree)).toBe(true);
    expect((tree as any).props.prePath).toBe("sha256:aaa");
  });
});

/* ================================================================== *
 * 2. RiskBurndown — the burndown shape, and the selection
 * ================================================================== */

describe("RiskBurndown — burndown [{week, open, closed, riskAvg}]", () => {
  it("maps the server's rows into the series the chart actually receives", () => {
    const { tree } = mount(RiskBurndown, { burndown: BURNDOWN });
    const chart = chartOf(tree, AreaChart) as any;
    expect(chart, "no AreaChart in the tree").toBeTruthy();
    // The claim the grep was standing in for: `week/open/closed/riskAvg` are
    // read, and the row values survive the mapping intact.
    expect(chart.props.data).toEqual([
      { w: "S1", risk: 72, open: 10, closed: 2 },
      { w: "S2", risk: 64, open: 8, closed: 5 },
      { w: "S3", risk: 48, open: 5, closed: 9 },
    ]);
  });

  it("still accepts the legacy trends {weeks, risk} shape", () => {
    const { tree } = mount(RiskBurndown, { trends: { weeks: ["S1", "S2"], risk: [70, 55] } });
    expect((chartOf(tree, AreaChart) as any).props.data).toEqual([{ w: "S1", risk: 70 }, { w: "S2", risk: 55 }]);
  });

  it("still accepts trends.burndown, the nested form", () => {
    const { tree } = mount(RiskBurndown, { trends: { burndown: BURNDOWN } });
    expect((chartOf(tree, AreaChart) as any).props.data).toEqual([
      { w: "S1", risk: 72, open: 10, closed: 2 },
      { w: "S2", risk: 64, open: 8, closed: 5 },
      { w: "S3", risk: 48, open: 5, closed: 9 },
    ]);
  });

  it("clicking a point prints that week's risk, open and closed", () => {
    const { host } = mount(RiskBurndown, { burndown: BURNDOWN });
    expect(treeHasText(host.tree(), /Week S2/), "nothing is selected before the click").toBe(false);
    host.act(() => (chartOf(host.tree(), AreaChart) as any).props.onClick({ activePayload: [{ payload: { w: "S2" } }] }));
    const detail = nodeText(host.tree());
    expect(detail).toContain("Week S2: risk avg 64");
    expect(detail).toMatch(/8 open/);
    expect(detail).toMatch(/5 closed/);
  });

  it("the selection carries the movement against the previous week", () => {
    const { host } = mount(RiskBurndown, { burndown: BURNDOWN });
    host.act(() => (chartOf(host.tree(), AreaChart) as any).props.onClick({ activePayload: [{ payload: { w: "S3" } }] }));
    // 48 against the previous week's 64: a fall, named as one.
    expect(nodeText(host.tree())).toMatch(/▼ -16 vs S2/);
  });

  it("clicking the SAME point again clears the selection", () => {
    const { host } = mount(RiskBurndown, { burndown: BURNDOWN });
    const click = () => (chartOf(host.tree(), AreaChart) as any).props.onClick({ activePayload: [{ payload: { w: "S1" } }] });
    host.act(click);
    expect(treeHasText(host.tree(), /Week S1/)).toBe(true);
    host.act(click);
    expect(treeHasText(host.tree(), /Week S1/)).toBe(false);
  });

  it("a selection the response no longer contains does not render a stale week", () => {
    const { host } = mount(RiskBurndown, { burndown: BURNDOWN });
    host.act(() => (chartOf(host.tree(), AreaChart) as any).props.onClick({ activePayload: [{ payload: { w: "S9" } }] }));
    expect(treeHasText(host.tree(), /Week S9/)).toBe(false);
  });

  it("loading shows a skeleton and no chart and no overlay", () => {
    const { tree } = mount(RiskBurndown, { burndown: BURNDOWN, loading: true });
    expect(chartOf(tree, ResponsiveContainer), "a skeleton must not render the chart").toBeNull();
    expect(liveRegion(tree), "a skeleton must not also announce 'no data'").toBeNull();
    // The positive control for both negatives: the SAME props with loading off
    // do mount the chart, and do not announce an empty one.
    const ready = mount(RiskBurndown, { burndown: BURNDOWN });
    expect(chartOf(ready.tree, ResponsiveContainer), "the positive control renders no chart either").toBeTruthy();
  });
});

/* ================================================================== *
 * 3. The announced no-data overlays (the old markup greps)
 * ================================================================== */

describe("an empty chart announces itself to a screen reader, not just to a reader", () => {
  it("RiskBurndown on an all-zero burndown is a polite live region carrying the copy", () => {
    const { tree } = mount(RiskBurndown, { burndown: [{ week: "S1", open: 0, closed: 0, riskAvg: 0 }] });
    const region = liveRegion(tree);
    expect(region, "an empty chart that says nothing is a chart that reads as broken").toBeTruthy();
    expect(nodeText(region!)).toContain("No data");
    // Positive control in the same test: the chart is still mounted UNDER the
    // overlay, so this is an announcement and not a missing widget.
    expect(chartOf(tree, AreaChart), "the overlay replaced the chart instead of covering it").toBeTruthy();
  });

  it("SeverityMix with no findings announces 'No findings yet' and plots nothing", () => {
    const { tree } = mount(SeverityMix, { findings: [], total: 0 });
    const region = liveRegion(tree);
    expect(region).toBeTruthy();
    expect(nodeText(region!)).toContain("No findings yet");
    // SeverityMix REPLACES the chart rather than covering it — an empty
    // 140px frame under an empty-state message is what this forbids.
    expect(chartOf(tree, BarChart), "an empty bar chart was mounted under the empty state").toBeNull();
    // The positive control for that negative, in this test: the same widget
    // handed findings does mount the chart.
    expect(chartOf(mount(SeverityMix, { findings: [finding()] }).tree, BarChart)).toBeTruthy();
  });

  it("OsMix with no hosts announces 'No hosts enrolled yet' and plots nothing", () => {
    const { tree } = mount(OsMix, { devices: [] });
    const region = liveRegion(tree);
    expect(region).toBeTruthy();
    expect(nodeText(region!)).toContain("No hosts enrolled yet");
    expect(chartOf(tree, PieChart), "an empty donut was mounted under the empty state").toBeNull();
    // The positive control for that negative, in this test: the same widget
    // handed one host does mount the donut.
    expect(chartOf(mount(OsMix, { devices: [{ os: "Windows 11" }] }).tree, PieChart)).toBeTruthy();
  });

  it("a chart WITH data announces nothing — a live region is not decoration", () => {
    const burn = mount(RiskBurndown, { burndown: BURNDOWN });
    expect(chartOf(burn.tree, AreaChart), "the positive control itself must render").toBeTruthy();
    expect(liveRegion(burn.tree)).toBeNull();

    const sev = mount(SeverityMix, { findings: [finding({ riskScore: 95 })] });
    expect(chartOf(sev.tree, BarChart), "the positive control itself must render").toBeTruthy();
    expect(liveRegion(sev.tree)).toBeNull();

    const os = mount(OsMix, { devices: [{ os: "Windows 11" }] });
    expect(chartOf(os.tree, PieChart), "the positive control itself must render").toBeTruthy();
    expect(liveRegion(os.tree)).toBeNull();
  });
});

/* ================================================================== *
 * 4. SeverityMix and OsMix — the bucketing rules
 * ================================================================== */

describe("SeverityMix — the server's buckets win, and the fallback counts by risk", () => {
  it("prefers the fleet-wide severity block over counting the loaded slice", () => {
    const { tree } = mount(SeverityMix, {
      findings: [finding({ riskScore: 10 })],
      severity: { critical: 3, high: 2, medium: 1, low: 0 },
    });
    expect((chartOf(tree, BarChart) as any).props.data).toEqual([
      { name: "Critical", label: "Risk ≥90", count: 3, fill: "var(--danger)" },
      { name: "High", label: "Risk 70–89", count: 2, fill: "var(--warning)" },
      { name: "Medium", label: "Risk 40–69", count: 1, fill: "var(--accent)" },
      { name: "Low", label: "Risk <40", count: 0, fill: "var(--text-muted)" },
    ]);
  });

  it("with no server block it bands the loaded slice on the risk thresholds", () => {
    const { tree } = mount(SeverityMix, {
      findings: [
        finding({ id: "a", riskScore: 95 }), finding({ id: "b", riskScore: 90 }),
        finding({ id: "c", riskScore: 80 }), finding({ id: "d", riskScore: 70 }),
        finding({ id: "e", riskScore: 40 }), finding({ id: "f", riskScore: 39 }),
      ],
    });
    const bands = (chartOf(tree, BarChart) as any).props.data;
    expect(bands.map((b: any) => [b.name, b.count])).toEqual([
      ["Critical", 2], ["High", 2], ["Medium", 1], ["Low", 1],
    ]);
  });

  it("clicking a band navigates to that severity's filtered queue", () => {
    const { host } = mount(SeverityMix, { findings: [finding({ riskScore: 95 })] });
    const bar = findIn(host.tree(), (el) => typeof el.props.onClick === "function" && el.props.dataKey === "count");
    host.act(() => (bar as any).props.onClick({ payload: { name: "Critical" } }));
    expect(PUSHED).toEqual(["/findings?severity=Critical"]);
  });
});

describe("OsMix — a host is counted exactly once", () => {
  const pieData = (tree: unknown) => (findIn(tree, (el) => el.props.dataKey === "value") as any)?.props.data;

  it("buckets windows, linux and other, dropping the empty slices", () => {
    const { tree } = mount(OsMix, {
      devices: [
        { os: "Microsoft Windows Server 2022" },
        { os: "windows 10" },
        { os: "Ubuntu 24.04" },
        { os: "Debian 12" },
        { os: "Alpine Linux" },
        { os: "macOS 15" },
        { os: "" },
      ],
    });
    expect(pieData(tree)).toEqual([
      { name: "Windows", value: 2, fill: "var(--accent)" },
      { name: "Linux", value: 3, fill: "var(--warning)" },
      { name: "Other", value: 2, fill: "var(--text-muted)" },
    ]);
  });

  it("counts a host whose OS string matches nothing as Other rather than dropping it", () => {
    const { tree } = mount(OsMix, { devices: [{ os: "Plan 9" }] });
    expect(pieData(tree)).toEqual([{ name: "Other", value: 1, fill: "var(--text-muted)" }]);
  });

  it("a slice with no hosts is not rendered at all, so no legend entry reads 0", () => {
    const { tree } = mount(OsMix, { devices: [{ os: "Windows 11" }] });
    expect(pieData(tree)).toEqual([{ name: "Windows", value: 1, fill: "var(--accent)" }]);
  });

  it("clicking a slice navigates to the filtered device list", () => {
    const { host } = mount(OsMix, { devices: [{ os: "Windows 11" }] });
    const pie = findIn(host.tree(), (el) => el.props.dataKey === "value") as any;
    host.act(() => pie.props.onClick({ payload: { name: "Windows" } }));
    expect(PUSHED).toEqual(["/devices?os=Windows"]);
  });
});

/* ================================================================== *
 * 5. KevCountdown
 * ================================================================== */

describe("KevCountdown", () => {
  const kev = (over: Record<string, any> = {}) => ({
    cveId: "CVE-2026-1", description: "Known-exploited flaw", deviceId: "dev-1",
    hostname: "web-07", slaDue: FUTURE, riskScore: 95, ...over,
  });

  it("with no KEV anywhere it says so, rather than counting down to 00h 00m", () => {
    const { tree } = mount(KevCountdown, { findings: [], hostById: {} });
    const text = nodeText(tree);
    expect(text).toContain("No KEV exposure");
    expect(text).not.toMatch(/00h\s*00m/);
  });

  it("the fleet pointer from /reports/summary drives the card", () => {
    const { tree } = mount(KevCountdown, { nextKev: kev(), hostById: {} });
    const text = nodeText(tree);
    expect(text).toContain("CVE-2026-1");
    expect(text).toContain("web-07");
    // The whole card is a link into the KEV queue — the accessible target has
    // to be a real href, not the word "click" in a description.
    const link = findIn(tree, (el) => el.type === Link) as any;
    expect(link, "the KEV card is not a link into the queue").toBeTruthy();
    expect(link.props.href).toBe("/findings?kev=true");
  });

  it("a past SLA is OVERDUE and the countdown is zeroed rather than negative", () => {
    const { tree } = mount(KevCountdown, { nextKev: kev({ slaDue: PAST }), hostById: {} });
    const text = nodeText(tree);
    expect(text).toMatch(/OVERDUE/);
    expect(text).toMatch(/00h\s*00m/);
  });

  it("a future SLA is not overdue", () => {
    const { tree } = mount(KevCountdown, { nextKev: kev(), hostById: {} });
    expect(treeHasText(tree, /OVERDUE/)).toBe(false);
    expect(nodeText(tree)).not.toMatch(/00h\s*00m/);
    // The positive control for BOTH negatives, in this test: the same
    // component with a past SLA does print OVERDUE and does count 00h 00m, so
    // the two "not"s above are a decision about the sign and not a component
    // that never prints either word.
    const past = nodeText(mount(KevCountdown, { nextKev: kev({ slaDue: PAST }), hostById: {} }).tree);
    expect(past).toMatch(/OVERDUE/);
    expect(past).toMatch(/00h\s*00m/);
  });

  it("an explicit nextKev: null is an answer ('no KEV') and does not fall back to the loaded slice", () => {
    const slice = [finding({ id: "k1", vulnerability: { cveId: "CVE-2026-9", description: "x", kev: true } })];
    // The fleet pointer is authoritative: the server said there is none.
    const { tree } = mount(KevCountdown, { findings: slice, nextKev: null, hostById: {} });
    expect(nodeText(tree)).toContain("No KEV exposure");
  });

  it("an ABSENT nextKev is not the same question, and the slice answers it", () => {
    // The positive control for the row above: the same slice, with the prop
    // omitted, does produce a KEV card. Without this the previous test would
    // also pass if the component simply never rendered a slice.
    const slice = [finding({ id: "k1", vulnerability: { cveId: "CVE-2026-9", description: "x", kev: true } })];
    const { tree } = mount(KevCountdown, { findings: slice, hostById: {} });
    expect(nodeText(tree)).toContain("CVE-2026-9");
  });

  it("without the pointer it picks the KEV with the EARLIEST SLA", () => {
    const slice = [
      finding({ id: "late", slaDue: FUTURE, vulnerability: { cveId: "CVE-LATE", description: "x", kev: true } }),
      finding({ id: "soon", slaDue: "2030-01-01T00:00:00.000Z", vulnerability: { cveId: "CVE-SOON", description: "x", kev: true } }),
      finding({ id: "notkev", vulnerability: { cveId: "CVE-PLAIN", description: "x", kev: false } }),
    ];
    const { tree } = mount(KevCountdown, { findings: slice, hostById: {} });
    expect(nodeText(tree)).toContain("CVE-SOON");
    expect(nodeText(tree)).not.toContain("CVE-LATE");
  });

  it("names the host from the device map when the pointer carries no hostname", () => {
    const { tree } = mount(KevCountdown, { nextKev: kev({ hostname: null }), hostById: { "dev-1": "db-03" } });
    expect(nodeText(tree)).toContain("db-03");
  });
});

/* ================================================================== *
 * 6. RemediationKanban — the full lifecycle, in order
 * ================================================================== */

describe("RemediationKanban — every status gets a column, and a wrong one is visible", () => {
  const LIFECYCLE = [
    "pending_approval", "scheduled", "dispatched", "executing", "success", "failed",
    "verified", "rolled_back", "rejected", "verify_failed", "cancelled",
  ];

  it("renders one column per lifecycle status, in order, each linking to its queue", () => {
    const columns = kanbanColumns(RemediationKanban({ tasks: [] }));
    expect(columns.map((c) => c.status)).toEqual(LIFECYCLE);
    // Positive control: the columns are real links, not empty placeholders.
    expect(columns.every((c) => c.href === `/remediations?status=${c.status}`)).toBe(true);
  });

  it("gives rejected and verify_failed their OWN counts instead of inflating pending approval", () => {
    const task = (status: string) => ({ id: `t-${status}`, status, action: "pkg_update", deviceId: "dev-1", hostname: "web-07" });
    const tree = RemediationKanban({
      tasks: [
        task("pending_approval"), task("pending_approval"),
        task("rejected"), task("verify_failed"), task("verify_failed"), task("verify_failed"),
      ],
    });
    const count = (s: string) => kanbanColumns(tree).find((c) => c.status === s)!.text;
    expect(count("pending_approval")).toMatch(/PENDING APPROVAL • 2/);
    expect(count("rejected")).toMatch(/REJECTED • 1/);
    expect(count("verify_failed")).toMatch(/VERIFY FAILED • 3/);
  });

  it("surfaces a status it does not know instead of losing the task", () => {
    const tree = RemediationKanban({
      tasks: [{ id: "t-x", status: "teleported", action: "pkg_update", deviceId: "dev-1" }],
    });
    expect(nodeText(tree)).toContain("1 task with unrecognized status");
    // And it is not silently folded into a column it does not belong to.
    expect(kanbanColumns(tree).find((c) => c.status === "pending_approval")!.text).toMatch(/PENDING APPROVAL • 0/);
  });

  it("shows two cards per column and counts the rest, so a queue is not a page", () => {
    const task = (i: number) => ({ id: `t-${i}`, status: "executing", action: "software_update", deviceId: "dev-1" });
    const tree = RemediationKanban({ tasks: [task(1), task(2), task(3), task(4), task(5)] });
    const col = kanbanColumns(tree).find((c) => c.status === "executing")!;
    expect(col.text).toMatch(/EXECUTING • 5/);
    expect(col.text).toMatch(/\+3 more/);
  });

  it("an empty column reads as a dash, not as nothing at all", () => {
    const tree = RemediationKanban({ tasks: [] });
    expect(kanbanColumns(tree).find((c) => c.status === "failed")!.text).toContain("—");
  });
});

/* ================================================================== *
 * 7. EvidenceDiff — the ONE record→props derivation
 * ================================================================== */

describe("EvidenceDiff — the widget delegates, and explicit props still win", () => {
  const record = {
    deviceId: "dev-1", findingId: "f-1", taskId: "task-9",
    preHash: "sha256:aaa", postHash: "sha256:bbb",
    preJson: { v: "1.0" }, postJson: { v: "2.0" },
    attestationSig: "ed25519:" + "A".repeat(86),
    verified: true, verifiedReason: "verified: the device signed this result with its enrolled result key",
  };

  it("hands the shared component the props lib/evidence-view derives, not a third partial mapping", () => {
    const tree = EvidenceDiff({ evidence: record }) as any;
    const derived = evidenceDiffProps(record, { hostname: undefined }) as Record<string, unknown>;
    // FE-001: the dashboard and the device page must never disagree about one
    // record, so the mapping is compared against the ONE derivation.
    for (const key of ["prePath", "postPath", "preJson", "postJson", "attestationSig", "hashValid", "taskId"]) {
      expect(tree.props[key], key).toEqual(derived[key]);
    }
    expect(tree.props.hashValid, "a verified record reached the shared component as unverified").toBe(true);
  });

  it("an explicit prop beats the derived one, so a pre-computed caller keeps its answer", () => {
    const tree = EvidenceDiff({ evidence: record, postHash: "sha256:override", hostname: "web-07" }) as any;
    expect(tree.props.postPath).toBe("sha256:override");
    expect(tree.props.hostname).toBe("web-07");
  });
});

/* ================================================================== *
 * 8. FindingStream — the empty state, and a control that cannot be pressed
 * ================================================================== */

describe("FindingStream — the shared empty state, and a wired retry", () => {
  it("an empty fleet renders the shared EmptyState and pressing its action calls onRetry", () => {
    const onRetry = vi.fn();
    const { tree } = mount(FindingStream, { findings: [], onRetry });
    const empty = findIn(tree, (el) => el.type === EmptyState) as any;
    expect(empty, "an empty fleet must not fall back to a hand-rolled plain card").toBeTruthy();
    expect(empty.props.title).toBe("No findings yet");
    // The retry is a REAL control: a Button whose press handler is the caller's.
    const action = empty.props.action;
    expect(action?.type, "the empty state's action is not a pressable control").toBe(Button);
    action.props.onPress();
    expect(onRetry, "pressing Retry did not reach the caller's onRetry").toHaveBeenCalledTimes(1);
  });

  it("with no retry supplied there is no action at all — no dead button", () => {
    const empty = findIn(mount(FindingStream, { findings: [] }).tree, (el) => el.type === EmptyState) as any;
    expect(empty).toBeTruthy();
    expect(empty.props.action, "a Retry button with nothing behind it").toBeUndefined();
    // The positive control for that negative, in this test: handed a retry,
    // the same component does render a pressable one.
    const wired = findIn(mount(FindingStream, { findings: [], onRetry: () => {} }).tree, (el) => el.type === EmptyState) as any;
    expect(wired.props.action?.type, "the wired empty state renders no action either").toBe(Button);
  });

  it("a populated stream does not use the empty state (the control for both tests above)", () => {
    const { tree } = mount(FindingStream, { findings: [finding()] });
    expect(findIn(tree, (el) => el.type === EmptyState), "the empty state rendered over a real row").toBeNull();
    expect(nodeText(tree)).toContain("CVE-2026-1");
    expect(nodeText(tree)).toContain("PRIORITIZED FINDINGS");
  });
});

describe("FindingStream — a row's SLA chip, and a control the reader's role forbids", () => {
  it("marks a past SLA OVERDUE and leaves a future one unmarked", () => {
    expect(nodeText(mount(FindingStream, { findings: [finding({ id: "a", slaDue: PAST })] }).tree)).toMatch(/OVERDUE/);
    expect(treeHasText(mount(FindingStream, { findings: [finding({ id: "b", slaDue: FUTURE })] }).tree, /OVERDUE/)).toBe(false);
  });

  it("a missing slaDue renders the shared dash, never the 1970 epoch", () => {
    const { tree } = mount(FindingStream, { findings: [finding({ slaDue: null })] });
    expect(nodeText(tree)).toContain("SLA —");
    expect(treeHasText(tree, /OVERDUE/)).toBe(false);
  });

  it("a read-only role gets a Remediate that cannot be pressed, and a write role gets one that can", () => {
    const onRemediate = vi.fn();
    const control = (tree: unknown) => findIn(tree, (el) => el.type === Button && nodeText(el).trim() === "Remediate") as any;

    // --- the refusal ---
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const blocked = mount(FindingStream, { findings: [finding()], onRemediate });
    // Positive control: the row really is on screen, so the next two
    // assertions are about the control and not about an empty render.
    expect(nodeText(blocked.tree)).toContain("CVE-2026-1");
    const dead = control(blocked.tree);
    expect(dead, "a Viewer sees no Remediate control at all, so the gate is untested").toBeTruthy();
    expect(dead.props.isDisabled, "the refused control is still pressable").toBe(true);
    expect(dead.props.onPress, "a refused control still carries a press handler").toBeUndefined();

    // --- the permission ---
    USER.current = { email: "analyst@vmr.local", role: "Analyst" };
    const allowed = mount(FindingStream, { findings: [finding()], onRemediate });
    const live = control(allowed.tree);
    expect(live.props.isDisabled, "an approving role is still refused").toBeFalsy();
    live.props.onPress();
    expect(onRemediate, "pressing Remediate on an approvable row called nothing").toHaveBeenCalledTimes(1);
    expect(onRemediate.mock.calls[0][0].id, "the wrong row was remediated").toBe("f-1");
  });

  it("an end-of-life OS row is disabled AND says why", () => {
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const { tree } = mount(FindingStream, {
      findings: [finding({ evidenceJson: { os: { fixedBuild: "*" } } })],
      onRemediate: vi.fn(),
    });
    const ctl = findIn(tree, (el) => el.type === Button && el.props["aria-label"] === "No patch available — this OS is end of life; no Windows update fixes this CVE") as any;
    expect(ctl, "the unpatchable row offers a live Remediate").toBeTruthy();
    expect(ctl.props.isDisabled).toBe(true);
    expect(ctl.props.onPress).toBeUndefined();
  });
});

/* ================================================================== *
 * 9. KpiCard and ComplianceFooter
 * ================================================================== */

describe("KpiCard — the accent decides the border and the trend colour", () => {
  it("vermilion reads as danger, amber as warning, anything else as the brand accent", () => {
    for (const [accent, border, chip] of [
      ["vermilion", "border-danger/50", "danger"],
      ["amber", "border-[var(--warning)]/40", "warning"],
      ["teal", "border-[var(--accent)]/30", "accent"],
    ] as const) {
      const tree = KpiCard({ label: "L", value: "1", trend: "up", accent, foot: "f" });
      const card = findIn(tree, (el) => typeof el.props.className === "string") as any;
      expect(card.props.className, accent).toBe(border);
      const chipEl = findIn(tree, (el) => el.props.variant === "soft") as any;
      expect(chipEl.props.color, accent).toBe(chip);
    }
  });

  it("shows the label, the value and the foot it was handed", () => {
    const text = nodeText(KpiCard({ label: "RISK SCORE", value: "51", trend: "▲ 4", accent: "teal", foot: "source: db" }));
    expect(text).toContain("RISK SCORE");
    expect(text).toContain("51");
    expect(text).toContain("source: db");
  });
});

describe("ComplianceFooter", () => {
  it("with no summary it says it is loading rather than printing zero", () => {
    const text = nodeText(ComplianceFooter({ summary: null }));
    expect(text).toMatch(/Loading compliance/i);
    expect(text).not.toContain("CIS 0");
    // The positive control for that negative, in this test: a real summary of
    // zeroes DOES print "CIS 0", so the loading card is not being read as
    // clean by accident — the component can say zero, and chooses not to here.
    expect(nodeText(ComplianceFooter({ summary: { compliance: { cisScore: 0, slaCompliance: 0 }, source: "db" } }))).toContain("CIS 0");
  });

  it("prints the server's numbers and names its source", () => {
    const text = nodeText(ComplianceFooter({ summary: { compliance: { cisScore: 88, slaCompliance: 96 }, source: "db" } }));
    expect(text).toContain("CIS 88");
    expect(text).toContain("SLA 96%");
    expect(text).toContain("db");
  });
});

/* ================================================================== *
 * 10. EolPosture — never fake zeros
 * ================================================================== */

describe("EolPosture", () => {
  const rollup = {
    fleetPctEol: 12, kevOnEol: 1, meanDaysPastEol: 40, exceptionCoverage: 0.5,
    generatedAt: "2026-09-26T12:00:00.000Z",
    byState: { eol: 3, approaching_eol: 2, eol_grace: 1, supported: 40 },
  };

  const rollupTree = async (body: unknown) => {
    installDomStub();
    vi.stubGlobal("fetch", vi.fn(async () => json(body)));
    const host = createHookHost(EolPosture, {});
    mounted.push(host);
    await pump(host);
    return host.tree();
  };

  it("a real rollup prints the percentage, the KEV count and the by-state tiles", async () => {
    const text = nodeText(await rollupTree(rollup));
    expect(text).toContain("12%");
    expect(text).toContain("1 KEV on EOL");
    expect(text).toContain("mean 40 days past EOL");
    // approaching_eol + eol_grace are ONE "EOL soon" tile, and it is the sum.
    expect(text).toMatch(/3[\s\S]*EOL soon/);
  });

  it("an all-zero rollup is the empty state, never a 0% headline", async () => {
    // The empty branch hands its copy to a sub-component, and this host does
    // not render sub-components — so the claim is read off the PROPS the
    // widget hands over, which is the only place that copy exists in the tree.
    const tree = await rollupTree({ fleetPctEol: 0, kevOnEol: 0, meanDaysPastEol: 0, byState: { eol: 0 } });
    const empty = findIn(tree, (el) => el.props.title === "No end-of-life hosts");
    expect(empty, "an all-zero rollup rendered the numbers instead of the empty state").toBeTruthy();
    expect(String(empty!.props.description)).toMatch(/still inside its vendor's support window/i);
    // The forbidden alternative: the other branch prints "0%".
    expect(nodeText(tree)).not.toMatch(/0%/);
    // The positive control for that negative: the SAME component, given a
    // rollup with something in it, does print a percentage — so "no 0%" above
    // is a decision, not a component that never renders one.
    expect(nodeText(await rollupTree(rollup))).toContain("12%");
  });
});

/* ================================================================== *
 * 11. The theme, as a token graph
 * ================================================================== */

type Decl = { scope: string; name: string; value: string };

/**
 * Every custom-property declaration in the stylesheet, with the SCOPE it was
 * declared in. A real parser, not `indexOf`/`includes`: it has to see a
 * declaration that is the only thing in its block, and it has to see WHICH mode
 * declared it, because the whole point is that a token is declared twice with
 * two different values.
 */
function parseCss(src: string): Decl[] {
  const css = src.replace(/\/\*[\s\S]*?\*\//g, "");
  const out: Decl[] = [];
  const stack: string[] = [];
  let buf = "";
  for (let i = 0; i < css.length; i++) {
    const ch = css[i];
    if (ch === "{") { stack.push(buf.trim()); buf = ""; continue; }
    if (ch === "}") { stack.pop(); buf = ""; continue; }
    if (ch === ";") {
      const m = /^(--[A-Za-z0-9_-]+)\s*:\s*([\s\S]+)$/.exec(buf.trim());
      if (m) out.push({ scope: stack.join(" "), name: m[1]!, value: m[2]!.trim() });
      buf = "";
      continue;
    }
    buf += ch;
  }
  return out;
}

const CSS = parseCss(fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "app", "globals.css"), "utf-8"));

/** Last declaration wins, as the cascade does at equal specificity. */
function raw(name: string, chain: string[]): string | undefined {
  for (const scope of chain) {
    let v: string | undefined;
    for (const d of CSS) if (d.scope === scope && d.name === name) v = d.value;
    if (v !== undefined) return v;
  }
  return undefined;
}

/** The literal colour `--name` computes to in `chain`, or "" if it never does. */
function resolve(name: string, chain: string[], seen = new Set<string>()): string {
  if (seen.has(name)) return "";                 // a var() cycle paints nothing
  seen.add(name);
  const value = raw(name, chain);
  if (value === undefined) return "";
  const refs = [...value.matchAll(/var\(\s*(--[A-Za-z0-9_-]+)/g)].map((m) => m[1]!);
  if (refs.length === 0) return value;
  return refs.map((r) => resolve(r, chain, seen)).join(" ").trim();
}

const LIGHT = [":root"];
const DARK = ["html.dark", ":root"];
/** A resolved value a browser can actually paint. */
const isColour = (v: string) => /^(#[0-9a-f]{3,8}|rgba?\(|hsla?\(|[a-z]+$)/i.test(v.trim());

/** Legacy palette names kept as aliases, and the token each one must name. */
const ALIASES: Array<[string, string]> = [
  ["--slate0", "--bg-app"],
  ["--slate1", "--bg-surface"],
  ["--slate2", "--border-default"],
  ["--stone", "--text-primary"],
  ["--amber0", "--warning"],
  ["--vermilion", "--danger"],
  ["--teal0", "--accent"],
];

describe("the legacy palette aliases resolve to the theme token they name, in BOTH modes", () => {
  it("the positive control: the two modes really are read separately", () => {
    // If light and dark resolved to the same thing, every assertion below
    // would be true of a broken stylesheet. They are not.
    expect(resolve("--bg-surface", LIGHT)).toBe("#FFFFFF");
    expect(resolve("--bg-surface", DARK)).toBe("#111827");
    expect(resolve("--danger", LIGHT)).not.toBe(resolve("--danger", DARK));
  });

  it.each(ALIASES)("%s is an alias of %s, not a frozen colour", (alias, target) => {
    for (const [mode, chain] of [["light", LIGHT], ["dark", DARK]] as const) {
      // `chain` is the scope list a browser would look in, so this asks for
      // the EFFECTIVE value in that mode, not for a declaration in that exact
      // block: a token declared only in `:root` still applies under
      // `html.dark`, and requiring a redundant dark copy would be asserting
      // the stylesheet's shape rather than what it paints.
      const declared = raw(alias, chain);
      expect(declared, `${alias} has no value at all in ${mode} mode`).toBeDefined();
      // An alias, not a copy: the value must be a REFERENCE, so it follows the
      // token when the theme changes. `toContain("--slate1")` cannot tell these.
      expect(declared, `${alias} in ${mode} mode is a literal, so it cannot follow the theme`).toMatch(/^var\(--/);
      const resolved = resolve(alias, chain);
      expect(resolved, `${alias} in ${mode} mode resolves to nothing`).toBe(resolve(target, chain));
      expect(isColour(resolved), `${alias} in ${mode} mode resolves to ${JSON.stringify(resolved)}, which is not a colour`).toBe(true);
    }
  });

  it("the @theme block points Tailwind's legacy utilities at the same tokens", () => {
    // `--color-slate1` is what makes `bg-slate1` a generated utility at all;
    // it is the channel by which a legacy class name could bleed a colour back
    // into the console, so it has to resolve through the theme in both modes.
    for (const [colourVar, target] of [["--color-slate0", "--bg-app"], ["--color-slate1", "--bg-surface"], ["--color-slate2", "--border-default"], ["--color-vermilion", "--danger"], ["--color-amber", "--warning"]] as const) {
      for (const [mode, chain] of [["light", LIGHT], ["dark", DARK]] as const) {
        expect(resolve(colourVar, ["@theme", ...chain]), `${colourVar} in ${mode}`).toBe(resolve(target, chain));
      }
    }
  });
});

/* ------------------------------------------------------------------ *
 * What the widgets actually paint with
 * ------------------------------------------------------------------ */

const LEGACY_UTILS = ["slate0", "slate1", "slate2", "stone", "vermilion", "amber0", "teal0"];

/** Every string the returned tree carries, from class names down into prop
 *  objects such as a chart's `tick={{fill: "var(--text-muted)"}}`. */
function emittedStrings(node: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 12) return out;
  if (typeof node === "string") { out.push(node); return out; }
  if (node == null || typeof node !== "object") return out;
  if (Array.isArray(node)) { for (const v of node) emittedStrings(v, out, depth + 1); return out; }
  const anyNode = node as Record<string, any>;
  if ("props" in anyNode && "type" in anyNode) {
    for (const key of Object.keys(anyNode.props)) {
      if (key === "key" || key === "ref") continue;
      emittedStrings(anyNode.props[key], out, depth + 1);
    }
    return out;
  }
  for (const key of Object.keys(anyNode)) {
    if (key === "key" || key === "ref" || key === "_owner" || key === "_store") continue;
    emittedStrings(anyNode[key], out, depth + 1);
  }
  return out;
}

const varRefs = (strings: string[]) => new Set([...strings.join(" ").matchAll(/var\(\s*(--[A-Za-z0-9_-]+)/g)].map((m) => m[1]!));

/** One representative render per widget, and per branch that changes paint. */
const RENDERS: Array<[string, () => unknown]> = [
  ["RiskBurndown (data)", () => mount(RiskBurndown, { burndown: BURNDOWN }).tree],
  ["RiskBurndown (selected)", () => {
    const { host } = mount(RiskBurndown, { burndown: BURNDOWN });
    host.act(() => (chartOf(host.tree(), AreaChart) as any).props.onClick({ activePayload: [{ payload: { w: "S2" } }] }));
    return host.tree();
  }],
  ["KevCountdown (no exposure)", () => mount(KevCountdown, { nextKev: null }).tree],
  ["KevCountdown (overdue)", () => mount(KevCountdown, { nextKev: { cveId: "CVE-1", description: "d", deviceId: "dev-1", slaDue: PAST, riskScore: 90 } }).tree],
  ["FindingStream (rows)", () => mount(FindingStream, { findings: [finding({ evidenceJson: { os: { fixedBuild: "19045" } } })] }).tree],
  ["RemediationKanban", () => RemediationKanban({ tasks: [{ id: "t", status: "executing", action: "pkg_update", deviceId: "d" }] })],
  ["SeverityMix", () => mount(SeverityMix, { findings: [finding()] }).tree],
  ["OsMix", () => mount(OsMix, { devices: [{ os: "Windows 11" }] }).tree],
  ["ComplianceFooter", () => ComplianceFooter({ summary: { compliance: { cisScore: 1, slaCompliance: 2 }, source: "db" } })],
  ["KpiCard", () => KpiCard({ label: "L", value: "1", trend: "t", accent: "vermilion", foot: "f" })],
  ["EvidenceDiff", () => EvidenceDiff({ evidence: { preHash: "a", postHash: "b", preJson: {}, postJson: {}, verified: true } })],
];

describe("every token a widget paints with is a real token in both colour modes", () => {
  it("no widget paints with a removed legacy utility", () => {
    let emitted = 0;
    for (const [name, render] of RENDERS) {
      const classes = classNamesOf(render());
      // The positive control, accumulated across the renders: the widgets
      // really do emit theme class names, so the scan below is not vacuous.
      emitted += classes.length;
      for (const cls of classes) {
        for (const legacy of LEGACY_UTILS) {
          expect(cls.includes(legacy), `${name} still paints with the legacy utility "${legacy}": ${cls}`).toBe(false);
        }
      }
    }
    expect(emitted, "no widget emitted a single class name, so nothing was scanned").toBeGreaterThan(20);
  });

  it("every var(--x) a widget names resolves, in light AND in dark", () => {
    const seen = new Set<string>();
    for (const [, render] of RENDERS) for (const token of varRefs(emittedStrings(render()))) seen.add(token);
    // The positive control for this whole test: the widgets really do paint
    // with theme tokens, and the scanner really does find them.
    expect(seen.size, "no widget referenced a CSS custom property at all").toBeGreaterThan(3);
    // The two surface tokens the widgets are contractually required to paint
    // with (the old `toContain("var(--bg-surface)")` / `var(--border-default)`).
    expect([...seen].sort(), "the surface/border tokens the widgets are required to use are gone").toEqual(
      expect.arrayContaining(["--bg-surface", "--border-default"]),
    );

    for (const token of seen) {
      for (const [mode, chain] of [["light", LIGHT], ["dark", DARK]] as const) {
        const value = resolve(token, chain);
        expect(value, `${token} is referenced by a widget but resolves to nothing in ${mode} mode`).not.toBe("");
        expect(isColour(value), `${token} resolves to ${JSON.stringify(value)} in ${mode} mode, which is not a colour`).toBe(true);
      }
    }
  });
});

/* ================================================================== *
 * 12. The dashboard actually composes these widgets
 * ================================================================== */

describe("the dashboard — the widgets are mounted, with the data the API sent", () => {
  const SUMMARY = {
    riskScore: 51,
    source: "db",
    burndown: BURNDOWN,
    findings: {
      fleet: {
        total: 4, critical: 1, kev: 1, overdue: 0,
        severity: { critical: 1, high: 1, medium: 1, low: 1 },
        nextKev: { cveId: "CVE-2026-7", description: "exploited", deviceId: "dev-1", hostname: "web-07", slaDue: FUTURE, riskScore: 91 },
      },
    },
  };

  beforeEach(() => {
    installDomStub();
    localStorage.clear();
    USER.current = { email: "analyst@vmr.local", role: "Analyst" };
    vi.stubGlobal("fetch", vi.fn(async (input: unknown) => {
      const url = String(input);
      if (url.includes("/reports/summary")) return json(SUMMARY);
      if (url.includes("/reports/trends")) return json({ weeks: ["S1"], risk: [70] });
      if (url.includes("/reports/evidence")) return json({ evidence: { preHash: "sha256:aaa", postHash: "sha256:bbb", verified: true } });
      if (url.includes("/findings")) return json({ findings: [finding()] });
      if (url.includes("/remediations")) return json({ tasks: [{ id: "t-1", status: "executing", action: "pkg_update", deviceId: "dev-1" }], total: 1 });
      if (url.includes("/devices")) return json({ devices: [{ id: "dev-1", hostname: "web-07", os: "Windows 11", online: true }] });
      return json({});
    }));
  });

  it("mounts RiskBurndown, KevCountdown, RemediationKanban and EvidenceDiff with real props", async () => {
    const host = createHookHost(Dashboard, {});
    mounted.push(host);
    await pump(host);

    for (const widget of [RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff]) {
      const found = elementsOfType<any>(host.tree(), widget);
      expect(found.length, `the dashboard no longer renders ${widget.name}`).toBe(1);
      expect(found[0].props, `${widget.name} was mounted with no props`).toBeTruthy();
    }
    // The positive control on the data: the burndown the CHART was handed is
    // the burndown the server sent, not an empty array.
    expect(elementsOfType<any>(host.tree(), RiskBurndown)[0].props.burndown).toEqual(BURNDOWN);
    // And the other widgets are on the page too, so the four above are part of
    // a real registry rather than the only things it happens to hold.
    for (const widget of [SeverityMix, OsMix, EolPosture]) {
      expect(elementsOfType(host.tree(), widget).length, `the dashboard no longer renders ${widget.name}`).toBe(1);
    }
  });

  it("the KEV pointer the fleet sent reaches the countdown", async () => {
    const host = createHookHost(Dashboard, {});
    mounted.push(host);
    await pump(host);
    expect(elementsOfType<any>(host.tree(), KevCountdown)[0].props.nextKev.cveId).toBe("CVE-2026-7");
  });
});
