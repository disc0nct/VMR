/**
 * P2 Task 14 / FE-022 — the reports page obeys the report-period contract.
 *
 * Three separate lies are possible on this page, and all three were live:
 *
 *   1. THE LABEL. The card was captioned from the page's own `period` state,
 *      so it said "Period 7d" over a body the server had not scoped to any
 *      window (the backend computed a cutoff and dropped it) and kept saying
 *      it while the request was failing. The contract puts the label on the
 *      server: the page may only name a period the response's own `window`
 *      block confirms.
 *   2. THE EMPTY. `/reports/compliance` was read as `compliance?.reports ||
 *      []`, so a 2xx body carrying no `reports` key rendered "Period 30d • 0
 *      reports" — a tenant told it has no compliance history because the
 *      transport sent nothing usable. The established console convention
 *      (`requireArrayField`; a MISSING key is a failure, an explicit `[]` is a
 *      real answer) is used instead of inventing a third shape.
 *   3. THE ARTIFACT. The compliance PDF was requested with NO period while the
 *      page showed a selected one, so a 90d operator received a document the
 *      server stamped 30d. The CSV and the evidence bundle are the opposite
 *      case: they are whole-population exports, so they are NAMED all-time
 *      rather than captioned with a period they do not honour.
 *
 * Every assertion is about the page's own element tree or the URLs it asked
 * for. `components/api` is NOT mocked, so the response contract under test is
 * the real one; only `fetch` is stubbed, with real `Response` objects.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { childrenOf, createHookHost, findNode, installDomStub, nodeText, renderedText, treeHasText, walk } from "../../lib/hook-host";
import { EmptyState } from "../../components/ui";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/reports",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

// The only mock is the app's own session context: the hook host tracks no
// context (see lib/hook-host.ts), and this is not what is under test.
const USER = vi.hoisted(() => ({ current: { email: "analyst@vmr.local", role: "Analyst" } }));
vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: false }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

import ReportsPage from "./page";

/* ------------------------------------------------------------------ *
 * The transport
 * ------------------------------------------------------------------ */

const PROXY_HTML = '<!doctype html><html><head><title>502 Bad Gateway</title></head><body>nginx</body></html>';

const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200, headers: { "content-type": "application/json" } });
const htmlOk = () => new Response(PROXY_HTML, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });

/** What the server sends for a period, exactly as `period-contract.ts` shapes it. */
function windowFor(period: "7d" | "30d" | "90d" | "all", fromDaysAgo: number, now = "2026-09-26T12:00:00.000Z") {
  const from = new Date(Date.parse(now) - fromDaysAgo * 86400000).toISOString();
  const days = period === "all" ? null : Number(period.replace("d", ""));
  return {
    period,
    days,
    from: period === "all" ? null : from,
    to: now,
    bound: "from<=observedAt<to",
    timezone: "UTC",
    label: period === "all"
      ? `all · all time up to ${now} (UTC)`
      : `${period} · ${from} → ${now} (UTC, [from<=observedAt<to])`,
  };
}

type Fixtures = { summary?: unknown; compliance?: unknown; trends?: unknown };

let routes: Record<string, () => Response> = {};
let asked: string[] = [];

/**
 * The page requests `/reports/summary?period=30d`, so a fixture registered as
 * `/reports/summary` has to match the path WITH its query — matching on the
 * bare path would silently hand every test the default fixture instead.
 */
function resolveRoute(path: string): (() => Response) | null {
  for (const [key, fn] of Object.entries(routes)) {
    if (path === key || path.startsWith(`${key}?`)) return fn;
  }
  return null;
}

function stub(read: Fixtures) {
  routes = {};
  routes["/reports/summary"] = () => (read.summary !== undefined ? json(read.summary) : json({}));
  routes["/reports/compliance"] = () => (read.compliance !== undefined ? json(read.compliance) : json({ reports: [] }));
  routes["/reports/trends"] = () => (read.trends !== undefined ? json(read.trends) : json({ burndown: [] }));
  routes["/devices"] = () => json({ devices: [], total: 0, online: 0, offline: 0, source: "db" });
}

/** A whole, well-formed response for one period, with the flows it must show. */
function summaryFor(period: "7d" | "30d" | "90d" | "all", flows: { introduced: number; active: number; fixedInWindow: number; createdInWindow: number }, stocks: { criticalOpen: number; fleetTotal: number } = { criticalOpen: 4, fleetTotal: 412 }) {
  return {
    source: "db",
    period,
    window: windowFor(period, period === "7d" ? 7 : period === "30d" ? 30 : period === "90d" ? 90 : 4000),
    generatedAt: "2026-09-26T12:00:00.000Z",
    burndown: [{ week: "S1", open: 1, closed: 0, riskAvg: 40 }],
    findings: {
      total: stocks.fleetTotal, totalUncapped: stocks.fleetTotal, totalCapped: false,
      criticalOpen: stocks.criticalOpen, criticalFixed: 0, critical: stocks.criticalOpen, kev: 2, overdue: 1,
      reappeared: 0, fixed7d: 1,
      introduced: flows.introduced, active: flows.active, fixedInWindow: flows.fixedInWindow,
    },
    devices: { total: 3, online: 2, offline: 1, coverage: 100, totalUncapped: 3, totalCapped: false },
    remediation: { autoRate: 12, playbookSuccessRate: 80, mttrHours: 4, detectionToCorrectionHours: 4, validationRate: 50, total: 9, createdInWindow: flows.createdInWindow },
    compliance: { cisScore: 88, slaCompliance: 96, conformite: 92, nonConformes: 3 },
    distribution: { os: { Windows: 2, Linux: 1, other: 0 }, criticality: { "1": 0, "2": 3, "3": 0, "4": 0 } },
    osSeverityMatrix: [{ os: "Windows", critical: 1, high: 1, medium: 0, low: 0 }],
    riskScore: 51,
  };
}

const complianceFor = (period: "7d" | "30d" | "90d") => ({
  period,
  window: windowFor(period, period === "7d" ? 7 : period === "30d" ? 30 : 90),
  generatedAt: "2026-09-26T12:00:00.000Z",
  cis: { score: 88, benchmarks: [{ id: "CIS-Win10-L1", passed: 46, total: 52 }] },
  sla: { compliance: 96, overdue: [], onTrack: 411, nonConformes: 3 },
  devices: 3, findings: 412, fixed: 1,
  reports: [{ id: "live-7d", period, window: windowFor(period, 7), cisScore: 88, slaCompliance: 96, totalDevices: 3, totalFindings: 412, fixedCount: 1, hash: "abcdef0123456789", generatedAt: "2026-09-26T12:00:00.000Z", live: true }],
  distribution: { os: {}, criticality: {} },
  burndown: [],
  evidenceBundleUrl: "/api/v1/reports/evidence/bundle.zip",
  source: "db",
});

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  asked = [];
  USER.current = { email: "analyst@vmr.local", role: "Analyst" };
  vi.stubGlobal("fetch", vi.fn(async (input: unknown) => {
    const url = String(input);
    const path = url.replace(/^https?:\/\/[^/]+\/api\/v1/, "");
    asked.push(path);
    const route = resolveRoute(path);
    if (route) return route();
    if (path.startsWith("/reports/summary")) return json(summaryFor("30d", { introduced: 5, active: 5, fixedInWindow: 1, createdInWindow: 2 }));
    if (path.startsWith("/reports/compliance")) return json(complianceFor("30d"));
    if (path.startsWith("/reports/trends")) return json({ period: "30d", window: windowFor("30d", 30), burndown: [{ week: "S1", open: 1, closed: 0, riskAvg: 40 }] });
    if (path.startsWith("/devices")) return json({ devices: [], total: 0, online: 0, offline: 0, source: "db" });
    return json({ error: `no fixture for ${path}`, code: "NOT_FOUND" });
  }));
  vi.stubGlobal("URL", { createObjectURL: () => "blob:stub", revokeObjectURL: () => {} });
});

const hosts: Array<{ unmount(): void }> = [];
afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
  vi.unstubAllGlobals();
});

async function pump(host: any, rounds = 20): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function mount(): Promise<any> {
  const host = createHookHost(ReportsPage, {});
  hosts.push(host);
  await pump(host);
  return host;
}

/** A mounted page already driven to the given period, the way a click does. */
async function mountAt(period: "7d" | "30d" | "90d" | "all"): Promise<any> {
  const host = await mount();
  if (period !== "30d") {
    await host.act(() => periodControl(host, period === "all" ? "All" : period).props.onPress());
    await pump(host);
  }
  return host;
}

/** The page's real period control. */
function periodControl(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onPress === "function" && nodeText(e).trim() === label);
  if (!el) throw new Error(`reports page: no "${label}" period control`);
  return el;
}

/** The page's real click control carrying `label`. */
function clickControl(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes(label));
  if (!el) throw new Error(`reports page: no "${label}" control`);
  return el;
}

/** The `subtitle` a card is captioned with — `Card` is not rendered here. */
function cardSubtitle(host: any, titleStartsWith: string): string {
  const card = findNode(host.tree(), (e) => typeof e.props.title === "string" && e.props.title.startsWith(titleStartsWith));
  return String(card?.props.subtitle ?? "");
}

function kpiSubtitle(host: any): string {
  return cardSubtitle(host, "KPIs");
}

function emptyStateTitles(host: any): string[] {
  const out: string[] = [];
  walk(host.tree(), (el) => {
    if (el.type === EmptyState && typeof el.props.title === "string") out.push(el.props.title);
    return undefined;
  });
  return out;
}

/** The explanation the page's own empty state carries (a prop, not a child). */
function emptyStateDescription(host: any, title: string): string {
  const el = findNode(host.tree(), (e) => e.type === EmptyState && e.props.title === title);
  return String(el?.props.description ?? "");
}

/**
 * The value printed on one KPI tile, by its label.
 *
 * The VALUE is read STRUCTURALLY - the label cell's next sibling - not by a
 * second text search, and that is the whole point. The previous version
 * searched for the tile by `nodeText(e).startsWith(label)`, so every element it
 * could return already had a NON-EMPTY read, `unrenderedSubtreeReason`
 * short-circuited on that, and the `renderedText` below could not fire: the
 * guard was a decorator on a read whose result it had already assumed. It is
 * still live only because the page's tile is host markup; were the value a
 * component element - `<Card>{value}</Card>`, which is what this codebase does
 * everywhere else - the old read would have returned "" and the caller would
 * have been told the tile was empty.
 *
 * So this must not be read as "FE-041 protects this file today". It does not:
 * on the shipped page the tile is two plain `div`s and the refusal does not
 * fire. What it buys is that the read no longer PRESUPPOSES its own result,
 * which is the property that made the old one unfalsifiable - and that is
 * asserted, because the caller compares the value EXACTLY rather than with
 * `toContain` over a label+value concatenation.
 */
function kpiTile(host: any, label: string): string {
  const tile = findNode(host.tree(), (e) => nodeText(e).startsWith(label) && nodeText(e).length < 40);
  // No `: ""` fallback. An empty string is what a caller cannot tell from "the
  // tile is not on the page", and it would satisfy a `not.toContain` aimed at
  // it. A missing tile throws, naming the label that was not there.
  if (!tile) throw new Error(`reports page: no KPI tile reading "${label}" is in the tree`);
  const cells = childrenOf(tile).filter((c) => isElNode(c)) as Array<{ props: Record<string, unknown> }>;
  const at = cells.findIndex((c) => nodeText(c) === label);
  const value = at >= 0 ? cells[at + 1] : undefined;
  if (!value) {
    throw new Error(
      `reports page: the "${label}" tile is on the page but carries no value cell, so its ` +
        `read would be "" for a reason that has nothing to do with the data`,
    );
  }
  return renderedText(value);
}

function isElNode(n: unknown): boolean {
  return !!n && typeof n === "object" && (n as { props?: unknown }).props !== undefined;
}

/* ================================================================== *
 * 1. A valid period: the label is the server's, and it moves
 * ================================================================== */

describe("a valid period — the page shows what the SERVER computed, for that period", () => {
  // Three periods, three different windows and three different sets of flows.
  const FLOWS: Record<string, { introduced: number; active: number; fixedInWindow: number; createdInWindow: number }> = {
    "7d": { introduced: 3, active: 9, fixedInWindow: 1, createdInWindow: 2 },
    "30d": { introduced: 5, active: 14, fixedInWindow: 2, createdInWindow: 6 },
    "90d": { introduced: 11, active: 40, fixedInWindow: 6, createdInWindow: 13 },
  };

  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn(async (input: unknown) => {
      const url = String(input);
      const path = url.replace(/^https?:\/\/[^/]+\/api\/v1/, "");
      asked.push(path);
      if (/^\/reports\/summary\?/.test(path)) {
        const period = (/period=([^&]+)/.exec(path)?.[1] ?? "30d") as "7d" | "30d" | "90d";
        return json(summaryFor(period, FLOWS[period]));
      }
      if (/^\/reports\/compliance\?/.test(path)) {
        const period = (/period=([^&]+)/.exec(path)?.[1] ?? "30d") as "7d" | "30d" | "90d";
        return json(complianceFor(period));
      }
      if (/^\/reports\/trends\?/.test(path)) {
        const period = (/period=([^&]+)/.exec(path)?.[1] ?? "30d") as "7d" | "30d" | "90d";
        return json({ period, window: windowFor(period, 7), burndown: [{ week: "S1", open: 1, closed: 0, riskAvg: 40 }] });
      }
      if (path.startsWith("/devices")) return json({ devices: [], total: 0, online: 0, offline: 0, source: "db" });
      return json({ error: `no fixture for ${path}` });
    }));
  });

  it("prints the server's window boundaries, which the page cannot compute for itself", async () => {
    const host = await mount();
    // The default 30d read. The two instants are the SERVER's, so this is a
    // claim about the response, not about local state.
    expect(kpiSubtitle(host)).toContain("Period 30d");
    expect(kpiSubtitle(host)).toContain("2026-08-27T12:00:00.000Z");
    expect(kpiSubtitle(host)).toContain("2026-09-26T12:00:00.000Z");
    expect(kpiSubtitle(host)).toContain("UTC");
  });

  it("shows the window's own flows, and they change with the period", async () => {
    const host = await mount();
    // 30d fixture: 5 introduced / 14 active / 2 fixed / 6 tasks created.
    expect(treeHasText(host.tree(), /5 introduced/)).toBe(true);
    expect(treeHasText(host.tree(), /14 active/)).toBe(true);
    expect(treeHasText(host.tree(), /6 tasks created/)).toBe(true);

    await host.act(() => periodControl(host, "7d").props.onPress());
    await pump(host);
    expect(treeHasText(host.tree(), /3 introduced/)).toBe(true);
    expect(treeHasText(host.tree(), /9 active/)).toBe(true);
    expect(treeHasText(host.tree(), /1 fixed/)).toBe(true);
    expect(treeHasText(host.tree(), /2 tasks created/)).toBe(true);
    expect(kpiSubtitle(host)).toContain("2026-09-19T12:00:00.000Z");

    await host.act(() => periodControl(host, "90d").props.onPress());
    await pump(host);
    expect(treeHasText(host.tree(), /11 introduced/)).toBe(true);
    expect(treeHasText(host.tree(), /40 active/)).toBe(true);
    expect(treeHasText(host.tree(), /6 fixed/)).toBe(true);
    expect(treeHasText(host.tree(), /13 tasks created/)).toBe(true);
    expect(kpiSubtitle(host)).toContain("2026-06-28T12:00:00.000Z");
    // And the previous window's boundary is gone: the caption follows the
    // response rather than sticking on the last value it happened to see.
    expect(kpiSubtitle(host)).not.toContain("2026-09-19T12:00:00.000Z");
  });

  it("asks the compliance PDF for the period on screen, not for a 30d document", async () => {
    const host = await mount();
    const pdf = clickControl(host, "compliance PDF");
    await host.act(() => pdf.props.onClick());
    await pump(host);
    const pdfRequests = asked.filter((p) => p.startsWith("/reports/compliance/pdf"));
    expect(pdfRequests.length).toBeGreaterThan(0);
    // Pre-fix this was a bare `/reports/compliance/pdf`, so the server stamped
    // its default 30d on a document the operator was reading as 90d.
    expect(pdfRequests.at(-1)).toContain("period=30d");

    await host.act(() => periodControl(host, "90d").props.onPress());
    await pump(host);
    await host.act(() => clickControl(host, "compliance PDF").props.onClick());
    await pump(host);
    expect(asked.filter((p) => p.startsWith("/reports/compliance/pdf")).at(-1)).toContain("period=90d");
  });
});

/* ================================================================== *
 * 2. A period with no data: a real zero, and NOT an empty fleet
 * ================================================================== */

describe("a period with no data — the window is zero, the fleet is not", () => {
  it("prints zeros for the window and keeps the all-time stock on screen", async () => {
    stub({
      summary: summaryFor("7d", { introduced: 0, active: 0, fixedInWindow: 0, createdInWindow: 0 }, { criticalOpen: 5, fleetTotal: 412 }),
      compliance: complianceFor("7d"),
      trends: { period: "7d", window: windowFor("7d", 7), burndown: [{ week: "S1", open: 0, closed: 0, riskAvg: 0 }] },
    });
    const host = await mountAt("7d");

    // The read SUCCEEDED, so zero is a real answer and it is shown as one.
    expect(treeHasText(host.tree(), /0 introduced/)).toBe(true);
    expect(treeHasText(host.tree(), /0 fixed/)).toBe(true);
    expect(emptyStateTitles(host), "an empty 7-day window was rendered as a failed read").toEqual([]);
    // The dangerous half: a quiet week must not read as a quiet fleet. The
    // stocks are all-time and stay on screen at their real values.
    // EXACTLY "5", not `toContain("5")` over the tile's whole text. The
    // concatenation the old read returned was "Open highest-risk5", so `toContain`
    // was satisfied by any value ending in a 5 - 15, 25, 105 - and the
    // fixture's `criticalOpen: 5` is the whole point of the case.
    expect(kpiTile(host, "Open highest-risk")).toBe("5");
    expect(treeHasText(host.tree(), /412 findings/)).toBe(true);
    // ...and the page says so, rather than letting the reader assume the
    // window covers the fleet.
    expect(treeHasText(host.tree(), /all-time/i)).toBe(true);
  });
});

/* ================================================================== *
 * 3. A malformed response: unknown, never a period-labelled number
 * ================================================================== */

describe("a malformed response — unknown, not a period with a number under it", () => {
  it.each([
    ["an HTML proxy page", () => htmlOk()],
    ["a JSON body with no burndown", () => json({ period: "30d", findings: { total: 0 }, devices: {} })],
    ["a JSON null", () => new Response("null", { status: 200, headers: { "content-type": "application/json" } })],
  ])("refuses to caption the KPI card with a period when the summary is %s", async (_label, body) => {
    stub({
      summary: undefined,
      compliance: complianceFor("30d"),
      trends: { period: "30d", window: windowFor("30d", 30), burndown: [{ week: "S1", open: 1, closed: 0, riskAvg: 40 }] },
    });
    routes["/reports/summary"] = body as () => Response;
    const host = await mount();

    // No period is claimed: the page did not receive a window, and a caption
    // is a claim about numbers the operator is looking at.
    expect(kpiSubtitle(host)).not.toMatch(/Period 30d/);
    // The console's own wording for "I could not read this" — used by the EOL
    // page's lifecycle strip, and the state the page already had for a failed
    // summary request.
    expect(emptyStateTitles(host)).toContain("Could not load report summary");
    expect(emptyStateDescription(host, "Could not load report summary")).toMatch(/not zero/i);
  });

  it("refuses to caption a period when the response carries no window at all", async () => {
    const { window: _dropped, ...noWindow } = summaryFor("30d", { introduced: 5, active: 5, fixedInWindow: 1, createdInWindow: 2 });
    stub({ summary: noWindow, compliance: complianceFor("30d") });
    const host = await mount();
    expect(kpiSubtitle(host)).not.toMatch(/Period 30d/);
    expect(kpiSubtitle(host)).toMatch(/unconfirmed/i);
  });

  it("does not caption a period the response did not answer with", async () => {
    // Asked for 7d; the server answered a 30d window (a cached reply, a proxy
    // rewrite, a future contract change). The page must show what it got.
    stub({
      summary: summaryFor("30d", { introduced: 5, active: 5, fixedInWindow: 1, createdInWindow: 2 }),
      compliance: complianceFor("30d"),
    });
    const host = await mountAt("7d");
    expect(kpiSubtitle(host)).not.toMatch(/Period 7d/);
    expect(kpiSubtitle(host)).toMatch(/30d/);
  });

  it.each([
    ["a JSON body with no reports key", () => json({ period: "30d", cis: { score: 0 }, sla: {} })],
    ["a JSON body whose reports is not a list", () => json({ period: "30d", reports: 0 })],
    ["an HTML proxy page", () => htmlOk()],
  ])("shows a failed compliance read instead of %s", async (_label, body) => {
    stub({
      summary: summaryFor("30d", { introduced: 5, active: 5, fixedInWindow: 1, createdInWindow: 2 }),
      compliance: undefined,
    });
    routes["/reports/compliance"] = body as () => Response;
    const host = await mount();

    // The false empty: "Period 30d • 0 reports" told a tenant it had no
    // compliance history when the transport had sent nothing usable. The
    // count lives in the card's caption, so that is where the claim is read.
    expect(cardSubtitle(host, "Compliance — reports")).not.toMatch(/\b0 reports/);
    expect(emptyStateTitles(host)).toContain("Could not load compliance reports");
    expect(emptyStateDescription(host, "Could not load compliance reports")).toMatch(/not empty/i);
  });

  it("still renders an EXPLICITLY empty report list as a real empty history", async () => {
    // The control that keeps the fix honest: `{ reports: [] }` is a real
    // answer and must keep reading as a tenant with no snapshots yet.
    stub({
      summary: summaryFor("30d", { introduced: 5, active: 14, fixedInWindow: 2, createdInWindow: 6 }),
      compliance: { period: "30d", window: windowFor("30d", 30), reports: [], cis: { score: 0, benchmarks: [] }, sla: {}, devices: 0, findings: 0, fixed: 0, distribution: {}, burndown: [], source: "db" },
    });
    const host = await mount();
    expect(cardSubtitle(host, "Compliance — reports")).toMatch(/\b0 reports/);
    expect(emptyStateTitles(host)).not.toContain("Could not load compliance reports");
  });
});

/* ================================================================== *
 * 4. All-time artifacts are named all-time
 * ================================================================== */

describe("the exports — an artifact never carries a period it does not honour", () => {
  it("downloads the CSV under an all-time name and says the exports are all-time", async () => {
    stub({
      summary: summaryFor("7d", { introduced: 3, active: 9, fixedInWindow: 1, createdInWindow: 2 }),
      compliance: complianceFor("7d"),
    });
    const host = await mountAt("7d");

    // The page's own anchor, captured from `document.createElement` — the
    // filename the operator's browser will save.
    const created: any[] = [];
    const realCreate = (globalThis as any).document.createElement;
    (globalThis as any).document.createElement = (tag: string) => {
      const el = realCreate(tag);
      created.push(el);
      return el;
    };
    vi.stubGlobal("fetch", vi.fn(async () => new Response("id,cve\n1,CVE-1\n", { status: 200, headers: { "content-type": "text/csv" } })));
    const csv = clickControl(host, "Export CSV");
    try {
      await host.act(() => csv.props.onClick());
      await pump(host);
    } finally {
      (globalThis as any).document.createElement = realCreate;
    }

    const anchor = created.find((el) => el.download);
    expect(anchor, "the export saved no file").toBeTruthy();
    // `GET /reports/export/csv` takes no `?period=`: it is every finding the
    // caller can see. Naming it `…-7d.csv` put a period label on an artifact
    // that does not honour it.
    expect(String(anchor.download)).not.toContain("7d");
    expect(String(anchor.download)).toContain("all");
    // And the page tells the operator which numbers the download holds.
    expect(treeHasText(host.tree(), /all-time/i)).toBe(true);
  });
});
