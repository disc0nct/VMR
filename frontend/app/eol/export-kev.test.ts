/**
 * P1 Task 32 — the EOL page's CSV export, and the KEV number on it.
 *
 * THE DEFECT. `exportCsv` on this page tallied KEV findings by calling
 * `GET /findings` with no arguments and counting the rows that came back:
 *
 *     const j = await fetchApi("/findings");
 *     for (const f of j.findings || []) { if (f?.vulnerability?.kev !== true) continue; tally[...] += 1; }
 *
 * `GET /findings` is paginated — `DEFAULT_LIMIT = 500`, `MAX_LIMIT = 1000`
 * (vuln/routes.ts). So on any host carrying more than a page of findings the
 * exported `kevCount` was the count of the page, not of the host, and the file
 * carried no sign that it had been cut. It is the one column that says "fix this
 * host first", and it under-reported exactly the hosts an operator most needs to
 * look at. The `|| []` made the second failure mode just as bad: a body with no
 * `findings` key became "no KEV findings anywhere", an exact-looking zero
 * manufactured out of a read that never happened.
 *
 * WHAT IS PINNED HERE
 *
 *   1. The column comes from a server-side AGGREGATE, so a host with 601
 *      known-exploited findings exports 601 while a `/findings` page holding
 *      one of them is right there in the fixture. The old code's number is
 *      asserted against, not merely absent.
 *   2. An unreadable aggregate is an UNKNOWN, printed as the word
 *      `unavailable` — never `0`, never blank. A missing `devices` key, a
 *      503, and an HTML proxy page are all the same unknown, and none of them
 *      may produce a number.
 *   3. A host that is ABSENT from an EXACT aggregate is a real zero, because
 *      the aggregate is complete. This is the control for (2): a file where
 *      every host reads 0 is either an answer or a failure, and only the
 *      distinction above tells them apart.
 *   4. A server-marked truncation is a truncation, not a count. The plan
 *      requires the marker and forbids the word "exact" for it.
 *   5. The artifact is named all-time (`…-all-….csv`), the same convention
 *      `GET /reports/export/csv` follows, and the page says on screen that the
 *      KEV counts are all-time — a stock, which per
 *      docs/decisions/2026-09-25-report-period-contract.md never moves with a
 *      period.
 *   6. The `KEV on EOL` stat tile does not print "no known-exploited findings"
 *      when the lifecycle summary was never read. It used to: the tile's
 *      caption read `(summary?.kevOnEol ?? 0) > 0 ? … : "no known-exploited
 *      findings on EOL hosts"`, so an absent summary rendered a clean all-clear
 *      in teal — the page's own `sub="lifecycle summary unavailable — not a
 *      zero"` idiom, applied to one tile out of four.
 *
 * Every assertion is against the REAL page's element tree and the REAL
 * `components/api` response contract (only `fetch` is stubbed, with real
 * `Response` objects). No source file is read.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Table } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../../lib/hook-host";
import { QueryParamsReader } from "../../lib/filter-query";
import { Stat } from "../../components/ui";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/eol",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

// The only mock is the app's own session context: the hook host tracks no
// context (lib/hook-host.ts), and this is not what is under test.
vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: { email: "analyst@vmr.local", role: "Analyst" }, loaded: true, isSuperAdmin: false }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

import EolPage from "./page";

/* ------------------------------------------------------------------ *
 * The transport — real Response objects, so the real contract runs
 * ------------------------------------------------------------------ */

const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });
const PROXY_HTML = '<!doctype html><html><head><title>502</title></head><body>nginx</body></html>';
const htmlOk = () => new Response(PROXY_HTML, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });

const DEV_HEAVY = "dev-eol-heavy";
const DEV_CLEAN = "dev-eol-clean";
const HOST_HEAVY = "eol-heavy-host";
const HOST_CLEAN = "eol-clean-host";

/** One at-risk device as GET /devices sends it. */
function device(id: string, hostname: string, state: string, daysPast: number) {
  return {
    id,
    tenantId: "t_default",
    hostname,
    os: "Windows Server 2019",
    osVersion: "10.0.17763",
    arch: "x64",
    criticality: 3,
    lastSeen: "2026-09-26T09:00:00.000Z",
    lifecycle: { state, daysSinceEol: daysPast, osBuild: "17763.4644" },
  };
}

const HEAVY_DEVICE = device(DEV_HEAVY, HOST_HEAVY, "eol", 412);
const CLEAN_DEVICE = device(DEV_CLEAN, HOST_CLEAN, "approaching_eol", 0);

/** A well-formed, exact aggregate. */
function kevAggregate(over: Record<string, unknown> = {}) {
  return {
    metric: "kev-by-device",
    kind: "stock",
    window: null,
    asOf: "2026-09-26T12:00:00.000Z",
    devices: [{ deviceId: DEV_HEAVY, kevCount: 601 }],
    deviceCount: 1,
    totalKev: 601,
    exact: true,
    truncation: null,
    source: "db",
    ...over,
  };
}

/**
 * The OLD defect, made concrete: the default findings page holds 500 of 1204
 * rows, and exactly ONE of them is known-exploited. Any adapter that tallies
 * this page reports 1.
 */
const BOUNDED_FINDINGS_PAGE = {
  findings: [{ id: "f-1", deviceId: DEV_HEAVY, status: "open", riskScore: 96, vulnerability: { cveId: "CVE-2098-0001", kev: true } }],
  total: 1204,
  limit: 500,
  offset: 0,
  stats: { total: 1204, kevCount: 601, critical: 12, overdue: 3 },
  source: "db",
};

type Routes = Record<string, () => Response>;

let asked: string[] = [];
let routes: Routes = {};

function stubFetch() {
  vi.stubGlobal("fetch", vi.fn(async (input: unknown) => {
    const path = String(input).replace(/^https?:\/\/[^/]+\/api\/v1/, "");
    asked.push(path);
    const hit = Object.entries(routes).find(([key]) => path === key || path.startsWith(`${key}?`));
    if (hit) return hit[1]();
    if (path.startsWith("/lifecycle/summary")) return json({ fleetPctEol: 33.3, meanDaysPastEol: 412, kevOnEol: 601, exceptionCoverage: 0.5, byState: { eol: 1, approaching_eol: 1 } });
    if (path.startsWith("/lifecycle/horizons")) return json([]);
    if (path === "/lifecycle/exceptions") return json({ exceptions: [] });
    if (path === "/lifecycle/feed") return json({ updatedAt: "2026-09-26T10:00:00.000Z", status: "ok", rows: 3412, products: {}, staleProducts: [] });
    if (path === "/devices") return json({ devices: [HEAVY_DEVICE, CLEAN_DEVICE], total: 2, online: 2, offline: 0, source: "db" });
    if (path === "/findings") return json(BOUNDED_FINDINGS_PAGE);
    return json({ error: `no fixture for ${path}`, code: "NOT_FOUND" }, 404);
  }));
}

const anchors: any[] = [];

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  asked = [];
  anchors.length = 0;
  routes = {};
  stubFetch();
  // Frozen clock so the date in the export filename is deterministic.
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-09-26T12:00:00.000Z"));
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const hosts: Array<{ unmount(): void }> = [];
afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
});

async function pump(host: any, rounds = 25): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function mount(): Promise<any> {
  const host = createHookHost(EolPage, {}, { seam: QueryParamsReader });
  hosts.push(host);
  await pump(host);
  return host;
}

/* ------------------------------------------------------------------ *
 * Driving the page's own export control and reading what it wrote
 * ------------------------------------------------------------------ */

/** The page's own Export CSV button. Throws when it is absent. */
function exportButton(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes("Export CSV"));
  if (!el) throw new Error("eol page: no Export CSV control");
  return el;
}

/**
 * One `Stat` tile, addressed by its own `label` prop. The hook host does not
 * RENDER child components, so a tile contributes no text to the tree — its
 * observable contract is the props the page gave it, which is where the value
 * and the caption are decided.
 */
function statTile(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => e.type === Stat && e.props.label === label);
  if (!el) throw new Error(`eol page: no "${label}" stat tile`);
  return el;
}

/**
 * Click Export CSV and return the file the page produced.
 *
 * The DOM stub's elements have no `click`, and `URL.createObjectURL` is the one
 * place the file itself becomes observable, so both are supplied here. This is
 * harness plumbing, not a source change: the page's own anchor code is what
 * runs.
 */
async function exportCsvFile(host: any): Promise<{ filename: string; text: string; lines: string[] }> {
  let blob: Blob | null = null;
  let filename = "";
  const realCreate = URL.createObjectURL;
  const realCreateElement = (globalThis as any).document.createElement;
  (URL as any).createObjectURL = (b: any) => { blob = b; return "blob:eol-test"; };
  (globalThis as any).document.createElement = (tag: string) => {
    const el: any = realCreateElement(tag);
    // The stub element has no `click`, and the page's anchor is real code.
    el.click = () => {};
    if (tag === "a") {
      let name = "";
      Object.defineProperty(el, "download", {
        get: () => name,
        set: (v: unknown) => { name = String(v); },
        configurable: true,
      });
      // The anchor the page actually used, so the filename is read off the
      // element the browser would have saved rather than off a guess.
      anchors.push(el);
    }
    return el;
  };
  try {
    await host.act(() => exportButton(host).props.onClick());
    await pump(host);
    for (let i = 0; i < 40; i++) await Promise.resolve();
  } finally {
    (URL as any).createObjectURL = realCreate;
    (globalThis as any).document.createElement = realCreateElement;
  }
  if (!blob) throw new Error("eol page: the export wrote no file");
  const text = await (blob as unknown as Blob).text();
  filename = String(anchors.at(-1)?.download ?? "");
  return { filename, text, lines: text.split("\n") };
}

/** The `kevCount` cell for one host's row, located BY THE HEADER'S OWN NAME. */
function kevCellFor(text: string, hostname: string): string {
  const line = text.split("\n").find((l) => l.includes(hostname));
  if (line === undefined) throw new Error(`eol export: no row for ${hostname} in:\n${text}`);
  const header = text.split("\n")[0].split(",");
  const cells = line.split(",");
  return cells[header.indexOf("kevCount")];
}

/** Rows the page's own inventory table rendered. */
function renderedRowCount(host: any): number {
  let n = 0;
  walk(host.tree(), (el) => {
    if (el.type === Table.Row) n++;
    return undefined;
  });
  return n;
}

/* ================================================================== *
 * 1. The aggregate, not a page
 * ================================================================== */

describe("the EOL export counts KEV per host from the server aggregate", () => {
  it("exports 601 for a host whose findings page holds one of them", async () => {
    routes["/findings/vulns/kev-by-device"] = () => json(kevAggregate());
    const host = await mount();

    // POSITIVE CONTROL: the roster really rendered as TABLE ROWS (not a
    // failure state, not an empty state), and the control really exists — so
    // the number asserted below is a count, not an absent row.
    expect(renderedRowCount(host), "the inventory table rendered no rows").toBe(2);
    expect(exportButton(host)).toBeTruthy();
    expect(treeHasText(host.tree(), HOST_HEAVY)).toBe(true);
    // The bounded page the old code tallied is in the fixture and is wrong.
    expect(BOUNDED_FINDINGS_PAGE.limit).toBe(500);
    expect(BOUNDED_FINDINGS_PAGE.stats.kevCount).toBe(601);

    const file = await exportCsvFile(host);
    expect(file.lines[0]).toContain("kevCount");
    const cell = kevCellFor(file.text, HOST_HEAVY);
    // The number the page of findings would have produced.
    expect(cell).not.toBe("1");
    expect(cell).toBe("601");
  });

  it("names the file all-time and does not put a period on it", async () => {
    routes["/findings/vulns/kev-by-device"] = () => json(kevAggregate());
    const host = await mount();
    const file = await exportCsvFile(host);
    // A "findings export" that silently holds fewer rows is worse than an
    // honest all-time file, so the artifact says what it is and the page says
    // so too.
    expect(file.filename).toContain("all");
    expect(file.filename).toMatch(/\.csv$/);
    expect(treeHasText(host.tree(), /all-time/i)).toBe(true);
  });
});

/* ================================================================== *
 * 2. An unknown, printed as one
 * ================================================================== */

describe("an unreadable KEV aggregate is unknown, never a zero", () => {
  it.each([
    ["the server refuses (503)", () => json({ error: "The KEV aggregate could not be computed", code: "KEV_AGGREGATE_UNAVAILABLE" }, 503)],
    ["the body carries no devices list", () => json({ metric: "kev-by-device", kind: "stock", totalKev: 0, exact: true })],
    ["a proxy answers with HTML", () => htmlOk()],
    ["a row in the list is unreadable", () => json(kevAggregate({ devices: [{ deviceId: DEV_HEAVY, kevCount: "many" }] }))],
  ])("prints a marker instead of a count when the aggregate is %s", async (_label, body) => {
    routes["/findings/vulns/kev-by-device"] = body as () => Response;
    const host = await mount();

    const file = await exportCsvFile(host);
    // POSITIVE CONTROL: the row is present and its OTHER columns are real
    // numbers/values, so the file is not empty and the marker below is a
    // decision about one column rather than a page that rendered nothing.
    const row = file.lines.find((l) => l.includes(HOST_HEAVY));
    expect(row, "the host row is missing from the export").toBeTruthy();
    expect(row).toContain("Windows Server 2019");
    expect(row).toContain("eol");
    expect(row).toContain("412");

    const cell = kevCellFor(file.text, HOST_HEAVY);
    // The four ways this used to lie, and the two that matter most.
    expect(cell).not.toBe("0");
    expect(cell).not.toBe("500");
    expect(Number(cell)).toBeNaN();
    expect(cell.length).toBeGreaterThan(0);
    // ...and it is the DECLARED word, so an operator can look it up.
    expect(cell).toBe("unavailable");
    // The same for the host that genuinely has none: a failed read may not
    // invent a clean zero for it either.
    expect(kevCellFor(file.text, HOST_CLEAN)).toBe("unavailable");
  });

  it("tells the operator the counts are unavailable rather than writing the file quietly", async () => {
    routes["/findings/vulns/kev-by-device"] = () => json({ error: "nope", code: "KEV_AGGREGATE_UNAVAILABLE" }, 503);
    const host = await mount();
    await exportCsvFile(host);
    // POSITIVE CONTROL for an ABSENCE claim: the page is still rendered and
    // still has its own rows on screen, so "it said nothing" is a statement
    // about the export and not about a blank page.
    expect(treeHasText(host.tree(), HOST_HEAVY)).toBe(true);
    expect(treeHasText(host.tree(), /kevCount/i)).toBe(true);
    expect(treeHasText(host.tree(), /unavailable/i)).toBe(true);
  });
});

/* ================================================================== *
 * 3. A host absent from an EXACT aggregate is a real zero
 * ================================================================== */

describe("a host absent from an exact aggregate is a real zero", () => {
  it("exports 0 for it, and 601 for the host that is present", async () => {
    routes["/findings/vulns/kev-by-device"] = () => json(kevAggregate());
    const host = await mount();
    const file = await exportCsvFile(host);

    // POSITIVE CONTROL: the same file, the same read, one host counted and one
    // not. A file where every host reads 0 would be indistinguishable from the
    // failed read above; this pair is what tells them apart.
    expect(kevCellFor(file.text, HOST_HEAVY)).toBe("601");
    expect(kevCellFor(file.text, HOST_CLEAN)).toBe("0");
    expect(file.text).not.toContain("unavailable");
  });
});

/* ================================================================== *
 * 4. A truncation is a truncation
 * ================================================================== */

describe("a server-marked truncation is never exported as a count", () => {
  it("prints the truncation marker and not the count it happened to receive", async () => {
    routes["/findings/vulns/kev-by-device"] = () => json(kevAggregate({
      exact: false,
      truncation: { cap: 5000, reason: "more than 5000 devices carry KEV findings" },
    }));
    const host = await mount();
    const file = await exportCsvFile(host);

    // POSITIVE CONTROL: the row is there and its other columns are real, so the
    // cell below is a decision about the KEV column.
    const row = file.lines.find((l) => l.includes(HOST_HEAVY));
    expect(row).toContain("412");
    // 601 is the count the body carried, and it is NOT what a capped list is
    // entitled to assert: some hosts in the list may be missing entirely.
    expect(kevCellFor(file.text, HOST_HEAVY)).not.toBe("601");
    expect(kevCellFor(file.text, HOST_HEAVY)).toBe("partial");
    expect(treeHasText(host.tree(), /partial|cap|truncat/i)).toBe(true);
  });
});

/* ================================================================== *
 * 5. The artifact is named all-time, and says so
 * ================================================================== */

describe("the exported file is an all-time artifact and is named like one", () => {
  it("says on screen that its KEV counts are all-time, and asks the server for no period", async () => {
    routes["/findings/vulns/kev-by-device"] = () => json(kevAggregate());
    const host = await mount();
    await exportCsvFile(host);

    // The page states the scope of the numbers in the file, on screen. Under
    // the report-period contract a KEV count is a STOCK: it describes the
    // population now and must not be captioned with a window.
    expect(treeHasText(host.tree(), /all-time/i)).toBe(true);

    // And the request it made carries no period, so a client-side period could
    // never be mistaken for a windowed answer.
    const kevCalls = asked.filter((p) => p.startsWith("/findings/vulns/kev-by-device"));
    expect(kevCalls.length).toBeGreaterThan(0);
    for (const call of kevCalls) expect(call).not.toContain("period=");
  });
});

/* ================================================================== *
 * 6. The stat tile's caption, on an unreadable summary
 * ================================================================== */

describe("the KEV stat tile: an unreadable summary is not a clean all-clear", () => {
  it("prints the page's own 'unavailable — not a zero' wording", async () => {
    routes["/lifecycle/summary"] = () => json({ error: "nope" }, 503);
    const host = await mount();

    const tile = statTile(host, "KEV on EOL");
    // POSITIVE CONTROL: the page really rendered its stat row (all four tiles),
    // so the caption below is a claim the page made, not a missing element.
    for (const label of ["Fleet % EOL", "Mean days past EOL", "KEV on EOL", "Exception coverage"]) {
      expect(statTile(host, label), label).toBeTruthy();
    }
    expect(String(tile.props.value)).toBe("—");
    expect(String(tile.props.sub)).toMatch(/unavailable/i);
    expect(String(tile.props.sub)).toMatch(/not a zero/i);
    // The pre-fix caption, and the accent that goes with it.
    expect(String(tile.props.sub)).not.toMatch(/no known-exploited/i);
  });

  it("still says 'no known-exploited findings' when the summary really reads zero", async () => {
    // The control that keeps (a) honest: a real zero is a real answer and the
    // caption must not be watered down into an unreadable-state message.
    routes["/lifecycle/summary"] = () => json({ fleetPctEol: 0, meanDaysPastEol: 0, kevOnEol: 0, exceptionCoverage: 0, byState: { eol: 0 } });
    const host = await mount();
    const tile = statTile(host, "KEV on EOL");
    expect(String(tile.props.value)).toBe("0");
    expect(String(tile.props.sub)).toMatch(/no known-exploited findings/i);
  });

  it("reports a real count when the summary carries one", async () => {
    routes["/lifecycle/summary"] = () => json({ fleetPctEol: 33.3, meanDaysPastEol: 412, kevOnEol: 601, exceptionCoverage: 0.5, byState: { eol: 1 } });
    const host = await mount();
    const tile = statTile(host, "KEV on EOL");
    expect(String(tile.props.value)).toBe("601");
    expect(String(tile.props.sub)).toMatch(/open known-exploited findings/i);
  });
});
