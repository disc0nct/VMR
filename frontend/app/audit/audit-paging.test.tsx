/**
 * Audit paging behaviour (P2 Task 9 / FE-014).
 *
 * These drive the REAL page component (app/audit/page.tsx) through the hook
 * host, so every assertion is on something the browser would produce: the URLs
 * the page requests, the rows its table holds, the numbers it prints and the
 * copy it hands its own child components. Nothing here reads a source file.
 *
 * THE VACUITY TRAP THIS FILE IS WRITTEN AGAINST. "Page 2 shows different rows"
 * passes if the component never rendered, if the request never carried an
 * offset, or if the pager was never reached. So every paging assertion is
 * bracketed by a POSITIVE CONTROL in the same test: the rows of page 1 are
 * located in the element tree by id, and the Pager control is found and
 * asserted on, BEFORE any claim about what page 2 did.
 *
 * The harness is `lib/hook-host.ts` (this workspace has no jsdom and no
 * testing-library; vitest runs in node). With the debounce in play the rule
 * from remediate-kb-modal.test.tsx applies: RENDER FIRST, then advance the
 * clock, then render again - effects only start inside a render pass.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, treeHasText, walk } from "../../lib/hook-host";
import { SEARCH_DEBOUNCE_MS } from "../../lib/filter-query";
import { Pager } from "../../components/pager";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/audit",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: { email: "auditor@vmr.local", role: "Auditor" }, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../../components/api";
import AuditPage from "./page";

const api = vi.mocked(fetchApi);
const mount = (): any => createHookHost(AuditPage, {});

/** A 4,210-event ledger, newest first, with a stable row per position. */
const LEDGER = 4210;
const PAGE_SIZE = 20;

function row(i: number) {
  return {
    id: `evt-${i}`,
    action: i % 2 === 0 ? "remediation.approved" : "finding.discovered",
    actorId: `user-${i}`,
    targetType: "finding",
    targetId: `f-${i}`,
    createdAt: new Date(Date.UTC(2026, 8, 26, 12, 0, 0) - i * 1000).toISOString(),
    hashChain: "a".repeat(64),
  };
}
const LEDGER_ROWS = Array.from({ length: LEDGER }, (_, i) => row(i));

/**
 * The server's answer, built from the request exactly as the route does.
 *
 * `asOf` MOVES with every request (a ledger that is being appended to while
 * the operator reads it), so a test can tell a carried pin from a fresh one.
 */
let requestSeq = 0;
const pins: string[] = [];
function serverAnswer(search: URLSearchParams) {
  requestSeq += 1;
  const limit = Number(search.get("limit") ?? 100);
  const offset = Number(search.get("offset") ?? 0);
  const q = (search.get("q") ?? "").trim().toLowerCase();
  const action = (search.get("action") ?? "").trim();
  const matches = LEDGER_ROWS.filter((r) => {
    if (action && r.action !== action) return false;
    if (q && !`${r.action} ${r.targetType} ${r.targetId} ${r.actorId}`.toLowerCase().includes(q)) return false;
    return true;
  });
  const events = matches.slice(offset, offset + limit);
  const filtered = Boolean(q || action);
  // Exactly the route's contract: a filtered or empty page carries NO verdict
  // (a filtered set is not a chain), and only an unfiltered page of rows does.
  const pageVerdict = !filtered && events.length > 0;
  return {
    events,
    total: matches.length,
    limit,
    offset,
    asOf: pins[requestSeq - 1] = new Date(Date.UTC(2026, 8, 26, 12, 0, 0) + requestSeq * 1000).toISOString(),
    searchFields: q ? ["action", "targetType", "targetId", "actorId"] : null,
    chainValid: pageVerdict ? true : null,
    chainValidOf: pageVerdict ? "page" : "none",
    chainScope: filtered ? "filtered" : events.length ? "window" : "empty-window",
    chainAnchor: events.length ? { rowId: events[events.length - 1].id, prevHash: "b".repeat(64) } : null,
  };
}

/* ------------------------------------------------------------------ probes */

const auditRequests = (): string[] => api.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/audit?"));
const lastAuditRequest = (): URLSearchParams => new URLSearchParams(auditRequests()[auditRequests().length - 1].split("?")[1]);

/** The ids of the rows the page's table actually holds, in order. */
function renderedRowIds(host: any): string[] {
  const out: string[] = [];
  walk(host.tree(), (el) => {
    if (typeof el.props.id === "string" && /^evt-\d+$/.test(el.props.id)) out.push(el.props.id);
    return undefined;
  });
  return out;
}

function pager(host: any): any {
  const el = findNode(host.tree(), (e) => e.type === Pager);
  if (!el) throw new Error("audit page: no Pager in the rendered tree - the page did not render its controls");
  return el;
}

function searchBox(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onChange === "function" && e.props.name === "audit-search");
  if (!el) throw new Error("audit page: search control not found in the rendered tree");
  return el;
}

function actionTabs(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onSelectionChange === "function" && e.props.selectedKey !== undefined);
  if (!el) throw new Error("audit page: the action tab strip was not rendered");
  return el;
}

async function pump(host: any, rounds = 10): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function advance(host: any, ms: number): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
  host.render();
  for (let i = 0; i < 10; i++) await Promise.resolve();
  host.render();
}

const hosts: any[] = [];
beforeEach(() => {
  installDomStub();
  localStorage.clear();
  api.mockReset();
  requestSeq = 0;
  pins.length = 0;
  api.mockImplementation(async (path: string) => {
    if (String(path).startsWith("/audit?")) return serverAnswer(new URL(String(path), "http://fixture").searchParams);
    return {};
  });
  vi.useFakeTimers();
});

afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
  vi.useRealTimers();
});

function open(): any {
  const host = mount();
  hosts.push(host);
  return host;
}

/* ------------------------------------------------------------------ tests */

describe("audit paging: the server owns the filter and the position", () => {
  it("asks for ONE server page instead of downloading a 500-row window to filter", async () => {
    const host = open();
    await pump(host);

    // Positive control: the page rendered rows, and it rendered its controls.
    expect(renderedRowIds(host)).toEqual(LEDGER_ROWS.slice(0, PAGE_SIZE).map((r) => r.id));
    expect(pager(host).props.total).toBe(LEDGER);

    const requests = auditRequests();
    expect(requests).toHaveLength(1);
    const params = new URLSearchParams(requests[0].split("?")[1]);
    expect(params.get("offset")).toBe("0");
    expect(params.get("limit")).toBe(String(PAGE_SIZE));
    // The old request was `?limit=500` with no offset at all: one window, then
    // every filter and every page number applied to it on the client.
    expect(params.get("limit")).not.toBe("500");
  });

  it("prints the server's exact total, never the length of the page it holds", async () => {
    const host = open();
    await pump(host);

    // Positive control first: a known row of page 1 is really in the tree.
    expect(renderedRowIds(host)).toContain("evt-0");
    // The pager is handed the server's count, not `rows.length`.
    expect(pager(host).props.total).toBe(LEDGER);
    expect(pager(host).props.totalPages).toBe(211);
    // ...and the page says where it is, in the operator's own numbers.
    expect(treeHasText(host.tree(), "Showing 1-20 of 4,210 events")).toBe(true);
    expect(treeHasText(host.tree(), "4,190 more on later pages")).toBe(true);
  });

  it("page 2 is a new request at offset=20 that keeps the walk's pin", async () => {
    const host = open();
    await pump(host);

    // POSITIVE CONTROL: page 1 is on screen, with its own known row.
    expect(renderedRowIds(host)).toEqual(LEDGER_ROWS.slice(0, PAGE_SIZE).map((r) => r.id));
    expect(renderedRowIds(host)).toContain("evt-19");
    const before = auditRequests().length;
    // The pin page 1's RESPONSE established (page 1's own request starts the
    // walk, so it carries none).
    const page1Pin = pins[0];
    expect(page1Pin).toBeTruthy();

    host.act(() => pager(host).props.onPage(2));
    await pump(host);

    // Exactly one more request, and it is a PAGE of the ledger, not a re-read.
    expect(auditRequests()).toHaveLength(before + 1);
    const params = lastAuditRequest();
    expect(params.get("offset")).toBe("20");
    expect(params.get("limit")).toBe(String(PAGE_SIZE));
    // The pin is what keeps offset=20 addressing the same twenty events after
    // an append; the page must carry it forward rather than re-pinning.
    expect(params.get("asOf")).toBe(page1Pin);

    // And the rows really changed - the claim the whole test exists for.
    const page2 = renderedRowIds(host);
    expect(page2).toEqual(LEDGER_ROWS.slice(PAGE_SIZE, PAGE_SIZE * 2).map((r) => r.id));
    expect(page2).not.toContain("evt-0");
    expect(treeHasText(host.tree(), "Showing 21-40 of 4,210 events")).toBe(true);
    // The walk's pin is stated, so a mid-walk view cannot be read as current.
    expect(treeHasText(host.tree(), /pinned to the ledger as of/)).toBe(true);
  });

  it("restarts the walk when a filter changes: offset back to 0, pin dropped", async () => {
    const host = open();
    await pump(host);
    host.act(() => pager(host).props.onPage(3));
    await pump(host);
    expect(lastAuditRequest().get("offset")).toBe("40");
    const staleWalkPin = pins[1];
    expect(staleWalkPin).toBeTruthy();

    // A burst of keystrokes, typed the way a keyboard does it. The walk
    // restarts at page 1 (that is a real state change and the operator sees it
    // at once), but the SEARCH TEXT is debounced, so no request may carry the
    // new text until the interval closes - and then exactly one may.
    const before = auditRequests().length;
    let typed = "";
    for (const ch of "f-3999") {
      typed += ch;
      host.act(() => searchBox(host).props.onChange(typed));
    }
    expect(auditRequests().filter((u) => u.includes("q="))).toHaveLength(0);
    await advance(host, SEARCH_DEBOUNCE_MS - 1);
    expect(auditRequests().filter((u) => u.includes("q="))).toHaveLength(0);

    await advance(host, 1);
    const searches = auditRequests().filter((u) => u.includes("q="));
    expect(searches).toHaveLength(1);
    const params = lastAuditRequest();
    // The server searched, for the first time, and the walk restarted: a filter
    // change is a different question, so page 1 of a NEW walk with no pin.
    expect(params.get("q")).toBe("f-3999");
    expect(params.get("offset")).toBe("0");
    // The pin of the walk that was just abandoned is NOT carried over: reusing
    // it would hide every event appended since page 3, which is exactly what
    // asking a new question must not do. Either no pin (a fresh walk) or a pin
    // the server issued for this walk.
    const carriedPin = params.get("asOf");
    expect(carriedPin === null || carriedPin > staleWalkPin).toBe(true);
    // The answer is the server's, and the row is the one the filter found.
    expect(renderedRowIds(host)).toEqual(["evt-3999"]);
    expect(treeHasText(host.tree(), "Showing 1-1 of 1 events")).toBe(true);
    expect(auditRequests().length).toBeGreaterThan(before);
  });

  it("sends the date filter as instants, and restarts the walk for it", async () => {
    const host = open();
    await pump(host);
    const before = auditRequests().length;
    host.act(() => (findNode(host.tree(), (e) => e.props["aria-label"] === "From") as any).props.onChange({ toString: () => "2026-09-25" }));
    await pump(host);

    expect(auditRequests().length).toBeGreaterThan(before);
    const params = lastAuditRequest();
    // The picker's local day, converted - the same window the client-side
    // comparison used, so "yesterday" does not move when the filter moves
    // to the server.
    expect(params.get("from")).toBe(new Date("2026-09-25T00:00:00").toISOString());
    expect(params.get("offset")).toBe("0");
    expect(params.get("asOf")).toBeNull();
  });

  it("a search with no match says the server searched the whole log - and what it did not read", async () => {
    const host = open();
    await pump(host);
    expect(renderedRowIds(host)).toContain("evt-0");

    host.act(() => searchBox(host).props.onChange("CVE-2026-99999"));
    await advance(host, SEARCH_DEBOUNCE_MS);

    // Positive control: the empty state is really rendered...
    const empty = findNode(host.tree(), (e) => typeof e.props.description === "string" && e.props.title === "No audit events");
    if (!empty) throw new Error("audit page: no empty state rendered for a search with no match");
    const copy = String(empty.props.description);
    // ...and it is the honest one. The old copy for this case was "No events
    // match the current search / date filters", which read as "it never
    // happened" about an event the page had never fetched.
    expect(copy).toMatch(/searched the whole log/);
    expect(copy).toMatch(/does not read the event payload text/);
    expect(copy).toMatch(/CVE-2026-99999/);
  });
});

describe("audit chain verdict: what the badge is allowed to imply", () => {
  it("scopes an UNFILTERED page verdict to the page, and names the row it starts at", async () => {
    const host = open();
    await pump(host);

    // Positive control: the page rendered AND reported a page verdict.
    expect(renderedRowIds(host)).toContain("evt-0");
    const badge = findNode(host.tree(), (e) => e.type === "div" || e.type === "span");
    expect(badge).toBeTruthy();
    expect(treeHasText(host.tree(), "CHAIN VALID")).toBe(true);
    // The old note only rendered when a filter was active, so this unfiltered
    // page showed a bare CHAIN VALID badge and nothing about its scope.
    expect(treeHasText(host.tree(), /Window-scoped check/)).toBe(true);
    expect(treeHasText(host.tree(), /covers the 20 event\(s\) on this page, not the whole ledger/)).toBe(true);
    // The window's boundary is named: the row whose stored prevHash the check
    // trusted rather than recomputed.
    expect(treeHasText(host.tree(), /the window starts at row/)).toBe(true);
  });

  it("a filtered page says there is NO verdict instead of an unexplained CHAIN UNKNOWN", async () => {
    const host = open();
    await pump(host);
    expect(renderedRowIds(host)).toContain("evt-0");

    host.act(() => actionTabs(host).props.onSelectionChange("finding.discovered"));
    await pump(host);

    // Positive control: the filter really reached the server and the page
    // really re-rendered (a different first row: odd positions).
    expect(lastAuditRequest().get("action")).toBe("finding.discovered");
    expect(renderedRowIds(host)).toContain("evt-1");
    expect(renderedRowIds(host)).not.toContain("evt-0");
    // The badge has no verdict to show, and the page says why a filtered set
    // cannot carry one.
    expect(treeHasText(host.tree(), "CHAIN UNKNOWN")).toBe(true);
    expect(treeHasText(host.tree(), /No chain verdict on a filtered page/)).toBe(true);
  });

  it("an empty page claims no chain verdict at all", async () => {
    api.mockImplementation(async (path: string) => {
      if (!String(path).startsWith("/audit?")) return {};
      return { ...serverAnswer(new URL(String(path), "http://fixture").searchParams), events: [], total: 0, chainValid: null, chainValidOf: "none", chainScope: "empty-window", chainAnchor: null };
    });
    const host = open();
    await pump(host);

    // Positive control: the page rendered, and the empty state is on screen.
    expect(renderedRowIds(host)).toHaveLength(0);
    const empty = findNode(host.tree(), (e) => e.props.title === "No audit events");
    if (!empty) throw new Error("audit page: no empty state rendered");
    // "Valid" over zero events is the vacuous verdict: nothing was verified, so
    // nothing may be reported as verified.
    expect(treeHasText(host.tree(), "CHAIN VALID")).toBe(false);
    expect(treeHasText(host.tree(), /No chain verdict on an empty page/)).toBe(true);
  });
});

describe("audit request discipline", () => {
  it("a page change costs exactly one request - the pin is not a re-trigger", async () => {
    const host = open();
    await pump(host);
    expect(auditRequests()).toHaveLength(1);
    host.act(() => pager(host).props.onPage(2));
    await pump(host);
    // If the pin lived in state the effect would fire again with the value the
    // response just supplied, and every page change would cost two requests.
    expect(auditRequests()).toHaveLength(2);
  });

  it("a superseded response never overwrites the newer page", async () => {
    // Page 2's response is held open while the operator jumps to page 3, which
    // answers immediately. When the stale page-2 answer finally lands it must
    // not replace the rows the operator is now looking at.
    let releaseSlow: (value: unknown) => void = () => {};
    const slow = new Promise((resolve) => { releaseSlow = resolve; });
    let holdNextPage = false;
    api.mockImplementation(async (path: string) => {
      if (!String(path).startsWith("/audit?")) return {};
      if (holdNextPage) await slow;
      return serverAnswer(new URL(String(path), "http://fixture").searchParams);
    });
    const host = open();
    await pump(host);
    // Positive control: page 1 is on screen before the race starts.
    expect(renderedRowIds(host)).toContain("evt-0");
    // The page hides its controls while a load is in flight, so the real
    // control's real handler is captured here, from the rendered tree.
    const controls = pager(host);

    holdNextPage = true;
    host.act(() => controls.props.onPage(2));
    for (let i = 0; i < 6; i++) await Promise.resolve();
    host.render();
    holdNextPage = false;
    host.act(() => controls.props.onPage(3));
    await pump(host);
    const page3 = LEDGER_ROWS.slice(PAGE_SIZE * 2, PAGE_SIZE * 3).map((r) => r.id);
    expect(renderedRowIds(host)).toEqual(page3);

    // The stale answer lands now. Page 3 must survive it.
    releaseSlow(null);
    await pump(host);
    expect(renderedRowIds(host)).toEqual(page3);
  });
});
