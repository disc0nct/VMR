/**
 * EOL page — the lifecycle feed's OWN health verdict must be visible.
 *
 * GET /lifecycle/feed is derived in one place on the backend
 * (`worker/lifecycle-feed.ts` getFeedStatus / `deriveFeedStatus` in
 * `worker/lifecycle-feed-status.ts`) and returns `status` ("ok" | "degraded" |
 * "error"), `detail`, `rows`, `products` (per-product ok/rows/writeFailures/
 * error/at/lastSuccessAt/runId), `staleProducts` and `runId`. The page used to
 * read NONE of them: its only warning was keyed on `updatedAt` being absent or
 * older than 14 days, and a degraded pass DOES advance `updatedAt`. A feed
 * failing on every cycle therefore rendered "Lifecycle data as of today" in
 * neutral grey and SUPPRESSED the 14-day warning — the failure disabled the
 * signal that exists to catch it (audit WK-020).
 *
 * These are behavioural assertions against the REAL page through the hook host
 * (lib/hook-host.ts): the feed strips are plain elements the page creates, so
 * their rendered text and their `role` are the observable contract. Nothing
 * here reads the source file.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { allText, createHookHost, findNode, installDomStub, nodeText, walk } from "../../lib/hook-host";
import { QueryParamsReader } from "../../lib/filter-query";

const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));
// The server's answer, swapped per test. Shape is getFeedStatus()'s return.
const feed = vi.hoisted(() => ({ payload: null as unknown }));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/eol",
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
}));

const USER = { email: "analyst@vmr.local", role: "Analyst" };
vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: USER, loaded: true }),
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
import EolPage from "./page";

const api = vi.mocked(fetchApi);
const mount = (): any => createHookHost(EolPage, {}, { seam: QueryParamsReader });

/** Frozen clock: the 14-day staleness window is read from `Date.now()`. */
const NOW = new Date("2026-09-26T12:00:00Z");
const DAY = 86400000;
const RUN = "lf_0123456789abcdef";
const iso = (daysAgo: number) => new Date(NOW.getTime() - daysAgo * DAY).toISOString();
/** What the page itself would print for a date, so assertions stay locale-proof. */
const day = (daysAgo: number) => new Date(NOW.getTime() - daysAgo * DAY).toLocaleDateString();

/** A clean per-product record, exactly as mergeProductStates persists it. */
function product(over: Record<string, unknown> = {}) {
  return { ok: true, rows: 4, writeFailures: 0, error: null, at: iso(0), lastSuccessAt: iso(0), runId: RUN, ...over };
}

async function pump(host: any, rounds = 14): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The page's live regions, in document order: the feed strips it announces. */
function liveRegions(host: any): Array<{ role: string; text: string }> {
  const out: Array<{ role: string; text: string }> = [];
  walk(host.tree(), (el) => {
    const role = el.props.role;
    if (role === "status" || role === "alert") out.push({ role: String(role), text: nodeText(el) });
    return undefined;
  });
  return out;
}
const liveText = (host: any): string => liveRegions(host).map((r) => r.text).join(" | ");
/** Everything the page actually paints, so an ABSENCE can be asserted too. */
const pageText = (host: any): string => allText(host.tree());

/** The page's own Refresh button — a manual re-read of the same endpoint. */
async function refresh(host: any): Promise<void> {
  const btn = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && typeof e.props.loading === "boolean");
  if (!btn) throw new Error("eol page: refresh button not found");
  (btn.props.onClick as () => void)();
  await pump(host);
}

beforeEach(() => {
  nav.url = "";
  nav.lastUrl = null;
  nav.sp = null;
  installDomStub();
  localStorage.clear();
  api.mockReset();
  feed.payload = null;
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/devices") return { devices: [] };
    if (p === "/lifecycle/summary") return { fleetPctEol: 12, meanDaysPastEol: 40, kevOnEol: 1, exceptionCoverage: 0.25, byState: { eol: 3 } };
    if (p.startsWith("/lifecycle/horizons")) return [];
    if (p === "/lifecycle/exceptions") return { exceptions: [] };
    if (p === "/lifecycle/feed") return feed.payload;
    return {};
  });
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
});

afterEach(() => {
  vi.useRealTimers();
});

describe("eol page shows the lifecycle feed's own verdict", () => {
  it("calls a degraded feed degraded even when its date is today's", async () => {
    // The whole point: `updatedAt` advanced (rows landed) while 2 of 3
    // products failed, so the date-only check reported this healthy.
    feed.payload = {
      updatedAt: iso(0),
      status: "degraded",
      detail: "12 added, 88 updated, 3 vendor-pinned, 0 disagreements; 2/3 products failed: debian, ubuntu",
      rows: 3412,
      products: {
        ubuntu: product({ ok: false, rows: 0, error: "v1 http 500, v0 http 500", lastSuccessAt: iso(30) }),
        debian: product({ ok: false, rows: 0, error: "v1 http 404, v0 http 404", lastSuccessAt: iso(45) }),
        rhel: product(),
      },
      staleProducts: ["debian", "ubuntu"],
      runId: RUN,
    };
    const host = mount();
    await pump(host);

    const live = liveRegions(host);
    expect(live.length).toBeGreaterThan(0);
    expect(live.every((r) => r.role === "status")).toBe(true);
    expect(liveText(host)).toContain("Lifecycle feed degraded");
    // The verdict is the server's own wording, not a second derivation.
    expect(liveText(host)).toContain("2/3 products failed: debian, ubuntu");
    // The affected families are named, with the date that IS current.
    expect(liveText(host)).toContain("debian, ubuntu");
    // The WORST family's date, since one named family at 30d and another at
    // 45d cannot be summarised as a single "last clean sync 30d".
    expect(liveText(host)).toContain(`oldest clean sync ${day(45)}`);
    // ...and a date-only "as of today" claim is never rendered for it.
    expect(pageText(host)).not.toContain("Lifecycle data as of");
  });

  it("names the affected products and their per-product cause when the run recorded no detail", async () => {
    feed.payload = {
      updatedAt: iso(0),
      status: "degraded",
      detail: null,
      rows: 3412,
      products: {
        ubuntu: product({ ok: false, rows: 0, writeFailures: 2, error: "v1 http 503, v0 http 503", lastSuccessAt: iso(60) }),
        debian: product({ ok: false, rows: 0, error: "v1 http 404, v0 http 404", lastSuccessAt: iso(20) }),
        rhel: product(),
      },
      staleProducts: [],
      runId: RUN,
    };
    const host = mount();
    await pump(host);

    expect(liveText(host)).toContain("Lifecycle feed degraded");
    // The cause is per-product (the summary line was not persisted here), so
    // an operator can act on it instead of guessing which family broke.
    expect(liveText(host)).toContain("v1 http 503, v0 http 503");
    expect(liveText(host)).toContain("debian, ubuntu");
    expect(liveText(host)).toContain("2 cycle writes failed");
    expect(pageText(host)).not.toContain("Lifecycle data as of");
  });

  it("replaces the generic staleness notice with per-family dates on a degraded feed", async () => {
    feed.payload = {
      updatedAt: iso(20),
      status: "degraded",
      detail: "3 added, 400 updated, 0 vendor-pinned, 0 disagreements; 1/2 products failed: sles",
      rows: 3412,
      products: {
        sles: product({ ok: false, rows: 0, error: "v1 http 500, v0 http 500", lastSuccessAt: iso(75) }),
        rhel: product({ at: iso(20), lastSuccessAt: iso(20) }),
      },
      staleProducts: ["sles"],
      runId: RUN,
    };
    const host = mount();
    await pump(host);

    expect(liveText(host)).toContain("Lifecycle feed degraded");
    expect(liveText(host)).toContain("sles");
    // "last successful sync" would call a FAILED pass successful; the honest
    // replacement is the family's own oldest clean sync.
    expect(liveText(host)).toContain(`oldest clean sync ${day(75)}`);
    expect(pageText(host)).not.toContain("last successful sync");
    expect(pageText(host)).not.toContain("Lifecycle data as of");
    expect(pageText(host)).not.toContain("may be stale");
  });

  it("renders a failed feed as an alert, never as a release count", async () => {
    feed.payload = {
      updatedAt: iso(40),
      status: "error",
      detail: "0 synced, 2 failed: v1 http 500, v0 http 500",
      rows: 0,
      products: {
        ubuntu: product({ ok: false, rows: 0, error: "v1 http 500, v0 http 500", lastSuccessAt: iso(40) }),
        debian: product({ ok: false, rows: 0, error: "v1 http 500, v0 http 500", lastSuccessAt: iso(40) }),
      },
      staleProducts: ["debian", "ubuntu"],
      runId: RUN,
    };
    const host = mount();
    await pump(host);

    const live = liveRegions(host);
    expect(live.length).toBeGreaterThan(0);
    // An error is a louder thing than a degraded one, and it is announced
    // assertively.
    expect(live.every((r) => r.role === "alert")).toBe(true);
    expect(liveText(host)).toContain("Lifecycle feed failed");
    expect(liveText(host)).toContain("0 synced, 2 failed: v1 http 500, v0 http 500");
    expect(liveText(host)).toContain("not verified");
    // "0 releases" was the old false claim: a failed feed is not an empty one.
    expect(pageText(host)).not.toMatch(/\b0 releases\b/);
    expect(pageText(host)).not.toContain("Lifecycle data as of");
  });

  it("makes no freshness claim at all when the feed recorded no status", async () => {
    // A pre-status install, a truncated setting, or a garbage value: the page
    // cannot tell which families are current, so it must not say it can.
    feed.payload = { updatedAt: iso(0), status: null, detail: null, rows: 12 };
    const host = mount();
    await pump(host);

    const live = liveRegions(host);
    expect(live.length).toBeGreaterThan(0);
    expect(live.every((r) => r.role === "status")).toBe(true);
    expect(liveText(host)).toContain("health unknown");
    expect(pageText(host)).not.toContain("Lifecycle data as of");
  });

  it("clears the degraded verdict once a clean run reports ok", async () => {
    feed.payload = {
      updatedAt: iso(0),
      status: "degraded",
      detail: "1/2 products failed: debian",
      rows: 3412,
      products: { debian: product({ ok: false, rows: 0, error: "v1 http 500, v0 http 500", lastSuccessAt: iso(30) }), rhel: product() },
      staleProducts: ["debian"],
      runId: RUN,
    };
    const host = mount();
    await pump(host);
    expect(liveText(host)).toContain("Lifecycle feed degraded");

    feed.payload = {
      updatedAt: iso(0),
      status: "ok",
      detail: "12 added, 88 updated, 0 vendor-pinned, 0 disagreements",
      rows: 3412,
      products: { debian: product(), rhel: product() },
      staleProducts: [],
      runId: "lf_beef0000deadbeef",
    };
    await refresh(host);

    // A verdict that outlived its run would be a new false all-clear in the
    // other direction.
    expect(pageText(host)).not.toContain("degraded");
    expect(liveRegions(host)).toEqual([]);
    expect(pageText(host)).toContain(`Lifecycle data as of ${day(0)} · 3412 releases`);
  });

  it("keeps the 14-day warning for a clean feed and names families with no clean sync", async () => {
    feed.payload = {
      updatedAt: iso(20),
      status: "ok",
      detail: "12 added, 88 updated, 0 vendor-pinned, 0 disagreements",
      rows: 3412,
      products: {
        ubuntu: product({ at: iso(20), lastSuccessAt: iso(20) }),
        arch: product({ ok: false, rows: 0, error: "v1 http 404, v0 http 404", at: iso(20), lastSuccessAt: iso(40) }),
      },
      staleProducts: ["arch"],
      runId: RUN,
    };
    const host = mount();
    await pump(host);

    // The date is still a real freshness claim for an `ok` pass, and the
    // staleness notice is still correct there.
    expect(pageText(host)).toContain(`Lifecycle data as of ${day(20)} · 3412 releases`);
    const live = liveRegions(host);
    expect(live.map((r) => r.role)).toEqual(["status", "status"]);
    expect(live[0].text).toContain("Lifecycle dates may be stale");
    expect(live[0].text).toContain(`last successful sync ${day(20)}`);
    // ...but a family that has not synced cleanly in 14 days is named, so a
    // clean run cannot vouch for rows it never touched.
    expect(live[1].text).toContain("arch");
  });
});
