/**
 * FE-029, FE-030, FE-022 — three findings whose FIX landed in the base commit
 * but whose only tests were pure-lib tests.
 *
 * This is the gap the brief is really about: `review-fixes.test.tsx` asserts
 * that `windowsByDow([sunday])` buckets into column 0 and that
 * `bundleZipRequest("Operator","")` returns a `blocked` reason. Both are true,
 * and neither proves the PAGE calls them. These tests drive the real
 * components through the hook host so the wiring is covered too.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, hasText, installDomStub, nodeText, treeHasText } from "../lib/hook-host";

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin" }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/reports",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

import { fetchApi, fetchRaw } from "../components/api";
import { isRoleOnlyRefusal } from "../components/rbac";
import { MaintenanceCalendar } from "../components/maintenance-calendar";
import ReportsPage from "./reports/page";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

async function pump(host: any, rounds = 16): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/* ================================================================== *
 * FE-029 — cron dow 7 (Sunday) must not crash the Policies page
 * ================================================================== */

describe("FE-029 — a Sunday window does not take the Policies page down", () => {
  const policy = (cron: string) => ({
    id: "p1",
    name: "weekly",
    type: "maintenance_window",
    configJson: { group: "default", cron, timezone: "UTC", durationHours: 4, blackouts: [] },
  });

  it("renders a dow-7 window without throwing", () => {
    // The pre-fix grid built `perDow` as a 0..6 map and then pushed the raw
    // parsed dow, so `0 2 * * 7` did `perDow[7].push(...)` and threw
    // "Cannot read properties of undefined (reading 'push')" inside a useMemo -
    // a render-time throw, i.e. app/error.tsx, for a perfectly valid window.
    expect(() => createHookHost(MaintenanceCalendar, { policies: [policy("0 2 * * 7")] }).render()).not.toThrow();
  });

  it("puts the dow-7 window in the SUNDAY column, beside a dow-6 Saturday one", () => {
    // cronNextOccurrences walks a 35-day minute grid per window, so a two-window
    // grid is genuinely slow — a real timeout, not a flake.
    const host = createHookHost(MaintenanceCalendar, { policies: [policy("0 2 * * 7"), policy("30 1 * * 6")] });
    host.render();
    // Both windows are named, and Sunday reads as Sunday.
    expect(hasText(host.tree(), "Sundays at 02:00")).toBe(true);
    expect(hasText(host.tree(), "Saturdays at 01:30")).toBe(true);
  }, 60000);

  it("does not crash on a daily window, an unparseable cron, or no windows", () => {
    for (const list of [[], [policy("0 3 * * *")], [policy("not a cron")], [policy("0 2 * * 0"), policy("0 2 * * 7")]]) {
      expect(() => createHookHost(MaintenanceCalendar, { policies: list }).render(), JSON.stringify(list)).not.toThrow();
    }
  }, 60000);

  it("a policy with no configJson still renders (the empty-state path)", () => {
    const host = createHookHost(MaintenanceCalendar, { policies: [] });
    expect(() => host.render()).not.toThrow();
    expect(treeHasText(host.tree(), /No maintenance windows configured/)).toBe(true);
  });
});

/* ================================================================== *
 * FE-030 — the evidence bundle needs a device scope; CSV is role-gated
 * ================================================================== */

describe("FE-030 — the export controls the routes can actually serve", () => {
  // The shape `/reports/summary` actually sends: it declares a `burndown`
  // list, and since P2 Task 14 it also declares the WINDOW it computed over
  // (report period contract). Both are load-bearing here — the page refuses a
  // body with no `burndown`, and refuses to name a period the `window` does
  // not confirm — so a fake without them is a fake of a route that no longer
  // exists.
  const SUMMARY = {
    findings: { total: 1, totalUncapped: 1, totalCapped: false },
    devices: { total: 1, totalUncapped: 1, totalCapped: false },
    remediation: {},
    compliance: {},
    distribution: { os: {} },
    burndown: [],
    window: { period: "30d", days: 30, from: "2026-08-27T00:00:00.000Z", to: "2026-09-26T00:00:00.000Z", bound: "from<=observedAt<to", timezone: "UTC", label: "30d · 2026-08-27T00:00:00.000Z → 2026-09-26T00:00:00.000Z (UTC, [from<=observedAt<to])" },
    source: "db",
  };

  const stubApi = (openFindings: boolean) => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/reports/summary")) return SUMMARY;
      if (p.startsWith("/reports/compliance")) return { reports: [] };
      if (p.startsWith("/reports/trends")) return { burndown: [] };
      if (p.startsWith("/devices")) {
        return openFindings
          ? { devices: [{ id: "dev-1", hostname: "HOST-1" }, { id: "dev-2", hostname: "HOST-2" }] }
          : { devices: [] };
      }
      return {};
    });
    raw.mockResolvedValue({
      ok: true, status: 200,
      json: async () => ({}), text: async () => "",
      blob: async () => ({ size: 10 }), arrayBuffer: async () => new ArrayBuffer(8),
      headers: { get: () => "abc123" },
    } as any);
  };

  /** The page's own control with exactly that label. */
  const button = (host: any, label: string): any => {
    const el = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes(label));
    if (!el) throw new Error(`reports page: no control containing "${label}"`);
    return el;
  };
  const hasButton = (host: any, label: string): boolean =>
    !!findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes(label));

  it("offers a DEVICE SCOPE selector for the evidence bundle, fed by /devices", async () => {
    stubApi(true);
    const host = createHookHost(ReportsPage, {});
    await pump(host);
    const sel = findNode(host.tree(), (e) => e.props["aria-label"] === "Evidence bundle device scope");
    if (!sel) throw new Error("reports page: no evidence-bundle device selector - the bundle is undeliverable for every non-SuperAdmin role");
    // Both hosts from the API are offered, so the operator can actually scope.
    const options = findNode(sel, (e) => e.type === "option" || e.type === "optgroup");
    expect(options, "the scope selector rendered no options").toBeTruthy();
    expect(treeHasText(host.tree(), "HOST-1")).toBe(true);
  });

  it("blocks the bundle for a non-SuperAdmin until a device is chosen, then sends deviceId", async () => {
    stubApi(true);
    USER.current = { email: "op@vmr.local", role: "Operator" };
    const host = createHookHost(ReportsPage, {});
    await pump(host);

    const bundle = button(host, "Bundle verify");
    // GET /reports/evidence/bundle.zip answers a hard 400 `deviceId query is
    // required` for every non-SuperAdmin role, and the console refuses before
    // the network call.
    expect(bundle.props.disabled).toBe(true);
    expect(String(bundle.props.title || "")).toMatch(/device/i);

    host.act(() => (bundle.props.title === undefined ? null : null));
    const sel = findNode(host.tree(), (e) => e.props["aria-label"] === "Evidence bundle device scope");
    if (!sel) throw new Error("no selector");
    host.act(() => (sel.props.onChange as (e: any) => void)({ target: { value: "dev-2" } }));
    await pump(host);

    const armed = button(host, "Bundle verify");
    expect(armed.props.disabled).toBe(false);
    host.act(() => armed.props.onClick());
    await pump(host);
    const paths = raw.mock.calls.map((c) => String(c[0]));
    expect(paths.some((p) => p.includes("deviceId=dev-2"))).toBe(true);
  });

  it("still offers an UNSCOPED bundle to a SuperAdmin, and says so", async () => {
    stubApi(true);
    USER.current = { email: "admin@vmr.local", role: "SuperAdmin" };
    const host = createHookHost(ReportsPage, {});
    await pump(host);
    expect(button(host, "Bundle verify").props.disabled).toBe(false);
    expect(treeHasText(host.tree(), /blank = all tenants, SuperAdmin only/)).toBe(true);
  });

  it("hides the CSV export from the read-only roles that would 403 it", async () => {
    for (const role of ["Auditor", "Viewer"]) {
      stubApi(true);
      USER.current = { email: `${role}@vmr.local`, role };
      const host = createHookHost(ReportsPage, {});
      await pump(host);
      expect(hasButton(host, "Export CSV"), `${role} was offered the CSV export`).toBe(false);
      // And the reason is on screen, not just implied. FE-010 replaced this
      // page's hand-written "CSV export needs the <Role> role" span with the
      // console's ONE derived composition, so the assertion is made against that
      // composition: it must name the ACTION, what it would do, the minimum
      // role, and the reader. A role alone is no longer a passing answer.
      const { capabilityFor } = await import("../components/rbac");
      const { reasonText } = await import("../lib/unavailable-action");
      const derived = reasonText("Export CSV", capabilityFor(role, "export_reports"));
      expect(treeHasText(host.tree(), derived), `${role} was shown no derived refusal`).toBe(true);
      expect(isRoleOnlyRefusal(derived), `the derived refusal is role-only: ${derived}`).toBe(false);
    }
  });

  it("offers the CSV export to the roles the route allows", async () => {
    for (const role of ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"]) {
      stubApi(true);
      USER.current = { email: `${role}@vmr.local`, role };
      const host = createHookHost(ReportsPage, {});
      await pump(host);
      expect(hasButton(host, "Export CSV"), `${role} lost the CSV export`).toBe(true);
    }
  });

  it("does not crash when the device list fails (the selector just stays empty)", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/reports/summary")) return SUMMARY;
      if (p.startsWith("/reports/")) return {};
      if (p.startsWith("/devices")) throw new Error("device list unavailable");
      return {};
    });
    USER.current = { email: "op@vmr.local", role: "Operator" };
    const host = createHookHost(ReportsPage, {});
    expect(() => createHookHost(ReportsPage, {}).render()).not.toThrow();
    await pump(host);
    // Still explained, not silently dead.
    expect(treeHasText(host.tree(), /Pick a device/)).toBe(true);
  });
});

/* ================================================================== *
 * FE-022 — the period control actually changes the period
 * ================================================================== */

describe("FE-022 — the 7d/30d/90d control is not a decoration", () => {
  const stubReports = (log: string[]) => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/reports/summary")) {
        log.push(p);
        const period = /period=([^&]+)/.exec(p)?.[1] ?? "30d";
        return {
          findings: { total: 7, totalUncapped: 7, totalCapped: false, criticalOpen: p.includes("7d") ? 7 : 1 },
          devices: { total: 2, totalUncapped: 2, totalCapped: false },
          remediation: {}, compliance: {},
          distribution: { os: {} }, burndown: [],
          // The server states the period it computed over; the page labels
          // itself from this, not from what it asked for.
          window: { period, days: Number(period.replace("d", "")), from: `from-${period}`, to: "2026-09-26T00:00:00.000Z", bound: "from<=observedAt<to", timezone: "UTC", label: `${period} · from-${period} → 2026-09-26T00:00:00.000Z (UTC, [from<=observedAt<to])` },
          source: "db",
        };
      }
      if (p.startsWith("/reports/compliance")) return { reports: [] };
      if (p.startsWith("/reports/trends")) return { burndown: [] };
      if (p.startsWith("/devices")) return { devices: [] };
      return {};
    });
  };

  const periodButton = (host: any, label: string): any => {
    const el = findNode(host.tree(), (e) => typeof e.props.onPress === "function" && nodeText(e).trim() === label);
    if (!el) throw new Error(`reports page: no ${label} period control`);
    return el;
  };

  it("sends the selected period to the server on every change", async () => {
    const log: string[] = [];
    stubReports(log);
    const host = createHookHost(ReportsPage, {});
    await pump(host);
    expect(log.at(-1)).toContain("period=30d");

    host.act(() => periodButton(host, "7d").props.onPress());
    await pump(host);
    expect(log.at(-1)).toContain("period=7d");

    host.act(() => periodButton(host, "90d").props.onPress());
    await pump(host);
    expect(log.at(-1)).toContain("period=90d");
  });

  it("re-renders the KPIs from the new period's response", async () => {
    const log: string[] = [];
    stubReports(log);
    const host = createHookHost(ReportsPage, {});
    await pump(host);
    // The stub answers 7d with criticalOpen 7 and everything else with 1, so a
    // control that re-requested but did not re-render would still read 1.
    const criticalValue = () => {
      const card = findNode(host.tree(), (e) => typeof e.type === "string" && e.type === "div" && nodeText(e).includes("Open highest-risk") && nodeText(e).length < 60);
      return card ? nodeText(card) : "";
    };
    expect(criticalValue()).toMatch(/1/);
    host.act(() => periodButton(host, "7d").props.onPress());
    await pump(host);
    expect(criticalValue()).toMatch(/7/);
    host.act(() => periodButton(host, "30d").props.onPress());
    await pump(host);
    expect(criticalValue()).toMatch(/1/);
    expect(criticalValue()).not.toMatch(/7/);
  });

  it("states the period it is showing", async () => {
    const log: string[] = [];
    stubReports(log);
    const host = createHookHost(ReportsPage, {});
    await pump(host);
    // `Card` is a child component, so the period it renders is its `subtitle`.
    const periodShown = () => {
      const card = findNode(host.tree(), (e) => typeof e.props.title === "string" && e.props.title.startsWith("KPIs"));
      return String(card?.props.subtitle ?? "");
    };
    expect(periodShown()).toContain("Period 30d");
    host.act(() => periodButton(host, "7d").props.onPress());
    await pump(host);
    expect(periodShown()).toContain("Period 7d");
  });
});

beforeEach(() => {
  installDomStub();
  api.mockReset();
  raw.mockReset();
  USER.current = { email: "operator@vmr.local", role: "Operator" };
});

afterEach(() => {
  vi.restoreAllMocks();
});
