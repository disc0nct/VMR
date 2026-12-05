/**
 * P2 batch — the badges, the copy, the gates and the honesty fixes
 * (FE-023 All-tab count, FE-018 queue toast, FE-017 policy copy,
 *  FE-020 CEF control + window label, FE-014 audit window boundary).
 *
 * Behavioural only, driven through the hook host against the REAL pages, and
 * every assertion is one the pre-fix code fails. `lib/hook-host.ts` is the
 * existing harness: it runs the real component with real hook semantics and
 * hands back the real element tree; child components (HeroUI, PopupToast) are
 * left unrendered, so where an assertion needs what a child WOULD render it
 * reads that child's props and says so.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Tabs } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../lib/hook-host";
import { MIN_ROLE_FOR, minRoleFor, roleCan } from "../components/rbac";

/* ------------------------------------------------------------------ *
 * Shared mocks
 * ------------------------------------------------------------------ */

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

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

import { fetchApi, fetchRaw } from "../components/api";
import RemediationsPage from "./remediations/page";
import PoliciesPage from "./policies/page";
import IntegrationsPage from "./integrations/page";
import AuditPage from "./audit/page";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

async function pump(host: any, rounds = 14): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  raw.mockReset();
  raw.mockResolvedValue({ ok: true, status: 200, json: async () => ({}), text: async () => "" } as any);
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    if (p === "/remediations/counts") return { counts: {}, total: 0 };
    if (p === "/remediations/digest") return null;
    if (p === "/devices") return { devices: [] };
    if (p === "/findings") return { findings: [] };
    if (p === "/settings") return { settings: {} };
    if (p === "/policies") return { policies: [] };
    return {};
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

/* ================================================================== *
 * FE-023 — the "All" tab badge is a server count, not the page window
 * ================================================================== */

describe("FE-023 — the All tab badge counts the queue, not the current page", () => {
  // The page's own status vocabulary (app/remediations/page.tsx STATUSES).
  const STATUSES = ["All", "pending_approval", "scheduled", "in_progress", "success", "verified", "failed", "verify_failed", "rolled_back", "rejected", "cancelled"];

  const fullTask = (id: string, status: string) => ({
    id, deviceId: "dev-1", action: "pkg_update", targetCve: "CVE-2026-0001",
    targetPkg: "pkg", status, createdAt: "2026-09-01T00:00:00.000Z", updatedAt: "2026-09-01T00:00:00.000Z",
  });

  /** `{ status: "Label (n)" }` for every status tab, read off the page's own Tabs. */
  const tabBadges = (host: any): Record<string, string> => {
    const out: Record<string, string> = {};
    walk(host.tree(), (el) => {
      const id = el.props.id;
      // Panels carry the same ids as their tabs; only the tab holds the badge.
      if (el.type === Tabs.Tab && typeof id === "string" && STATUSES.includes(id)) out[id] = nodeText(el);
      return undefined;
    });
    return out;
  };

  it("badges the server's exact total while the page window is smaller", async () => {
    // 15 tasks in the window (one page), 812 in the queue, 3 failed.
    const tasks = Array.from({ length: 15 }, (_, i) => fullTask(`t${i}`, "success"));
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) return { tasks, total: 812 };
      if (p === "/remediations/counts") return { counts: { success: 800, failed: 3, pending_approval: 9 }, total: 812 };
      if (p === "/remediations/digest") return null;
      if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-1" }] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      return {};
    });
    const host = createHookHost(RemediationsPage, {});
    await pump(host);

    const badges = tabBadges(host);
    // Every tab is a server-exact count now — no tab may read the 15-row page.
    expect(badges["All"], "All badge").toMatch(/\(812\)/);
    expect(badges["failed"], "failed badge").toMatch(/\(3\)/);
    expect(badges["All"]).not.toMatch(/\(15\)/);
  });

  it("falls back to the sum of per-status counts when the server omits total", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) return { tasks: [fullTask("t1", "success")], total: 1 };
      // An older backend: counts, no `total`.
      if (p === "/remediations/counts") return { counts: { success: 40, failed: 2 } };
      if (p === "/remediations/digest") return null;
      if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-1" }] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      return {};
    });
    const host = createHookHost(RemediationsPage, {});
    await pump(host);
    // 40 + 2, NOT the 1-row page window and NOT undefined.
    expect(tabBadges(host)["All"]).toMatch(/\(42\)/);
  });
});

/* ================================================================== *
 * FE-018 — the queue's action feedback is an announced live region
 * ================================================================== */

describe("FE-018 — queue action feedback is an announced live region", () => {
  /**
   * Press the row's real Approve control and return the page afterwards.
   *
   * The assertion has to be about the OUTCOME message, not merely "a
   * PopupToast exists somewhere": the page already used PopupToast for
   * auto-remediation notices, so a test that only looked for the component
   * passed while the queue's own message still went to a bare div. (It did,
   * on the first attempt at this test — see the revert proof in the report.)
   */
  const approveOne = async () => {
    api.mockReset();
    const task = {
      id: "t1", deviceId: "dev-1", action: "pkg_update", targetCve: "CVE-2026-0001",
      targetPkg: "pkg", status: "pending_approval", findingId: "f1",
      createdAt: "2026-09-01T00:00:00.000Z", updatedAt: "2026-09-01T00:00:00.000Z",
    };
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) return { tasks: [task], total: 1 };
      if (p === "/remediations/counts") return { counts: { pending_approval: 1 }, total: 1 };
      if (p === "/remediations/digest") return null;
      if (p.includes("/approve")) return { ok: true, task: { ...task, status: "scheduled" } };
      if (p === "/devices") return { devices: [{ id: "dev-1", hostname: "HOST-1" }] };
      if (p === "/findings") return { findings: [] };
      if (p === "/settings") return { settings: {} };
      if (p.includes("/manifest")) return {};
      return {};
    });
    const host = createHookHost(RemediationsPage, {});
    await pump(host);
    // The queue's row actions go through fetchRaw (gate refusals carry
    // fixPath, which the throwing helper would discard), so this has to be a
    // Response-like, not a parsed object.
    raw.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, task: { ...task, status: "scheduled" } }),
      text: async () => "",
    } as any);
    const btn = findNode(host.tree(), (e) => e.props["aria-label"] === "Approve" && typeof e.props.onClick === "function");
    if (!btn) throw new Error("remediations page: no row Approve control");
    host.act(() => (btn.props.onClick as () => void)());
    await pump(host);
    return host;
  };

  /** The messages currently handed to PopupToast elements. */
  const toastMessages = (host: any): string[] => {
    const out: string[] = [];
    walk(host.tree(), (el) => {
      if (String(el.type).includes("PopupToast") && typeof el.props.message === "string" && el.props.message) {
        out.push(el.props.message);
      }
      return undefined;
    });
    return out;
  };

  it("delivers the Approve outcome through PopupToast, the shared live region", async () => {
    const host = await approveOne();
    const messages = toastMessages(host);
    expect(messages.length, "no PopupToast carries the action outcome").toBeGreaterThan(0);
    expect(messages[messages.length - 1]).toMatch(/approved/i);
  });

  it("renders the outcome nowhere as raw unannounced text", async () => {
    const host = await approveOne();
    const messages = toastMessages(host);
    expect(messages.length).toBeGreaterThan(0);
    const message = messages[messages.length - 1];
    // The bespoke banner was a hand-positioned fixed div with no role. If the
    // outcome text is still some element's own text content, the queue is
    // still announcing nothing to a screen reader.
    const asRawText = findNode(host.tree(), (e) => nodeText(e).trim() === message.trim());
    // POSITIVE CONTROL for the search above, and it is the one this test was
    // missing. `toastMessages` above reads a PROP, so it proves the page
    // produced a message without proving anything about `nodeText` - and
    // `nodeText` answers "" for every component element the host never
    // rendered. A page that moved the outcome into such a component would make
    // the `null` below true for a reason that has nothing to do with the
    // bespoke banner. So: the SAME `nodeText`-driven `findNode`, in the SAME
    // tree, must be able to MATCH something. If it cannot, the absence it is
    // about to report proves nothing. (FE-041)
    const sample = (nodeText(host.tree()).match(/[A-Za-z][^\s][^\n]{6,}/) ?? [])[0];
    if (!sample) {
      throw new Error("the page painted no readable text, so an absence claim about it is vacuous");
    }
    const needle = sample.trim().slice(0, 12);
    expect(
      findNode(host.tree(), (e) => nodeText(e).includes(needle)),
      `the nodeText search could not match "${needle}" anywhere, so it cannot prove the outcome is absent`,
    ).toBeTruthy();
    expect(asRawText, "the outcome message is still rendered as a bare, unannounced element").toBeNull();
  });

  it("the shared toast really is a live region (rendered for real)", async () => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const React = await import("react");
    const { PopupToast } = await import("../components/toast");
    const ok = renderToStaticMarkup(React.createElement(PopupToast as any, { message: "Rollback dispatched" }));
    expect(ok).toContain('role="status"');
    expect(ok).toContain('aria-live="polite"');
    // Failures are announced assertively so they interrupt.
    const bad = renderToStaticMarkup(React.createElement(PopupToast as any, { message: "Rollback failed: 409" }));
    expect(bad).toContain('aria-live="assertive"');
  });
});

/* ================================================================== *
 * FE-017 — policy copy names the permission, not a stale role
 * ================================================================== */

describe("FE-017 — 'Requires X' copy is derived from the one permission table", () => {
  it("delete_policy is Operator+, so the copy must say Operator", () => {
    expect(roleCan("Operator", "delete_policy")).toBe(true);
    expect(minRoleFor("delete_policy")).toBe("Operator");
    // The string the page used to show an Operator was factually wrong.
    expect(minRoleFor("delete_policy")).not.toBe("SuperAdmin");
  });

  it("every entry's minimum role is a role that is actually allowed", () => {
    for (const [action, need] of Object.entries(MIN_ROLE_FOR)) {
      expect(roleCan(need, action), `${action} names ${need} but does not allow it`).toBe(true);
    }
    // An unknown action fails closed with the default, like the gate does.
    expect(minRoleFor("not_a_real_action")).toBe("Operator");
    expect(roleCan("SuperAdmin", "not_a_real_action")).toBe(false);
  });

  it("the Policies page never tells a permitted role it lacks the role", async () => {
    for (const role of ["Operator", "TenantAdmin", "SuperAdmin"]) {
      api.mockReset();
      api.mockImplementation(async (p: string) => (String(p) === "/policies" ? { policies: [{ id: "p1", name: "auto", type: "auto_remediate", enabled: true, configJson: {} }] } : {}));
      USER.current = { email: `${role}@vmr.local`, role };
      const host = createHookHost(PoliciesPage, {});
      await pump(host);
      // These roles CAN delete. Nothing on the page may claim otherwise.
      expect(treeHasText(host.tree(), /Requires SuperAdmin role/)).toBe(false);
    }
  });

  it("a role that genuinely cannot delete is told the real minimum", async () => {
    api.mockReset();
    api.mockImplementation(async (p: string) => (String(p) === "/policies" ? { policies: [] } : {}));
    USER.current = { email: "analyst@vmr.local", role: "Analyst" };
    const host = createHookHost(PoliciesPage, {});
    await pump(host);
    expect(roleCan("Analyst", "delete_policy")).toBe(false);
    expect(treeHasText(host.tree(), /Requires the Operator role/)).toBe(true);
  });
});

/* ================================================================== *
 * FE-020 — the CEF control survives a clean fleet; the label stops lying
 * ================================================================== */

describe("FE-020 — Test CEF Dispatch is reachable on a clean fleet", () => {
  const hasCefButton = (host: any): boolean => {
    const el = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes("Test CEF Dispatch"));
    return !!el;
  };

  it("is offered when there are NO open findings (the synthetic-probe path)", async () => {
    api.mockReset();
    api.mockImplementation(async (p: string) => {
      if (String(p).startsWith("/findings")) return { findings: [] };
      if (String(p).startsWith("/integrations/dispatches")) return { dispatches: [], total: 0 };
      if (String(p) === "/settings") return { settings: {} };
      return {};
    });
    const host = createHookHost(IntegrationsPage, {});
    await pump(host);
    // It used to be inside `{openFindings.length > 0 && ...}`, so on a clean
    // fleet the only way to smoke-test the SIEM link simply vanished.
    expect(hasCefButton(host), "Test CEF Dispatch vanished on a fleet with no open findings").toBe(true);
    expect(treeHasText(host.tree(), /synthetic probe/i)).toBe(true);
  });

  it("is still offered when open findings exist", async () => {
    api.mockReset();
    api.mockImplementation(async (p: string) => {
      if (String(p).startsWith("/findings")) return { findings: [{ id: "f1", status: "open", riskScore: 90, vulnerability: { cveId: "CVE-2026-1" } }] };
      if (String(p).startsWith("/integrations/dispatches")) return { dispatches: [], total: 0 };
      if (String(p) === "/settings") return { settings: {} };
      return {};
    });
    const host = createHookHost(IntegrationsPage, {});
    await pump(host);
    expect(hasCefButton(host)).toBe(true);
  });

  it("a full window is labelled as a window, not as a fleet total", async () => {
    const rows = Array.from({ length: 5 }, (_, i) => ({ id: `d${i}`, provider: "wazuh", url: "", ok: true, at: "2026-09-01T00:00:00.000Z" }));
    api.mockReset();
    api.mockImplementation(async (p: string) => {
      if (String(p).startsWith("/integrations/dispatches")) return { dispatches: rows, total: rows.length };
      if (String(p).startsWith("/findings")) return { findings: [] };
      if (String(p) === "/settings") return { settings: {} };
      return {};
    });
    const host = createHookHost(IntegrationsPage, {});
    await pump(host);
    // "5 shown • total 5" reads like 5-of-everything. The server's `total` is
    // the WINDOW it just sent (routes answer `total: logs.length`), so the page
    // must not present it as a fleet total.
    expect(treeHasText(host.tree(), /total 5/)).toBe(false);
    expect(treeHasText(host.tree(), /5 most recent shown/)).toBe(true);
    expect(treeHasText(host.tree(), /older dispatches are not listed/)).toBe(true);
  });
});

/* ================================================================== *
 * FE-014 — the audit page's boundary is the SERVER's page, stated exactly
 *
 * Re-specified by P2 Task 9. These three assertions were about the 500-row
 * client window this page used to download and filter itself: they demanded
 * the copy say "3,710 older events are not searched here" and that an empty
 * search result warn the operator the older events "were never fetched". Both
 * claims became FALSE the moment the filters moved to the server — the search
 * does reach every event, so warning about unsearched events would be a lie in
 * the other direction. The intent is unchanged and still asserted: the page's
 * numbers come from the server's exact total, and a filtered-to-empty result
 * never reads as "this never happened". The exhaustive paging/debounce/pin
 * coverage lives in app/audit/audit-paging.test.tsx.
 * ================================================================== */

describe("FE-014 — the audit page surfaces the server total and the page edge", () => {
  const auditEvents = (n: number) =>
    Array.from({ length: n }, (_, i) => ({
      id: `e${i}`,
      action: "finding.triaged",
      actorId: `user-${i}`,
      targetType: "finding",
      targetId: `f${i}`,
      createdAt: new Date(Date.UTC(2026, 8, 25 - (i % 20), 12, 0, 0)).toISOString(),
    }));

  const serve = (events: unknown[], total: number, extra: Record<string, unknown> = {}) => {
    api.mockReset();
    api.mockImplementation(async (p: string) => {
      if (String(p).startsWith("/audit")) {
        return { events, total, chainValid: true, chainValidOf: "page", chainScope: "window", asOf: "2026-09-25T12:00:00.000Z", ...extra };
      }
      if (String(p) === "/settings") return { settings: {} };
      return {};
    });
  };

  it("states the server's exact total, not the length of the page it holds", async () => {
    serve(auditEvents(20), 4210);
    const host = createHookHost(AuditPage, {});
    await pump(host);
    expect(treeHasText(host.tree(), /Showing 1-20 of 4,210 events/)).toBe(true);
    expect(treeHasText(host.tree(), /4,190 more on later pages/)).toBe(true);
    // The old window copy is gone for good: the console holds one page, and the
    // server filters the whole ledger.
    expect(treeHasText(host.tree(), /older event\(s\) are not searched here/)).toBe(false);
  });

  it("does NOT claim more pages than the server says exist", async () => {
    serve(auditEvents(12), 12);
    const host = createHookHost(AuditPage, {});
    await pump(host);
    expect(treeHasText(host.tree(), /Showing 1-12 of 12 events/)).toBe(true);
    expect(treeHasText(host.tree(), /more on later pages/)).toBe(false);
    expect(treeHasText(host.tree(), /not searched here/)).toBe(false);
  });

  it("a search that finds nothing is scoped by what the server actually read", async () => {
    serve([], 0, { chainValid: null, chainValidOf: "none", chainScope: "filtered", searchFields: ["action", "targetType", "targetId", "actorId"] });
    const host = createHookHost(AuditPage, {});
    await pump(host);

    // Type a search that matches nothing in the ledger.
    const search = findNode(host.tree(), (e) => typeof e.props.onChange === "function" && e.props.name === "audit-search");
    if (!search) throw new Error("audit page: search control not found");
    host.act(() => (search.props.onChange as (v: string) => void)("zzz-no-such-actor"));
    await pump(host);
    // Let the shared debounce commit, then re-read the tree. This file runs on
    // real timers (it has no fake-timer block), so wait out the interval.
    await new Promise((resolve) => setTimeout(resolve, 400));
    await pump(host);

    // The old copy was "No events match the current search / date filters." —
    // a false negative on the audit record, next to a CHAIN VALID badge.
    // `EmptyState` is a child component, so the copy under test is the
    // `description` prop it renders.
    const empty = findNode(host.tree(), (e) => typeof e.props.description === "string" && e.props.title === "No audit events");
    if (!empty) throw new Error("audit page: no empty state rendered");
    const copy = String(empty.props.description);
    expect(copy).not.toMatch(/No events match the current search \/ date filters\./);
    // What it says instead is the honest scope: the server searched the whole
    // log for this filter, AND it does not read the event payload text - so a
    // payload-only term is a real limitation, named rather than hidden.
    expect(copy).toMatch(/searched the whole log/);
    expect(copy).toMatch(/does not read the event payload text/);
  });
});
