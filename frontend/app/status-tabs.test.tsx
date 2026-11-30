/**
 * P2 Task 5 - the console's status tab strips, and the ONE status vocabulary.
 *
 * Three defects, all of which a test that only asked "are the right tabs
 * shown?" would have passed straight over:
 *
 *  1. THE LISTS DRIFTED. `app/devices/[id]/page.tsx` offered SIX of the ten
 *     finding statuses, so on the device page a finding that was
 *     `in_progress`, `remediation_approved`, `false_positive` or
 *     `risk_accepted` could not be isolated AT ALL - the row was there under
 *     "All" and under no tab. `app/findings/page.tsx` was missing
 *     `remediation_approved`. Both now derive from
 *     `lib/finding-status.ts`, which imports `backend/src/lib/statuses.ts`.
 *  2. NO OVERFLOW REGION on the findings and remediation strips. Nine and
 *     eleven `whitespace-nowrap` tabs cannot shrink, so the tails were pushed
 *     off the card at tablet/mobile widths. The remediations page even said so
 *     in a comment ("11 tabs must fit the card width or Cancelled scrolls out
 *     of view") and shipped it anyway. The device page already had the region
 *     (FE-C006); these did not.
 *  3. `?status=verified` LEFT THE STRIP WITH NOTHING SELECTED. The URL parser
 *     whitelisted the raw value while the strip rendered the canonical tab, so
 *     a bookmarked legacy link filtered the table with no tab highlighted -
 *     which reads as "the filter is on but broken".
 *
 * WHY A HOOK HOST: this workspace runs vitest in `node` - no jsdom, no
 * happy-dom, no @testing-library. `lib/hook-host.ts` runs the REAL page
 * components with REAL hook semantics and hands back the real element tree, so
 * everything below is read off what the page actually produced. See that file
 * for exactly what it does and does not reproduce. Nothing here greps a source
 * file: a substring match over a page's bytes proves the page once contained
 * the text, which is how `components/review-fixes.test.tsx` ended up ~60%
 * unfalsifiable.
 *
 * THE VACUITY TRAP, AND HOW EACH TEST DODGES IT
 * ---------------------------------------------
 * "The right tabs are shown" is satisfied by a component that rendered NOTHING.
 * So every case starts with `assertStripIsRendered`, which establishes four
 * positive controls before a single claim is made: the tab LIST exists at the
 * expected aria-label, it holds more than zero tabs, the "All" tab is among
 * them and renders the exact text "All", and an UNRELATED known control from
 * the same page is in the tree (so "the page rendered" is never quietly
 * standing in for "the strip rendered"). The reachability cases then name the
 * four statuses that were missing, which is a claim about a non-empty set and
 * cannot be satisfied by an empty render.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ListBox, Tabs } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, walk } from "../lib/hook-host";
import { QueryParamsReader } from "../lib/filter-query";
import {
  FINDING_OPERATOR_CLOSED,
  FINDING_STATUS_ALL,
  FINDING_STATUS_TABS,
  FINDING_STATUSES,
  FINDING_VERIFIED,
  findingStatusRequestParam,
  findingStatusSelectionFrom,
  isSettledFindingStatus,
} from "../lib/finding-status";
// The SERVER's definition, read directly. The tests below compare the console's
// derivation against THIS, not against a list typed out here - a copy in the
// test would be a sixth copy of the vocabulary and would drift silently.
import {
  FINDING_OPERATOR_CLOSED as SERVER_FINDING_OPERATOR_CLOSED,
  FINDING_SETTLED as SERVER_FINDING_SETTLED,
  FINDING_STATUSES as SERVER_FINDING_STATUSES,
  FINDING_VERIFIED as SERVER_FINDING_VERIFIED,
} from "../../backend/src/lib/statuses";

/* ------------------------------------------------------------------ mocks */

const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/findings",
  useParams: () => ({ id: "dev-1" }),
  // Stable identity between navigations, a new object per navigation - the
  // contract QueryParamsReader's effect deps rely on.
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
}));

vi.mock("../components/auth", () => ({
  useAuth: () => ({ user: { email: "operator@vmr.local", role: "SuperAdmin" }, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../components/page-context", () => ({
  useSetPageContext: () => {},
  useRegisterAiActions: () => {},
  useAiActionRegistry: () => ({ actions: [], run: () => {} }),
}));

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../components/api";
import FindingsPage from "./findings/page";
import RemediationsPage from "./remediations/page";
import DevicePage from "./devices/[id]/page";

const api = vi.mocked(fetchApi);

/* ---------------------------------------------------------------- helpers */

const mountFindings = (): any => createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
const mountRemediations = (): any => createHookHost(RemediationsPage, {}, { seam: QueryParamsReader });
const mountDevice = (): any => createHookHost(DevicePage, {});

/** Drain the microtask queue the mocked fetch resolves on, then repaint. */
async function pump(host: any, rounds = 10): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** ancestor chain of `from`, inclusive of its own parent upward. */
function parentsOf(tree: unknown, from: any): any[] {
  const parents = new Map<any, any>();
  walk(tree, (el, parent) => { parents.set(el, parent); return undefined; });
  const out: any[] = [];
  for (let cur = parents.get(from) ?? null; cur; cur = parents.get(cur) ?? null) out.push(cur);
  return out;
}

/** The status strip's own `Tabs.List`, addressed by the label it renders with. */
function statusList(host: any, listLabel = "Status"): any {
  const list = findNode(host.tree(), (e) => e.type === Tabs.List && e.props["aria-label"] === listLabel);
  if (!list) throw new Error(`no "${listLabel}" tab list in the rendered tree`);
  return list;
}

/** The `Tabs` that owns a list - the element carrying selectedKey/onSelectionChange. */
function tabsOf(host: any, listLabel = "Status"): any {
  const list = statusList(host, listLabel);
  const owner = parentsOf(host.tree(), list).find((a) => a.type === Tabs);
  if (!owner) throw new Error(`the "${listLabel}" tab list is not inside a <Tabs>`);
  return owner;
}

const tabsIn = (list: any): any[] => {
  const out: any[] = [];
  walk(list, (el) => { if (el.type === Tabs.Tab) out.push(el); return undefined; });
  return out;
};

/** The tab ids the strip actually rendered, in render order. */
const renderedTabIds = (list: any): string[] => tabsIn(list).map((t) => String(t.props.id));

/** An unrelated, stable control on the same page - the "the page rendered" control. */
function unrelatedControl(host: any, page: string): boolean {
  if (page === "remediations") {
    return !!findNode(host.tree(), (e) => e.props["aria-label"] === "Toggle auto-remediation");
  }
  return !!findNode(host.tree(), (e) => e.props["aria-label"] === "Risk min");
}

/**
 * THE POSITIVE CONTROL. Four claims, all of which the pre-fix pages pass and a
 * page that rendered nothing at all does not. Call this first in every case.
 */
function assertStripIsRendered(host: any, page: string, listLabel = "Status"): any {
  const list = statusList(host, listLabel);
  const tabs = tabsIn(list);
  expect(tabs.length, `${page}: the status strip rendered no tabs at all`).toBeGreaterThan(0);

  const all = tabs.find((t) => t.props.id === FINDING_STATUS_ALL);
  expect(all, `${page}: the strip has no "${FINDING_STATUS_ALL}" tab`).toBeTruthy();
  expect(nodeText(all).trim(), `${page}: the "${FINDING_STATUS_ALL}" tab does not read "${FINDING_STATUS_ALL}"`).toBe(FINDING_STATUS_ALL);

  expect(unrelatedControl(host, page), `${page}: an unrelated known control is missing, so "the page rendered" cannot be distinguished from "the strip rendered"`).toBe(true);
  return list;
}

/** Drive a tab the way a click would: the strip's own onSelectionChange. */
const selectTab = (host: any, id: string, listLabel = "Status"): void => {
  const tabs = tabsOf(host, listLabel);
  host.act(() => (tabs.props.onSelectionChange as (k: unknown) => void)(id));
};

/** The `status` the page last put on the wire, or null when it sent none. */
const sentStatus = (): string | null => {
  const urls = api.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/findings?"));
  const last = urls[urls.length - 1];
  return last ? new URLSearchParams(last.slice("/findings?".length)).get("status") : null;
};
const lastFindingsUrl = (): string => {
  const urls = api.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/findings?"));
  return urls[urls.length - 1] ?? "";
};

/* ------------------------------------------------------------------ setup */

beforeEach(() => {
  nav.url = "";
  nav.lastUrl = null;
  nav.sp = null;
  installDomStub();
  api.mockReset();
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/findings?")) return { findings: [], total: 0 };
    if (p === "/remediations/counts") return { total: 0, counts: {} };
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    if (p === "/devices") return { devices: [] };
    if (p.startsWith("/devices/")) return { device: { id: "dev-1", hostname: "dev-1", os: "linux", osVersion: "1", arch: "x86_64", criticality: 3, group: "g", lastSeen: "2026-09-01T00:00:00.000Z" }, findings: [], tasks: [], posture: [] };
    if (p === "/remediations/digest") return null;
    return {};
  });
  localStorage.clear();
});

afterEach(() => {
  vi.useRealTimers();
});

/* ===================================================================== *
 * 1. The vocabulary itself: ONE definition, and a derivation of it.
 * ===================================================================== */

describe("the console's finding-status vocabulary is DERIVED, not restated", () => {
  it("re-exports the server's arrays by identity, so there is one definition", () => {
    // `toBe` is the assertion that matters: a COPY of the array in the console
    // would satisfy every set-comparison below while being free to drift, which
    // is the whole failure this file exists to prevent.
    expect(FINDING_STATUSES).toBe(SERVER_FINDING_STATUSES);
    expect(FINDING_VERIFIED).toBe(SERVER_FINDING_VERIFIED);
    expect(FINDING_OPERATOR_CLOSED).toBe(SERVER_FINDING_OPERATOR_CLOSED);
  });

  it("derives every tab id from the server's vocabulary - no invented, no missing", () => {
    // BOTH directions, because each alone has a vacuous pass: a tab list of
    // ["All"] passes "contains all of FINDING_STATUSES"? no - but a tab list
    // that was simply FINDING_STATUSES would pass "no invented" while rendering
    // two identical Verified tables.
    for (const id of FINDING_STATUS_TABS) {
      expect(SERVER_FINDING_STATUSES, `tab "${id}" is not a status the server can return`).toContain(id);
    }
    for (const s of SERVER_FINDING_STATUSES) {
      // The verified class collapses to one tab, so its non-canonical members
      // are the ONLY legitimate omissions.
      if (!SERVER_FINDING_VERIFIED.includes(s)) {
        expect(FINDING_STATUS_TABS, `status "${s}" is filterable on the server but has no tab`).toContain(s);
      }
    }
  });

  it("keeps the derivation non-trivial, so a collapsed list cannot pass as derived", () => {
    // A derivation that returned one entry would satisfy both loops above. The
    // server has ten statuses; a tab list materially shorter than that is a bug
    // wearing the same shape as a correct answer.
    expect(FINDING_STATUS_TABS.length).toBeGreaterThanOrEqual(SERVER_FINDING_STATUSES.length - SERVER_FINDING_VERIFIED.length);
    expect(FINDING_STATUS_TABS.length).toBeGreaterThan(1);
  });

  it("collapses the verified alias class to ONE tab, the canonical spelling", () => {
    // The server answers status=verified AND status=verified_fixed with the same
    // IN-clause, so two tabs would be two identical tables. AGENTS.md names
    // `verified` the LEGACY alias of `verified_fixed`.
    const inClass = FINDING_STATUS_TABS.filter((s) => SERVER_FINDING_VERIFIED.includes(s));
    expect(inClass).toEqual([SERVER_FINDING_VERIFIED[0]]);
  });

  it("never turns a junk or absent ?status= into a request the server must answer", () => {
    for (const raw of [null, "", "not_a_status", "All"]) {
      expect(findingStatusRequestParam(findingStatusSelectionFrom(raw))).toBeNull();
    }
  });

  it("canonicalises the legacy alias instead of dropping the deep link", () => {
    for (const alias of SERVER_FINDING_VERIFIED) {
      const selection = findingStatusSelectionFrom(alias);
      // The selection MUST name a tab that is actually rendered, or the strip
      // highlights nothing while the table is filtered.
      expect(FINDING_STATUS_TABS).toContain(selection);
    }
  });
});

/* ===================================================================== *
 * 2. What each strip RENDERS - read off the real element tree.
 * ===================================================================== */

describe("findings strip - every status the server can return is filterable", () => {
  it("renders exactly the derived tabs plus All", async () => {
    const host = mountFindings();
    await pump(host);
    const list = assertStripIsRendered(host, "findings");

    expect(renderedTabIds(list)).toEqual([FINDING_STATUS_ALL, ...FINDING_STATUS_TABS]);
  });

  it("reaches the statuses the hand-written list omitted", async () => {
    const host = mountFindings();
    await pump(host);
    const list = assertStripIsRendered(host, "findings");
    const ids = renderedTabIds(list);

    // `remediation_approved` was absent from the old nine-tab list: a real
    // lifecycle state an analyst could not filter to from the main queue.
    for (const s of ["in_progress", "remediation_approved", "false_positive", "risk_accepted"]) {
      expect(ids, `"${s}" is not a tab on the findings strip`).toContain(s);
    }
  });

  it("offers the verified filter ONCE, under its canonical spelling", async () => {
    const host = mountFindings();
    await pump(host);
    const list = assertStripIsRendered(host, "findings");
    const inClass = renderedTabIds(list).filter((s) => SERVER_FINDING_VERIFIED.includes(s));
    // Counting alone is not enough, and the reason is a test that WAS green for
    // the wrong reason: the pre-fix strip offered the LEGACY spelling, so "one
    // tab from the class" passed while the canonical tab - the one AGENTS.md
    // names and the one the server's IN-clause is written around - was the one
    // missing. Name it, or the assertion has a hole the exact size of the bug.
    expect(inClass, "the strip does not offer exactly the canonical verified tab").toEqual([SERVER_FINDING_VERIFIED[0]]);
  });
});

describe("device strip - the four statuses this page could not isolate at all", () => {
  it("renders exactly the derived tabs plus All", async () => {
    const host = mountDevice();
    await pump(host);
    const list = assertStripIsRendered(host, "device");

    expect(renderedTabIds(list)).toEqual([FINDING_STATUS_ALL, ...FINDING_STATUS_TABS]);
  });

  it("reaches the four statuses the six-item list left out", async () => {
    const host = mountDevice();
    await pump(host);
    const list = assertStripIsRendered(host, "device");
    const ids = renderedTabIds(list);

    // The regression this file exists for: on the DEVICE page these four had
    // no tab, so an operator triaging a host could not look at its in-progress
    // or false-positive findings without going to /findings.
    for (const s of ["in_progress", "remediation_approved", "false_positive", "risk_accepted"]) {
      expect(ids, `"${s}" is not a tab on the device strip`).toContain(s);
    }
  });
});

describe("remediation queue strip - task statuses, and every one of them", () => {
  it("renders every task status it filters on, labelled", async () => {
    const host = mountRemediations();
    await pump(host);
    const list = assertStripIsRendered(host, "remediations", "Status filter");
    const ids = renderedTabIds(list);

    // Not the finding vocabulary: this is RemediationTask.status. The case is
    // here because this strip had the WORST reachability defect of the three -
    // eleven tabs and no overflow region at all.
    for (const s of ["All", "pending_approval", "scheduled", "in_progress", "success", "verified", "failed", "verify_failed", "rolled_back", "rejected", "cancelled"]) {
      expect(ids, `"${s}" is not a tab on the remediation queue strip`).toContain(s);
    }
    expect(ids.length).toBe(11);
  });
});

/* ===================================================================== *
 * 3. The overflow region - the actual P2 Task 5 defect.
 * ===================================================================== */

describe("every status strip is inside a keyboard-reachable horizontal-scroll region", () => {
  const CASES = [
    { page: "findings", mount: mountFindings, listLabel: "Status" },
    { page: "remediations", mount: mountRemediations, listLabel: "Status filter" },
    { page: "device", mount: mountDevice, listLabel: "Status" },
  ];

  for (const c of CASES) {
    it(`${c.page}: a shrinking ancestor plus a focusable, named scroll region`, async () => {
      const host = c.mount();
      await pump(host);
      const list = assertStripIsRendered(host, c.page, c.listLabel);
      const chain = parentsOf(host.tree(), list);

      // A `whitespace-nowrap` tab cannot shrink, so a strip with no overflow
      // region silently pushes its tail off the card. The scroll container has
      // to be an ANCESTOR of the list, not a sibling.
      const region = chain.find(
        (a) => typeof a.props.className === "string" && /\boverflow-x-(auto|scroll)\b/.test(a.props.className),
      );
      expect(region, `${c.page}: the status strip has no horizontal-scroll region`).toBeTruthy();

      // Without min-w-0 somewhere above it, the column cannot give up space and
      // the whole filter bar goes off the card instead of the tabs scrolling.
      expect(
        chain.some((a) => typeof a.props.className === "string" && /\bmin-w-0\b/.test(a.props.className)),
        `${c.page}: nothing above the strip can shrink, so the scroll region can never engage`,
      ).toBe(true);

      // A scrollable region that is not focusable is unreachable by keyboard:
      // only the tabs inside take focus, and a tab scrolled out of view cannot
      // be scrolled TO without a focusable ancestor.
      expect(
        typeof region.props.tabIndex === "number",
        `${c.page}: the scroll region is not focusable, so a keyboard user cannot scroll it`,
      ).toBe(true);

      // ...and an unnamed focusable region is a keyboard trap with no idea what
      // it is. The name is asserted, not assumed.
      expect(
        String(region.props["aria-label"] ?? "").length,
        `${c.page}: the focusable scroll region has no accessible name`,
      ).toBeGreaterThan(0);
    });
  }
});

/* ===================================================================== *
 * 4. Selecting a tab actually filters - the strip is not decorative.
 * ===================================================================== */

describe("selecting a status tab drives the request", () => {
  it("sends the tab id over the wire, for the tab that was selected", async () => {
    const host = mountFindings();
    await pump(host);
    assertStripIsRendered(host, "findings");
    expect(sentStatus(), "the page opened with a status filter already applied").toBeNull();

    selectTab(host, "false_positive");
    await pump(host);

    expect(String(tabsOf(host).props.selectedKey)).toBe("false_positive");
    expect(sentStatus()).toBe("false_positive");
    // The row set for a closed status is HIDDEN by the server unless asked for,
    // so a tab that does not send this answers with an empty table that looks
    // like "this host has no false positives".
    expect(lastFindingsUrl(), "a closed status was selected without includeDismissed").toContain("includeDismissed=true");
  });

  it("asks for the hidden rows for EVERY operator-closed status, not just one", async () => {
    for (const closed of SERVER_FINDING_OPERATOR_CLOSED) {
      api.mockClear();
      const host = mountFindings();
      await pump(host);
      assertStripIsRendered(host, "findings");
      selectTab(host, closed);
      await pump(host);
      expect(lastFindingsUrl(), `"${closed}" was selected without includeDismissed`).toContain("includeDismissed=true");
    }
  });

  it("asks the device page for the hidden rows for EVERY operator-closed status", async () => {
    // The device page named only `dismissed`, so the other two closed statuses
    // would have been filtered with the server's default - which EXCLUDES them.
    for (const closed of SERVER_FINDING_OPERATOR_CLOSED) {
      api.mockClear();
      const host = mountDevice();
      await pump(host);
      assertStripIsRendered(host, "device");
      selectTab(host, closed);
      await pump(host);
      expect(sentStatus(), `the device page did not filter by "${closed}"`).toBe(closed);
      expect(lastFindingsUrl(), `the device page sent no includeDismissed for "${closed}"`).toContain("includeDismissed=true");
    }
  });

  it("?status=verified selects a tab that EXISTS, instead of highlighting nothing", async () => {
    // The pre-fix parser whitelisted the raw value, so this bookmarked link left
    // selectedKey pointing at a tab the strip never rendered: the table was
    // filtered and the strip showed no selection at all.
    nav.url = "status=verified";
    const host = mountFindings();
    await pump(host);
    const list = assertStripIsRendered(host, "findings");

    const selected = String(tabsOf(host).props.selectedKey);
    expect(renderedTabIds(list), "the selected key names no rendered tab").toContain(selected);
    expect(sentStatus()).toBe(SERVER_FINDING_VERIFIED[0]);
  });

  it("?status=<junk> selects All and filters nothing, rather than filtering to it", async () => {
    nav.url = "status=not_a_status";
    const host = mountFindings();
    await pump(host);
    const list = assertStripIsRendered(host, "findings");

    expect(String(tabsOf(host).props.selectedKey)).toBe(FINDING_STATUS_ALL);
    expect(renderedTabIds(list)).toContain(FINDING_STATUS_ALL);
    expect(sentStatus()).toBeNull();
  });
});

/* ===================================================================== *
 * 5. The "is this finding still worth working?" predicate.
 *    Two hand-typed arrays answered this on the pages, and one was wrong.
 * ===================================================================== */

describe("the settled predicate is the server's FINDING_SETTLED, not a copy", () => {
  it("classifies every status in the vocabulary the way the server does", () => {
    // Both directions over the whole vocabulary. A one-sided check passes for a
    // predicate that returns false for everything, which is the shape a
    // "did the import silently give me an empty array" bug takes.
    for (const s of SERVER_FINDING_STATUSES) {
      expect(isSettledFindingStatus(s), `"${s}" was not classified`).toBe(SERVER_FINDING_SETTLED.includes(s));
    }
    expect(isSettledFindingStatus("not_a_status")).toBe(false);
  });

  it("treats every operator-closed status as settled - the drift the copies had", () => {
    // The device page's remediation dropdown excluded only `dismissed`, so a
    // `false_positive` or `risk_accepted` finding was offered as something to
    // patch on the host. Both are operator decisions the server will honour by
    // REFUSING the task, so the offer could only produce a failing task.
    for (const closed of SERVER_FINDING_OPERATOR_CLOSED) {
      expect(isSettledFindingStatus(closed), `"${closed}" was offered as a remediation target`).toBe(true);
    }
  });

  it("keeps a rolled-back finding actionable, which is why the server excludes it", () => {
    // `rolled_back` is a TASK status; the server sets the finding back to
    // `open`, so it must keep counting as open. This is the documented reason
    // FINDING_SETTLED is not "everything done-looking", and it is the reason a
    // hand-typed list here would have been tempting and wrong.
    expect(SERVER_FINDING_SETTLED).not.toContain("rolled_back");
    expect(isSettledFindingStatus("rolled_back")).toBe(false);
  });
});

/* ===================================================================== *
 * 6. The drift that was a real BUG, not just a duplicate: the device
 *    page offered closed findings as remediation targets.
 * ===================================================================== */

/** One device finding, shaped as the page's list endpoint returns it. */
const deviceFinding = (id: string, status: string) => ({
  id,
  deviceId: "dev-1",
  status,
  riskScore: 70,
  firstSeen: "2026-01-01T00:00:00.000Z",
  lastSeen: "2026-01-02T00:00:00.000Z",
  device: { hostname: "dev-1", os: "linux", osBuild: "1" },
  vulnerability: { cveId: `CVE-2026-${id.toUpperCase()}`, severity: "high" },
  evidenceJson: { software: { name: `pkg-${id}`, version: "1.0" } },
});

/** The texts of the "pick which finding to remediate" options on screen. */
const remediationOptionTexts = (host: any): string[] => {
  const out: string[] = [];
  walk(host.tree(), (el) => {
    if (el.type === ListBox.Item) out.push(String(el.props.textValue ?? nodeText(el)));
    return undefined;
  });
  return out.filter((t) => t.includes("CVE-2026-"));
};

describe("the device page does not offer a CLOSED finding as something to patch", () => {
  // A false_positive and a risk_accepted finding are OPERATOR DECISIONS. The
  // server refuses to move a closed finding, so offering either one in the
  // remediation dropdown could only ever produce a task that fails - and the
  // operator is the one left explaining it. The page's hand-typed exclusion
  // listed `dismissed` but not the other two, so exactly this happened.
  const ROWS = [
    deviceFinding("open-one", "open"),
    deviceFinding("triaged-one", "triaged"),
    deviceFinding("fp-one", "false_positive"),
    deviceFinding("risk-one", "risk_accepted"),
    deviceFinding("dismissed-one", "dismissed"),
    deviceFinding("verified-one", "verified"),
    deviceFinding("fixed-one", "verified_fixed"),
  ];

  it("offers the actionable findings and none of the settled ones", async () => {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) return { findings: ROWS, total: ROWS.length };
      if (p === "/devices") return { devices: [] };
      if (p.startsWith("/devices/")) {
        return { device: { id: "dev-1", hostname: "dev-1", os: "linux", osVersion: "1", arch: "x86_64", criticality: 3, group: "g", lastSeen: "2026-09-01T00:00:00.000Z" }, findings: ROWS, tasks: [], posture: [] };
      }
      return {};
    });

    const host = mountDevice();
    await pump(host);
    assertStripIsRendered(host, "device");

    const offered = remediationOptionTexts(host);
    // POSITIVE CONTROL FIRST: without this the "not offered" claims below are
    // satisfied by a dropdown that rendered no options at all, which is the
    // vacuous pass this file is written against.
    expect(offered.some((t) => t.includes("CVE-2026-OPEN-ONE")), `the dropdown offered nothing actionable: ${JSON.stringify(offered)}`).toBe(true);
    expect(offered.some((t) => t.includes("CVE-2026-TRIAGED-ONE")), `the dropdown dropped a triaged finding: ${JSON.stringify(offered)}`).toBe(true);

    for (const settled of ["fp-one", "risk-one", "dismissed-one", "verified-one", "fixed-one"]) {
      expect(
        offered.some((t) => t.includes(settled.toUpperCase())),
        `a ${settled} finding is offered as a remediation target: ${JSON.stringify(offered)}`,
      ).toBe(false);
    }
  });
});
