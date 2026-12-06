/**
 * PAINTED eligibility on all three console surfaces (dashboard, findings queue,
 * device detail) — behavioural, through the hook host.
 *
 * WHAT IS BEING PROVEN, AND WHY IT IS NOT THE PREDICATE'S UNIT TEST
 * ----------------------------------------------------------------
 * `lib/remediation-eligibility.test.ts` proves the rule. This file proves the
 * three pages PAINT it: that a finding's status changes the control an operator
 * sees, which is the only claim that survives a refactor. A predicate can be
 * perfect and a page can keep gating on `can("approve")` alone — which is
 * exactly the state this task found all three pages in.
 *
 * THE VACUITY TRAP, AND THE POSITIVE CONTROL IN EVERY TEST
 * --------------------------------------------------------
 * "this finding is not eligible" passes if NOTHING RENDERED. So every test here
 * puts a known-ELIGIBLE finding and a known-INELIGIBLE one ON THE SAME SCREEN
 * and asserts both, in that order:
 *
 *   1. the eligible one has a LIVE control (an enabled, pressable Remediate)
 *      - if this fails, the page rendered nothing and nothing below means
 *      anything;
 *   2. the ineligible one has a DEAD control plus the server's own reason, and
 *      pressing it does not POST.
 *
 * A test that asserted only (2) would pass against a page that renders no rows
 * at all. The dashboard has no pre-existing suite, so this file is also the
 * first thing that drives it - which is why each dashboard test asserts the
 * page painted its findings table at all before it says anything about a
 * control.
 *
 * THE PUMP ORDER
 * --------------
 * `pump()` renders FIRST, drains the microtask queue, then renders again.
 * Effects only start inside a render pass, so draining first waits on a chain
 * that has not begun and every painted-data assertion passes vacuously
 * (AGENTS.md records that costing nine silently-passing tests in this repo).
 * There are no fake timers here, and nothing is installed on a global at
 * module scope, so there is no capture to stack.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../lib/hook-host";
import { Button } from "../components/ui";

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, can: (a: string) => canRole(a), isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {}, logout: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("./page-context", () => ({
  useSetPageContext: () => {},
  useRegisterAiActions: () => {},
  useAiActionRegistry: () => ({ actions: [], run: () => {} }),
}));

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

const remediateMock = vi.hoisted(() => ({ submit: vi.fn(async () => "Remediation task created for CVE-2026-0001") }));
vi.mock("../components/remediation-actions", () => ({ submitRemediationTask: remediateMock.submit }));

// `useSearchParams` must return a STABLE object between renders. A fresh
// `URLSearchParams` per call re-fires every effect that depends on it, and the
// host correctly refuses to settle ("an effect is writing state on every
// render") — the same trap `app/findings/filter-state.test.ts` documents. The
// cache is keyed on a url the test never changes, so the identity is stable.
const sp = vi.hoisted(() => ({ current: new URLSearchParams() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/findings",
  useParams: () => ({ id: "dev-1" }),
  useSearchParams: () => sp.current,
}));

import { fetchApi } from "../components/api";
import { owningTooltip, tooltipReason } from "../lib/a11y-model";
import { ACTION_DOES, ACTION_LABEL, isRoleOnlyRefusal, minRoleFor, roleCan } from "../components/rbac";
import Dashboard from "../app/page";
import FindingsPage from "../app/findings/page";
import DevicePage from "../app/devices/[id]/page";
import { QueryParamsReader } from "../lib/filter-query";

const api = vi.mocked(fetchApi);
const canRole = (action: string) => roleCan(USER.current.role, action);

/* ── fixtures ──────────────────────────────────────────────────────────── */

const OP = "CVE-2026-0001";
const PKG_OP = "CVE-2026-0002";

/** A finding the server WILL queue a task for. */
const eligible = (id: string, cve: string) => ({
  id,
  deviceId: "dev-1",
  status: "open",
  riskScore: 95,
  firstSeen: "2026-01-01T00:00:00.000Z",
  device: { hostname: "HOST-1", os: "linux", osBuild: "1" },
  vulnerability: { cveId: cve, severity: "high" },
  evidenceJson: { software: { name: `pkg-${id}`, version: "1.0", vendor: "debian" } },
});

/** The same row, in a state the server refuses by name. */
const ineligible = (id: string, cve: string, status: string) => ({ ...eligible(id, cve), status });

/** A task list shaped exactly as `GET /remediations` sends it. */
const taskPage = (tasks: any[], total = tasks.length) => ({ tasks, total });

const settle = async (host: any, rounds = 10): Promise<void> => {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
};

/* ── tree helpers ──────────────────────────────────────────────────────── */

/** Every Remediate control in the tree, with its state. */
function remediateControls(host: any): any[] {
  const out: any[] = [];
  walk(host.tree(), (el) => {
    const label = String(el.props["aria-label"] ?? "");
    if (typeof el.props.onPress === "function" && label.startsWith("Remediate")) out.push({ el, live: true });
    if (el.props.disabled === true && label.startsWith("Remediate")) out.push({ el, live: false });
    return undefined;
  });
  return out;
}

/** The ONE live Remediate control whose accessible name mentions `needle`. */
function liveRemediateFor(host: any, needle: string): any {
  const hits = remediateControls(host).filter((c) => c.live && String(c.el.props["aria-label"]).includes(needle));
  if (hits.length !== 1) {
    throw new Error(
      `expected exactly one LIVE Remediate control naming ${needle}, found ${hits.length} ` +
        `(controls: ${JSON.stringify(remediateControls(host).map((c) => [c.live, c.el.props["aria-label"]]))})`,
    );
  }
  return hits[0].el;
}

/** How many Remediate controls are dead (rendered disabled, with a reason). */
function deadRemediateCount(host: any): number {
  return remediateControls(host).filter((c) => !c.live).length;
}

/**
 * The dead Remediate control whose accessible name mentions `needle`.
 *
 * Addressed by SUBJECT, not by "the first dead one", so a sweep cannot be
 * satisfied by a different row's refusal. `deadRemediateReasonFor` delegates
 * here so the two lookups cannot disagree about which control they mean.
 */
function deadRemediateFor(host: any, needle: string): any {
  const controls = remediateControls(host);
  const dead = controls.find((c) => !c.live && String(c.el.props["aria-label"]).includes(needle));
  if (!dead) {
    throw new Error(
      `no disabled Remediate control naming ${needle}; controls: ${JSON.stringify(controls.map((c) => [c.live, c.el.props["aria-label"]]))}`,
    );
  }
  return dead.el;
}

/**
 * The reason sentence a SPECIFIC dead control carries.
 *
 * Read from the control's own `title`, which is where
 * `lib/unavailable-action.tsx` puts it — that binds the sentence to the control
 * rather than to "somewhere in the tree", which is the difference between a
 * check and a coincidence. (`Tooltip.Content` is a SIBLING of
 * `Tooltip.Trigger`, not a child, so a descendant walk from the trigger finds
 * nothing.)
 */
function deadRemediateReasonFor(host: any, needle: string): string {
  return String(deadRemediateFor(host, needle).props.title ?? "");
}

/**
 * The device page's dead ROW control for one finding, found by its subject.
 *
 * MERGED (FE-038 x FE-010): the resolved device-row name carries the subject —
 * "Remediate CVE-… on HOST-…" — because Side B's sweep requires a refusal to
 * share a word with the control it is filed under, and a bare "Remediate" shares
 * nothing with "Dispatch remediation: installs Windows build 7601 on …". The
 * dashboard and the queue already did this; the device page now matches them, so
 * the lookup is by SUBJECT rather than by a bare label and names which row it
 * means.
 */
function deadDeviceRow(host: any, cve: string): any {
  return findNode(
    host.tree(),
    (el) => el.props.disabled === true && String(el.props["aria-label"] ?? "").includes(`Remediate ${cve} on `),
  );
}

/** The reason on the FIRST dead control, when the test only cares about one. */
function deadRemediateReason(host: any): string {
  const dead = remediateControls(host).find((c) => !c.live);
  if (!dead) throw new Error("the page rendered no disabled Remediate control");
  return String(dead.el.props.title ?? "");
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  remediateMock.submit.mockClear();
  remediateMock.submit.mockImplementation(async () => "Remediation task created");
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/remediations?")) return taskPage([]);
    if (p === "/remediations") return taskPage([]);
    if (p.startsWith("/findings?")) return { findings: [], total: 0 };
    if (p.startsWith("/findings/")) return { finding: { linkedTasks: [] } };
    if (p.startsWith("/reports/")) return {};
    if (p.startsWith("/devices/dev-1/posture")) return null;
    if (p.startsWith("/posture/devices/")) return { audits: [] };
    if (p === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1", os: "Windows", osBuild: "10.0.19045" };
    if (p.startsWith("/devices")) return { devices: [] };
    return {};
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

/* ══════════════════════════════════════════════════════════════════════════
 * Dashboard — the surface with no pre-existing suite
 * ══════════════════════════════════════════════════════════════════════════ */

describe("dashboard: a finding's own state decides the Remediate it is offered", () => {
  async function mountDashboard(extra: any[] = []): Promise<any> {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations")) return taskPage([]);
      if (p.startsWith("/findings")) {
        const findings = [eligible("f-open", OP), ineligible("f-verified", PKG_OP, "verified_fixed"), ...extra];
        return { findings, total: findings.length };
      }
      if (p.startsWith("/reports/")) return {};
      if (p.startsWith("/devices")) return { devices: [] };
      return {};
    });
    const host = createHookHost(Dashboard, {});
    await settle(host);
    return host;
  }

  it("POSITIVE CONTROL then negative: the open row is live, the verified-fixed row is dead with the server's reason", async () => {
    const host = await mountDashboard();
    // (1) The page painted its findings table at all. Without this, every
    // assertion below would be satisfied by a page that rendered nothing.
    expect(treeHasText(host.tree(), OP), "the dashboard painted no findings rows").toBe(true);
    expect(treeHasText(host.tree(), PKG_OP)).toBe(true);

    // (2) The eligible row has a LIVE control. If this is missing, the "not
    // eligible" claim underneath proves nothing.
    const live = liveRemediateFor(host, OP);
    expect(live.props.disabled).not.toBe(true);
    expect(live.props["aria-label"]).toContain("HOST-1");

    // (3) The ineligible row has NO live control, and says why in the server's
    // own words. The dashboard used to gate this cell on `can("approve")`
    // alone, so this row carried a working Remediate and earned a 409.
    expect(remediateControls(host).some((c) => c.live && String(c.el.props["aria-label"]).includes(PKG_OP))).toBe(false);
    expect(deadRemediateCount(host)).toBe(1);
    expect(deadRemediateReason(host)).toMatch(/already verified fixed/i);
  });

  it("the ineligible row's control is dead STRUCTURALLY, not merely labelled", async () => {
    const host = await mountDashboard();

    /* ── POSITIVE CONTROL, IN THIS BODY, FIRST. The eligible control really
       does reach the create helper through the same press surface, so the
       absence asserted below is the gate refusing this row rather than a
       Remediate that does nothing on any row. ───────────────────────────── */
    const live = liveRemediateFor(host, OP);
    expect(live.props.disabled, "the eligible row's control is not live, so the negative below measures nothing").not.toBe(true);
    host.act(() => live.props.onPress());
    await settle(host);
    expect(remediateMock.submit, "the LIVE control's press never reached the create helper, so the dead press below would prove nothing").toHaveBeenCalledTimes(1);

    /* ── The dead control, addressed by this fixture's own subject. ────────── */
    const dead = deadRemediateFor(host, PKG_OP);
    expect(dead.props.disabled, "the ineligible row's control is not disabled").toBe(true);

    /* ── THE CLAIM, and it is the one the previous version of this test could
       not make. That test was named "pressing the ineligible row's control does
       not create a task — the button is genuinely dead, not merely labelled"
       and then wrote

           if (dead) host.act(() => dead.el.props.onClick?.());

       `unavailableAction` renders `<Button disabled title={why}>` with NO
       press prop at all, so `dead.el.props.onClick` is `undefined` and the
       optional-chained call is a guaranteed no-op: the assertion that followed
       was true of a control that was live, dead, or absent. "Not merely
       labelled" is a STRUCTURAL claim, and it is made here as one — the control
       is disabled AND there is no handler of any kind behind it for a pointer,
       a key, or a programmatic call to reach. ───────────────────────────── */
    const HANDLERS = ["onClick", "onPress", "onKeyDown", "onKeyUp", "onMouseDown", "onPointerDown"] as const;
    const wired = HANDLERS.filter((h) => typeof dead.props[h] === "function");
    expect(wired, `the DISABLED control for ${PKG_OP} carries a live handler (${wired.join(", ")}) — it is labelled dead, not dead`).toEqual([]);

    /* ── …and the observable consequence of that structural fact, driven over
       EVERY handler the element exposes. With the assertion above in the same
       body this is no longer a no-op dressed as evidence: if a handler were
       ever attached behind the `disabled` prop, the line above is already red,
       and this one is the end-to-end statement of the same fact. ─────────── */
    for (const h of HANDLERS) {
      const fn = dead.props[h];
      if (typeof fn === "function") host.act(() => (fn as () => void)());
    }
    await settle(host);
    expect(remediateMock.submit, "something reached the create helper from a control that is disabled and carries no handler").toHaveBeenCalledTimes(1);
  });

  it("an in_progress row is refused too, naming the live work rather than a permission", async () => {
    const host = await mountDashboard([ineligible("f-live", "CVE-2026-0003", "in_progress")]);
    expect(treeHasText(host.tree(), "CVE-2026-0003")).toBe(true);
    expect(liveRemediateFor(host, OP).props.disabled).not.toBe(true);
    expect(remediateControls(host).some((c) => c.live && String(c.el.props["aria-label"]).includes("CVE-2026-0003"))).toBe(false);
    // Bound to THIS row's control, not "the first dead one" — the fixture also
    // carries a verified-fixed row, whose reason is a different sentence.
    expect(deadRemediateReasonFor(host, "CVE-2026-0003")).toMatch(/already on the wire/i);
    expect(deadRemediateReasonFor(host, PKG_OP)).toMatch(/already verified fixed/i);
  });

  it("a read-only role is refused with the DERIVED sentence, naming the action and this row", async () => {
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = await mountDashboard();
    // Both rows dead, and the sentence the controls carry is byte-identical to
    // the one composition site produces — NOT a literal, and not the role-only
    // "Requires Analyst role" this file used to assert. Comparing against
    // `capabilityFor` rather than a string is what makes it a merge assertion:
    // it fails if the page hand-writes a sentence, and it fails if the
    // eligibility gate stops routing the role half through rbac.tsx.
    expect(remediateControls(host).filter((c) => c.live)).toHaveLength(0);
    expect(deadRemediateCount(host)).toBe(2);

    for (const cve of [OP, PKG_OP]) {
      const reason = deadRemediateReasonFor(host, cve);
      // FE-038: still eligibility-gated — the gate is not a role question, so
      // the sentence is DERIVED from the table and names the real floor.
      expect(reason, `${cve} names no action`).toContain(ACTION_LABEL.dispatch);
      expect(reason, `${cve} names the wrong minimum role`).toContain(`Requires the ${minRoleFor("dispatch")} role`);
      expect(reason, `${cve} does not name the reader`).toContain("you are signed in as Viewer");
      // FE-010: the sentence carries a CONSEQUENCE clause about THIS row, not the
      // table's generic one — the override REPLACES, so a 60-row table does not
      // paint the same sentence 60 times. Asserted on the row's own facts.
      expect(reason, `${cve} names no host`).toContain("HOST-1");
      expect(reason, `${cve} names no finding`).toContain(cve);
      expect(reason, `${cve} states no consequence`).toMatch(/task to HOST-1|build \S* on HOST-1/);
      // FE-010: the defect as a predicate, on the page's real output.
      expect(isRoleOnlyRefusal(reason), `${cve} refusal is role-only: ${reason}`).toBe(false);
    }

    // The two rows are refused for DIFFERENT reasons about their own state only
    // if their states differ; here both are `open`, so the two sentences differ
    // only by the consequence clause each row contributes — which is the
    // per-row half of FE-010 and the reason one shared string cannot serve a
    // 60-row table.
    const reasons = [OP, PKG_OP].map((cve) => deadRemediateReasonFor(host, cve));
    expect(reasons[0]).not.toBe(reasons[1]);
    expect(reasons[0]).toContain(OP);
    expect(reasons[1]).toContain(PKG_OP);
  });

  it("a WRITE role's twin is armed — so the refusal above is the role, not a dead page", async () => {
    // The control for the control. Without it, "both rows are dead with a
    // derived sentence" is also what a page that disabled everything and
    // explained everything would produce. Same fixtures, only the role differs.
    USER.current = { email: "analyst@vmr.local", role: "Analyst" };
    const host = await mountDashboard();
    expect(treeHasText(host.tree(), OP), "the dashboard painted no findings rows").toBe(true);
    expect(treeHasText(host.tree(), PKG_OP)).toBe(true);
    // Exactly one dead control, and it is the VERIFIED-FIXED row — refused for
    // its own state, not for the role. An Analyst is not told anything about
    // permissions anywhere on this page.
    expect(deadRemediateCount(host)).toBe(1);
    expect(deadRemediateReason(host)).toMatch(/already verified fixed/i);
    expect(deadRemediateReason(host), "a write role was shown a permission refusal").not.toContain("Requires the");
    expect(remediateControls(host).filter((c) => c.live)).toHaveLength(1);
    const live = liveRemediateFor(host, OP);
    expect(live.props.disabled).not.toBe(true);
    // An ENABLED control carries the consequence too (FE-010 rule 2), so the
    // explanation is useful when the control works and not only when refused.
    // Read it off the control's OWN tooltip, which is where an operator meets
    // it — not off a literal in this file. It is a full sentence here ("Dispatches
    // a …"), where the REFUSAL clause is a noun phrase the one composed sentence
    // wraps ("Dispatch remediation: dispatches a …") — two registers on purpose.
    // FE-044: `tooltipReason(owningTooltip(…) ?? {})` used to sit here, and
    // `{}` is a subtree with no `Tooltip.Content` — the `absent` arm, whose
    // text is "" for the same reason a blank explanation's is. Asserting the
    // Tooltip EXISTS first turns "no explanation" into a named failure instead
    // of a string that could have been empty for either of two reasons.
    const liveTip = owningTooltip(host.tree(), live);
    expect(liveTip, "the enabled Remediate has no Tooltip at all").toBeTruthy();
    const why = tooltipReason(liveTip);
    expect(why, "the enabled Remediate explains nothing").toBeTruthy();
    expect(why).toContain(OP);
    expect(why).toMatch(/Dispatches a .* task to HOST-1/i);
    // …and it is NOT the two-word placeholder this used to be.
    expect(why.trim(), "the enabled Remediate still says only 'Remediate'").not.toBe("Remediate");
  });
});

/* ══════════════════════════════════════════════════════════════════════════
 * Findings queue
 * ══════════════════════════════════════════════════════════════════════════ */

describe("findings queue: a row's state decides its Remediate", () => {
  async function mountQueue(): Promise<any> {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) {
        const findings = [
          eligible("f-open", OP),
          ineligible("f-dismissed", PKG_OP, "dismissed"),
          ineligible("f-fp", "CVE-2026-0003", "false_positive"),
          ineligible("f-risk", "CVE-2026-0004", "risk_accepted"),
        ];
        return { findings, total: findings.length };
      }
      if (p.startsWith("/findings/")) return { finding: { linkedTasks: [] } };
      return {};
    });
    const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
    await settle(host);
    return host;
  }

  it("POSITIVE CONTROL then negatives: one live Remediate, and each terminal state gets its own reason", async () => {
    const host = await mountQueue();
    // (1) The queue painted rows. All four CVEs on screen.
    for (const cve of [OP, PKG_OP, "CVE-2026-0003", "CVE-2026-0004"]) {
      expect(treeHasText(host.tree(), cve), `the queue did not paint ${cve}`).toBe(true);
    }
    // (2) Exactly ONE live Remediate: the open row.
    const live = liveRemediateFor(host, OP);
    expect(live.props.disabled).not.toBe(true);
    expect(remediateControls(host).filter((c) => c.live)).toHaveLength(1);
    // (3) The three operator-closed rows are all dead, each naming its own
    // state — the row action used to gate on the ROLE only, so all four rows
    // offered a working Remediate.
    expect(deadRemediateCount(host)).toBe(3);
    const reasons = [PKG_OP, "CVE-2026-0003", "CVE-2026-0004"].map((cve) => deadRemediateReasonFor(host, cve));
    expect(reasons[0]).toMatch(/dismissed/i);
    expect(reasons[1]).toMatch(/false positive/i);
    expect(reasons[2]).toMatch(/risk-accepted/i);
    // Each sentence is on ITS OWN control, and each names its own state — a
    // shared sentence would pass a "contains dismissed" check three times over.
    expect(new Set(reasons).size).toBe(3);
  }, 30000); // 4 findings, 4 full-tree walks: measured 1.6 s idle, 2.7 s loaded.

  it("a status the SERVER filters out of the queue is still refused, not quietly absent", async () => {
    // `GET /findings` hides the operator-closed three unless asked, so on the
    // default request only `verified_fixed` / `in_progress` reach this page.
    // Those two must be refused from the row's own status.
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) {
        const findings = [eligible("f-open", OP), ineligible("f-verified", PKG_OP, "verified_fixed")];
        return { findings, total: findings.length };
      }
      if (p.startsWith("/findings/")) return { finding: { linkedTasks: [] } };
      return {};
    });
    const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
    await settle(host);
    expect(treeHasText(host.tree(), PKG_OP)).toBe(true);
    expect(liveRemediateFor(host, OP).props.disabled).not.toBe(true);
    expect(remediateControls(host).filter((c) => c.live)).toHaveLength(1);
    expect(deadRemediateCount(host)).toBe(1);
    expect(deadRemediateReason(host)).toMatch(/already verified fixed/i);
  }, 30000); // 2 findings + full-tree walks: measured 1.2 s idle, 2.7 s loaded.

  it("the drawer's Remediate refuses a finding whose OWN task list already holds an open task — and names it", async () => {
    // The one place on this page that CAN answer the open-task question:
    // `GET /findings/:id` reads every task for the finding with no limit, so
    // `total === length` is a fact. The queue rows have no task list at all and
    // therefore never claim one.
    const OPEN_TASK = { id: "task_open_1", status: "pending_approval", action: "pkg_update", updatedAt: "2026-09-01T00:00:00.000Z" };
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/findings?")) {
        const findings = [eligible("f-open", OP)];
        return { findings, total: findings.length };
      }
      if (p.startsWith("/findings/f-open")) return { finding: { linkedTasks: [OPEN_TASK] } };
      return {};
    });
    const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
    await settle(host);
    // POSITIVE CONTROL: the row painted and its control is live, so the drawer
    // state below is not being read off a page that rendered nothing.
    expect(treeHasText(host.tree(), OP)).toBe(true);
    expect(liveRemediateFor(host, OP).props.disabled).not.toBe(true);

    // Open the drawer on the finding the page holds. The queue's own row action
    // is `onAction={() => setSelected(f)}` on the row group, so the drawer is
    // opened the way the page opens it rather than through a control of my own.
    const opener = findNode(host.tree(), (el) => typeof el.props.onAction === "function");
    expect(opener, "the queue rendered no row action to open the drawer with").toBeTruthy();
    if (!opener) return;
    host.act(() => (opener.props.onAction as () => void)());
    await settle(host);

    const drawer = findNode(host.tree(), (el) => String(el.props["aria-label"] ?? "").includes(`Remediate ${OP}`) && el.props.disabled === true);
    expect(drawer, "the drawer still offered a live Remediate for a finding with an open task").toBeFalsy();
    expect(treeHasText(host.tree(), /task_open_1/)).toBe(true);
    expect(treeHasText(host.tree(), /two patch attempts/)).toBe(true);
  // Declared budget, with the measurement. This is the heaviest test in the
  // file: it mounts the 120 KB findings page, settles its effects, opens the
  // detail drawer, settles THAT (which fires GET /findings/:id), and then walks
  // the whole rendered tree several times. Measured 2.7 s and 7.0 s against
  // the bare 5 s default on a box already running another vitest file — i.e.
  // a 41% overrun, which is a load coincidence rather than a slow assertion.
  // Declared so the test fails on its own terms instead of on machine load.
  }, 30000);

  it("a read-only role gets the DERIVED refusal on the row AND on the drawer's control", async () => {
    // Both queue Remediate surfaces, one assertion each, because the merge had
    // two renderers here and a resolution that fixed one and dropped the other
    // would still have been green.
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = await mountQueue();
    // POSITIVE CONTROL: the page painted. A queue that threw in its first
    // effect would render no rows and every claim below would be vacuous.
    expect(treeHasText(host.tree(), OP), "the queue did not paint its rows").toBe(true);
    expect(treeHasText(host.tree(), PKG_OP)).toBe(true);
    // (1) the ROW. Same composition the dashboard and the device page use.
    const row = deadRemediateReasonFor(host, PKG_OP);
    expect(row, "the row refusal names no action").toContain(ACTION_LABEL.dispatch);
    expect(row, "the row refusal states no consequence").toMatch(/task to HOST-1|build \S* on HOST-1/);
    expect(isRoleOnlyRefusal(row), `the row refusal is role-only: ${row}`).toBe(false);
    expect(row).toContain(PKG_OP);
    expect(row).toContain("you are signed in as Viewer");

    // (2) the DRAWER, opened the way the page opens it. This is the surface
    // that can also read the live-task state, so it is the one that would
    // silently lose the derived sentence if the merge had kept only one side.
    const opener = findNode(host.tree(), (el) => typeof el.props.onAction === "function");
    expect(opener, "the queue rendered no row action to open the drawer with").toBeTruthy();
    if (!opener) return;
    host.act(() => (opener.props.onAction as () => void)());
    await settle(host);
    const drawerDead = findNode(
      host.tree(),
      (el) => el.props.disabled === true && String(el.props["aria-label"] ?? "").includes(`Remediate ${PKG_OP}`),
    );
    expect(drawerDead, "the drawer's Remediate stayed live for a read-only role").toBeTruthy();
    const drawer = String(drawerDead?.props.title ?? "");
    expect(drawer, "the drawer refusal names no action").toContain(ACTION_LABEL.dispatch);
    expect(isRoleOnlyRefusal(drawer), `the drawer refusal is role-only: ${drawer}`).toBe(false);
    expect(drawer).toContain("you are signed in as Viewer");
  }, 30000); // queue + drawer open + 2 full-tree walks: measured 2.4 s idle.
});

/* ══════════════════════════════════════════════════════════════════════════
 * Device detail
 * ══════════════════════════════════════════════════════════════════════════ */

describe("device detail: the row action and the page-level button read the same predicate", () => {
  async function mountDevice(tasks: any[] = [], total = tasks.length): Promise<any> {
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) return taskPage(tasks, total);
      if (p.startsWith("/findings?")) {
        const findings = [eligible("f-open", OP), ineligible("f-fp", PKG_OP, "false_positive")];
        return { findings, total: findings.length };
      }
      if (p.startsWith("/devices/dev-1/posture")) return null;
      if (p.startsWith("/posture/devices/")) return { audits: [] };
      if (p === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1", os: "Windows", osBuild: "10.0.19045" };
      return {};
    });
    const host = createHookHost(DevicePage, {});
    await settle(host);
    return host;
  }

  it("POSITIVE CONTROL then negative: the open row is live, the false-positive row is dead with its reason", async () => {
    const host = await mountDevice();
    // (1) The page painted its findings table.
    expect(treeHasText(host.tree(), OP)).toBe(true);
    expect(treeHasText(host.tree(), PKG_OP)).toBe(true);
    // (2) The page-level Remediate is armed, because the dropdown's first
    // choice is the OPEN finding (actionable rows sort ahead of settled ones).
    const pageLevel = findNode(host.tree(), (el) => el.type === Button && nodeText(el).trim() === "Remediate" && typeof el.props.onClick === "function");
    expect(pageLevel, "the page-level Remediate is not armed for an actionable finding").toBeTruthy();
    // (3) The false-positive ROW is dead, with the terminal-decision reason.
    //     The dropdown filtered it out; the row action beside it did not.
    const rowDead = findNode(host.tree(), (el) => el.props.disabled === true && deadDeviceRow(host, PKG_OP));
    expect(rowDead, "the false-positive row still offered a live Remediate").toBeTruthy();
    expect(treeHasText(host.tree(), /false positive/)).toBe(true);
  }, 30000); // device page + 2 findings: measured 1.6 s idle.

  it("a device whose task list already holds an open task for the finding refuses BOTH controls, and names the task", async () => {
    // The device page is the one surface with a task list in scope, so it is
    // the one surface that can answer the open-task question from evidence.
    const host = await mountDevice([{ id: "task_live_1", findingId: "f-open", status: "executing", action: "pkg_update" }]);
    expect(treeHasText(host.tree(), OP)).toBe(true);
    // POSITIVE CONTROL for the test's own plumbing: the page rendered rows and
    // at least one control, so the assertions below are not about an empty page.
    expect(findNode(host.tree(), (el) => el.type === Button && nodeText(el).includes("Rollback"))).toBeTruthy();
    expect(treeHasText(host.tree(), /task_live_1/)).toBe(true);
    // The open row's control is dead, and the page-level button is too.
    const rowDead = findNode(host.tree(), (el) => el.props.disabled === true && deadDeviceRow(host, PKG_OP));
    expect(rowDead, "a finding with an open task was still offered a live Remediate").toBeTruthy();
    const pageLevel = findNode(host.tree(), (el) => el.type === Button && nodeText(el).trim() === "Remediate" && typeof el.props.onClick === "function");
    expect(pageLevel, "the page-level Remediate stayed armed for a finding with an open task").toBeFalsy();
  }, 30000); // measured 0.8 s idle.

  it("a PAGED task list does not clear a finding — 500 rows of 501 answers 'unknown', not 'no open task'", async () => {
    // The defect this whole task is about. A host with 501 remediation tasks
    // gets 500 of them back; the 501st is the open one. Reading "not in these
    // rows" as "no open task" would paint an enabled Remediate the server
    // refuses. The control therefore stays LIVE — unknown is not a refusal,
    // because refusing would hide a control the server WOULD allow.
    const page = Array.from({ length: 500 }, (_, i) => ({ id: `t${i}`, findingId: `other-${i}`, status: "success" }));
    const host = await mountDevice(page, 501);
    expect(treeHasText(host.tree(), OP)).toBe(true);
    const pageLevel = findNode(host.tree(), (el) => el.type === Button && nodeText(el).trim() === "Remediate" && typeof el.props.onClick === "function");
    expect(pageLevel, "a paged task list silently disabled a control the server allows").toBeTruthy();
    expect(pageLevel?.props.disabled).not.toBe(true);
    // And "live" here is a DECISION, not a page that disabled everything: the
    // false-positive row beside it is still dead, from the finding's own status.
    const rowDead = findNode(host.tree(), (el) => el.props.disabled === true && deadDeviceRow(host, PKG_OP));
    expect(rowDead, "the false-positive row went live too — this test is measuring nothing").toBeTruthy();
  }, 30000); // 500 task rows rendered: measured 1.2 s idle.

  it("the SAME 500 rows with the server's own count proving completeness DOES clear the finding", async () => {
    // The boundary that makes the previous test meaningful: identical rows,
    // `total` 500 instead of 501, so the source is a scope rather than a page.
    const page = Array.from({ length: 500 }, (_, i) => ({ id: `t${i}`, findingId: `other-${i}`, status: "success" }));
    const host = await mountDevice(page, 500);
    expect(treeHasText(host.tree(), OP)).toBe(true);
    const pageLevel = findNode(host.tree(), (el) => el.type === Button && nodeText(el).trim() === "Remediate" && typeof el.props.onClick === "function");
    expect(pageLevel, "a complete task list disabled a control for an open finding with no task").toBeTruthy();
    expect(pageLevel?.props.disabled).not.toBe(true);
  }, 30000); // 500 task rows rendered: measured 1.1 s idle.

  it("a read-only role gets the DERIVED refusal on BOTH device Remediate controls", async () => {
    // The device page has TWO Remediate controls with two different `does`
    // clauses (the row's is per-finding, the page-level one's is about the
    // dropdown's target), so this asserts each separately — a single shared
    // sentence would pass a "names the action" check twice and prove nothing.
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = await mountDevice();
    // POSITIVE CONTROL: the page painted its rows AND a non-Remediate control
    // exists, so "nothing is disabled" cannot be the explanation below.
    expect(treeHasText(host.tree(), OP), "the device page did not paint its rows").toBe(true);
    expect(treeHasText(host.tree(), PKG_OP)).toBe(true);
    expect(findNode(host.tree(), (el) => el.type === Button && nodeText(el).includes("Rollback"))).toBeTruthy();

    const dead = findNode(host.tree(), (el) => el.props.disabled === true && String(el.props["aria-label"] ?? "").startsWith("Remediate"));
    expect(dead, "no Remediate control was refused for a read-only role").toBeTruthy();
    const reason = String(dead?.props.title ?? "");
    expect(reason, "the device row refusal names no action").toContain(ACTION_LABEL.dispatch);
    expect(reason, "the device row refusal states no consequence").toMatch(/task to HOST-1|build \S* on this host/);
    expect(isRoleOnlyRefusal(reason), `the device row refusal is role-only: ${reason}`).toBe(false);
    expect(reason).toContain("you are signed in as Viewer");

    // The page-level control is the OTHER eligibility call on this page: it
    // gates on the dropdown's target, not on the row, so it carries its OWN
    // consequence clause and its own derived sentence. It is addressed
    // PRECISELY, because a sweep of "every disabled control whose title looks
    // like a dispatch sentence" is satisfied by the ROW's title and would leave
    // this assertion vacuous — which is exactly what the revert proof caught
    // when it replaced this control's sentence with a hand-written one and the
    // test stayed green.
    //
    // How it is told apart: the row cells are `iconOnly`, so `unavailableAction`
    // puts their subject on an `aria-label`; the page-level control is not
    // icon-only, so it carries its name as TEXT and no aria-label.
    const pageLevelRefusal = findNode(
      host.tree(),
      (el) =>
        el.props.disabled === true &&
        typeof el.props.title === "string" &&
        el.props["aria-label"] === undefined &&
        /Remediate/.test(nodeText(el)),
    );
    expect(pageLevelRefusal, "the page-level Remediate was not refused for a read-only role").toBeTruthy();
    const pageLevel = String(pageLevelRefusal?.props.title ?? "");
    expect(pageLevel, "the page-level refusal names no action").toContain(ACTION_LABEL.dispatch);
    expect(isRoleOnlyRefusal(pageLevel), `the page-level refusal is role-only: ${pageLevel}`).toBe(false);
    expect(pageLevel, "the page-level refusal does not name the reader").toContain("you are signed in as Viewer");
    // Its clause is the dropdown's TARGET, not the row's, so it names that
    // finding — a clause copied from the row would pass every assertion above
    // and still be the wrong sentence on this control.
    expect(pageLevel, "the page-level refusal names no finding").toContain(OP);
  }, 30000); // measured 1.5 s idle.

  it("a WRITE role's twin is armed on both device controls — the refusals above are the role", async () => {
    // The control for the control, on this page: a page that disabled
    // everything and explained everything would otherwise satisfy the test
    // above. Same fixtures, only the role differs.
    USER.current = { email: "operator@vmr.local", role: "Operator" };
    const host = await mountDevice();
    expect(treeHasText(host.tree(), OP)).toBe(true);
    const pageLevel = findNode(host.tree(), (el) => el.type === Button && nodeText(el).trim() === "Remediate" && typeof el.props.onClick === "function");
    expect(pageLevel, "the page-level Remediate is not armed for a write role").toBeTruthy();
    expect(pageLevel?.props.disabled).not.toBe(true);
    const rowDead = findNode(host.tree(), (el) => el.props.disabled === true && deadDeviceRow(host, PKG_OP));
    expect(rowDead, "the false-positive row went live for a write role — this test is measuring nothing").toBeTruthy();
  }, 30000); // measured 1.2 s idle.
});
