/**
 * Device detail page — the actions that change a production host
 * (FE-003 rollback target, FE-024 posture-audit role gate, FE-031 single-flight).
 *
 * Asserted against the REAL page component through the hook host, driving the
 * page's own real controls via their real props. See lib/hook-host.ts for what
 * the host does and does not reproduce.
 *
 * Every assertion here is one the old code fails:
 *   - rollback POSTs to the task the modal NAMED (it used to POST to
 *     `tasks.find(success) || tasks[0]` while naming nothing, and it POSTed even
 *     when the operator had not chosen);
 *   - a Viewer is offered no audit-request control (it used to be handed an
 *     enabled button and a 403);
 *   - a double click issues ONE task, not two (each call minted a fresh
 *     Idempotency-Key and the server does not dedupe);
 *   - FE-C006: the status tab strip has a horizontal-scroll region, so the
 *     last statuses are reachable on a narrow window instead of being clipped
 *     off the card;
 *   - FE-C010: no tooltip trigger wraps a real control, and no extra focusable
 *     wrapper is added around one.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Link from "next/link";
import { Tooltip, Tabs } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../../../lib/hook-host";
import { Button } from "../../../components/ui";

const nav = vi.hoisted(() => ({ id: "dev-1" }));
vi.mock("next/navigation", () => ({
  useParams: () => ({ id: nav.id }),
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/devices/dev-1",
  useSearchParams: () => new URLSearchParams(),
}));

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../../../components/auth", () => ({
  // STABLE identity: a fresh object per call changes useRole's dep arrays on
  // every render and re-fires the page's load effect.
  useAuth: () => ({ user: USER.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../../components/page-context", () => ({
  useSetPageContext: () => {},
  useRegisterAiActions: () => {},
}));

vi.mock("../../../components/api", async () => {
  const actual = await vi.importActual<any>("../../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

const remediateMock = vi.hoisted(() => ({ submit: vi.fn(async () => "Remediation requested") }));
vi.mock("../../../components/remediation-actions", () => ({
  submitRemediationTask: remediateMock.submit,
}));

import { fetchApi } from "../../../components/api";
import { DeviceContextModal } from "../../../components/device-context-panel";
import DevicePage from "./page";

const api = vi.mocked(fetchApi);

const task = (id: string, over: Record<string, unknown> = {}) => ({
  id,
  deviceId: "dev-1",
  action: "pkg_update",
  targetCve: `CVE-2026-${id.toUpperCase()}`,
  targetPkg: `pkg-${id}`,
  status: "success",
  createdAt: "2026-09-01T00:00:00.000Z",
  ...over,
});

/** Every POST/PUT the page issued to /remediations, oldest first. */
const remediationWrites = (): { path: string; body: any }[] =>
  api.mock.calls
    .filter((c) => {
      const p = String(c[0]);
      const m = (c[1] as any)?.method;
      return (p === "/remediations" || p.startsWith("/remediations/")) && (m === "POST" || m === "PUT");
    })
    .map((c) => ({ path: String(c[0]), body: (c[1] as any)?.json }));

const mount = (): any => createHookHost(DevicePage, {});

/**
 * The page's own control with EXACTLY that label.
 *
 * Exact text, not `includes`: an ANCESTOR of the button also "contains" the
 * label, and findNode returns the shallowest match, so a loose predicate hands
 * back the wrapping <div> — which has no onClick and no disabled prop, and
 * then every assertion about it silently reads `undefined`.
 */
function control(host: any, label: string, root?: unknown): any {
  const from = root ?? host.tree();
  const el = findNode(from, (e) => typeof e.props.onClick === "function" && nodeText(e).trim() === label);
  if (!el) throw new Error(`device page: no onClick control labelled "${label}"`);
  return el;
}

function hasControl(host: any, label: string): boolean {
  return !!findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).trim() === label);
}

/** The same control rendered without a handler (the disabled variant). */
function inertControl(host: any, label: string): any {
  return findNode(host.tree(), (e) => nodeText(e).trim() === label && e.props.disabled === true);
}

/** The rendered Confirm button of the rollback modal (footer of that dialog). */
function rollbackConfirm(host: any): any {
  const dialog = findNode(host.tree(), (e) => e.props["aria-label"] === "Rollback reason");
  if (!dialog) throw new Error("device page: rollback modal not found");
  return control(host, "Confirm", dialog);
}

/** A double click: the browser re-reads the CURRENT handler on each press. */
const click = (host: any, label: string, root?: unknown): void => {
  control(host, label, root).props.onClick();
};

async function pump(host: any, rounds = 12): Promise<void> {
  // Render FIRST so effects run and their fetches start, THEN let the
  // microtasks drain, THEN render again so the resolved state is painted.
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  remediateMock.submit.mockClear();
  remediateMock.submit.mockImplementation(async () => "Remediation requested");
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  nav.id = "dev-1";
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/devices/dev-1/posture")) return { score: 90, grade: "A", createdAt: "2026-09-01T00:00:00.000Z" };
    if (p.startsWith("/posture/devices/")) return { audits: [] };
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    if (p.startsWith("/findings?")) return { findings: [], total: 0 };
    if (p === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1", os: "Windows", osBuild: "10.0.19045" };
    return {};
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("device context summary and edit handoff", () => {
  it("keeps summary rows in the page, exposes modal payload/open props and merges only the saved device", async () => {
    const contextDevice = {
      id: "dev-1",
      hostname: "HOST-1",
      os: "Windows",
      osBuild: "10.0.19045",
      criticality: 2,
      group: "servers",
      owner: null,
      environment: null,
      internetFacing: null,
      portsAt: null,
      assetExposure: { exposure: 2, internetFacing: false, source: "observed", listeningPorts: 0, runningServices: 0 },
      riskModel: { enabled: false, version: "v1" },
    };
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/devices/dev-1/posture")) return null;
      if (p.startsWith("/posture/devices/")) return { audits: [] };
      if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
      if (p.startsWith("/findings?")) return { findings: [{ id: "f-1", status: "open", riskScore: 70, vulnerability: { cveId: "CVE-2026-1000" }, evidenceJson: {} }], total: 1 };
      if (p === "/devices/dev-1") return contextDevice;
      return {};
    });
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Owner")).toBe(true);
    expect(treeHasText(host.tree(), "Unassigned")).toBe(true);
    expect(treeHasText(host.tree(), "Environment")).toBe(true);
    expect(treeHasText(host.tree(), "Internet-facing")).toBe(true);
    expect(treeHasText(host.tree(), "Unknown — not asserted")).toBe(true);
    expect(treeHasText(host.tree(), "Risk model v1 — context is not scored")).toBe(true);
    expect(hasControl(host, "Edit details")).toBe(true);

    let modal = findNode(host.tree(), (e) => e.type === DeviceContextModal);
    expect(modal).toBeTruthy();
    expect(modal!.props.isOpen).toBe(false);
    expect(modal!.props.payload).toBe(contextDevice);
    host.act(() => click(host, "Edit details"));
    await pump(host);
    modal = findNode(host.tree(), (e) => e.type === DeviceContextModal);
    expect(modal!.props.isOpen).toBe(true);

    const readsBefore = api.mock.calls.filter((c) => c[0] === "/devices/dev-1").length;
    host.act(() => (modal!.props.onSaved as any)({ ...contextDevice, owner: "Team Ops", environment: "prod", internetFacing: true, riskModel: { enabled: true, version: "v2" } }));
    await pump(host);
    expect(treeHasText(host.tree(), "Team Ops")).toBe(true);
    expect(treeHasText(host.tree(), "prod")).toBe(true);
    expect(treeHasText(host.tree(), "Yes — operator asserted")).toBe(true);
    expect(treeHasText(host.tree(), "Risk model v2 — context is scored")).toBe(true);
    expect(treeHasText(host.tree(), "CVE-2026-1000")).toBe(true);
    expect(api.mock.calls.filter((c) => c[0] === "/devices/dev-1").length).toBe(readsBefore);
    expect(findNode(host.tree(), (e) => e.type === DeviceContextModal)!.props.isOpen).toBe(true);
  });
});

describe("FE-003 — the rollback modal names the task it will roll back", () => {
  it("with one rollbackable task the modal shows that task's identity", async () => {
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/remediations?")) return { tasks: [task("t1")], total: 1 };
      if (String(path).startsWith("/findings?")) return { findings: [], total: 0 };
      if (String(path).startsWith("/devices/dev-1/posture")) return null;
      if (String(path).startsWith("/posture/devices/")) return { audits: [] };
      if (String(path) === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1" };
      return {};
    });
    const host = mount();
    await pump(host);

    host.act(() => click(host, "Rollback"));
    await pump(host);

    const dialog = findNode(host.tree(), (e) => e.props["aria-label"] === "Rollback reason");
    expect(dialog, "rollback modal did not open").toBeTruthy();
    // The CVE + package of the task that WILL be rolled back, in the modal.
    expect(nodeText(dialog)).toContain("CVE-2026-T1");
    expect(nodeText(dialog)).toContain("pkg-t1");
    // No ambiguity on a single-candidate host, so Confirm is armed.
    expect(rollbackConfirm(host).props.disabled).toBe(false);
  });

  it("refuses to POST at all while the choice is ambiguous, and names the count", async () => {
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/remediations?")) return { tasks: [task("t1"), task("t2")], total: 2 };
      if (String(path).startsWith("/findings?")) return { findings: [], total: 0 };
      if (String(path).startsWith("/devices/dev-1/posture")) return null;
      if (String(path).startsWith("/posture/devices/")) return { audits: [] };
      if (String(path) === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1" };
      return {};
    });
    const host = mount();
    await pump(host);
    host.act(() => click(host, "Rollback"));
    await pump(host);

    const dialog = findNode(host.tree(), (e) => e.props["aria-label"] === "Rollback reason");
    expect(nodeText(dialog)).toMatch(/2 tasks/);
    expect(nodeText(dialog)).toMatch(/choose/i);
    // The decisive assertion: the OLD code fired a rollback here, at
    // /remediations/t1/rollback, having asked nobody.
    expect(rollbackConfirm(host).props.disabled).toBe(true);

    host.act(() => rollbackConfirm(host).props.onClick());
    await pump(host);
    expect(remediationWrites()).toEqual([]);
  });

  it("POSTs to exactly the task the operator picked in the modal", async () => {
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/remediations?")) return { tasks: [task("t1"), task("t2")], total: 2 };
      if (String(path).startsWith("/findings?")) return { findings: [], total: 0 };
      if (String(path).startsWith("/devices/dev-1/posture")) return null;
      if (String(path).startsWith("/posture/devices/")) return { audits: [] };
      if (String(path) === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1" };
      if (String(path).startsWith("/remediations/t")) return { rollbackTask: { id: "rb-9" } };
      return {};
    });
    const host = mount();
    await pump(host);
    host.act(() => click(host, "Rollback"));
    await pump(host);

    const picker = findNode(host.tree(), (e) => e.props["aria-label"] === "Task to roll back");
    expect(picker, "ambiguous rollback offered no task selector").toBeTruthy();
    if (!picker) throw new Error("unreachable");
    expect(rollbackConfirm(host).props.disabled).toBe(true);

    // The operator picks the SECOND task, not the first row.
    host.act(() => (picker.props.onSelectionChange as (k: unknown) => void)("t2"));
    await pump(host);
    expect(rollbackConfirm(host).props.disabled).toBe(false);

    host.act(() => rollbackConfirm(host).props.onClick());
    await pump(host);

    const writes = remediationWrites();
    expect(writes).toHaveLength(1);
    expect(writes[0].path).toBe("/remediations/t2/rollback");
  });

  it("says so when nothing on the host can be rolled back", async () => {
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/remediations?")) return { tasks: [task("t9", { status: "pending_approval" })], total: 1 };
      if (String(path).startsWith("/findings?")) return { findings: [], total: 0 };
      if (String(path).startsWith("/devices/dev-1/posture")) return null;
      if (String(path).startsWith("/posture/devices/")) return { audits: [] };
      if (String(path) === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1" };
      return {};
    });
    const host = mount();
    await pump(host);

    // The button is not merely disabled — with no rollbackable task the
    // operator is told why, and told WHICH statuses are blocking it, instead
    // of pressing into a guaranteed 409.
    const btn = findNode(host.tree(), (e) => nodeText(e).trim() === "Rollback" && typeof e.props.onClick === "function");
    expect(btn?.props.disabled).toBe(true);
    expect(treeHasText(host.tree(), /No task on this host can be rolled back/)).toBe(true);
    expect(treeHasText(host.tree(), /present: pending_approval/)).toBe(true);
  });
});

describe("FE-024 — the posture audit request is role-gated like every sibling action", () => {
  it("an Operator gets the working control", async () => {
    const host = mount();
    await pump(host);
    const btn = control(host, "Run audit now");
    expect(btn.props.disabled).toBe(false);
  });

  it("a Viewer is offered no audit-request control at all (it used to 403)", async () => {
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount();
    await pump(host);
    expect(hasControl(host, "Run audit now"), "Viewer was handed a live audit-request button").toBe(false);
    // The control is still visible, disabled, with the reason — same pattern as
    // Remediate/Rollback/Reboot on this page and as app/posture/page.tsx.
    expect(inertControl(host, "Run audit now")).toBeTruthy();
    // FE-010: this sentence used to be the hand-written "Requires Operator+ to
    // request a posture audit" — a ROLE, and the same two words beside six
    // sibling buttons on this page. It now names the action, says what
    // requesting an audit WOULD do, and carries a role clause read out of the
    // permission table.
    //
    // Note the role CHANGED, and the old copy was the wrong one: this control
    // is gated on `can("approve")`, which PERM_MAP puts at ANALYST+, so the old
    // "Requires Operator+" told an Analyst they could not press a button the
    // server permits. Asserting the table's minimum is what makes that class of
    // drift impossible to reintroduce.
    expect(treeHasText(host.tree(), /Run audit now: asks the agent to run a [\w/]+ posture audit and files the result against this host\./)).toBe(true);
    expect(treeHasText(host.tree(), /Requires the Analyst role/)).toBe(true);
  });

  it("an Auditor is gated too — view_audit is not a write permission", async () => {
    USER.current = { email: "auditor@vmr.local", role: "Auditor" };
    const host = mount();
    await pump(host);
    expect(hasControl(host, "Run audit now")).toBe(false);
  });
});

describe("FE-031 — Remediate / Snapshot / Reboot are single-flight", () => {
  it("a double-clicked Snapshot creates ONE task", async () => {
    // Snapshot now confirms first (LVM-030), like Rollback/Reboot. The
    // single-flight invariant still holds: while the POST is in flight a
    // reopened dialog's confirm control is disabled, and the handler refuses a
    // second invocation anyway.
    const gate: Array<() => void> = [];
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/remediations" && (init as any)?.method === "POST") {
        return new Promise((resolve) => gate.push(() => resolve({ task: { id: "snap-1" } })));
      }
      return {};
    });
    const host = mount();
    await pump(host);

    const snapDialog = () => {
      const dlg = findNode(host.tree(), (e) => e.props["aria-label"] === "Capture snapshot");
      if (!dlg) throw new Error("device page: snapshot modal not found");
      return dlg;
    };
    const confirm = () => control(host, "Create snapshot task", snapDialog());

    // Open the confirmation and start the ONE task.
    host.act(() => click(host, "Snapshot"));
    await pump(host);
    expect(snapDialog()).toBeTruthy();
    host.act(() => confirm().props.onClick());
    await pump(host);

    // Re-open while the first POST is in flight: the confirm is disabled...
    host.act(() => click(host, "Snapshot"));
    await pump(host);
    expect(confirm().props.disabled).toBe(true);
    // ...and invoking it anyway is refused by the handler's guard.
    host.act(() => confirm().props.onClick());
    host.act(() => confirm().props.onClick());
    await pump(host);

    const posts = () => api.mock.calls.filter((c) => String(c[0]) === "/remediations" && (c[1] as any)?.method === "POST");
    expect(posts()).toHaveLength(1);
    expect((posts()[0][1] as any).json).toMatchObject({ action: "snapshot_create" });

    // And it re-arms once the first call settles.
    gate[0]();
    await pump(host);
    host.act(() => click(host, "Snapshot"));
    await pump(host);
    host.act(() => confirm().props.onClick());
    await pump(host);
    expect(posts()).toHaveLength(2);
  });

  it("a double-clicked Reboot creates ONE task", async () => {
    const gate: Array<() => void> = [];
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/remediations" && (init as any)?.method === "POST") {
        return new Promise((resolve) => gate.push(() => resolve({ task: { id: "rb-1" } })));
      }
      return {};
    });
    const host = mount();
    await pump(host);
    host.act(() => click(host, "Reboot"));
    await pump(host);

    // Re-find the dialog from the CURRENT tree on every assertion: a captured
    // element is a snapshot of the props at that moment, and a browser reads
    // the live handler.
    const rebootDialog = () => {
      const dlg = findNode(host.tree(), (e) => e.props["aria-label"] === "Reboot host");
      if (!dlg) throw new Error("device page: reboot modal not found");
      return dlg;
    };
    expect(rebootDialog()).toBeTruthy();
    control(host, "Reboot host", rebootDialog());

    host.act(() => control(host, "Reboot host", rebootDialog()).props.onClick());
    await pump(host);
    expect(control(host, "Reboot host", rebootDialog()).props.disabled).toBe(true);
    host.act(() => control(host, "Reboot host", rebootDialog()).props.onClick());
    await pump(host);

    const posts = api.mock.calls.filter((c) => String(c[0]) === "/remediations" && (c[1] as any)?.method === "POST");
    expect(posts).toHaveLength(1);
    expect((posts[0][1] as any).json).toMatchObject({ action: "system_reboot" });
    gate[0]();
  });

  it("a double-clicked Remediate submits ONE task", async () => {
    const gate: Array<() => void> = [];
    remediateMock.submit.mockImplementation(() => new Promise((resolve) => gate.push(() => resolve("Remediation requested"))) as any);
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/remediations?")) return { tasks: [], total: 0 };
      if (String(path).startsWith("/findings?")) {
        return {
          findings: [{ id: "f1", status: "open", riskScore: 95, vulnerability: { cveId: "CVE-2026-0001" } }],
          total: 1,
        };
      }
      if (String(path).startsWith("/devices/dev-1/posture")) return null;
      if (String(path).startsWith("/posture/devices/")) return { audits: [] };
      if (String(path) === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1" };
      return {};
    });
    const host = mount();
    await pump(host);

    host.act(() => click(host, "Remediate"));
    expect(control(host, "Remediate").props.disabled).toBe(true);
    host.act(() => click(host, "Remediate"));
    await pump(host);

    expect(remediateMock.submit).toHaveBeenCalledTimes(1);
    gate[0]();
    await pump(host);
  });
});

/* ────────────────────────────────────────────────────────────────────────
 * Structure, not behaviour: the two composition contracts the browser audit
 * (FE-C006, FE-C010) found on this page. Both are read off the page's REAL
 * element tree, so a regression cannot hide behind a matching string.
 * ──────────────────────────────────────────────────────────────────────── */

/** ancestor chain, inclusive of `from`'s own parent upward. */
function parentsOf(tree: unknown, from: any): any[] {
  const parents = new Map<any, any>();
  walk(tree, (el, parent) => { parents.set(el, parent); return undefined; });
  const out: any[] = [];
  for (let cur = parents.get(from) ?? null; cur; cur = parents.get(cur) ?? null) out.push(cur);
  return out;
}

/**
 * An element that takes keyboard focus on its own.
 *
 * `Tooltip.Trigger` counts because HeroUI ADDS `role="button"` + a tabIndex to
 * it at render time (@heroui/react tooltip.js) - the page never writes those
 * props, so a props-only scan would miss it and pass for the wrong reason.
 * `role="button"`/`role="link"` are listed for the same reason: they can be
 * authored directly.
 */
const isFocusable = (el: any): boolean =>
  el.type === Tooltip.Trigger
  || typeof el.props.tabIndex === "number"
  || el.props.role === "button"
  || el.props.role === "link";

/** A real control: the things an operator activates. */
const isControl = (el: any): boolean => el.type === Button || el.type === Link;

describe("FE-C006 — the status tab strip is reachable on a narrow window", () => {
  it("every status tab sits inside a horizontally scrollable region", async () => {
    const host = mount();
    await pump(host);

    const list = findNode(host.tree(), (e) => e.type === Tabs.List && e.props["aria-label"] === "Status");
    expect(list, "device page: no Status tab list").toBeTruthy();

    const tabs: any[] = [];
    walk(list, (el) => { if (el.type === Tabs.Tab) tabs.push(el); return undefined; });
    expect(tabs.length, "the status strip rendered no tabs at all").toBeGreaterThan(0);

    // A `whitespace-nowrap` tab cannot shrink, so a strip with no overflow
    // region silently pushes its tail (Failed) off the card. The scroll
    // container has to be an ANCESTOR of the list, not a sibling.
    const scrollable = parentsOf(host.tree(), list)
      .some((a) => typeof a.props.className === "string" && /\boverflow-x-(auto|scroll)\b/.test(a.props.className));
    expect(scrollable, "the status tab strip has no horizontal-scroll region").toBe(true);
  });

  it("the scroll region is on the filter column, so it can actually shrink", async () => {
    const host = mount();
    await pump(host);
    const list = findNode(host.tree(), (e) => e.type === Tabs.List && e.props["aria-label"] === "Status");
    const chain = parentsOf(host.tree(), list);
    // A min-width:0/flex-1 ancestor is what lets the column give up space
    // instead of pushing the whole filter bar off the card.
    expect(chain.some((a) => typeof a.props.className === "string" && /min-w-0/.test(a.props.className))).toBe(true);
  });
});

describe("FE-C010 — one focusable control per action, no nesting", () => {
  // Row actions only render for findings the page actually received, and the
  // read-only variants only render for a role without `approve` — so the
  // composition has to be probed with BOTH, or the check passes vacuously.
  const ROW = { id: "f1", status: "open", riskScore: 95, vulnerability: { cveId: "CVE-2026-0001" } };
  const OS_EOL_ROW = { ...ROW, id: "f2", evidenceJson: { os: { fixedBuild: "*" } } };

  async function mountRich(role: string, findings: any[] = [ROW, OS_EOL_ROW]): Promise<any> {
    USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
    api.mockImplementation(async (path: string) => {
      const p = String(path);
      if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
      if (p.startsWith("/findings?")) return { findings, total: findings.length };
      if (p.startsWith("/devices/dev-1/posture")) return null;
      if (p.startsWith("/posture/devices/")) return { audits: [] };
      if (p === "/devices/dev-1") return { id: "dev-1", hostname: "HOST-1", os: "Windows", osBuild: "10.0.19045" };
      return {};
    });
    const host = mount();
    await pump(host);
    return host;
  }

  const nestingOffenders = (host: any, only: "tooltip" | "focusable"): { scanned: number; controls: number; offenders: string[] } => {
    const offenders: string[] = [];
    let scanned = 0;
    let controls = 0;
    walk(host.tree(), (el) => {
      if (isControl(el)) controls++;
      if (only === "tooltip" ? el.type !== Tooltip.Trigger : !isFocusable(el)) return undefined;
      scanned++;
      // HeroUI's Tooltip.Trigger renders role="button" + tabIndex itself, so a
      // Button inside it is a button inside a button: duplicate role=button
      // nodes, an ambiguous accessible name, and a doubled focus stop.
      walk(el, (inner) => {
        if (inner === el) return undefined;
        if (isControl(inner)) {
          offenders.push(`${nodeText(el).trim() || "<unnamed wrapper>"} > ${nodeText(inner).trim() || "<unnamed control>"}`);
        }
        return undefined;
      });
      return undefined;
    });
    return { scanned, controls, offenders };
  };

  it("a write role: no tooltip trigger wraps a row control", async () => {
    const host = await mountRich("Operator");
    const { scanned, controls, offenders } = nestingOffenders(host, "tooltip");
    // Scanned-NOT-ZERO is part of the assertion: "no trigger wraps a button"
    // is trivially true if the page stops rendering tooltip triggers at all.
    expect(controls, "the page rendered no controls to check").toBeGreaterThan(0);
    expect(scanned, "the page rendered no tooltip triggers to check").toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });

  it("a read-only role: no tooltip trigger wraps the disabled control either", async () => {
    // This is the branch that produced the extra focusable: HeroUI's trigger
    // (role=button) + an <span tabIndex=0> + a <button> = three nested
    // interactive/focusable nodes for ONE action.
    const host = await mountRich("Viewer");
    const { scanned, controls, offenders } = nestingOffenders(host, "tooltip");
    expect(controls, "the read-only page rendered no controls to check").toBeGreaterThan(0);
    expect(scanned, "the read-only page rendered no tooltip triggers to check").toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });

  it("no focusable wrapper sits around another control", async () => {
    for (const role of ["Operator", "Viewer"]) {
      const host = await mountRich(role);
      const { scanned, controls, offenders } = nestingOffenders(host, "focusable");
      // Every focusable wrapper on this page must be the control itself, so a
      // healthy page has ZERO of them; non-vacuity comes from asserting the
      // page still renders controls AND at least one focusable node of its own
      // (the stale-inventory trigger), not from a non-zero offender scan.
      expect(controls, `role ${role}: no controls to check`).toBeGreaterThan(0);
      expect(scanned, `role ${role}: nothing focusable at all on the page`).toBeGreaterThan(0);
      expect(offenders, `role ${role}`).toEqual([]);
    }
  });

  it("every tooltip trigger carries a stable accessible name", async () => {
    const host = await mountRich("Viewer");
    await pump(host);

    const unnamed: string[] = [];
    let total = 0;
    walk(host.tree(), (el) => {
      if (el.type !== Tooltip.Trigger) return undefined;
      total++;
      const name = String(el.props["aria-label"] ?? "").trim();
      if (!name) unnamed.push(nodeText(el).trim() || "<empty trigger>");
      return undefined;
    });
    expect(total, "the page rendered no tooltip triggers to name").toBeGreaterThan(0);
    expect(unnamed).toEqual([]);
  });
});
