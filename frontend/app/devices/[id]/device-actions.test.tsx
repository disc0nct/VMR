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
 *     Idempotency-Key and the server does not dedupe).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText } from "../../../lib/hook-host";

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

vi.mock("../../../components/api", async () => {
  const actual = await vi.importActual<any>("../../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

const remediateMock = vi.hoisted(() => ({ submit: vi.fn(async () => "Remediation requested") }));
vi.mock("../../../components/remediation-actions", () => ({
  submitRemediationTask: remediateMock.submit,
}));

import { fetchApi } from "../../../components/api";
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
    expect(treeHasText(host.tree(), /Requires Operator\+ to request a posture audit/)).toBe(true);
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
    // Never-resolving POST: the second press lands while the first is in
    // flight, which is exactly the double-click window.
    const gate: Array<() => void> = [];
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/remediations" && (init as any)?.method === "POST") {
        return new Promise((resolve) => gate.push(() => resolve({ task: { id: "snap-1" } })));
      }
      return {};
    });
    const host = mount();
    await pump(host);

    // (a) what actually stops the second real click: the button disables.
    host.act(() => click(host, "Snapshot"));
    expect(control(host, "Snapshot").props.disabled).toBe(true);

    // (b) and the handler refuses anyway if invoked again.
    host.act(() => click(host, "Snapshot"));
    host.act(() => click(host, "Snapshot"));
    await pump(host);

    const posts = () => api.mock.calls.filter((c) => String(c[0]) === "/remediations" && (c[1] as any)?.method === "POST");
    expect(posts()).toHaveLength(1);
    expect((posts()[0][1] as any).json).toMatchObject({ action: "snapshot_create" });

    // And it re-arms once the first call settles.
    gate[0]();
    await pump(host);
    host.act(() => click(host, "Snapshot"));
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
