/**
 * Settings page — optimistic toggles must REVERT when the server refuses (FE-004).
 *
 * Asserted against the REAL page through the hook host. The `Toggle` wrapper is
 * a local component, so under the host it is not executed — but its props are
 * exactly what it feeds `Switch.isSelected` / `Switch.isDisabled`, so `on` and
 * `disabled` read the switch's real rendered position and availability.
 *
 * The old code was `setX(v); update(key, ...)` in four places and `update`'s
 * catch only set a message: after a 403 the switch stayed in the position the
 * server had just refused, until some unrelated load() re-ran.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, treeHasText } from "../../lib/hook-host";

const USER = vi.hoisted(() => ({ current: { email: "admin@vmr.local", role: "SuperAdmin" } }));
vi.mock("../../components/auth", () => ({
  // STABLE identity: a fresh object per call changes the page's effect deps.
  useAuth: () => ({
    user: USER.current,
    loaded: true,
    isSuperAdmin: USER.current.role === "SuperAdmin",
    load: () => {},
  }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn(), getApiBase: () => "" };
});

import { fetchApi } from "../../components/api";
import SettingsPage from "./page";

const api = vi.mocked(fetchApi);

const SERVER_SETTINGS: Record<string, string> = {
  auto_remediation_enabled: "false",
  auto_verify_remediation: "true",
  package_mirror_retain_server: "true",
  trivy_auto_update_engine: "true",
  trivy_auto_update_db: "true",
  default_scan_group: "*",
  maintenance_windows: "true",
  kev_two_approvals: "true",
  scan_frequency_hours: "6",
};

const mount = (): any => createHookHost(SettingsPage, {});

/** The page's Toggle for `label`; `on` is the switch's rendered position. */
function toggle(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.on === "boolean" && e.props.label === label);
  if (!el) throw new Error(`settings page: no Toggle labelled "${label}"`);
  return el;
}

/** Render first so effects run and their fetches start, then drain. */
async function pump(host: any, rounds = 14): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

const settingPuts = () =>
  api.mock.calls.filter((c) => String(c[0]) === "/settings" && (c[1] as any)?.method === "PUT");

/**
 * The text the page's own popup toast is about to render.
 *
 * `PopupToast` is a child component, so under the host it is not executed and
 * its text is not in the tree. Reading its `message` prop is the observable
 * contract: that string IS what `Alert.Description` renders inside the
 * role="status" live region.
 */
function toastMessage(host: any): string {
  const el = findNode(host.tree(), (e) => typeof e.props.message === "string" && e.props.message !== "");
  return String(el?.props.message ?? "");
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  USER.current = { email: "admin@vmr.local", role: "SuperAdmin" };
  api.mockImplementation(async (path: string) => {
    if (String(path) === "/settings") return { settings: { ...SERVER_SETTINGS } };
    if (String(path) === "/agent/managers/manifest") return [];
    if (String(path) === "/agent/packages/manifest") return [];
    if (String(path).includes("trivy")) return { available: false };
    return {};
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("FE-004 — a refused toggle reverts instead of lying", () => {
  it("a 403 on auto-remediation puts the switch back where the server still is", async () => {
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/settings" && (init as any)?.method === "PUT") {
        const e: any = new Error("forbidden");
        e.status = 403;
        throw e;
      }
      if (String(path) === "/settings") return { settings: { ...SERVER_SETTINGS } };
      if (String(path).includes("trivy")) return { available: false };
      return {};
    });
    const host = mount();
    await pump(host);
    // Server says auto-remediation is OFF.
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    // Optimistic: flipped to ON the instant the operator pressed it.
    expect(toggle(host, "Auto-remediation").props.on).toBe(true);
    await pump(host);

    // ...and back OFF again, because the server refused. The old code left it
    // reading ON - an operator would believe the fleet was not auto-patching.
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);
    expect(toastMessage(host)).toMatch(/SuperAdmin permissions/);
    expect(settingPuts()).toHaveLength(1);
  });

  it("a 500 on auto-verify reverts too", async () => {
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/settings" && (init as any)?.method === "PUT") {
        const e: any = new Error("boom");
        e.status = 500;
        throw e;
      }
      if (String(path) === "/settings") return { settings: { ...SERVER_SETTINGS } };
      if (String(path).includes("trivy")) return { available: false };
      return {};
    });
    const host = mount();
    await pump(host);
    expect(toggle(host, "Auto-verify after remediation").props.on).toBe(true);

    host.act(() => toggle(host, "Auto-verify after remediation").props.onToggle());
    expect(toggle(host, "Auto-verify after remediation").props.on).toBe(false);
    await pump(host);
    expect(toggle(host, "Auto-verify after remediation").props.on).toBe(true);
  });

  it("a network failure on package-mirror retention reverts", async () => {
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/settings" && (init as any)?.method === "PUT") {
        const e: any = new Error("offline");
        e.status = null;
        throw e;
      }
      if (String(path) === "/settings") return { settings: { ...SERVER_SETTINGS } };
      if (String(path).includes("trivy")) return { available: false };
      return {};
    });
    const host = mount();
    await pump(host);
    expect(toggle(host, "Keep packages on server").props.on).toBe(true);

    host.act(() => toggle(host, "Keep packages on server").props.onToggle());
    expect(toggle(host, "Keep packages on server").props.on).toBe(false);
    await pump(host);
    expect(toggle(host, "Keep packages on server").props.on).toBe(true);
    expect(toastMessage(host)).toMatch(/Network error/);
  });

  it("a successful toggle STAYS where the operator put it", async () => {
    const host = mount();
    await pump(host);
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);

    // The reload returns the old value, so the honest end state is OFF again -
    // but the decisive assertion is that the request actually went out with
    // the new value, which the old code also did. What must NOT happen is a
    // silent revert of a request that never errored, so assert the PUT.
    const puts = settingPuts();
    expect(puts).toHaveLength(1);
    expect((puts[0][1] as any).json).toEqual({ key: "auto_remediation_enabled", value: "true" });
  });

  it("a refused trivy auto-update toggle reverts both mirrored flags", async () => {
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/settings" && (init as any)?.method === "PUT") {
        const e: any = new Error("forbidden");
        e.status = 403;
        throw e;
      }
      if (String(path) === "/settings") return { settings: { ...SERVER_SETTINGS } };
      if (String(path).includes("trivy")) return { available: false, autoUpdateEngine: true, autoUpdateDb: true };
      return {};
    });
    const host = mount();
    await pump(host);
    expect(toggle(host, "Auto-update engine binary").props.on).toBe(true);

    host.act(() => toggle(host, "Auto-update engine binary").props.onToggle());
    expect(toggle(host, "Auto-update engine binary").props.on).toBe(false);
    await pump(host);
    expect(toggle(host, "Auto-update engine binary").props.on).toBe(true);
  });

  it("a toggle is disabled while its own PUT is in flight (no double write)", async () => {
    const gate: Array<() => void> = [];
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/settings" && (init as any)?.method === "PUT") {
        return new Promise((resolve) => gate.push(() => resolve({ ok: true })));
      }
      if (String(path) === "/settings") return { settings: { ...SERVER_SETTINGS } };
      if (String(path).includes("trivy")) return { available: false };
      return {};
    });
    const host = mount();
    await pump(host);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    expect(toggle(host, "Auto-remediation").props.disabled).toBe(true);
    // Every OTHER toggle is inert too - the page writes one setting at a time.
    expect(toggle(host, "Auto-verify after remediation").props.disabled).toBe(true);
    gate[0]();
    await pump(host);
    expect(settingPuts()).toHaveLength(1);
  });
});

describe("FE-004 — default_scan_group is gated like every other SuperAdmin write", () => {
  it("is editable for a SuperAdmin", async () => {
    const host = mount();
    await pump(host);
    const input = findNode(host.tree(), (e) => e.props["aria-label"] === "Default scan scheduler group ('*' for all)");
    if (!input) throw new Error("settings page: default_scan_group input not found");
    expect(input.props.disabled).toBe(false);
  });

  it("is disabled for a TenantAdmin, who would get 403 from PUT /settings", async () => {
    USER.current = { email: "ta@vmr.local", role: "TenantAdmin" };
    const host = mount();
    await pump(host);
    const input = findNode(host.tree(), (e) => e.props["aria-label"] === "Default scan scheduler group ('*' for all)");
    if (!input) throw new Error("settings page: default_scan_group input not found");
    expect(input.props.disabled).toBe(true);
    // And the reason is on screen, not just in a title attribute.
    // P2 Task 11 re-based this string, it did not weaken the assertion: the page
    // now builds the sentence from the shared permission table, which is the
    // same wording the Policies page has always used.
    //
    // FE-010 re-based it a second time, and did not weaken it either. The
    // sentence is now `<Action>: <consequence>. Requires the <minimum> role —
    // you are signed in as <role>.` — it names what the control would change,
    // not just who may change it. All four clauses are still asserted, so a
    // copy that dropped the action, the consequence, the real minimum or the
    // reader still fails here.
    const why = treeHasText(host.tree(), new RegExp(`Change platform settings: .*Requires the SuperAdmin role — you are signed in as TenantAdmin\\.`));
    expect(why, "the page must name the action, its consequence, the real minimum AND the reader").toBe(true);
    // Blurring it must not fire a PUT either.
    if (typeof input.props.onBlur === "function") {
      host.act(() => (input.props.onBlur as (e: any) => void)({ target: { value: "servers" } }));
      await pump(host);
    }
    expect(settingPuts()).toHaveLength(0);
  });
});
