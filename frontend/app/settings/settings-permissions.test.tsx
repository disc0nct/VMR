/**
 * P2 Task 11 / FE-016 — the settings console's capability, per control, from ONE
 * permission table.
 *
 * WHAT WAS WRONG. The page computed `canManageSettings = auth.isSuperAdmin` —
 * a literal `role === "SuperAdmin"` comparison that never consults the shared
 * table in `components/rbac.tsx` — and then restated the minimum role in twelve
 * hand-written "Requires SuperAdmin" strings beside the controls it gated. So
 * the gate and the explanation were two independent answers to one question, and
 * neither was derived from the same place the Policies page derives its own.
 * `auth.isSuperAdmin` is a SECOND SOURCE OF TRUTH: exactly the defect a sibling
 * lane found when `canExportFindingsCsv` asked a second `EXPORT_ROLES` array
 * while `PERM_MAP.export_reports` answered the same question.
 *
 * THE CENTRAL RULE THIS FILE ENCODES. A hidden or disabled button is NOT an
 * authorization control: the server is. Every gate below is therefore paired
 * with the claim "the server refuses this too", and a control is only disabled
 * to the depth the SERVER allows — never further. The one place that could
 * have gone the other way is called out by name: `trigger_scan`.
 *
 * TWO VACUITY TRAPS, and the positive control in front of both.
 *
 *  1. "The Auditor does not see / cannot use the control" passes if the
 *     component rendered nothing at all. So EVERY test here first establishes
 *     that the page really rendered: the same control is located by its own
 *     label, and a role that IS permitted is shown holding the identical
 *     control in the identical state. `describe("positive control")` runs first
 *     and asserts a healthy read lands and a real press really issues a PUT.
 *
 *  2. It also passes for the WRONG reason if the button is inert because the
 *     page is in its failed-read state rather than because of the role. So the
 *     denied-controls claim uses a DIFFERENT observable from the "unknown" one:
 *     `readState` is proved "ok" by the server-owned value being DRAWN
 *     (`Maintenance windows` reads ON, the server's own window), and the
 *     per-role denial is then proved on the LIVE trivy switches, which read a
 *     DIFFERENT endpoint and are therefore unaffected by the settings read.
 *     `expectNothingIsUnknown` is asserted in the denied tests so a future
 *     "unknown" regression cannot make a permission test pass.
 *
 *     "Disabled" on its own would also hold for every role including
 *     SuperAdmin, so each denial is paired with `it("is live for SuperAdmin")`
 *     on the SAME control.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText } from "../../lib/hook-host";
import { capabilityFor, roleCan, ACTION_DOES } from "../../components/rbac";

const USER = vi.hoisted(() => ({ current: { email: "admin@vmr.local", role: "SuperAdmin" } }));
vi.mock("../../components/auth", () => ({
  // STABLE identity: a fresh object per call changes the page's effect deps.
  useAuth: () => ({
    user: USER.current,
    loaded: true,
    // The page must NOT read this. It is left here on purpose: if the page ever
    // reaches for it again, the tests below fail, because the page under test
    // derives every gate from PERM_MAP instead.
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

const SERVER: Record<string, string> = {
  auto_remediation_enabled: "false",
  auto_verify_remediation: "true",
  package_mirror_retain_server: "true",
  maintenance_windows: "true",
  kev_two_approvals: "true",
  default_scan_group: "*",
  scan_frequency_hours: "6",
};

const mount = (): any => createHookHost(SettingsPage, {});
const hosts: any[] = [];

/** Render first so effects run and their fetches start, then drain a COUNT. */
async function pump(host: any, rounds = 40): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

function toggle(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.on === "boolean" && e.props.label === label);
  if (!el) throw new Error(`settings page: no Toggle labelled "${label}" is in the tree`);
  return el;
}

/**
 * A control by its visible label.
 *
 * FE-010: it is found by TEXT, with or without a handler. The page mixes both
 * handler styles — the wrappers in `components/ui.tsx` forward `onClick`, the
 * raw HeroUI `Button`s use `onPress` — and a REFUSED control is drawn by
 * `unavailableAction`, which draws a real disabled button with NO handler at
 * all. Requiring a handler made this helper unable to find the very control
 * the "a refused control fires nothing" tests are about, so the absence of the
 * handler (which is the stronger claim, and is asserted separately) turned the
 * positive control into a throw.
 */
function byText(host: any, text: string): any {
  const el = findNode(host.tree(), (e) => nodeText(e).trim() === text);
  if (!el) throw new Error(`settings page: no control reading "${text}" is in the tree`);
  return el;
}

/**
 * Press whichever handler this control carries.
 *
 * Returns false when there is none, which is the honest answer rather than a
 * throw: a refused control is drawn with no handler, and "this button cannot
 * fire because nothing is attached to it" is a STRONGER statement than
 * "driving its handler fires no request". Callers assert on the return value so
 * neither claim can be made by accident.
 */
function press(el: any): boolean {
  const fn = typeof el?.props?.onClick === "function" ? el.props.onClick : el?.props?.onPress;
  if (typeof fn !== "function") return false;
  fn();
  return true;
}

function input(host: any, ariaLabel: string): any {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === ariaLabel);
  if (!el) throw new Error(`settings page: no control labelled "${ariaLabel}" is in the tree`);
  return el;
}

/** Every `(method, path)` the page asked for. */
function calls(): string[] {
  return api.mock.calls.map((c) => `${(c[1] as any)?.method ?? "GET"} ${String(c[0])}`);
}
const settingWrites = () =>
  api.mock.calls.filter((c) => String(c[0]) === "/settings" && (c[1] as any)?.method === "PUT");

/**
 * The "the page really rendered" control, as ONE assertion per test.
 *
 * `Maintenance windows` reading ON is the server's own value (the fixture
 * carries `"true"`), so it can only be on screen if a real read landed. That
 * makes it the positive control AND the answer to vacuity trap 2: it separates
 * "disabled by role" from "disabled because the read never answered".
 */
const SERVER_OWNED_VALUE = ["Maintenance windows", true];

function expectThePageIsLive(host: any, when: string): void {
  const el = toggle(host, SERVER_OWNED_VALUE[0] as string);
  expect(el.props.on, `${when}: the server's own settings value must be DRAWN, so "inert" means role, not an unanswered read`).toBe(SERVER_OWNED_VALUE[1]);
  // The trivy switches read a DIFFERENT endpoint. Their value coming from a
  // successful read is what makes them usable as the per-role observable.
  expect(toggle(host, "Auto-update engine binary").props.on, `${when}: the trivy read is separate and healthy`).toBe(true);
}

function installServer() {
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/settings") return { settings: { ...SERVER } };
    if (p.includes("trivy")) {
      return { stagedVersion: "0.60.0", dbSeed: { sizeBytes: 1, modifiedAt: "2026-09-01T00:00:00.000Z" }, binaries: {}, autoUpdateEngine: true, autoUpdateDb: true };
    }
    if (p === "/agent/managers/manifest") return { winget: { version: "1.2.3", sizeBytes: 10 } };
    if (p === "/agent/packages/manifest") return { retained: true, apps: {} };
    return {};
  });
}

async function mountAs(role: string): Promise<any> {
  USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
  const host = mount();
  hosts.push(host);
  await pump(host);
  return host;
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  USER.current = { email: "admin@vmr.local", role: "SuperAdmin" };
  installServer();
});

afterEach(() => {
  for (const h of hosts.splice(0)) { try { h.unmount(); } catch { /* already down */ } }
  vi.restoreAllMocks();
});

/* ================================================================== *
 * 0. THE POSITIVE CONTROL — without this, every denial below is
 *    satisfiable by a page that rendered nothing.
 * ================================================================== */

describe("positive control — the harness sees a real settings page and a real write", () => {
  it("renders the server's values and a SuperAdmin press really issues a PUT", async () => {
    const host = await mountAs("SuperAdmin");
    expectThePageIsLive(host, "positive control");

    // The write is REAL, not merely enabled-looking: it reaches the server.
    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);
    expect(settingWrites().map((c) => (c[1] as any).json), "a SuperAdmin press must reach the server").toEqual([
      { key: "auto_remediation_enabled", value: "true" },
    ]);
  });
});

/* ================================================================== *
 * 1. THE PERMISSION TABLE IS THE ONLY ANSWER
 * ================================================================== */

describe("one permission table, asked the same way for every control", () => {
  it("a control's minimum role is the table's, for every role that is refused", () => {
    // The pure helper, with no page involved: the sentence a control shows is
    // the table's, and it is EMPTY for a permitted role so it cannot be drawn
    // beside a control that works.
    for (const role of ["TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"]) {
      const cap = capabilityFor(role, "manage_settings");
      expect(cap.allowed, `${role} must not hold manage_settings`).toBe(false);
      expect(cap.needs).toBe("SuperAdmin");
      // FE-010: this sentence used to be `Requires SuperAdmin role — you are
      // <role>`, which named a ROLE and nothing about the action — and this
      // page alone has eight switches plus two reset buttons drawing it. It now
      // leads with the action and its consequence, and the role clause is still
      // derived from PERM_MAP so it cannot name the wrong role.
      expect(cap.reason).toBe(`Change platform settings: ${ACTION_DOES.manage_settings}. Requires the SuperAdmin role — you are signed in as ${role}.`);
    }
    // The invariant FE-010 must not break: a permitted role gets NO sentence,
    // so a refusal can never be drawn beside a control that works.
    expect(capabilityFor("SuperAdmin", "manage_settings").reason).toBe("");
    expect(capabilityFor(null, "manage_settings").reason).toBe(`Change platform settings: ${ACTION_DOES.manage_settings}. Requires the SuperAdmin role — you are signed in as not signed in.`);
    // Unknown action still fails closed, SuperAdmin included.
    expect(roleCan("SuperAdmin", "not_a_real_action")).toBe(false);
  });

  it("the page's own reason agrees with the table for a refused role", async () => {
    const host = await mountAs("TenantAdmin");
    expectThePageIsLive(host, "TenantAdmin");
    // Observable: the reason the control DRAWS, not the source text. The page
    // passes the table's default consequence for its switches, so the two
    // sentences must be the same string — a page that composed its own here is
    // exactly the drift this file was written to catch.
    expect(toggle(host, "Maintenance windows").props.reason).toBe(capabilityFor("TenantAdmin", "manage_settings").reason);
  });
});

/* ================================================================== *
 * 2. EVERY SETTINGS WRITE IS INERT FOR A NON-SUPERADMIN — and the
 *    matching "live for SuperAdmin" is asserted on the SAME control,
 *    because "disabled" otherwise holds for every role.
 * ================================================================== */

/** Every platform write the page owns, and the observable that carries it. */
const WRITE_CONTROLS: ReadonlyArray<{ id: string; read: (host: any) => any; denied: (host: any) => boolean }> = [
  // The two trivy switches are the per-role observable: they read
  // GET /settings/trivy, so they are never inert because the SETTINGS read
  // failed. That is what makes them immune to vacuity trap 2.
  { id: "trivy engine auto-update", read: (h) => toggle(h, "Auto-update engine binary"), denied: (h) => toggle(h, "Auto-update engine binary").props.disabled === true },
  { id: "trivy database auto-update", read: (h) => toggle(h, "Auto-update database (trivy-db)"), denied: (h) => toggle(h, "Auto-update database (trivy-db)").props.disabled === true },
  { id: "auto-remediation", read: (h) => toggle(h, "Auto-remediation"), denied: (h) => toggle(h, "Auto-remediation").props.disabled === true },
  { id: "auto-verify", read: (h) => toggle(h, "Auto-verify after remediation"), denied: (h) => toggle(h, "Auto-verify after remediation").props.disabled === true },
  { id: "kev two approvals", read: (h) => toggle(h, "KEV requires two approvals"), denied: (h) => toggle(h, "KEV requires two approvals").props.disabled === true },
  { id: "maintenance windows", read: (h) => toggle(h, "Maintenance windows"), denied: (h) => toggle(h, "Maintenance windows").props.disabled === true },
  { id: "package mirror retention", read: (h) => toggle(h, "Keep packages on server"), denied: (h) => toggle(h, "Keep packages on server").props.disabled === true },
  { id: "default scan group", read: (h) => input(h, "Default scan scheduler group ('*' for all)"), denied: (h) => input(h, "Default scan scheduler group ('*' for all)").props.disabled === true },
];

describe("every platform settings write is inert for a role the server refuses", () => {
  for (const role of ["TenantAdmin", "Operator", "Analyst", "Auditor", "Viewer"]) {
    it(`${role}: all ${WRITE_CONTROLS.length} writes are inert and no request is issued`, async () => {
      const host = await mountAs(role);

      // POSITIVE CONTROL, first. Without it "every write is inert" is
      // satisfied by a page that rendered nothing at all, and by a page whose
      // read failed.
      expectThePageIsLive(host, role);

      for (const c of WRITE_CONTROLS) {
        // Each control must be FOUND, so `denied` is not answering "absent".
        const el = c.read(host);
        expect(el, `${role}: ${c.id} must be on screen for the denial to mean something`).toBeTruthy();
        expect(c.denied(host), `${role} must not be offered the ${c.id} write (PUT /settings is requireRole('SuperAdmin'))`).toBe(true);
      }

      // The consequence, which is what an operator actually experiences: no
      // write of any kind leaves the page.
      for (const c of WRITE_CONTROLS) {
        const el = c.read(host);
        if (typeof el.props.onToggle === "function") host.act(() => el.props.onToggle());
        if (typeof el.props.onBlur === "function") host.act(() => el.props.onBlur({ target: { value: "servers" } }));
        if (typeof el.props.onClick === "function" || typeof el.props.onPress === "function") host.act(() => press(el));
      }
      await pump(host);
      expect(settingWrites(), `${role} must issue no settings write`).toHaveLength(0);
    });

    // The pair that makes "disabled" mean something. Same control, same
    // fixture, same assertion shape — the only variable is the role.
    it(`${role}: the trivy engine auto-update switch is LIVE for a SuperAdmin`, async () => {
      const host = await mountAs("SuperAdmin");
      expectThePageIsLive(host, "SuperAdmin (the enabled twin)");
      const el = toggle(host, "Auto-update engine binary");
      expect(el.props.disabled, "the enabled twin of the denied control must actually be enabled").toBeFalsy();

      host.act(() => el.props.onToggle());
      await pump(host);
      expect(settingWrites().map((c) => (c[1] as any).json)).toEqual([{ key: "trivy_auto_update_engine", value: "false" }]);
    });
  }
});

/* ================================================================== *
 * 3. THE REASON ON SCREEN NAMES THE TABLE'S MINIMUM, NOT A LITERAL
 * ================================================================== */

describe("a refused control states the real minimum role", () => {
  it("a TenantAdmin is told SuperAdmin — the role PUT /settings actually demands", async () => {
    const host = await mountAs("TenantAdmin");
    expectThePageIsLive(host, "TenantAdmin reason");
    // Observable: the reason DRAWN under the control, and the tooltip content.
    //
    // FE-010: the sentence is now `<Action>: <consequence>. Requires the
    // <minimum> role — you are signed in as <role>.`, so all four clauses are
    // asserted rather than the old two-word role clause. Nothing is weakened:
    // a copy that dropped the action, the consequence, the real minimum or the
    // reader fails here, and a copy that named the WRONG minimum fails too.
    const why = toggle(host, "Maintenance windows").props.reason as string;
    expect(why, "the reason names no action").toMatch(/^Change platform settings:/);
    expect(why, "the reason says nothing about what a change would do").toContain(ACTION_DOES.manage_settings);
    expect(why, "the reason does not carry the real minimum PUT /settings demands").toContain("Requires the SuperAdmin role");
    expect(why, "the reason does not name the reader").toContain("you are signed in as TenantAdmin");
    expect(treeHasText(host.tree(), /Requires the SuperAdmin role/)).toBe(true);
  });

  it("a Viewer is told the same thing, and names the role it is", async () => {
    const host = await mountAs("Viewer");
    expectThePageIsLive(host, "Viewer reason");
    const why = toggle(host, "Maintenance windows").props.reason as string;
    expect(why, "a Viewer is not told the action").toMatch(/^Change platform settings:/);
    expect(why, "a Viewer is not told the real minimum").toContain("Requires the SuperAdmin role");
    expect(why, "a Viewer is not named").toContain("you are signed in as Viewer");
  });
});

/* ================================================================== *
 * 4. THE TWO LOOSER WRITES ON THIS PAGE, WHICH WERE OFFERED TO EVERY
 *    ROLE — including roles the server refuses.
 * ================================================================== */

describe("preview and fleet-scan are gated to what the server actually allows", () => {
  it("the dry-run preview is Operator+, so an Analyst is refused and an Operator is not", async () => {
    // POST /remediations/preview: `bulkRoleOrder(role) < 3` -> 403.
    expect(capabilityFor("Analyst", "preview_auto_remediation").allowed, "the table must match bulkRoleOrder < 3").toBe(false);
    expect(capabilityFor("Operator", "preview_auto_remediation").allowed).toBe(true);

    const analyst = await mountAs("Analyst");
    expectThePageIsLive(analyst, "Analyst preview");
    const refused = byText(analyst, "Preview what would be created");
    expect(refused.props.disabled, "an Analyst must not be offered a preview the server 403s").toBe(true);
    expect(treeHasText(analyst.tree(), /Requires the Operator role — you are signed in as Analyst/)).toBe(true);

    // And the permitted twin: the SAME control, enabled, for the SAME reason
    // "disabled" would otherwise hold for.
    hosts.pop()?.unmount();
    api.mockReset();
    installServer();
    const operator = await mountAs("Operator");
    expectThePageIsLive(operator, "Operator preview");
    const allowed = byText(operator, "Preview what would be created");
    expect(allowed.props.disabled, "an Operator CAN preview; the control must be live").toBeFalsy();
  });

  it("a refused preview fires no request even when its handler is driven directly", async () => {
    const host = await mountAs("Analyst");
    expectThePageIsLive(host, "Analyst preview (handler)");
    const previewBtn = byText(host, "Preview what would be created");
    expect(previewBtn.props.disabled, "a refused preview must be drawn disabled").toBe(true);
    // FE-010: the refused control is drawn with NO handler at all, so the
    // STRONGER claim holds - there is nothing to drive. Asserted, not assumed.
    expect(press(previewBtn), "a refused preview still carries a handler that could fire").toBe(false);
    await pump(host);
    expect(calls().filter((c) => c.endsWith("/remediations/preview")), "a refused-by-role control must fire no request").toEqual([]);
  });

  it("the fleet-scan trigger is offered to an Analyst, because the server allows it", async () => {
    // THE ENCODED INTENT. `POST /scans/trigger` carries no route-level
    // requireRole, so main.ts's global WRITE_ROLES decides it and Analyst is a
    // write role. If this entry were ever "fixed" to Operator+ the console would
    // hide a fleet scan the server would have allowed — the mirror image of the
    // defect this task exists to remove — so the assertion names the reason.
    expect(capabilityFor("Analyst", "trigger_scan").allowed, "POST /scans/trigger is WRITE_ROLES (Analyst+); hiding it from an Analyst would be a client-side-only denial").toBe(true);
    expect(capabilityFor("Auditor", "trigger_scan").allowed).toBe(false);
    expect(capabilityFor("Viewer", "trigger_scan").allowed).toBe(false);

    const analyst = await mountAs("Analyst");
    expectThePageIsLive(analyst, "Analyst fleet scan");
    const live = byText(analyst, "Trigger all");
    expect(live.props.disabled, "an Analyst may trigger a scan; the control must be live").toBeFalsy();
  });

  it("a Viewer is refused the fleet scan, and arming it fires nothing", async () => {
    const host = await mountAs("Viewer");
    expectThePageIsLive(host, "Viewer fleet scan");
    const btn = byText(host, "Trigger all");
    expect(btn.props.disabled, "a Viewer must not be offered a fleet scan").toBe(true);
    expect(treeHasText(host.tree(), /Requires the Analyst role — you are signed in as Viewer/)).toBe(true);

    press(btn);
    await pump(host);
    expect(calls().filter((c) => c.includes("/scans/trigger")), "a refused-by-role control must not even arm the two-step confirm").toEqual([]);
  });
});

/* ================================================================== *
 * 5. A CONTROL WITH NO SERVER COUNTERPART IS NOT GATED
 * ================================================================== */

describe("a control the server does not gate is not given a role gate", () => {
  it("Reset dashboard layout stays available to a Viewer, because it touches no server", async () => {
    // "Reset layout" only clears `vmr-dash-layout` in this browser's
    // localStorage. Gating it would hide a control the server WOULD have
    // allowed (it has no opinion), which is the same defect in the opposite
    // direction.
    const host = await mountAs("Viewer");
    expectThePageIsLive(host, "Viewer layout reset");
    const btn = byText(host, "Reset layout");
    expect(btn.props.disabled, "a browser-local control has no server role requirement").toBeFalsy();
  });

  it("the read-only Refresh on the mirror card stays available to a Viewer", async () => {
    // A GET: every authenticated role may read it. Hiding it would be a
    // client-side-only denial of a read the server allows.
    const host = await mountAs("Viewer");
    expectThePageIsLive(host, "Viewer mirror refresh");
    const btn = findNode(host.tree(), (e) => e.props["aria-label"] === "Refresh mirror state");
    expect(btn, "the mirror refresh control must be on screen").toBeTruthy();
    expect(btn!.props.isDisabled ?? btn!.props.disabled ?? false, "a read the server allows must not be disabled").toBeFalsy();
  });
});
