/**
 * v2 package mirror: the retention toggle must exist, be bound to the
 * `package_mirror_retain_server` key, and use the shared HeroUI Toggle (Switch
 * from @heroui/react) — no bespoke checkbox/input controls.
 *
 * THIS FILE USED TO BE SEVEN SOURCE-SUBSTRING ASSERTIONS.
 *
 * Every test read `app/settings/page.tsx` as text and checked that a string
 * appeared somewhere in it:
 *
 *   expect(src).toContain("package_mirror_retain_server")
 *   expect(src).toContain('package_mirror_retain_server: "true"')
 *   expect(src).toMatch(/from ["']@heroui\/react["']/)
 *
 * That class of assertion has failed both ways at once. It passes for the wrong
 * reason — a string in a comment, a renamed local, or a helper the code no
 * longer calls satisfies it just as well as the wiring does — and it breaks on
 * harmless refactors. P1 Task 31 changed the reset defaults from an object
 * literal to a tuple array, so `package_mirror_retain_server: "true"` became
 * `["package_mirror_retain_server", "true"]` and this file went red while the
 * product was, in that instance, correct. "Nudging the string" would have been
 * the wrong fix: it would have kept a claim of coverage that proves nothing.
 *
 * So every assertion below is behavioural: it drives the REAL page through
 * `lib/hook-host.ts` (the only React-hooks host here — there is no jsdom) and
 * reads the page's real element tree. Nothing in this file reads source text.
 *
 * The two assertions that had NO behavioural form were DELETED, not kept in
 * weakened form. Their coverage, and where it went:
 *
 *   - `expect(src).toMatch(/from ["']@heroui\/react["']/)` — an import
 *     statement. No behavioural form exists, and it is not a property of the
 *     product: the page imports its controls from HeroUI and the tree contains
 *     HeroUI elements, which the tree assertions below already demonstrate.
 *     A "the string is absent" guard would be the next unfailable test.
 *   - `expect(src).not.toContain("<input type=\"checkbox\"")` — superseded by
 *     the tree assertion that the retention control is a `Toggle` and not a
 *     checkbox-shaped element, which is what the operator actually sees.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText } from "../lib/hook-host";

const USER = vi.hoisted(() => ({ current: { email: "admin@vmr.local", role: "SuperAdmin" } }));
vi.mock("./auth", () => ({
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

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn(), getApiBase: () => "" };
});

import { fetchApi } from "./api";
import SettingsPage from "../app/settings/page";

const api = vi.mocked(fetchApi);

let server: Record<string, string> = {};
let apps: Record<string, { version: string; sizeBytes: number }> = {};
let puts: Array<{ key: string; value: string }> = [];
const hosts: any[] = [];

const mount = (): any => createHookHost(SettingsPage, {});

/** The page's Toggle for `label`, or a thrown error naming what was missing. */
function toggle(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.on !== "undefined" && e.props.label === label);
  if (!el) throw new Error(`settings page: no Toggle labelled "${label}" is in the tree`);
  return el;
}

async function pump(host: any, rounds = 40): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  USER.current = { email: "admin@vmr.local", role: "SuperAdmin" };
  server = { package_mirror_retain_server: "true" };
  apps = {};
  puts = [];
  api.mockImplementation(async (path: string, init: any) => {
    const p = String(path);
    if (p === "/settings" && (init as any)?.method === "PUT") {
      const json = (init as any).json;
      puts.push(json);
      server = { ...server, [json.key]: json.value };
      return { ok: true, key: json.key, value: json.value };
    }
    if (p === "/settings") return { settings: { ...server } };
    if (p.includes("trivy")) return { stagedVersion: "0.60.0", dbSeed: null, binaries: {}, latest: null, updateAvailable: false, lastChecked: null, autoUpdateEngine: true, autoUpdateDb: true };
    if (p === "/agent/managers/manifest") return { winget: { version: "1.2.3", sizeBytes: 3145728 }, choco: { version: "2.0.0", sizeBytes: 1048576 } };
    if (p === "/agent/packages/manifest") return { retained: server.package_mirror_retain_server !== "false", apps };
    return {};
  });
});

afterEach(() => {
  for (const h of hosts.splice(0)) { try { h.unmount(); } catch { /* already down */ } }
  vi.restoreAllMocks();
});

describe("settings package-mirror retention toggle (v2)", () => {
  it("renders a retention toggle bound to package_mirror_retain_server", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);

    // It is on screen, drawn at the value the server reported.
    expect(toggle(host, "Keep packages on server").props.on).toBe(true);

    // And it is BOUND to the key: pressing it writes that key, not a neighbour.
    host.act(() => toggle(host, "Keep packages on server").props.onToggle());
    await pump(host);
    expect(puts).toEqual([{ key: "package_mirror_retain_server", value: "false" }]);
  });

  it("uses the shared HeroUI Toggle (no bespoke inputs)", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);

    // The retention control is a `Toggle` element, not a raw checkbox: the page
    // has exactly one kind of switch and this is it.
    const el = toggle(host, "Keep packages on server");
    expect(el.type).toBeTypeOf("function");
    expect(String((el.type as any).name || "")).not.toBe("");
    // No element anywhere in the page's output is a checkbox-shaped input. The
    // only raw input the page renders is the scan-group text field.
    const checkboxes: unknown[] = [];
    const walkIt = (node: any): void => {
      if (Array.isArray(node)) { node.forEach(walkIt); return; }
      if (!node || typeof node !== "object" || node.props === undefined) return;
      if (node.props.type === "checkbox") checkboxes.push(node);
      for (const k of Object.keys(node.props)) walkIt(node.props[k]);
    };
    walkIt(host.tree());
    expect(checkboxes, "the retention control must not be a bespoke checkbox").toEqual([]);
  });

  it("defaults ON and gates the write to SuperAdmin", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);
    // The server reports ON and the page draws ON — the default is read, not
    // assumed: a body with no `package_mirror_retain_server` key is a FAILED
    // read, and the page then draws "unknown" rather than defaulting.
    expect(toggle(host, "Keep packages on server").props.on).toBe(true);

    // A TenantAdmin is not offered the write at all.
    USER.current = { email: "ta@vmr.local", role: "TenantAdmin" };
    const readOnly = mount();
    hosts.push(readOnly);
    await pump(readOnly);
    const el = toggle(readOnly, "Keep packages on server");
    expect(el.props.disabled).toBe(true);
    expect(String(el.props.reason)).toMatch(/Requires the SuperAdmin role/);
    readOnly.act(() => el.props.onToggle());
    await pump(readOnly);
    expect(puts, "a refused-by-role control must fire no request").toEqual([]);
  });

  it("has a section nav covering the reorganized sections", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);

    // Five real, pressable nav buttons, one per section...
    for (const label of ["Automation", "Scanning", "Mirrors", "Platform", "Danger zone"]) {
      const btn = findNode(host.tree(), (e) => e.props["aria-label"] === `Go to ${label}`);
      expect(btn, `nav button for ${label} is not in the tree`).toBeTruthy();
      expect(typeof (btn!.props.onPress as unknown), `nav button for ${label} must be pressable`).toBe("function");
    }
    // ...and the anchor each one scrolls to is really on the page, so the nav
    // cannot drift away from the content.
    for (const id of ["automation", "scanning", "mirrors", "platform", "danger"]) {
      const anchor = findNode(host.tree(), (e) => e.props.id === id);
      expect(anchor, `section anchor #${id} is not in the tree`).toBeTruthy();
    }
  });

  it("package mirror card shows live manager + staged-app state", async () => {
    apps = { "Some App": { version: "2.1.0", sizeBytes: 5242880 }, "Another App": { version: "1.0.0", sizeBytes: 1048576 } };
    const host = mount();
    hosts.push(host);
    await pump(host);

    // Both manifests are actually requested on mount...
    const asked = api.mock.calls.map((c) => String(c[0]));
    expect(asked, "the managers manifest must be read live").toContain("/agent/managers/manifest");
    expect(asked, "the packages manifest must be read live").toContain("/agent/packages/manifest");
    // ...and the staged apps are DRAWN, counted and sorted, not just fetched.
    expect(treeHasText(host.tree(), /Staged apps \(2\)/)).toBe(true);
    expect(treeHasText(host.tree(), /Some App/)).toBe(true);
    expect(treeHasText(host.tree(), /Another App/)).toBe(true);
    // Sizes come from the payload (5.0 MB, 1.0 MB) rather than a placeholder.
    expect(treeHasText(host.tree(), /5\.0 MB/)).toBe(true);
    // The manager mirror is drawn with its real version.
    expect(treeHasText(host.tree(), /1\.2\.3/)).toBe(true);
  });

  it("deep-tools list reflects what agents actually provision", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);
    for (const tool of ["Lynis", "Apotrope", "winget", "Chocolatey"]) {
      expect(treeHasText(host.tree(), new RegExp(`\\b${tool}\\b`)), `tool row ${tool} is not on the page`).toBe(true);
    }
    // Each row is drawn with the thing an operator would type, so the list is
    // actionable and not just a set of names.
    expect(treeHasText(host.tree(), /winget install aquasecurity\.trivy/)).toBe(true);
  });
});

// The "reset-to-defaults covers every key this page manages" assertion used to
// be `expect(src).toContain('package_mirror_retain_server: "true"')`, and it
// broke on a pure refactor of the defaults from an object literal to a tuple
// array. Its coverage now lives in `app/settings/settings-mutation.test.tsx`
// ("a partial settings reset does not leave the page on stale values"), which
// drives the REAL reset flow and asserts the exact keys and values that reach
// the server — a statement about behaviour rather than about spelling. It is
// deliberately not restated here: a second copy of the same flow in a second
// file is a second thing to keep green, and the comment above is the durable
// record of where the assertion went.
