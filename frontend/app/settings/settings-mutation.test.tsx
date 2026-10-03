/**
 * P1 Task 31 — a settings mutation must report WHAT ACTUALLY HAPPENED.
 *
 * The sibling suite (`toggle-revert.test.tsx`, FE-004) proved one half of the
 * contract: an optimistic toggle reverts when the server refuses. This suite
 * covers the half that was still missing, and the two directions that make the
 * difference between a page that is wrong and a page that LIES:
 *
 *   1. NOT APPLIED must be reported as not applied. After P1 Task 8 the backend
 *      answers 503 `DB_UNAVAILABLE` for a settings write whose database is down
 *      (and PUT /settings is explicitly named there: it "used to flip
 *      platform-wide auto-remediation with the audit dropped"). The page showed
 *      that 503 in a toast that `PopupToast` classified as a SUCCESS, because
 *      the page passed no `status` and the toast fell back to matching the
 *      English: "Couldn't save the setting (503): Settings require DB" contains
 *      none of /fail|error|requires|network|invalid|refused|expired/, so a
 *      database outage was rendered as a green checkmark.
 *
 *   2. A read the server never answered must not be rendered as a value. The
 *      page derived every toggle from `settings`, and `load()` did
 *      `if (d.settings) { ... }` with no failure branch: a 503 from
 *      `GET /settings` left `settings` at `{}` and every switch at its
 *      hardcoded literal, so the console showed a COMPLETE, healthy settings
 *      page — "Maintenance windows ON", "Auto-remediation OFF" — for a server
 *      that had told the operator nothing. That is the `d.settings || {}` shape
 *      P2 Task 12 closed everywhere else.
 *
 *   3. An applied change must not silently snap back. `load()` was fired on
 *      every write with no sequencing, so two overlapping writes whose reloads
 *      resolved out of order let the STALE snapshot win and un-apply a change
 *      the server had committed.
 *
 * Every assertion is against the page's own real element tree, produced by
 * `lib/hook-host.ts` (there is no jsdom here). Nothing below reads the page's
 * source text.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import React from "react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText } from "../../lib/hook-host";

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
import { PopupToast } from "../../components/toast";
import SettingsPage from "./page";

const api = vi.mocked(fetchApi);

/* ------------------------------------------------------------------ *
 * A server we can actually lie with
 *
 * `server` is the truth; GET copies it AT CALL TIME (so a deferred GET holds the
 * snapshot it was issued with, which is what makes the out-of-order reload
 * reproducible) and PUT writes it. `clamp` lets one case make the server store
 * something other than what was asked for, so "replace local state with the
 * RETURNED server value" is distinguishable from "keep the value I typed".
 * ------------------------------------------------------------------ */

const INITIAL: Record<string, string> = {
  auto_remediation_enabled: "false",
  auto_verify_remediation: "true",
  package_mirror_retain_server: "true",
  trivy_auto_update_engine: "true",
  trivy_auto_update_db: "true",
  maintenance_windows: "true",
  kev_two_approvals: "true",
  default_scan_group: "*",
  scan_frequency_hours: "6",
};

let server: Record<string, string> = {};
/** Refuse PUT /settings with this error shape (or null to accept). */
let refusePut: { status?: number | null; code?: string; message?: string } | null = null;
/** Answer PUT /settings 200 with a body that is not a confirmation. */
let putBody: unknown = undefined;
/** Answer GET /settings with this body instead of `{ settings }`. */
let readBody: unknown = undefined;
/** Answer GET /settings/trivy with this body instead of the real shape. */
let trivyBody: unknown = undefined;
/** Refuse GET /settings/trivy with this error. */
let refuseTrivy: { status?: number; code?: string; message?: string } | null = null;
/** GET /settings calls held until the test releases them, in issue order. */
let heldReads: Array<() => void> = [];
let holdReads = false;
/** Every key the page PUT, in order. */
let puts: Array<{ key: string; value: string }> = [];

function trivyAnswer(): unknown {
  return {
    stagedVersion: "0.60.0",
    dbSeed: { sizeBytes: 1024, modifiedAt: "2026-09-01T00:00:00.000Z" },
    binaries: {},
    latest: null,
    updateAvailable: false,
    lastChecked: "2026-09-01T00:00:00.000Z",
    autoUpdateEngine: server.trivy_auto_update_engine !== "false",
    autoUpdateDb: server.trivy_auto_update_db !== "false",
  };
}

function settingsAnswer(): unknown {
  return readBody !== undefined ? readBody : { settings: { ...server } };
}

function installServer() {
  api.mockImplementation(async (path: string, init: any) => {
    const p = String(path);
    if (p === "/settings" && (init as any)?.method === "PUT") {
      const json = (init as any).json as { key: string; value: string };
      puts.push({ key: json.key, value: json.value });
      if (refusePut) {
        const e: any = new Error(refusePut.message ?? `refused ${refusePut.status}`);
        if (refusePut.status !== undefined) e.status = refusePut.status;
        if (refusePut.code) e.code = refusePut.code;
        throw e;
      }
      if (putBody !== undefined) return putBody;
      server = { ...server, [json.key]: json.value };
      return { ok: true, key: json.key, value: json.value };
    }
    if (p === "/settings") {
      const snapshot = settingsAnswer();
      if (holdReads) {
        return new Promise((resolve, reject) => {
          heldReads.push(() => {
            // A 503 read is an error, a bad body is a resolved promise: both are
            // what the real transport does.
            if (readBody !== undefined && isErrorBody(readBody)) reject(readBody);
            else resolve(snapshot);
          });
        });
      }
      if (isErrorBody(snapshot)) throw snapshot;
      return snapshot;
    }
    if (p.includes("trivy")) {
      if (refuseTrivy) {
        const e: any = new Error(refuseTrivy.message ?? "trivy read failed");
        e.status = refuseTrivy.status ?? 503;
        if (refuseTrivy.code) e.code = refuseTrivy.code;
        throw e;
      }
      if (trivyBody !== undefined) return trivyBody;
      return trivyAnswer();
    }
    if (p === "/agent/managers/manifest") return { winget: { version: "1.2.3", sizeBytes: 10 } };
    if (p === "/agent/packages/manifest") return { retained: true, apps: {} };
    return {};
  });
}

/** A thrown-rejection stand-in for a 503 `GET /settings`. */
function unavailable503() {
  const e: any = new Error("Settings require DB");
  e.status = 503;
  e.code = "DB_UNAVAILABLE";
  return e;
}
function isErrorBody(v: unknown): boolean {
  return !!v && typeof v === "object" && (v as any).__throw === true;
}

/* ------------------------------------------------------------------ *
 * The page's real output
 * ------------------------------------------------------------------ */

const mount = (): any => createHookHost(SettingsPage, {});
const hosts: any[] = [];

/** The page's Toggle for `label`; `on` is the switch's rendered position. */
function toggle(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.on !== "undefined" && e.props.label === label);
  if (!el) throw new Error(`settings page: no Toggle labelled "${label}" is in the tree`);
  return el;
}

/** Every Toggle the page rendered, by label — the positive-control inventory. */
function toggleLabels(host: any): string[] {
  const out: string[] = [];
  const walkIt = (node: any): void => {
    if (Array.isArray(node)) { node.forEach(walkIt); return; }
    if (!node || typeof node !== "object" || node.props === undefined) return;
    if (typeof node.props.on !== "undefined" && typeof node.props.label === "string") out.push(node.props.label);
    for (const k of Object.keys(node.props)) walkIt(node.props[k]);
  };
  walkIt(host.tree());
  return out;
}

/**
 * The property a failed `GET /settings` must have: the switches that switch is
 * the SOURCE for are PRESENT (so the operator can see which controls exist) and
 * every one of them says UNKNOWN and is inert. `[]` would pass vacuously, and a
 * boolean would be the lie.
 *
 * Scoped to the settings-derived switches on purpose. The two trivy switches
 * read a DIFFERENT endpoint (`GET /settings/trivy`), and a value from a read
 * that did succeed is not a claim this page has no basis for.
 */
const SETTINGS_DERIVED = [
  "Auto-remediation",
  "Auto-verify after remediation",
  "KEV requires two approvals",
  "Maintenance windows",
  "Keep packages on server",
];
const TRIVY_DERIVED = ["Auto-update engine binary", "Auto-update database (trivy-db)"];

function assertNothingIsClaimed(host: any, when: string): void {
  for (const label of SETTINGS_DERIVED) {
    const el = toggle(host, label);
    expect(el.props.on as unknown, `${when}: ${label} must not present a value`).toBeNull();
    expect(el.props.disabled, `${when}: ${label} must not be operable`).toBe(true);
  }
}

function input(host: any, ariaLabel: string): any {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === ariaLabel);
  if (!el) throw new Error(`settings page: no control labelled "${ariaLabel}" is in the tree`);
  return el;
}

/**
 * The page's own popup toast: the message text and the STATUS it is told to
 * render. `status` must be explicit — `PopupToast` otherwise infers it by
 * matching /fail|error|requires|network|.../ against the English, which is how a
 * 503 came out green.
 */
function toast(host: any): { message: string; status: unknown } {
  const el = findNode(host.tree(), (e) => e.type === PopupToast);
  if (!el) throw new Error("settings page: PopupToast is not in the tree");
  return { message: String(el.props.message ?? ""), status: el.props.status };
}

/**
 * Render first so effects run and their fetches start, then drain.
 *
 * `rounds` is a COUNT of microtask hops, never a duration, and it is generous on
 * purpose: a short drain completes LESS work, so every "the switch did not
 * flip" / "no PUT was fired" assertion below would pass for the wrong reason
 * (the write was simply still in flight). Raise it rather than lower it.
 */
async function pump(host: any, rounds = 40): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/* ------------------------------------------------------------------ *
 * Fixtures
 * ------------------------------------------------------------------ */

beforeEach(() => {
  installDomStub();
  api.mockReset();
  USER.current = { email: "admin@vmr.local", role: "SuperAdmin" };
  server = { ...INITIAL };
  refusePut = null;
  putBody = undefined;
  readBody = undefined;
  trivyBody = undefined;
  refuseTrivy = null;
  heldReads = [];
  holdReads = false;
  puts = [];
  installServer();
});

afterEach(() => {
  for (const h of hosts.splice(0)) { try { h.unmount(); } catch { /* already down */ } }
  vi.restoreAllMocks();
});

/** The four platform switches that carry the revert contract. */
const PLATFORM_TOGGLES = [
  { key: "auto_remediation_enabled", label: "Auto-remediation", from: false },
  { key: "auto_verify_remediation", label: "Auto-verify after remediation", from: true },
  { key: "package_mirror_retain_server", label: "Keep packages on server", from: true },
  { key: "trivy_auto_update_engine", label: "Auto-update engine binary", from: true },
];

/* ================================================================== *
 * 1. THE POSITIVE CONTROL
 *
 * Every "did not flip" claim below is worthless if the control was never
 * rendered, so this establishes the harness really does see the page, that a
 * healthy read lands, and that a real press really does change the tree.
 * ================================================================== */

describe("positive control — the harness sees a real settings page", () => {
  it("renders every switch at the value the server reported", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);

    // The control EXISTS, at the server's value, for each of the four.
    for (const t of PLATFORM_TOGGLES) {
      expect(toggleLabels(host), `${t.label} must be in the tree`).toContain(t.label);
      expect(toggle(host, t.label).props.on, t.label).toBe(t.from);
    }
    // The other write controls are in the tree too — they are the ones the old
    // `update()` bypassed, and a "no PUT was fired" claim about them needs them
    // to exist.
    expect(toggleLabels(host)).toContain("KEV requires two approvals");
    expect(toggleLabels(host)).toContain("Maintenance windows");
    expect(toggle(host, "Maintenance windows").props.on).toBe(true);
    expect(toggle(host, "KEV requires two approvals").props.on).toBe(true);
    // A healthy read reports nothing as a failure.
    expect(toast(host).status).not.toBe("danger");
  });

  it("a real press flips the switch and sends the PUT", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    expect(toggle(host, "Auto-remediation").props.on).toBe(true);
    await pump(host);

    expect(puts).toEqual([{ key: "auto_remediation_enabled", value: "true" }]);
    // The server accepted it, so the page must show the server's new value.
    expect(toggle(host, "Auto-remediation").props.on).toBe(true);
  });

  it("the toast the page renders really does reach a live region", async () => {
    // Guards the assertion style used below: `toast().status` is only
    // meaningful if PopupToast consumes it. Render the page's OWN toast element
    // (minus the dismiss button, which needs a real DOM) and read the live-region
    // politeness an operator's screen reader actually gets.
    const host = mount();
    hosts.push(host);
    await pump(host);
    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);

    const el = findNode(host.tree(), (e) => e.type === PopupToast)!;
    const props = { ...el.props, onClose: undefined };
    const okHtml = renderToStaticMarkup(React.createElement(el.type as any, { ...props, status: "success", message: "Applied." }));
    const badHtml = renderToStaticMarkup(React.createElement(el.type as any, { ...props, status: "danger", message: "Applied." }));
    expect(okHtml).toContain('role="status"');
    // A success is announced politely; a failure assertively. Same sentence, so
    // the difference is the STATUS alone — which is the whole point: the old page
    // left the status to a regex over the message, and a 503's sentence matched
    // nothing, so it announced politely.
    expect(okHtml).toContain('aria-live="polite"');
    expect(badHtml).toContain('aria-live="assertive"');
    // And the page must be handing PopupToast one of the three explicit statuses.
    expect(String(el.props.status)).toMatch(/^(success|danger|warning)$/);
  });
});

/* ================================================================== *
 * 2. NOT APPLIED IS REPORTED AS NOT APPLIED
 * ================================================================== */

describe("a refused write is reported as not applied", () => {
  for (const t of PLATFORM_TOGGLES) {
    it(`${t.key} reverts and reports DANGER on 403`, async () => {
      refusePut = { status: 403, message: "forbidden" };
      const host = mount();
      hosts.push(host);
      await pump(host);
      expect(toggle(host, t.label).props.on).toBe(t.from);

      host.act(() => toggle(host, t.label).props.onToggle());
      expect(toggle(host, t.label).props.on).toBe(!t.from); // optimistic
      await pump(host);

      expect(toggle(host, t.label).props.on, "the switch must be back where the server still is").toBe(t.from);
      expect(toast(host).status, "a 403 must not render as a success").toBe("danger");
      expect(puts).toHaveLength(1);
    });
  }

  for (const t of PLATFORM_TOGGLES) {
    it(`${t.key} reverts and reports DANGER when the database is unavailable (503)`, async () => {
      // Exactly what PUT /settings answers after P1 Task 8 when the primary is
      // configured but failing: the mutation is NOT applied and the audit
      // rolled back with it, so this must read as a failure, not as a write.
      refusePut = { status: 503, code: "DB_UNAVAILABLE", message: "Settings require DB" };
      const host = mount();
      hosts.push(host);
      await pump(host);
      expect(toggle(host, t.label).props.on).toBe(t.from);

      host.act(() => toggle(host, t.label).props.onToggle());
      expect(toggle(host, t.label).props.on).toBe(!t.from);
      await pump(host);

      expect(toggle(host, t.label).props.on).toBe(t.from);
      // The bug: the old page passed no `status`, so PopupToast classified
      // "Couldn't save the setting (503): Settings require DB" by matching the
      // English — and none of /fail|error|requires|network|invalid|refused|
      // expired/ appear in it, so a database outage rendered GREEN.
      expect(toast(host).status, "a 503 must be a danger toast, not a green checkmark").toBe("danger");
      // And the report must name the outage, not guess at a permission problem.
      expect(toast(host).message).toMatch(/database|unavailable|retry|503/i);
      expect(toast(host).message).not.toMatch(/SuperAdmin permissions/);
    });
  }

  it("a network failure reverts and reports DANGER", async () => {
    refusePut = { status: null, message: "offline" };
    const host = mount();
    hosts.push(host);
    await pump(host);
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);

    expect(toggle(host, "Auto-remediation").props.on).toBe(false);
    expect(toast(host).status).toBe("danger");
  });

  it("a malformed body that is NOT a confirmation is reported as not applied", async () => {
    // 2xx with no `value`: the server did not say what it stored, so the page
    // cannot claim the operator's value is in force. The old code ignored the
    // body entirely and reported success.
    putBody = { ok: true };
    const host = mount();
    hosts.push(host);
    await pump(host);
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);

    expect(toast(host).status, "an unconfirmable 2xx is not a success").toBe("danger");
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);
  });

  it("a 2xx whose body is not JSON is a contract failure, not a success", async () => {
    const e: any = new Error("API returned 200 (text/html) — this route promises a JSON body (/settings). A proxy error page or truncated reply, not an empty result.");
    e.status = 200;
    e.code = "INVALID_API_RESPONSE";
    refusePut = { status: 200, code: "INVALID_API_RESPONSE", message: e.message };
    const host = mount();
    hosts.push(host);
    await pump(host);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);

    expect(toast(host).status).toBe("danger");
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);
  });
});

/* ================================================================== *
 * 3. AN APPLIED WRITE STAYS APPLIED — and takes the SERVER's value
 * ================================================================== */

describe("an applied write is reported as applied", () => {
  it("a 200 that confirms the value keeps the operator's choice", async () => {
    const host = mount();
    hosts.push(host);
    await pump(host);
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);

    expect(toast(host).status).toBe("success");
    expect(toggle(host, "Auto-remediation").props.on).toBe(true);
  });

  it("takes the value the SERVER stored, not the one that was typed", async () => {
    // The server clamps/coerces/validates; the page must show what is in force.
    putBody = { ok: true, key: "auto_remediation_enabled", value: "false" };
    const host = mount();
    hosts.push(host);
    await pump(host);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    expect(toggle(host, "Auto-remediation").props.on).toBe(true);
    await pump(host);

    // Server truth is false, so the switch must read OFF. The old code kept the
    // optimistic value and reported success, leaving the console claiming the
    // fleet would auto-patch when the server had refused to enable it.
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);
    expect(toast(host).status).toBe("success");
  });

  it("a stale reload cannot un-apply a change the server committed", async () => {
    // Two overlapping writes, each triggering its own authoritative reload. The
    // reload issued by the FIRST write is holding an older snapshot; if it is
    // allowed to land last it silently reverts the second write the server has
    // already committed.
    const host = mount();
    hosts.push(host);
    holdReads = true;

    // First load, released immediately so the page has a baseline.
    host.render();
    await Promise.resolve();
    heldReads.shift()!();
    await pump(host);
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);
    expect(toggle(host, "Auto-verify after remediation").props.on).toBe(true);

    // Write #1: auto-remediation ON. Its reload is issued and held.
    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    await pump(host);
    const staleRead = heldReads.shift();
    expect(staleRead, "the write must trigger an authoritative reload").toBeTruthy();

    // Write #2: auto-verify OFF. Its reload is issued and held.
    host.act(() => toggle(host, "Auto-verify after remediation").props.onToggle());
    await pump(host);
    const freshRead = heldReads.shift();
    expect(freshRead, "the second write must trigger its own reload").toBeTruthy();

    // The NEWER snapshot lands first...
    freshRead!();
    await pump(host);
    expect(server.auto_remediation_enabled).toBe("true");
    expect(server.auto_verify_remediation).toBe("false");
    expect(toggle(host, "Auto-verify after remediation").props.on).toBe(false);

    // ...then the STALE one, which knows nothing about write #2.
    staleRead!();
    await pump(host);

    // The server really did commit both. Un-applying write #2 here is exactly the
    // "silently snaps back to a state the operator did not choose" failure.
    expect(server.auto_verify_remediation).toBe("false");
    expect(toggle(host, "Auto-verify after remediation").props.on, "a committed change must not snap back").toBe(false);
    expect(toggle(host, "Auto-remediation").props.on).toBe(true);
  });
});

/* ================================================================== *
 * 4. A READ THE SERVER NEVER ANSWERED IS NOT A VALUE
 * ================================================================== */

describe("a failed read is not rendered as a setting", () => {
  it("a 503 from GET /settings claims nothing", async () => {
    readBody = Object.assign(unavailable503(), { __throw: true });
    const host = mount();
    hosts.push(host);
    await pump(host);

    // The old code set loading=false and rendered the whole page from `{}` plus
    // three hardcoded literals, so the console showed a complete, healthy
    // settings page for a server that had said nothing.
    assertNothingIsClaimed(host, "after a 503 read");
    // And it must say what happened, rather than the old "Cannot reach API"
    // (which is a diagnosis the page invented, for an outage it could not see).
    expect(toast(host).status).toBe("danger");
    expect(toast(host).message).toMatch(/database|unavailable|503|DB_UNAVAILABLE/i);
    // The trivy read is a SEPARATE call that succeeded, so its two switches are
    // still honest — a failure on one read is not a licence to blank the page.
    for (const label of TRIVY_DERIVED) {
      expect(toggle(host, label).props.on, `${label} still has a real read behind it`).toBe(true);
    }
  });

  it("a 200 with no settings map is a failed read, not an empty fleet of settings", async () => {
    // The `d.settings || {}` shape. A body that is not a settings map must not
    // leave the page rendering the hardcoded defaults as if they were read.
    readBody = {};
    const host = mount();
    hosts.push(host);
    await pump(host);

    assertNothingIsClaimed(host, "after a body with no settings map");
    expect(toast(host).status).toBe("danger");
  });

  it("a settings map with a non-string value is a failed read", async () => {
    readBody = { settings: { auto_remediation_enabled: 0, auto_verify_remediation: "true" } };
    const host = mount();
    hosts.push(host);
    await pump(host);

    assertNothingIsClaimed(host, "after a settings map with a non-string value");
    expect(toast(host).status).toBe("danger");
  });

  it("a 503 from GET /settings/trivy does not render the auto-update switches as ON", async () => {
    refuseTrivy = { status: 503, code: "DB_UNAVAILABLE", message: "Settings require DB" };
    const host = mount();
    hosts.push(host);
    await pump(host);

    // `trivy?.autoUpdateEngine ?? true` turns "the server said nothing" into a
    // confident ON — and a press from there would send `"false"` for a setting
    // the operator never read.
    for (const label of ["Auto-update engine binary", "Auto-update database (trivy-db)"]) {
      const el = findNode(host.tree(), (e) => e.props.label === label);
      expect(el, `${label} must be in the tree`).toBeTruthy();
      expect(el!.props.on as unknown, `${label} must not read ON from a failed read`).toBeNull();
      expect(el!.props.disabled, `${label} must not be pressable from a failed read`).toBe(true);
    }
    // The other settings are unaffected: a failed trivy read is not a license to
    // hide the whole page.
    expect(toggle(host, "Auto-remediation").props.on).toBe(false);
  });

  it("a trivy body that is missing its two booleans is a failed read", async () => {
    trivyBody = { stagedVersion: "0.60.0" };
    const host = mount();
    hosts.push(host);
    await pump(host);

    const el = findNode(host.tree(), (e) => e.props.label === "Auto-update engine binary");
    expect(el).toBeTruthy();
    expect(el!.props.on).toBeNull();
    expect(el!.props.disabled).toBe(true);
  });
});

/* ================================================================== *
 * 5. EVERY SETTINGS WRITE IS GATED AND SINGLE-FLIGHT
 *
 * `maintenance_windows` is the one that used to have no `disabled` prop at all
 * (a Viewer could press it and eat a 403), and it bypassed the pending guard
 * entirely, so an in-flight write on one control left the others live.
 * ================================================================== */

describe("every settings write is gated and single-flight", () => {
  it("Maintenance windows is not offered to a role the server would refuse", async () => {
    USER.current = { email: "auditor@vmr.local", role: "Auditor" };
    const host = mount();
    hosts.push(host);
    await pump(host);

    // POSITIVE CONTROL: the control is on screen, so "it did not fire" means
    // something.
    const el = toggle(host, "Maintenance windows");
    expect(toggle(host, "Maintenance windows").props.label).toBe("Maintenance windows");
    expect(el.props.disabled, "an Auditor must not be offered a SuperAdmin write").toBe(true);
    expect(treeHasText(host.tree(), /Requires the SuperAdmin role/)).toBe(true);

    host.act(() => toggle(host, "Maintenance windows").props.onToggle());
    await pump(host);
    expect(puts, "a refused-by-role control must fire no request").toHaveLength(0);
    expect(toast(host).status).toBe("danger");
  });

  it("an in-flight write on one control blocks the ones that used to bypass the guard", async () => {
    const gate: Array<() => void> = [];
    api.mockImplementation(async (path: string, init: any) => {
      if (String(path) === "/settings" && (init as any)?.method === "PUT") {
        return new Promise((resolve) => gate.push(() => {
          const json = (init as any).json;
          puts.push(json);
          server = { ...server, [json.key]: json.value };
          resolve({ ok: true, key: json.key, value: json.value });
        }));
      }
      return installServerAndDelegate(path, init);
    });

    const host = mount();
    hosts.push(host);
    await pump(host);

    host.act(() => toggle(host, "Auto-remediation").props.onToggle());
    expect(toggle(host, "Auto-remediation").props.disabled).toBe(true);

    // These three went straight to `update()` with no pending flag.
    for (const label of ["KEV requires two approvals", "Maintenance windows"]) {
      const el = toggle(host, label);
      expect(el.props.disabled, `${label} must be blocked while a write is in flight`).toBe(true);
      host.act(() => el.props.onToggle());
    }
    const group = input(host, "Default scan scheduler group ('*' for all)");
    expect(group.props.disabled, "default_scan_group must be blocked while a write is in flight").toBe(true);
    await pump(host);

    gate.forEach((g) => g());
    await pump(host);
    expect(puts, "only the first write may reach the server").toHaveLength(1);
  });
});

/** Route every non-PUT call through the shared server model. */
function installServerAndDelegate(path: string, init: any): Promise<unknown> {
  void init;
  const p = String(path);
  if (p === "/settings") return Promise.resolve({ settings: { ...server } });
  if (p.includes("trivy")) return Promise.resolve(trivyAnswer());
  if (p === "/agent/managers/manifest") return Promise.resolve({ winget: { version: "1.2.3", sizeBytes: 10 } });
  if (p === "/agent/packages/manifest") return Promise.resolve({ retained: true, apps: {} });
  return Promise.resolve({});
}

/* ================================================================== *
 * 6. A REFUSED TEXT WRITE DOES NOT STAY ON SCREEN
 * ================================================================== */

describe("a refused scan-group write does not stay in the field", () => {
  it("the field shows the server's value again after a refusal", async () => {
    refusePut = { status: 503, code: "DB_UNAVAILABLE", message: "Settings require DB" };
    const host = mount();
    hosts.push(host);
    await pump(host);

    const group = input(host, "Default scan scheduler group ('*' for all)");
    // POSITIVE CONTROL: the field exists and shows the server's value.
    expect(String(group.props.value)).toBe("*");

    host.act(() => group.props.onChange({ target: { value: "servers" } }));
    await pump(host);
    expect(String(input(host, "Default scan scheduler group ('*' for all)").props.value)).toBe("servers");
    host.act(() => input(host, "Default scan scheduler group ('*' for all)").props.onBlur({ target: { value: "servers" } }));
    await pump(host);

    expect(puts).toEqual([{ key: "default_scan_group", value: "servers" }]);
    expect(toast(host).status).toBe("danger");
    // The old Input was uncontrolled (`defaultValue` + read onBlur), so a refused
    // write left "servers" sitting in the field — the console then scheduled the
    // whole fleet's scans into a group the server never accepted.
    expect(String(input(host, "Default scan scheduler group ('*' for all)").props.value), "a refused group must not stay on screen").toBe("*");
  });

  it("a refused frequency choice leaves the server's interval selected", async () => {
    // The fleet is on Daily; the operator asks for Weekly and the server refuses.
    server = { ...server, scan_frequency_hours: "24" };
    refusePut = { status: 403, message: "forbidden" };
    const host = mount();
    hosts.push(host);
    await pump(host);

    // POSITIVE CONTROL: Daily is the selected interval the server reported.
    expect(findNode(host.tree(), (e) => e.props.variant === "primary" && e.props.children === "Daily"), "Daily must start selected").toBeTruthy();

    const weekly = findNode(host.tree(), (e) => e.props.children === "Weekly");
    if (!weekly) throw new Error("settings page: the Weekly scan-interval control is not in the tree");
    host.act(() => (weekly.props.onPress as () => void)());
    await pump(host);

    expect(puts).toEqual([{ key: "scan_frequency_hours", value: "168" }]);
    expect(toast(host).status).toBe("danger");
    // The page must reconcile to the server: Daily stays the drawn selection, and
    // the refused Weekly is not drawn as what the fleet is on.
    expect(findNode(host.tree(), (e) => e.props.variant === "primary" && e.props.children === "Daily"), "the server's interval must stay selected").toBeTruthy();
    expect(findNode(host.tree(), (e) => e.props.variant === "primary" && e.props.children === "Weekly"), "a refused interval must not be drawn as the server's value").toBeNull();
  });
});

/* ================================================================== *
 * 7. A PARTIAL RESET RECONCILES
 * ================================================================== */

describe("a partial settings reset does not leave the page on stale values", () => {
  it("re-reads the server when one of the three keys is refused", async () => {
    // Seed the fleet OFF the defaults BEFORE the first read, so the reset has
    // visible work and a stale page is detectable.
    server = { ...server, auto_remediation_enabled: "true", auto_verify_remediation: "false", package_mirror_retain_server: "false" };
    let n = 0;
    api.mockImplementation(async (path: string, init: any) => {
      const p = String(path);
      if (p === "/settings" && (init as any)?.method === "PUT") {
        const json = (init as any).json;
        n += 1;
        puts.push(json);
        // Key 1 and key 2 land; key 3 is refused by an outage.
        if (json.key === "package_mirror_retain_server") {
          const e: any = new Error("Settings require DB");
          e.status = 503;
          e.code = "DB_UNAVAILABLE";
          throw e;
        }
        server = { ...server, [json.key]: json.value };
        return { ok: true, key: json.key, value: json.value };
      }
      return installServerAndDelegate(p, init);
    });

    const host = mount();
    hosts.push(host);
    await pump(host);
    // POSITIVE CONTROL: the page read the pre-reset values.
    expect(toggle(host, "Auto-remediation").props.on).toBe(true);
    expect(toggle(host, "Auto-verify after remediation").props.on).toBe(false);
    expect(toggle(host, "Keep packages on server").props.on).toBe(false);

    // Open the danger dialog and confirm the settings reset. The button's
    // children are `[<RotateCcw/>, "Reset settings"]`, so match its TEXT.
    const reset = findNode(host.tree(), (e) => typeof e.props.onPress === "function" && nodeText(e).trim() === "Reset settings");
    if (!reset) throw new Error("settings page: the Reset settings control is not in the tree");
    host.act(() => (reset.props.onPress as () => void)());
    const confirm = findNode(host.tree(), (e) => typeof e.props.onPress === "function" && e.props.variant === "danger" && nodeText(e).trim() === "Confirm");
    if (!confirm) throw new Error("settings page: the danger-zone confirm control is not in the tree");
    host.act(() => (confirm.props.onPress as () => void)());
    // Three sequential write+reload rounds, each several microtask hops deep.
    // Draining a COUNT, not a duration (see pump's contract).
    await pump(host, 120);

    expect(n).toBe(3);
    // The exact keys and values the reset sends. This is the assertion that
    // replaced `expect(src).toContain('package_mirror_retain_server: "true"')`
    // in components/package-mirror-toggle.test.ts, which asserted the SPELLING
    // of the defaults and went red when they became a tuple array.
    expect(puts, "the reset must cover every key this page manages, with its documented default").toEqual([
      { key: "auto_remediation_enabled", value: "false" },
      { key: "auto_verify_remediation", value: "true" },
      { key: "package_mirror_retain_server", value: "true" },
    ]);
    expect(toast(host).status, "a half-applied reset is a failure report").toBe("danger");
    // Keys 1 and 2 DID land, so the page must show them landed — the old code
    // left them on the pre-reset values because it only called load() on the
    // all-three-succeeded branch, so the console read "auto-remediation ON" while
    // the server had just turned patching off.
    expect(toggle(host, "Auto-remediation").props.on, "a key that landed must be shown as landed").toBe(false);
    expect(toggle(host, "Auto-verify after remediation").props.on).toBe(true);
    // Key 3 was refused, so the server still has it OFF and the page must say OFF.
    expect(toggle(host, "Keep packages on server").props.on, "a refused key must show the server's value").toBe(false);
  });
});
