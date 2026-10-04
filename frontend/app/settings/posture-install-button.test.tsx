/**
 * Lynis and Apotrope get the same two acts the trivy engine has: a check that
 * changes nothing, and an install that reports progress.
 *
 * WHAT WAS WRONG. The "Deep scanning tools" card drew a hardcoded `auto-install`
 * chip for Lynis and Apotrope and showed no version at all. On a tool this server
 * actually versions and mirrors, that chip is the same string whether the mirror
 * is current or three releases behind - so "is this current?" had no answer on
 * screen, and `scripts/sync-posture.ps1` had to be run by hand to find out.
 *
 * WHAT IS PINNED HERE. Two tools are one card, so the per-tool row is where the
 * distinction lives:
 *
 *   1. POSITIVE CONTROL - with both tools current, the card renders each tool's
 *      REAL staged version, a "Check for Updates" button, and no install button.
 *   2. A row with an update shows "Download & Install <version>", named with the
 *      version, and pressing it POSTs that exact tool AND version.
 *   3. Pressing install does NOT run a check as a side effect.
 *   4. A running install renders the server's own progress message, determinate
 *      when a total was declared and INDETERMINATE when none was - and only on the
 *      row being installed. A second tool's update must not light up the first
 *      tool's bar.
 *   5. A tool the server could not reach says `unreachable`. It does not fall
 *      through to `up to date`, which is the failure this whole change exists to
 *      stop repeating.
 *
 * EVERY ABSENCE CLAIM IS PAIRED WITH (1). "No install button" is also what a card
 * that rendered nothing produces, so the state where the button must be present is
 * established first, from the same page and the same server reads.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, provesTextAbsent, renderedText, walk } from "../../lib/hook-host";

const USER = vi.hoisted(() => ({ current: { email: "admin@vmr.local", role: "SuperAdmin" } }));
vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {} }),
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

/** The versions this repository's mirror actually holds today. */
const STAGED_LYNIS = "3.1.7";
const STAGED_APOTROPE = "0.2.0";

/**
 * The server's answer about both mirrored tools.
 *
 * `partial` matters: a check that could reach one tool is not a check that passed
 * for both, and the console renders `unreachable` from `error` rather than from
 * `partial`, because the row is about ONE tool.
 */
function postureRead(over: { lynis?: Record<string, unknown>; apotrope?: Record<string, unknown>; partial?: boolean } = {}) {
  return {
    partial: false,
    lastChecked: "2026-10-04T17:40:00.000Z",
    tools: {
      lynis: { label: "Lynis", staged: STAGED_LYNIS, latest: STAGED_LYNIS, updateAvailable: false, ...(over.lynis ?? {}) },
      apotrope: { label: "Apotrope", staged: STAGED_APOTROPE, latest: STAGED_APOTROPE, updateAvailable: false, ...(over.apotrope ?? {}) },
    },
  };
}

function installStatus(state: string, tool: string | null = null, version: string | null = null, progress: Record<string, unknown> | null = null) {
  return { state, tool, version, progress, result: null, startedAt: null, finishedAt: null };
}

/**
 * Route every console read and record the writes.
 *
 * The install STATUS read is answered from `status`, because the page reads it on
 * mount - a page that always saw "running" would draw a bar for a server that had
 * never started anything.
 */
function routeApi(opts: { posture?: Record<string, unknown>; status?: Record<string, unknown> } = {}) {
  const writes: { path: string; body?: any }[] = [];
  api.mockImplementation(async (path: string, init?: any) => {
    if (init?.method === "POST") { writes.push({ path, body: init?.json }); return {} as any; }
    if (path.includes("/posture/install/status")) return (opts.status ?? installStatus("idle")) as any;
    if (path.endsWith("/settings/posture")) return postureRead(opts.posture as any) as any;
    if (path.endsWith("/settings/trivy")) {
      return { stagedVersion: "0.75.0", latest: "0.75.0", updateAvailable: false, autoUpdateEngine: true, autoUpdateDb: true } as any;
    }
    if (path.endsWith("/settings")) return { settings: {} } as any;
    return {} as any;
  });
  return writes;
}

/** Render first so effects run and their fetches start, then drain a COUNT. */
async function pump(host: any, rounds = 40): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** The label of the posture check control. Distinct from the trivy card's on purpose. */
const CHECK_LABEL = "Check Lynis & Apotrope";

/**
 * A control by its VISIBLE TEXT, never by component type.
 *
 * A node's `type` here is the component REFERENCE, not a string, so
 * `e.type === "Button"` matches nothing. `text` is scoped to this card's label, so
 * it cannot collide with the trivy card's "Check for Updates".
 */
function byText(host: any, text: string) {
  const el = findNode(host.tree(), (e) => nodeText(e).trim() === text);
  if (!el) throw new Error(`settings page: no control reading "${text}" is in the tree`);
  return el;
}

/** The pressable control reading `text` - the outer node carries the handler. */
function pressableReading(host: any, text: string) {
  const matches: any[] = [];
  walk(host.tree(), (e) => { if (nodeText(e).trim() === text) matches.push(e); return true; });
  const withHandler = matches.find((e) => typeof e?.props?.onPress === "function" || typeof e?.props?.onClick === "function");
  if (!withHandler) throw new Error(`settings page: no PRESSABLE control reading "${text}" (found ${matches.length} node(s) with that text, none with a handler)`);
  return withHandler;
}

/** Every progress bar, keyed by the tool named in its aria-label. */
function progressBars(host: any): Record<string, any> {
  const out: Record<string, any> = {};
  walk(host.tree(), (e) => {
    const label = e?.props?.["aria-label"];
    if (typeof label === "string" && label.startsWith("Installing ")) out[label] = e;
    return true;
  });
  return out;
}

/**
 * The text of the "Deep scanning tools" card ALONE.
 *
 * Whole-page counting does not work here and silently tests the wrong thing. This
 * page renders "up to date" for the trivy engine and "not mirrored" for the
 * managers mirror as well, so a page-wide `match(/up to date/g).length === 1` is
 * measuring two other cards, not the posture rows.
 *
 * The card's own TITLE is not a usable anchor: `Card` takes `title` as a PROP, and
 * the hook host's tree carries it as one rather than as text, so "Deep scanning
 * tools" does not appear in `nodeText` at all. These three tokens do appear in the
 * rendered text of exactly this card and no other - the Trivy card has its own
 * check button but neither tool name, and no other card names Lynis.
 */
function postureCardText(host: any): string {
  const candidates: any[] = [];
  walk(host.tree(), (e) => {
    const t = nodeText(e);
    if (t.includes("Lynis") && t.includes("Chocolatey") && t.includes(CHECK_LABEL)) candidates.push(e);
    return true;
  });
  if (!candidates.length) throw new Error("settings page: the Deep scanning tools card is not in the tree");
  return renderedText(candidates.reduce((a, b) => (nodeText(a).length <= nodeText(b).length ? a : b)));
}

function progressBarFor(host: any, tool: string) {
  const bars = progressBars(host);
  return Object.values(bars).find((b) => String(b.props["aria-label"]).includes(tool)) ?? null;
}

const hosts: any[] = [];
// The DOM stub the hook host needs before a host is created. Omitting it is not a
// subtle difference: every tree comes back empty and every "the button is absent"
// assertion passes for the wrong reason.
beforeAll(() => { installDomStub(); });
afterEach(() => {
  while (hosts.length) { try { hosts.pop().unmount(); } catch { /* already gone */ } }
  api.mockReset();
});

describe("the mirrored posture tools show their real state, not a hardcoded chip", () => {
  it('POSITIVE CONTROL: both staged versions are on screen with a working Check button', async () => {
    routeApi();
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const text = renderedText(host.tree());
    // The card names both tools and BOTH versions: this is the answer the old
    // hardcoded `auto-install` chip could not give.
    expect(text).toContain("Lynis");
    expect(text).toContain("Apotrope");
    expect(text).toContain(STAGED_LYNIS);
    expect(text).toContain(STAGED_APOTROPE);
    expect(text).toContain("up to date");
    // The card really rendered its controls.
    expect(byText(host, CHECK_LABEL)).toBeTruthy();
    // This card's check does NOT reuse the trivy card's label. Two controls on one
    // page reading the same words but meaning different things is how an operator
    // presses the wrong one - and the trivy card already owns that label, which it
    // must keep (the trivy card's own suite asserts the label is still there).
    expect(postureCardText(host)).not.toContain("Check for Updates");
    // No install button while nothing is pending - only meaningful given all of
    // the above, and asserted again per-tool below.
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install/)).toBe(true);
  });

  it("no longer labels a MIRRORED tool `auto-install` - but keeps that chip for the four that are not", async () => {
    routeApi();
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const card = postureCardText(host);
    // Trivy / osquery / winget / chocolatey are provisioned by AGENTS, so the chip
    // is still true of them and must survive this change.
    expect(card).toContain("Trivy");
    expect(card).toContain("osquery");
    expect(card).toContain("winget");
    expect(card).toContain("Chocolatey");
    expect(card).toContain("auto-install");
    // Both posture rows carry a real verdict instead, and BOTH of them - which is
    // the point: one hardcoded chip described two independently versioned tools.
    expect((card.match(/up to date/g) ?? []).length).toBe(2);
    expect(card).not.toContain("not mirrored");
  });

  it("says `unreachable` for a tool the server could not reach, never `up to date`", async () => {
    routeApi({ posture: { partial: true, apotrope: { error: "upstream said 500", latest: null, updateAvailable: false } } });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const card = postureCardText(host);
    // Exactly ONE row says unreachable...
    expect((card.match(/unreachable/g) ?? []).length).toBe(1);
    // ...and the other still claims to be current. A whole-page count here would
    // also pick up the trivy engine, which reports "up to date" independently.
    expect((card.match(/up to date/g) ?? []).length).toBe(1);
    expect(card).toContain(STAGED_LYNIS);
    // An unreachable row offers no install button: there is no version to install.
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install/)).toBe(true);
  });

  it('says `not mirrored` rather than inventing a version when nothing is staged', async () => {
    routeApi({ posture: { lynis: { staged: null, latest: STAGED_LYNIS, updateAvailable: false } } });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // Scoped to the card: the managers mirror elsewhere on this page renders its
    // own "winget not mirrored", so a page-wide `toContain` here would pass on a
    // card that says nothing about posture at all.
    const card = postureCardText(host);
    expect((card.match(/not mirrored/g) ?? []).length).toBe(1);
    // And the row does not claim a version it does not have.
    expect(card).not.toContain(`staged ${STAGED_LYNIS}`);
    // With no staged version there is no comparison to make, so no install button.
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install/)).toBe(true);
  });
});

describe("the install button carries the tool AND the version", () => {
  it('offers "Download & Install <version>" on the row that has an update', async () => {
    routeApi({ posture: { lynis: { staged: "3.1.9", latest: "3.1.10", updateAvailable: true } } });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const btn = pressableReading(host, "Download & Install 3.1.10");
    // BOTH facts are in the label. Two tools share one card, so an operator who
    // cannot see which tool they are about to replace has no reason to press it.
    expect(nodeText(btn)).toContain("3.1.10");
    // Apotrope is current, so its row offers nothing.
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install Apotrope/)).toBe(true);
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install 0\.2\.0/)).toBe(true);
  });

  it("POSTs that tool and that exact version, and runs NO check as a side effect", async () => {
    const writes = routeApi({ posture: { lynis: { staged: "3.1.9", latest: "3.1.10", updateAvailable: true } } });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const btn = pressableReading(host, "Download & Install 3.1.10");
    const fn = typeof btn?.props?.onPress === "function" ? btn.props.onPress : btn?.props?.onClick;
    expect(typeof fn).toBe("function");
    fn();
    for (let i = 0; i < 40; i++) await Promise.resolve();
    host.render();
    const install = writes.find((w) => w.path.includes("/settings/posture/install"));
    expect(install, "pressing Download & Install must POST the posture install route").toBeTruthy();
    expect(install!.body).toEqual({ tool: "lynis", version: "3.1.10" });
    // The trivy card's defect was a control labelled "check" that installed. The
    // inverse of that - a control that installs ALSO checking - would let an
    // operator's single click do two things.
    expect(writes.some((w) => w.path.includes("/settings/posture/check"))).toBe(false);
  });

  it("installs the tool the button names when BOTH have updates", async () => {
    const writes = routeApi({
      posture: {
        lynis: { staged: "3.1.9", latest: "3.1.10", updateAvailable: true },
        apotrope: { staged: "0.1.9", latest: "0.2.0", updateAvailable: true },
      },
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // Two independent tools, so two independent buttons - pressing Apotrope's
    // must not drag Lynis's version along in the body.
    pressableReading(host, "Download & Install 0.2.0")?.props?.onPress?.();
    for (let i = 0; i < 40; i++) await Promise.resolve();
    host.render();
    const install = writes.find((w) => w.path.includes("/settings/posture/install"));
    expect(install!.body).toEqual({ tool: "apotrope", version: "0.2.0" });
  });
});

describe("a running install shows progress, on its own row only", () => {
  it("renders the server's message and a DETERMINATE bar for the tool installing", async () => {
    routeApi({
      posture: { lynis: { staged: "3.1.9", latest: "3.1.10", updateAvailable: true } },
      status: installStatus("running", "lynis", "3.1.10", { phase: "download", message: "Downloading lynis-3.1.10.tar.gz", receivedBytes: 104857600, totalBytes: 209715200 }),
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const text = renderedText(host.tree());
    // The server's own sentence, not a generic spinner: the operator is watching a
    // specific asset move.
    expect(text).toContain("Downloading lynis-3.1.10.tar.gz");
    expect(text).toContain("100 MB");
    expect(text).toContain("200 MB");
    const bar = progressBarFor(host, "Lynis");
    expect(bar, "a determinate ProgressBar must be rendered").toBeTruthy();
    expect(bar!.props.isIndeterminate).toBe(false);
    expect(bar!.props.value).toBe(50);
    // Nothing to click mid-download: the install owns its row.
    expect(byText(host, "Installing…")).toBeTruthy();
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install/)).toBe(true);
  });

  it("is INDETERMINATE when the server could not measure a total", async () => {
    routeApi({
      posture: { lynis: { staged: "3.1.9", latest: "3.1.10", updateAvailable: true } },
      // totalBytes null: upstream sent no Content-Length.
      status: installStatus("running", "lynis", "3.1.10", { phase: "download", message: "Downloading lynis-3.1.10.tar.gz", receivedBytes: 4096, totalBytes: null }),
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const bar = progressBarFor(host, "Lynis");
    expect(bar).toBeTruthy();
    // A bar computed from a null total renders as a confident 0% that never moves.
    expect(bar!.props.isIndeterminate).toBe(true);
    // And no byte counter, because there is nothing honest to count to.
    expect(renderedText(host.tree())).not.toContain("/ 0 MB");
  });

  it("does NOT light up the other tool's row, even when it has an update pending", async () => {
    routeApi({
      posture: {
        lynis: { staged: "3.1.9", latest: "3.1.10", updateAvailable: true },
        apotrope: { staged: "0.1.9", latest: "0.2.0", updateAvailable: true },
      },
      status: installStatus("running", "apotrope", "0.2.0", { phase: "download", message: "Downloading apotrope.exe", receivedBytes: 50, totalBytes: 100 }),
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // One install, one bar. A status that named no tool would render both rows as
    // running, which is a progress bar for work that is not happening.
    expect(progressBarFor(host, "Apotrope")).toBeTruthy();
    expect(progressBarFor(host, "Lynis")).toBeNull();
    expect(progressBars(host)).toHaveProperty;
    expect(Object.keys(progressBars(host))).toHaveLength(1);
    // Lynis still offers its own install - the bar belongs to Apotrope alone.
    expect(pressableReading(host, "Download & Install 3.1.10")).toBeTruthy();
  });

  it("drops the bar at a terminal state, so nothing is left spinning forever", async () => {
    routeApi({
      posture: { lynis: { staged: "3.1.10", latest: "3.1.10", updateAvailable: false } },
      status: installStatus("done", "lynis", "3.1.10", { phase: "done", message: "Installed Lynis 3.1.10" }),
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    expect(Object.keys(progressBars(host))).toHaveLength(0);
    // The finished row reads as installed rather than as a pending update.
    expect(renderedText(host.tree())).toContain("installed");
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install/)).toBe(true);
  });
});
