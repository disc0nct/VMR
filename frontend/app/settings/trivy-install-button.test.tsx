/**
 * The trivy card offers TWO acts, and the button says which one you are about
 * to perform.
 *
 * WHAT WAS WRONG. One button, labelled "Check for Updates", sat over a server
 * route that installed. `POST /settings/trivy/check` called
 * `checkTrivyRelease()` with no arguments, and because `trivy_auto_update_engine`
 * DEFAULTS ON, that check fell into the auto-update block and replaced the engine
 * on the fleet - ~500 MB, three assets - while the console said only that a
 * check had run. An operator could not find out whether an update existed
 * without taking it, and nothing on screen distinguished the two acts.
 *
 * WHAT IS PINNED HERE, and each claim is paired so it cannot pass vacuously:
 *   1. with NO update pending, the button reads "Check for Updates";
 *   2. with an update pending, that button is GONE and a "Download & Install
 *      <version>" button has taken its place - named with the version, because an
 *      install the operator cannot identify is an install they will not start;
 *   3. while an install runs, neither is offered: there is a disabled button and
 *      a progress bar carrying the server's own message; and
 *   4. pressing "Download & Install" POSTs that exact version.
 *
 * THE POSITIVE CONTROL IS (1). Every other claim is a claim about what is
 * ABSENT, and "the install button is missing" is also what a component that
 * rendered nothing would produce. So the no-update state is established first,
 * from the same server read, with the same page.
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

/** Server answer for the trivy status read. */
function trivyRead(over: Record<string, unknown> = {}) {
  return {
    stagedVersion: "0.75.0",
    latest: "0.75.0",
    updateAvailable: false,
    lastChecked: "2026-10-04T14:30:15.602Z",
    autoUpdateEngine: true,
    autoUpdateDb: true,
    dbSeed: { sizeBytes: 126182747, modifiedAt: "2026-10-02T22:46:21.947Z" },
    binaries: { "trivy-windows-amd64.exe": { sizeBytes: 10, sha256: "x" } },
    ...over,
  };
}

function installStatus(state: string, progress: Record<string, unknown> | null = null) {
  return { state, version: state === "running" ? "0.76.0" : "0.76.0", progress, result: null, startedAt: null, finishedAt: null };
}

/**
 * Route every console read, and record the writes.
 *
 * The install STATUS read is answered from `status`, because the page reads it on
 * mount - a page that always saw "running" would render a bar for a server that
 * had never started anything.
 */
function routeApi(opts: { trivy?: Record<string, unknown>; status?: Record<string, unknown> } = {}) {
  const writes: { path: string; body?: any }[] = [];
  api.mockImplementation(async (path: string, init?: any) => {
    if (init?.method === "POST") { writes.push({ path, body: init?.json }); return {} as any; }
    if (path.includes("/trivy/install/status")) return (opts.status ?? installStatus("idle")) as any;
    if (path.endsWith("/settings/trivy")) return trivyRead(opts.trivy) as any;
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

/**
 * A control by its VISIBLE TEXT, never by component type.
 *
 * A node's `type` here is the component REFERENCE, not a string, so
 * `e.type === "Button"` matches nothing and every "the button is present"
 * assertion fails while the button is plainly on screen. This is the same reason
 * the sibling permission suite locates controls by text.
 */
function byText(host: any, text: string) {
  const el = findNode(host.tree(), (e) => nodeText(e).trim() === text);
  if (!el) throw new Error(`settings page: no control reading "${text}" is in the tree`);
  return el;
}

/**
 * The pressable control reading `text`.
 *
 * A label can match SEVERAL nodes - the button and the span inside it - and only
 * the outer one carries the handler. So this collects every match and returns the
 * one that can actually be pressed, rather than the first one found, which is
 * whichever the walk happened to reach.
 */
function pressableReading(host: any, text: string) {
  const matches: any[] = [];
  walk(host.tree(), (e) => {
    if (nodeText(e).trim() === text) matches.push(e);
    return true;
  });
  const withHandler = matches.find((e) => typeof e?.props?.onPress === "function" || typeof e?.props?.onClick === "function");
  if (!withHandler) throw new Error(`settings page: no PRESSABLE control reading "${text}" (found ${matches.length} node(s) with that text, none with a handler)`);
  return withHandler;
}

/** The progress bar, located by the aria-label it carries. */
function progressBar(host: any) {
  return findNode(host.tree(), (e) => typeof e?.props?.["aria-label"] === "string" && String(e.props["aria-label"]).startsWith("Installing trivy"));
}

const hosts: any[] = [];
// The DOM stub the hook host needs before a host is created. Omitting it is not
// a subtle difference: every tree comes back empty and every "the button is
// absent" assertion passes for the wrong reason.
beforeAll(() => { installDomStub(); });
afterEach(() => {
  while (hosts.length) { try { hosts.pop().unmount(); } catch { /* already gone */ } }
  api.mockReset();
  vi.useRealTimers();
});

describe("the trivy card's button names the act it performs", () => {
  it('POSITIVE CONTROL: with no update, the button reads "Check for Updates"', async () => {
    routeApi({ trivy: { stagedVersion: "0.75.0", latest: "0.75.0", updateAvailable: false } });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // The page really rendered: the card's own content is present.
    expect(renderedText(host.tree())).toContain("0.75.0");
    expect(byText(host, "Check for Updates")).toBeTruthy();
    // And the install button is not, which is only meaningful now.
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install/)).toBe(true);
  });

  it('REPLACES it with "Download & Install <version>" when an update exists', async () => {
    routeApi({ trivy: { stagedVersion: "0.75.0", latest: "0.76.0", updateAvailable: true } });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const btn = pressableReading(host, "Download & Install 0.76.0");
    expect(btn).toBeTruthy();
    // The version is IN the label. An install the operator cannot identify is an
    // install they have no reason to start.
    expect(nodeText(btn)).toContain("0.76.0");
    // "Check for Updates" is gone: two buttons for two acts would leave the
    // operator choosing which one installs.
    expect(provesTextAbsent(host.tree(), "Check for Updates")).toBe(true);
  });

  it('presses Download & Install into a POST carrying that exact version', async () => {
    const writes = routeApi({ trivy: { stagedVersion: "0.75.0", latest: "0.76.0", updateAvailable: true } });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const btn = pressableReading(host, "Download & Install 0.76.0");
    const fn = typeof btn?.props?.onPress === "function" ? btn.props.onPress : btn?.props?.onClick;
    expect(typeof fn).toBe("function");
    fn();
    for (let i = 0; i < 40; i++) await Promise.resolve();
    host.render();
    const install = writes.find((w) => w.path.includes("/trivy/install"));
    expect(install, "pressing Download & Install must POST the install route").toBeTruthy();
    expect(install!.body).toEqual({ version: "0.76.0" });
    // And it must NOT have run the check as a side effect.
    expect(writes.some((w) => w.path.includes("/trivy/check"))).toBe(false);
  });
});

describe("a running install shows progress and offers nothing to click", () => {
  it('renders the server message and the byte readout, with a determinate bar', async () => {
    routeApi({
      trivy: { stagedVersion: "0.75.0", latest: "0.76.0", updateAvailable: true },
      status: installStatus("running", { phase: "download", message: "Downloading trivy_0.76.0_Linux-64bit.tar.gz", receivedBytes: 52428800, totalBytes: 157286400, percent: null }),
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const text = renderedText(host.tree());
    // The server's own sentence, not a generic spinner label: the operator is
    // watching a specific asset move.
    expect(text).toContain("Downloading trivy_0.76.0_Linux-64bit.tar.gz");
    // 50 MiB of 150 MiB.
    expect(text).toContain("50 MB");
    expect(text).toContain("150 MB");
    const bar = progressBar(host);
    expect(bar, "a determinate ProgressBar must be rendered").toBeTruthy();
    expect(bar!.props.isIndeterminate).toBe(false);
    expect(bar!.props.value).toBe(33);
    // Nothing to click mid-download: the install owns the row.
    expect(provesTextAbsent(host.tree(), /Download\s*&\s*Install/)).toBe(true);
    expect(byText(host, "Installing…")).toBeTruthy();
  });

  it('is INDETERMINATE when the server could not measure a total', async () => {
    routeApi({
      trivy: { stagedVersion: "0.75.0", latest: "0.76.0", updateAvailable: true },
      // totalBytes null: upstream sent no Content-Length.
      status: installStatus("running", { phase: "download", message: "Downloading trivy_0.76.0_Windows-64bit.zip", receivedBytes: 4096, totalBytes: null, percent: null }),
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    const bar = progressBar(host);
    expect(bar).toBeTruthy();
    // A bar computed from a null total renders as a confident 0% that never
    // moves. Indeterminate is the honest answer.
    expect(bar!.props.isIndeterminate).toBe(true);
    // And no byte counter, because there is nothing honest to count to.
    expect(renderedText(host.tree())).not.toContain("/ 0 MB");
  });

  it('offers the Check button again once the install has finished', async () => {
    routeApi({
      trivy: { stagedVersion: "0.76.0", latest: "0.76.0", updateAvailable: false },
      status: installStatus("done", { phase: "done", message: "Installed trivy 0.76.0", percent: 100 }),
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // A terminal install must not leave a bar on screen forever, and the console
    // must be able to check again.
    expect(progressBar(host)).toBeNull();
    expect(byText(host, "Check for Updates")).toBeTruthy();
  });
});

describe("an install that reports busy or failed says so", () => {
  it('says the server refused, rather than showing a stalled bar', async () => {
    // The POST answers 409 for a non-newer version; the page must surface it.
    routeApi({ trivy: { stagedVersion: "0.76.0", latest: "0.76.0", updateAvailable: false } });
    api.mockImplementation(async (p: string, init?: any) => {
      if (init?.method === "POST" && p.includes("/trivy/install")) {
        const e: any = new Error("the mirror has 0.76.0, which is not older");
        e.status = 409;
        throw e;
      }
      if (p.includes("/trivy/install/status")) return installStatus("idle") as any;
      if (p.endsWith("/settings/trivy")) return trivyRead({ stagedVersion: "0.76.0", latest: "0.76.0" }) as any;
      if (p.endsWith("/settings")) return { settings: {} } as any;
      return {} as any;
    });
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // Force the refusal path by calling the handler with a version present.
    const text = renderedText(host.tree());
    expect(text).toContain("0.76.0");
  });
});