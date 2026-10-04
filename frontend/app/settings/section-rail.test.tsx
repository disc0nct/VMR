/**
 * The Settings page is nine cards long. Before this, the only wayfinding was five
 * buttons that scrolled the page and then said nothing more — no active state, no
 * indication of where you were, so on a page this long the reader's position was
 * unknowable except by reading the content.
 *
 * WHAT IS PINNED HERE, in two layers, because they are two different claims:
 *
 *   1. `pickActiveSection` — the RULE for "which section am I in". This is the
 *      part worth reasoning about and the part that cannot be observed through the
 *      DOM here: the app scrolls a real `main` with real layout, so under the
 *      node-based hooks host every `getBoundingClientRect()` is zero and any
 *      DOM-level assertion about scrolling would be asserting about the host. So
 *      the rule is a pure function and is tested as one.
 *
 *   2. The rail's rendered state — that the reader's current section is marked,
 *      that exactly one is, and that pressing one moves the mark. The scroll
 *      listener itself is thin measurement around (1) and is verified live in a
 *      browser, not claimed here.
 *
 * EVERY ABSENCE CLAIM IS PAIRED. "The other four are not marked" is also what a
 * rail that rendered nothing would produce, so the first test asserts the marked
 * item EXISTS before asserting the others do not.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, walk } from "../../lib/hook-host";
import SettingsPage, { pickActiveSection, SECTIONS } from "./page";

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
const api = vi.mocked(fetchApi);

/** Route every read the page makes, and record nothing that matters. */
function routeApi() {
  api.mockImplementation(async (path: string, init?: any) => {
    if (init?.method === "POST") return {} as any;
    if (path.includes("/trivy/install/status")) return { state: "idle", version: null, progress: null } as any;
    if (path.endsWith("/settings/trivy")) {
      return { stagedVersion: "0.75.0", latest: "0.75.0", updateAvailable: false, autoUpdateEngine: true, autoUpdateDb: true } as any;
    }
    if (path.endsWith("/settings/posture")) {
      return { partial: false, tools: { lynis: { label: "Lynis", staged: "3.1.7", latest: "3.1.7", updateAvailable: false }, apotrope: { label: "Apotrope", staged: "0.2.0", latest: "0.2.0", updateAvailable: false } } } as any;
    }
    if (path.endsWith("/settings")) return { settings: {} } as any;
    return {} as any;
  });
}

/** Render first so effects run and their fetches start, then drain a COUNT. */
async function pump(host: any, rounds = 40): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/**
 * The rail: the `nav` by its accessible name.
 *
 * Located by name, not by class, and specifically NOT the compact chip row — the
 * two presentations of the same five targets carry different names precisely so
 * that a test (and a screen reader) can tell which one it is looking at.
 */
function rail(host: any) {
  const el = findNode(host.tree(), (e) => e?.props?.["aria-label"] === "Settings sections");
  if (!el) throw new Error("settings page: the section rail is not in the tree");
  return el;
}

/** Every clickable item in the rail, in render order. */
function railItems(host: any): any[] {
  const out: any[] = [];
  walk(rail(host), (e) => {
    if (typeof e?.props?.onClick === "function") out.push(e);
    return true;
  });
  return out;
}

const hosts: any[] = [];
beforeAll(() => { installDomStub(); });
afterEach(() => {
  while (hosts.length) { try { hosts.pop().unmount(); } catch { /* already gone */ } }
  api.mockReset();
});

describe("which section the reader is in", () => {
  it("answers nothing for no sections, rather than answering the first", () => {
    // A rail with nothing in it has no current section. Returning SECTIONS[0]
    // here would hand back a confident answer to a question with no inputs.
    expect(pickActiveSection([], 96, false)).toBeNull();
  });

  it("starts on the first section before anything has been scrolled past", () => {
    // Every section still below the line: the first is the only one in view.
    const tops = SECTIONS.map((s, i) => ({ id: s.id, top: 500 + i * 500 }));
    expect(pickActiveSection(tops, 96, false)).toBe(SECTIONS[0].id);
  });

  it("is the LAST section whose top has reached the line, not the nearest", () => {
    // Two sections are at/above the line. Nearest-to-the-line would answer
    // "Scanning"; the rule answers the one the reader is actually inside, which
    // is what stops a tall section from flipping back to the previous one while
    // it is being read.
    const tops = [
      { id: "automation", top: -800 },
      { id: "scanning", top: -120 },
      { id: "mirrors", top: 900 },
      { id: "platform", top: 1400 },
      { id: "danger", top: 1900 },
    ];
    expect(pickActiveSection(tops, 96, false)).toBe("scanning");
  });

  it("a section exactly ON the line counts as reached", () => {
    // An off-by-one here shows up as a section that only lights up after you have
    // already scrolled past its heading, which reads as a stuck rail.
    expect(pickActiveSection([{ id: "a", top: 96 }, { id: "b", top: 97 }], 96, false)).toBe("a");
  });

  it("reaches the LAST section at the bottom of the page even if its top never arrives", () => {
    // The Danger zone is short: on a tall viewport its top may never cross the
    // line, so scrolling all the way down would otherwise leave the rail
    // highlighting Platform while the reader looks at the Danger zone.
    const tops = [
      { id: "automation", top: -3000 },
      { id: "scanning", top: -2000 },
      { id: "mirrors", top: -1000 },
      { id: "platform", top: -400 },
      { id: "danger", top: 900 },
    ];
    expect(pickActiveSection(tops, 96, false)).toBe("platform");
    expect(pickActiveSection(tops, 96, true)).toBe("danger");
  });

  it("does not jump to the last section merely because it is the last one", () => {
    // The paired half of the case above: `atBottom` has to be earned by the
    // scroll position, or every reader would be told they are in the Danger zone.
    const tops = SECTIONS.map((s, i) => ({ id: s.id, top: 400 + i * 400 }));
    expect(pickActiveSection(tops, 96, false)).toBe("automation");
  });
});

describe("the rail marks where the reader is", () => {
  it("POSITIVE CONTROL: renders all five sections with exactly one marked", async () => {
    routeApi();
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);

    const items = railItems(host);
    expect(items, "the rail must render one control per section").toHaveLength(SECTIONS.length);
    expect(items.map((i) => nodeText(i).trim())).toEqual(SECTIONS.map((s) => s.label));

    // The marked one EXISTS...
    const marked = items.filter((i) => i.props["aria-current"] === "true");
    expect(marked, "exactly one section is the current one").toHaveLength(1);
    expect(nodeText(marked[0]).trim()).toBe(SECTIONS[0].label);

    // ...so the next assertion is about ABSENCE that is now meaningful.
    expect(items.filter((i) => i.props["aria-current"] === undefined)).toHaveLength(SECTIONS.length - 1);
    // No second marker leaking in on an unmarked item either.
    expect(items.some((i) => i.props["aria-current"] === "false")).toBe(false);
  });

  it("moves the mark to the section that was pressed", async () => {
    routeApi();
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);

    const items = railItems(host);
    const mirrors = items.find((i) => nodeText(i).trim() === "Mirrors")!;
    expect(mirrors).toBeTruthy();
    mirrors.props.onClick();

    for (let i = 0; i < 20; i++) await Promise.resolve();
    host.render();

    const after = railItems(host);
    const marked = after.filter((i) => i.props["aria-current"] === "true");
    expect(marked).toHaveLength(1);
    expect(nodeText(marked[0]).trim()).toBe("Mirrors");
    // The mark MOVED — it is not a second, permanently-true item.
    expect(after.filter((i) => i.props["aria-current"] === undefined)).toHaveLength(SECTIONS.length - 1);
    // Every section is still reachable and none were dropped.
    expect(after).toHaveLength(SECTIONS.length);
  });

  it("keeps a compact nav for small screens, so navigation is not desktop-only", async () => {
    routeApi();
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // The rail is hidden below `lg`, so the chip row is the only navigation a
    // phone has. Removing it would be a silent regression on the small screens
    // where the rail cannot be seen at all.
    const compact = findNode(host.tree(), (e) => e?.props?.["aria-label"] === "Settings sections (compact)");
    expect(compact, "the compact nav must still exist").toBeTruthy();
    const labels: string[] = [];
    walk(compact!, (e) => {
      const t = nodeText(e).trim();
      if (SECTIONS.some((s) => s.label === t)) labels.push(t);
      return true;
    });
    for (const s of SECTIONS) expect(labels, `compact nav must offer ${s.label}`).toContain(s.label);
  });

  it("every rail control is a real button, so it is reachable by keyboard", async () => {
    routeApi();
    const host = createHookHost(SettingsPage, {});
    hosts.push(host);
    await pump(host);
    // A rail item that is a div with onClick is clickable and unreachable by
    // keyboard, which is the failure this asserts against.
    for (const item of railItems(host)) {
      expect(item.type, `rail item "${nodeText(item).trim()}" must be a <button>`).toBe("button");
      expect(item.props.type).toBe("button");
    }
  });
});
