/**
 * The shell's navigation semantics, asserted on the elements it RENDERS.
 *
 * Fix #16: the active nav item must expose `aria-current="page"`, not a class.
 * Fix #18: the header must have ONE sidebar toggle with a breakpoint-aware
 * label and a SINGLE `aria-expanded` target — it used to have two competing
 * buttons (a desktop collapse plus a redundant `lg:hidden` "Menu").
 *
 * WHY THIS IS NOT A SOURCE SCAN. The previous version read `shell.tsx` and
 * asserted it matched /aria-current=\{[^}]*\? "page"/, matched
 * /aria-label=\{[^}]*isMobile[^}]*\}/, did not contain the literal
 * `aria-label="Menu"`, and contained the string `aria-expanded={` exactly once.
 * Three of those are substring claims satisfied by this file's own comment —
 * `shell.tsx` explains the two-button history in prose that contains the words
 * "aria-expanded" and "aria-label" — and the fourth counts occurrences of a
 * string in a file, which says nothing about how many controls the component
 * actually renders.
 *
 * So the claims are made against the rendered element tree, where each is
 * decidable: `aria-current` is read off the nav item the Shell produced for the
 * active route, the toggle is FOUND by its `aria-expanded` prop rather than by
 * its spelling, the count is of rendered elements carrying that prop, and the
 * "breakpoint-aware" claim becomes what it actually is — the same component
 * renders a DIFFERENT label and a DIFFERENT expanded state at each breakpoint.
 * That last one is the claim no source grep could make: it needs the component
 * to run twice, at two widths, and be compared with itself.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub, walk } from "../lib/hook-host";

const SESSION = vi.hoisted(() => ({
  user: { email: "operator@vmr.local", role: "Operator" } as { email: string; role: string } | null,
  pathname: "/devices" as string,
  // Set per test to stand in for a viewport width. The Shell reads it through
  // `window.matchMedia` in a mount effect, so it must be in place BEFORE the
  // first render — a value flipped afterwards would need the change listener,
  // which is a different (and larger) claim than the one under test.
  mobile: false,
}));

vi.mock("./auth", () => ({
  useAuth: () => ({ user: SESSION.user, loaded: true, logout: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {}, refresh: () => {} }),
  usePathname: () => SESSION.pathname,
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

import { Shell } from "./shell";

type El = { props: Record<string, any> };

/** Render the real Shell at the given breakpoint. `null` mobile = desktop. */
function renderShell(opts: { active?: string; mobile?: boolean } = {}): any {
  SESSION.mobile = opts.mobile ?? false;
  (globalThis as any).window.matchMedia = (query: string) => ({
    matches: SESSION.mobile,
    media: query,
    addEventListener: () => {},
    removeEventListener: () => {},
  });
  (globalThis as any).matchMedia = (globalThis as any).window.matchMedia;
  const host = createHookHost(Shell as any, { children: null, active: opts.active ?? "/devices" });
  host.render();
  return host;
}

/** Every rendered element carrying `aria-current`, with its nav label. */
function navAriaCurrent(tree: unknown): Array<{ label: string; current: unknown }> {
  const out: Array<{ label: string; current: unknown }> = [];
  walk(tree, (el: any) => {
    if (el.props["data-slot"] !== "nav-item") return undefined;
    out.push({ label: String(el.props.textValue), current: el.props["aria-current"] });
    return undefined;
  });
  return out;
}

/** The rendered elements that carry an `aria-expanded` prop at all. */
function expandedControls(tree: unknown): El[] {
  const out: El[] = [];
  walk(tree, (el: any) => {
    if ("aria-expanded" in el.props) out.push(el as El);
    return undefined;
  });
  return out;
}

/** Every `aria-label` anywhere in the rendered tree. */
function ariaLabels(tree: unknown): string[] {
  const out: string[] = [];
  walk(tree, (el: any) => {
    const l = el.props["aria-label"];
    if (typeof l === "string") out.push(l);
    return undefined;
  });
  return out;
}

beforeEach(() => {
  installDomStub();
  SESSION.user = { email: "operator@vmr.local", role: "Operator" };
  SESSION.pathname = "/devices";
  SESSION.mobile = false;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the active nav item announces itself (fix #16)", () => {
  it("marks exactly the active route with aria-current=page", () => {
    const host = renderShell({ active: "/devices" });
    const items = navAriaCurrent(host.tree());

    // POSITIVE CONTROL: the nav rendered, it is the real one, and the active
    // route is in it. Without this, "no item is marked" would be satisfied by a
    // nav that never rendered, and "exactly one is marked" by a nav of one.
    // The exact per-role VISIBLE SET is not restated here — that contract,
    // including the entries this role cannot see, belongs to
    // shell-nav-gates.test.tsx, and a second copy of it would be a second
    // answer to one question.
    expect(items.length, "the Shell rendered no nav items at all").toBeGreaterThan(1);
    expect(items.map((i) => i.label), "the active route must be a real nav item").toContain("Devices");
    expect(items.every((i) => typeof i.current === "string" || i.current === undefined),
      "aria-current must be a real value or absent, never a truthy stand-in").toBe(true);

    const marked = items.filter((i) => i.current === "page");
    expect(marked.map((i) => i.label), `exactly one nav item may claim to be the current page`).toEqual(["Devices"]);
    // ...and the claim is a REAL announcement, not a class. Every other item
    // must be silent, or a screen reader announces several current pages.
    expect(items.filter((i) => i.current !== undefined).map((i) => i.label)).toEqual(["Devices"]);
  });

  it("moves the announcement when the active route changes", () => {
    // The same component, compared with itself at two routes. A hard-coded
    // `aria-current="page"` on every item would pass a single-route test and
    // fail this one; a class-only nav fails both.
    const first = renderShell({ active: "/devices" });
    const second = renderShell({ active: "/scans" });
    expect(navAriaCurrent(first.tree()).filter((i) => i.current === "page").map((i) => i.label)).toEqual(["Devices"]);
    expect(navAriaCurrent(second.tree()).filter((i) => i.current === "page").map((i) => i.label)).toEqual(["Scans"]);
  });
});

describe("one sidebar toggle, aware of the breakpoint (fix #18)", () => {
  it("renders exactly ONE control with an aria-expanded target", () => {
    const host = renderShell();
    const controls = expandedControls(host.tree());
    // Counting RENDERED elements, not occurrences of a string in a file: this
    // is the claim fix #18 is about, and a file-level count cannot see a second
    // control at all.
    expect(controls.length, "the header must have a single aria-expanded target").toBe(1);
  });

  it("has no second, redundant 'Menu' control", () => {
    // The old desktop-collapse + `lg:hidden` "Menu" pair, denied by the label
    // the component actually emitted.
    const host = renderShell();
    expect(ariaLabels(host.tree()), "a leftover lg:hidden 'Menu' toggle would show up here").not.toContain("Menu");
    // The single toggle is still there, so the assertion above is not satisfied
    // by a header with no toggle at all.
    expect(ariaLabels(host.tree())).toContain("Collapse sidebar");
  });

  it("labels the toggle for the DESKTOP breakpoint and tracks the collapsed state", () => {
    const host = renderShell({ mobile: false });
    const toggle = expandedControls(host.tree())[0];
    expect(toggle.props["aria-label"]).toBe("Collapse sidebar");
    // Desktop semantics: the rail is expanded, so the control reports expanded
    // and offers to collapse.
    expect(toggle.props["aria-expanded"]).toBe(true);

    host.act(() => (toggle.props.onPress as () => void)());
    const after = expandedControls(host.tree())[0];
    expect(after.props["aria-label"], "a collapsed rail must offer to expand").toBe("Expand sidebar");
    expect(after.props["aria-expanded"], "a collapsed rail is not expanded").toBe(false);

    // ...and it is still ONE control after the press, not a replacement.
    expect(expandedControls(host.tree()).length).toBe(1);
  });

  it("labels the SAME control for the MOBILE breakpoint, and opens the drawer", () => {
    // The breakpoint-aware claim, which is the one no source grep could make:
    // the same component, run at two widths, renders two different labels and
    // two different expanded meanings from ONE control.
    const mobile = renderShell({ mobile: true });
    const toggle = expandedControls(mobile.tree())[0];
    expect(toggle.props["aria-label"], "below lg the control opens the drawer").toBe("Open sidebar");
    expect(toggle.props["aria-expanded"], "a closed drawer is not expanded").toBe(false);

    mobile.act(() => (toggle.props.onPress as () => void)());
    const open = expandedControls(mobile.tree())[0];
    expect(open.props["aria-label"]).toBe("Close sidebar");
    expect(open.props["aria-expanded"], "an open drawer is expanded").toBe(true);
    expect(expandedControls(mobile.tree()).length, "still one control on mobile").toBe(1);
  });
});
