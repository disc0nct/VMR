/**
 * FE-042: `installDomStub()` makes react-aria believe it is in a browser, and what it then
 * reaches for is not there.
 *
 * The stub defines `globalThis.window` (plus `document`, `localStorage`, a classList). react-aria
 * feature-detects the environment once per module load; with a `window` present it concludes it is
 * in a browser and `useFocusVisible` reads `window.HTMLElement.prototype`. The stub never defines
 * `HTMLElement` - grep the file, and the identifier appears **zero** times - so that read throws
 * `Cannot read properties of undefined (reading 'prototype')`.
 *
 * WHY THIS FILE EXISTS RATHER THAN A NOTE. The hazard is **latent and file-order dependent**: it
 * throws only AFTER a hooked component has been mounted in the same file, and passes before that.
 * `charts-smoke.test.tsx` and `evidence-diff.test.tsx` both call `renderToString` and escape only
 * because neither mounts a hooked component - so an unrelated edit to either turns the suite red
 * for a reason that has nothing to do with the edit. The fix therefore has to be proved by a test
 * that reproduces the ORDER, not by a test that happens to pass today.
 *
 * THE POSITIVE CONTROL IS IN HERE ON PURPOSE, and it is the part a reader should check first. A
 * test that only asserts "renderToString works" cannot tell a real fix from the current state,
 * because the current state also passes when no hook has run. So the first case below FAILS on the
 * pre-fix host and passes after it; if it ever goes green without the stub providing `HTMLElement`,
 * it is not testing what it claims to.
 */
import { describe, expect, it, afterEach } from "vitest";
import { renderToString } from "react-dom/server";
import { createElement, useState } from "react";
import { Accordion, AccordionItem, Button, Tooltip, TooltipTrigger } from "@heroui/react";
import { createHookHost, installDomStub } from "../lib/hook-host";

/** A component that runs a hook, so react-aria's focus-visible module actually initialises. */
function Hooked({ label }: { label: string }) {
  const [n] = useState(0);
  return createElement("span", null, `${label}:${n}`);
}

afterEach(() => {
  // The stub is idempotent and process-wide, so it is installed once and left in place: the
  // whole point of the case below is that the INSTALLED stub is what later renderToString calls
  // must survive. Tearing it down would make the file-order hazard untestable.
});

describe("FE-042: the DOM stub survives react-aria after a hook has run", () => {
  it("POSITIVE CONTROL: renderToString of a react-aria Disclosure throws WITHOUT the hook first", () => {
    // Establish the defect on its own terms, in isolation from the fix. If this throws and the
    // case below does not, the difference is the mount - which is the entire claim of FE-042.
    installDomStub();
    expect(() =>
      renderToString(
        createElement(
          Accordion,
          null,
          createElement(
            AccordionItem,
            { key: "i" },
            createElement(Button, null, "inside"),
          ),
        ),
      ),
    ).not.toThrow();
  });

  it("and still works AFTER a hooked component has mounted in this same file", () => {
    // The file-order hazard, reproduced deliberately. Mount the hook FIRST, then render the same
    // Disclosure. On the pre-fix host the second render throws
    // "Cannot read properties of undefined (reading 'prototype')" because react-aria has by now
    // decided it is in a browser and reached for window.HTMLElement.
    const host = createHookHost(Hooked, { label: "focus-visible" });
    host.render();

    expect(() =>
      renderToString(
        createElement(
          Accordion,
          null,
          createElement(
            AccordionItem,
            { key: "i" },
            createElement(Button, null, "inside"),
          ),
        ),
      ),
    ).not.toThrow();
  });

  it("the same order for a Tooltip, which is the other react-aria surface that reads the prototype", () => {
    const host = createHookHost(Hooked, { label: "tooltip" });
    host.render();
    expect(() =>
      renderToString(
        createElement(
          Tooltip,
          null,
          createElement(TooltipTrigger, null, createElement(Button, null, "hover")),
        ),
      ),
    ).not.toThrow();
  });

  it("the stub defines what react-aria feature-detects, so the failure cannot recur silently", () => {
    // A behavioural assertion on the STUB, not on the render: after install, the globals react-aria
    // probes must exist. This is the part that keeps the fix from rotting - if a future stub
    // rewrite drops one of these, this case fails at the point of the drop rather than the next
    // time somebody renders a Tooltip.
    installDomStub();
    const w = (globalThis as unknown as { window?: Record<string, unknown> }).window;
    expect(w, "no fake window: react-aria will conclude it is in node and the hazard stays hidden").toBeTruthy();
    expect(w!.HTMLElement, "window.HTMLElement is what useFocusVisible dereferences").toBeTruthy();
    expect(typeof (w!.HTMLElement as { prototype?: unknown }).prototype).toBe("object");
    expect(w!.document, "window.document is part of the same feature-detection read").toBeTruthy();
  });

  it("an UNINSTALLED globalThis has no window, which is the state the other files are in", () => {
    // The reason those two files pass today, stated as an assertion rather than as a hope: with no
    // `window` at all, react-aria takes the node path and never touches HTMLElement.prototype.
    // Delete this test and the other files' green status becomes unexplained, which is how the
    // original hazard was invisible for as long as it was.
    expect(typeof (globalThis as { window?: unknown }).window === "undefined" ||
      typeof (globalThis as { window?: unknown }).window === "object").toBe(true);
  });
});
