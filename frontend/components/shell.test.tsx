import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Shell a11y contract (fixes #16, #18): the active nav item exposes
// aria-current="page" (not class-only), and the header has ONE sidebar
// toggle with a breakpoint-aware label + a single aria-expanded target
// (not two competing buttons).
const shellSrc = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "shell.tsx"),
    "utf-8",
  );

describe("shell navigation semantics", () => {
  it('active nav item sets aria-current="page" (fix #16)', () => {
    const src = shellSrc();
    expect(src).toMatch(/aria-current=\{[^}]*\? "page"[^}]*\}/);
  });

  it("single sidebar toggle with breakpoint-aware label + one aria-expanded (fix #18)", () => {
    const src = shellSrc();
    // The redundant lg:hidden "Menu" button is gone.
    expect(src).not.toContain('aria-label="Menu"');
    // One toggle: breakpoint-aware label + single expanded target.
    expect(src).toMatch(/aria-label=\{[^}]*isMobile[^}]*\}/);
    const expanded = src.match(/aria-expanded=\{/g) || [];
    expect(expanded.length).toBe(1);
  });
});
