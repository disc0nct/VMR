import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fix #17: disabled action buttons wrapped in a dimming span drop out of the
// tab order, so keyboard users can never reach the tooltip explaining WHY
// the action is unavailable (findings bulk/triage/remediate row actions,
// remediations role-gated actions). The wrapper span must stay focusable
// (tabIndex=0) so the TooltipTrigger still opens on keyboard focus while
// the RAC button itself stays isDisabled/disabled.
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const readSrc = (rel: string) => fs.readFileSync(path.join(repoRoot, rel), "utf-8");

// A span that directly wraps a disabled HeroUI/ui Button must be focusable.
const WRAPPER_RE = /<span className="([^"]*)"([^>]*)><Button([^>]*)>/g;

function checkFile(rel: string) {
  const src = readSrc(rel);
  let m: RegExpExecArray | null;
  let checked = 0;
  WRAPPER_RE.lastIndex = 0;
  while ((m = WRAPPER_RE.exec(src)) !== null) {
    const [, , spanAttrs, btnAttrs] = m;
    const disabledBtn = /(?:isDisabled|\sdisabled[\s>={])/.test(btnAttrs);
    if (disabledBtn) {
      checked++;
      expect(spanAttrs, `${rel}: disabled-button wrapper must stay focusable:\n${m[0]}`).toContain("tabIndex={0}");
    }
  }
  expect(checked, `${rel}: expected disabled-button wrappers`).toBeGreaterThan(0);
}

describe("disabled-button focusable trigger (fix #17)", () => {
  it("app/findings/page.tsx wrappers stay focusable", () => {
    checkFile("app/findings/page.tsx");
  });
  it("app/remediations/page.tsx wrappers stay focusable", () => {
    checkFile("app/remediations/page.tsx");
  });
});
