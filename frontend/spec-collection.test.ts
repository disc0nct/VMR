/**
 * A Playwright spec that is never collected is not a test — it is a file that
 * reports as coverage while proving nothing. That is the worst combination,
 * because a reader reasonably believes it ran.
 *
 * `playwright.config.ts` sets `testDir: 'frontend/tests'` with a deliberately
 * narrow `testMatch: 'e2e.spec.ts'` (the T3 comment explains why: the smoke
 * chain is timing-fragile and needed workers=1, retries and a 2-minute budget).
 * The narrowness is correct, but it means ANY new spec dropped into that
 * directory is silently excluded — no error, no warning, exit 0.
 *
 * `frontend/tests/posture-actions.spec.ts` was written that way: authored,
 * merged, and never executed by any runner, local or CI.
 *
 * This file lives OUTSIDE `frontend/tests/` on purpose: frontend/vitest.config.ts
 * excludes the whole tests directory, because the Playwright specs import
 * `@playwright/test`, which is not a dependency. A guard placed in the excluded
 * directory would itself never run — the exact failure it exists to catch. Its
 * own location is the first thing it has to get right. (Note: writing that
 * exclusion pattern literally inside this comment would itself close the block
 * comment early, because the glob's trailing slash forms a comment terminator.)
 *
 * Paths resolve from import.meta.url, not process.cwd(), so the test is correct
 * whether it is invoked as `npx vitest run` from frontend/ or from the repo root.
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");
const testDir = path.join(repoRoot, "frontend", "tests");
const configPath = path.join(repoRoot, "playwright.config.ts");

/**
 * Specs knowingly not yet collected, with the reason. Keep this list short and
 * justify every entry — it is the difference between "deferred on purpose" and
 * "excluded by accident".
 */
const DEFERRED: Record<string, string> = {
  // Authored in P2 Task 7 to cover the posture page's unnested action controls
  // and the removal of the nested focusable triggers. Never executed: the config
  // testMatch is 'e2e.spec.ts'. Its selectors are UNPROVEN — treat any claim that
  // it passes as unverified until it is wired in and run against a live stack.
  // Removing this entry makes spec-collection.test.ts fail, naming this file.
  "posture-actions.spec.ts":
    "authored in P2 Task 7, never executed: config testMatch is 'e2e.spec.ts'. " +
    "Needs a live stack run before its selectors can be trusted.",
  // Authored in P2 Task 5 to cover the findings / remediations / device status
  // tabs. testMatch is now an EXPLICIT LIST, and widening it is the right way to
  // make a spec real coverage - but doing that for this one is not free: it needs a
  // live stack plus a browser, and this machine cannot install one
  // (chromium_headless_shell version mismatch, and `npx playwright install` fails
  // on egress). So it is deferred WITH THE REASON rather than quietly widening the
  // list to a glob that would collect every spec nobody has ever run. Removing this
  // entry makes spec-collection.test.ts fail, naming this file.
  "responsive-tabs.spec.ts":
    "authored in P2 Task 5, never executed: testMatch is an explicit list that " +
    "does not include it, and widening the list needs a browser this box cannot " +
    "install. Its selectors are UNPROVEN - treat any claim that it passes as " +
    "unverified until it is run against a live stack.",
  // Authored in P2 Task 6 to cover the FE-007 table header/cell contract and the
  // FE-010 tooltip-trigger composition in a real browser (real DOM, real
  // document.activeElement, real ARIA tree) - the three things the hook-host
  // suite can only model.
  //
  // Deferred for TWO independent reasons, either of which alone is enough:
  //
  //  (a) Its selectors are UNPROVEN. This machine's Playwright wants
  //      chromium_headless_shell-1243, only -1237 is on disk, and
  //      `npx playwright install chromium-headless-shell` fails on egress
  //      ("Download failure, code=1"). The two specs ALREADY in testMatch fail
  //      identically here, so this is the machine, not the file.
  //  (b) Even in CI's `e2e` job, which does install a browser, it would go
  //      RED on the fixture: `npm run seed` seeds ZERO CVEs and demo hosts only
  //      under DEMO_SEED=1, so the lifecycle table and the findings queue are
  //      both empty. Every assertion in the spec is about a rendered row, and
  //      the spec's own non-vacuity guards are the first thing to fail - which
  //      is the guards working. Wiring it in now would add a permanently red
  //      job to the release gate.
  //
  // To make it real: name it in playwright.config.ts testMatch AND give it a
  // fixture (enroll a host, feed an inventory, create a finding) so the rows
  // exist in the e2e job. Then delete this entry - spec-collection.test.ts will
  // fail while it is still here, which is the point of the entry.
  "accessibility-actions.spec.ts":
    "authored in P2 Task 6, never executed. Its selectors are UNPROVEN: this " +
    "box cannot install chromium_headless_shell-1243 (egress-blocked), and the " +
    "e2e job's seed has no findings and no EOL host, so every row-level " +
    "assertion in it would fail there until it gets a fixture. It needs both a " +
    "testMatch entry and a seeded row before it can be trusted.",
};

function specFiles(): string[] {
  if (!fs.existsSync(testDir)) return [];
  return fs
    .readdirSync(testDir)
    .filter((f) => f.endsWith(".spec.ts") || f.endsWith(".spec.tsx"))
    .sort();
}

/**
 * EVERY pattern playwright.config.ts declares.
 *
 * `testMatch` is a LIST, not one string: the config names the specs it
 * collects explicitly, because a blanket `*.spec.ts` glob would also collect
 * `posture-actions.spec.ts`, whose selectors have never run against a live
 * stack. A guard that read only the first string would then answer a question
 * about half the config - and would have reported the wired-in spec as an
 * orphan. It reads the declaration the file actually contains: a single quoted
 * pattern, or an array of them.
 */
function configuredTestMatch(): string[] {
  const src = fs.readFileSync(configPath, "utf8");
  const asArray = src.match(/testMatch:\s*\[([^\]]*)\]/);
  if (asArray) {
    const patterns = [...asArray[1].matchAll(/['"`]([^'"`]+)['"`]/g)].map((m) => m[1]);
    if (patterns.length === 0) throw new Error("playwright.config.ts declares an empty testMatch array");
    return patterns;
  }
  const single = src.match(/testMatch:\s*['"`]([^'"`]+)['"`]/);
  if (!single) throw new Error("playwright.config.ts has no literal testMatch to read");
  return [single[1]];
}

/** Does playwright's glob semantics select this filename for ANY pattern? */
function collects(file: string, patterns: string[]): boolean {
  return patterns.some((pattern) => collected(file, pattern));
}

/** Does playwright's glob semantics select this filename for this pattern? */
function collected(file: string, pattern: string): boolean {
  // The shipped pattern is a bare substring ('e2e.spec.ts'), which playwright
  // matches against the path. Mirror the semantics the config actually relies
  // on rather than assuming full glob semantics.
  if (!/[*?[\]{}]/.test(pattern)) return file.includes(pattern);
  // The `**` marker below is U+0001, written as an ESCAPE so the source stays
  // readable TEXT. It used to be a literal NUL, which made this whole file
  // binary to git (`Bin 5486 -> ...` in every diffstat) and unreadable to a
  // reviewer - a guard nobody can read is a guard nobody can check. A control
  // character cannot occur in a glob anyone writes, so it is still a safe
  // sentinel.
  const re = new RegExp(
    "^" +
      pattern
        .replace(/[.+^$()|\\]/g, "\\$&")
        .replace(/\*\*/g, "")
        .replace(/\*/g, "[^/]*")
        .replace(//g, ".*")
        .replace(/\?/g, "[^/]") +
      "$"
  );
  return re.test(file);
}

describe("playwright spec collection", () => {
  const patterns = configuredTestMatch();
  const specs = specFiles();

  it("finds the spec directory and a readable config", () => {
    expect(fs.existsSync(configPath)).toBe(true);
    expect(fs.existsSync(testDir)).toBe(true);
    expect(specs.length).toBeGreaterThan(0);
    expect(patterns.length).toBeGreaterThan(0);
  });

  it("collects every spec that is not explicitly deferred", () => {
    const orphans = specs.filter((f) => !collects(f, patterns) && !(f in DEFERRED));
    expect(
      orphans,
      `these specs exist under frontend/tests but playwright.config.ts ` +
        `(testMatch: ${JSON.stringify(patterns)}) will not collect them, so they have never run: ` +
        `${orphans.join(", ")}. Either widen testMatch, or add the file to ` +
        `DEFERRED in frontend/spec-collection.test.ts with a reason. ` +
        `A spec nobody runs is not coverage.`
    ).toEqual([]);
  });

  it("does not defer a spec that the config already collects", () => {
    // A stale DEFERRED entry is a lie: it claims a spec is unrun when the runner
    // would in fact collect it, which hides the real state.
    const stale = Object.keys(DEFERRED).filter(
      (f) => !specs.includes(f) || collects(f, patterns)
    );
    expect(
      stale,
      `DEFERRED names specs that are absent or already collected: ${stale.join(", ")}. ` +
        `Remove the entry - the deferral is no longer true.`
    ).toEqual([]);
  });

  it("collects the specs this campaign wired in, and each one really exists", () => {
    // The audit paging spec (P2 Task 9) is named in testMatch precisely so it is
    // not another file that reports as coverage while proving nothing. Asserted
    // from the config's own declaration: a name in testMatch with no file behind
    // it is a typo that would silently collect nothing.
    expect(collects("audit-paging.spec.ts", patterns)).toBe(true);
    expect(specs).toContain("audit-paging.spec.ts");
    // Task 9's assistant smoke must be real collected coverage, not another
    // authored-but-never-run spec or a silent DEFERRED entry.
    expect(collects("ai-panel.spec.ts", patterns)).toBe(true);
    expect(specs).toContain("ai-panel.spec.ts");
    // Still collecting the original T3 smoke chain: the list was widened, not
    // replaced, and a future edit that drops it must fail here.
    expect(collects("e2e.spec.ts", patterns)).toBe(true);
  });
});
