/**
 * A Playwright spec that is never collected is not a test — it is a file that
 * reports as coverage while proving nothing. That is the worst combination,
 * because a reader reasonably believes it ran.
 *
 * `playwright.config.ts` names each spec explicitly in `testMatch`, and this
 * file enforces both directions:
 *   - every `*.spec.ts` under frontend/tests is collected (or the suite fails);
 *   - every name in `testMatch` has a real file behind it (`--list` would
 *     silently collect nothing for a typo).
 *
 * `DEFERRED` is EMPTY and must stay empty. The three specs that used to sit
 * there (posture-actions, responsive-tabs, accessibility-actions) are now
 * collected, fixture-backed and executed; the failure they each caused before
 * was an unproven selector, not a file that could not run. A new deferral is a
 * red flag, not a bookmark: fix the fixture/selector or delete the spec.
 *
 * This file lives OUTSIDE `frontend/tests/` on purpose: frontend/vitest.config.ts
 * excludes the whole tests directory, because the Playwright specs import
 * `@playwright/test`, which is not a dependency there. A guard placed in the
 * excluded directory would itself never run — the exact failure it exists to
 * catch. Its own location is the first thing it has to get right.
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

/** Specs knowingly not yet collected, with the reason. MUST stay empty. */
const DEFERRED: Record<string, string> = {};

/** The specs this campaign wired in, named so a silent drop fails here. */
const REQUIRED = [
  "e2e.spec.ts",
  "audit-paging.spec.ts",
  "posture-actions.spec.ts",
  "responsive-tabs.spec.ts",
  "accessibility-actions.spec.ts",
  "console-a11y.spec.ts",
  "ai-panel.spec.ts",
];

function specFiles(): string[] {
  if (!fs.existsSync(testDir)) return [];
  return fs
    .readdirSync(testDir)
    .filter((f) => f.endsWith(".spec.ts") || f.endsWith(".spec.tsx"))
    .sort();
}

function configSource(): string {
  return fs.readFileSync(configPath, "utf8");
}

/**
 * EVERY pattern playwright.config.ts declares.
 *
 * `testMatch` is a LIST, not one string. A guard that read only the first
 * string would answer a question about half the config. It reads the
 * declaration the file actually contains: a single quoted pattern, or an array
 * of them.
 */
function configuredTestMatch(): string[] {
  const src = configSource();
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

/** A numeric option (retries/workers) as declared, or null when absent. */
function configNumber(name: string): number | null {
  const match = configSource().match(new RegExp(`^\\s*${name}:\\s*(\\d+)\\s*,`, "m"));
  return match ? Number(match[1]) : null;
}

/** Does playwright's glob semantics select this filename for ANY pattern? */
function collects(file: string, patterns: string[]): boolean {
  return patterns.some((pattern) => collected(file, pattern));
}

/** Does playwright's glob semantics select this filename for this pattern? */
function collected(file: string, pattern: string): boolean {
  // A bare pattern (the shipped form) is an exact filename relative to testDir.
  // Substring matching would let `backup-e2e.spec.ts` satisfy "e2e.spec.ts"
  // while Playwright collects nothing - the silent drop this guard exists for.
  if (!/[*?[\]{}]/.test(pattern)) return file === pattern;
  const re = new RegExp(
    "^" +
      pattern
        .replace(/[.+^$()|\\]/g, "\\$&")
        .replace(/\*\*/g, "\u0001")
        .replace(/\*/g, "[^/]*")
        .replace(/\u0001/g, ".*")
        .replace(/\?/g, "[^/]") +
      "$",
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

  it("collects every spec that exists — DEFERRED is empty", () => {
    expect(DEFERRED, "DEFERRED must be empty; a deferred spec is unrun coverage").toEqual({});
    const orphans = specs.filter((f) => !collects(f, patterns));
    expect(
      orphans,
      `these specs exist under frontend/tests but playwright.config.ts ` +
        `(testMatch: ${JSON.stringify(patterns)}) will not collect them, so they have never run: ` +
        `${orphans.join(", ")}. Add the file to testMatch. A spec nobody runs is not coverage.`,
    ).toEqual([]);
  });

  it("names a real file for every testMatch entry", () => {
    const missing = patterns.filter((p) => !specs.some((f) => collected(f, p)));
    expect(
      missing,
      `testMatch names patterns with no file behind them: ${missing.join(", ")}. ` +
        `A typo in testMatch collects nothing and exits 0.`,
    ).toEqual([]);
  });

  it("collects the specs this campaign wired in, and each one really exists", () => {
    for (const spec of REQUIRED) {
      expect(collects(spec, patterns), `${spec} is not collected`).toBe(true);
      expect(specs, `${spec} is collected but does not exist`).toContain(spec);
    }
    // The new accessibility sweep is the one that must not disappear silently:
    // it is the only spec that runs axe over the six console pages.
    expect(specs).toContain("console-a11y.spec.ts");
  });

  it("keeps retries at zero and a single worker", () => {
    // A retry turns a deterministic fixture/selector defect into a green run
    // with a flaky label; parallel workers fork the SQLite audit chain.
    expect(configNumber("retries"), "playwright.config.ts must set retries: 0").toBe(0);
    expect(configNumber("workers"), "playwright.config.ts must set workers: 1").toBe(1);
  });
});
