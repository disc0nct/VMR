import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fix #13: the findings page duplicated the shared Pager's page-window
// helper. The canonical implementation lives in components/pager.tsx; the
// findings page re-exports it (export kept stable for external importers).
// P2 Task 8 extends the same one-implementation rule to the filter/query-state
// contract: the debounce, the full-replace URL parse and the effective
// risk/severity window live in lib/filter-query.ts, so the page cannot grow a
// second private copy of any of them. (Structural lock only - the BEHAVIOUR is
// covered by app/findings/filter-state.test.ts, which drives the real page.)
const findingsPage = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "app", "findings", "page.tsx"),
    "utf-8",
  );

describe("findings page uses the shared Pager window (fix #13)", () => {
  it("re-exports pageWindow from the shared pager instead of duplicating it", () => {
    const src = findingsPage();
    expect(src).toMatch(/export \{ pageWindow \} from "\.\.\/\.\.\/components\/pager"/);
    expect(src).not.toMatch(/export function pageWindow/);
  });

  it("shared pageWindow matches the findings contract (1,2,page±1,last±1,…)", async () => {
    const { pageWindow } = await import("./pager");
    expect(pageWindow(1, 3)).toEqual([1, 2, 3]);
    expect(pageWindow(5, 20)).toEqual([1, 2, "…", 4, 5, 6, "…", 19, 20]);
    expect(pageWindow(1, 20)[2]).toBe("…");
  });
});

describe("findings page uses the shared filter/query contract (P2 task 8)", () => {
  it("takes the debounce, the URL parse and the risk window from lib/filter-query", () => {
    const src = findingsPage();
    for (const symbol of [
      "useDraftQuery",
      "QueryParamsReader",
      "parseQueryState",
      "effectiveRiskWindow",
      "applyRiskWindow",
      "createGenerationGuard",
    ]) {
      expect(src, symbol).toContain(symbol);
    }
  });

  it("does not hand-roll a second debounce, band table or URL reader", () => {
    const src = findingsPage();
    // No private debounce timer: the only 350ms wait in this page is the
    // shared hook's.
    expect(src).not.toMatch(/setTimeout\([^)]*SEARCH_DEBOUNCE_MS/);
    // No private severity band table (it used to overwrite risk_min with it).
    expect(src).not.toMatch(/High:\s*\[70/);
    // No second useSearchParams call site: the shared reader owns the route's
    // query set.
    expect(src).not.toMatch(/useSearchParams\(/);
  });
});
