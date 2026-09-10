import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scansPage = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "app", "scans", "page.tsx"),
    "utf8",
  );

// Round-6 regression: /scans previously fetched one unbounded page and then
// silently rendered only the first 10 rows while the API reported 53 total.
// The page must consume the server envelope and expose the shared Pager.
describe("scans page consumes server pagination (no silent 10-row cap)", () => {
  it("fetches the current window with limit and offset", () => {
    const src = scansPage();
    expect(src).toContain("/scans?${");
    expect(src).toContain("limit");
    expect(src).toContain("offset");
    expect(src).not.toContain("slice(0, 10)");
  });

  it("tracks page state and derives the server window", () => {
    const src = scansPage();
    expect(src).toMatch(/const \[page, setPage\] = useState/);
    expect(src).toMatch(/const \[pageSize, setPageSize\] = useState/);
    expect(src).toContain("(targetPage - 1) * targetPageSize");
    expect(src).toContain("Math.ceil(total / pageSize)");
  });

  it("renders the shared Pager with the server total", () => {
    const src = scansPage();
    expect(src).toMatch(/from ["']\.\.\/\.\.\/components\/pager["']/);
    expect(src).toMatch(/<Pager\b/);
    expect(src).toContain("total={total}");
  });

  it("does not show the pager for a genuinely empty history", () => {
    const src = scansPage();
    expect(src).toContain("total > 0");
  });
});
