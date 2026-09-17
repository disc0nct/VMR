import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fix #12: posture findings use ONE server-paged path (page/pageSize fetch,
// server `total` drives the pager). The /posture/findings endpoint has no ?q
// filter (backend stream owns that), so an active search still fetches the
// wide window (page=1, pageSize=500) and filters client-side — documented in
// the page, not a silent second mode: the pager always reads the server
// total when unfiltered.
const posturePage = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "app", "posture", "page.tsx"),
    "utf-8",
  );

describe("posture page server paging (fix #12)", () => {
  it("fetches with page and pageSize", () => {
    const src = posturePage();
    expect(src).toMatch(/posture\/findings\?page=.*pageSize=/);
  });

  it("pager is driven by the server total (no effSize/null dual)", () => {
    const src = posturePage();
    expect(src).toContain("serverTotal");
    expect(src).not.toContain("effSize");
    expect(src).not.toContain("useState<number | null>(null)");
  });

  it("renders the shared Pager with the display total", () => {
    const src = posturePage();
    expect(src).toMatch(/from ["']\.\.\/\.\.\/components\/pager["']/);
    expect(src).toMatch(/<Pager\b/);
    expect(src).toMatch(/total=\{displayTotal\}/);
  });
});
