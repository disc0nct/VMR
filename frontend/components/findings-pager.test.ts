import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fix #13: the findings page duplicated the shared Pager's page-window
// helper. The canonical implementation lives in components/pager.tsx; the
// findings page re-exports it (export kept stable for external importers).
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
