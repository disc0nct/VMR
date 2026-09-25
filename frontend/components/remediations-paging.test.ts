import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fix #11: remediations queue aligns to server paging (limit/offset/total)
// like the scans page. The backend /remediations route supports
// ?status&limit&offset with a pre-page `total` — the page fetches the active
// tab's window from the server and drives the pager off the server total
// instead of client-slicing a full fetch.
const remPage = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "app", "remediations", "page.tsx"),
    "utf-8",
  );

describe("remediations page server paging (fix #11)", () => {
  it("fetches the active window with limit and offset", () => {
    const src = remPage();
    expect(src).toMatch(/\/remediations\?\$\{|remediations\?.*limit/);
    expect(src).toContain("limit");
    expect(src).toContain("offset");
  });

  it("passes the status tab to the server", () => {
    const src = remPage();
    expect(src).toMatch(/params\.set\("status"|set\(.status./);
  });

  it("drives the pager off the server total (no client slice of the window)", () => {
    const src = remPage();
    expect(src).toContain("serverTotal");
    expect(src).toMatch(/total=\{serverTotal|total=\{.*serverTotal/);
    expect(src).not.toContain("sorted.slice((safePage - 1) * pageSize, safePage * pageSize)");
  });

  it("renders the shared Pager", () => {
    const src = remPage();
    expect(src).toMatch(/from ["']\.\.\/\.\.\/components\/pager["']/);
    expect(src).toMatch(/<Pager\b/);
  });

  it("badges use the exact totals endpoint (no 500-row cap)", () => {
    const src = remPage();
    expect(src).toContain("/remediations/counts");
    expect(src).toContain("statusCounts");
    expect(src).not.toContain("remediations?limit=500&offset=0");
  });

  it("sorting is server-owned (?sort=&dir= refetch, no client window sort)", () => {
    const src = remPage();
    expect(src).toContain('remParams.set("sort"');
    expect(src).toContain('remParams.set("dir"');
    // P2 task 8 added the shared generation guard to the same dep list; the
    // load must still re-run for each of the four paging/sort inputs.
    expect(src).toMatch(/\[statusFilter, page, pageSize, sortDescriptor, guard\]/);
    expect(src).not.toContain("Client sorting applies");
  });
});
