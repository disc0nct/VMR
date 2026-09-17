import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fix #10: devices list adopts server limit/offset/total paging like the
// scans page. The backend devices endpoint currently returns the full list +
// `total` (no server window — backend stream owns that), so the page sends
// limit/offset (forwarded, future-proof) and prefers the server total, while
// still slicing client-side (client os/tier/status filters require the full
// set). See the contract comment in app/devices/page.tsx.
const devicesPage = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "app", "devices", "page.tsx"),
    "utf-8",
  );

describe("devices page server paging (fix #10)", () => {
  it("fetches with limit and offset params", () => {
    const src = devicesPage();
    expect(src).toContain("limit");
    expect(src).toContain("offset");
    expect(src).toMatch(/\/devices\?\$\{|URLSearchParams/);
  });

  it("reads the server total envelope", () => {
    const src = devicesPage();
    expect(src).toMatch(/d\.total|typeof d\.total/);
    expect(src).toContain("serverTotal");
  });

  it("renders the shared Pager", () => {
    const src = devicesPage();
    expect(src).toMatch(/from ["']\.\.\/\.\.\/components\/pager["']/);
    expect(src).toMatch(/<Pager\b/);
  });
});
