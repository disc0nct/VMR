import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const widgets = () => fs.readFileSync(path.join(root, "frontend", "components", "widgets.tsx"), "utf-8");
const queue = () => fs.readFileSync(path.join(root, "frontend", "app", "remediations", "page.tsx"), "utf-8");

// R8 Win-B1: the dashboard kanban bucketed every unknown task status into
// pending_approval, inflating "Pending 6" to "Pending 20" (13 rejected +
// 1 verify_failed mis-filed). Every backend task status gets its own column;
// anything still-unknown is surfaced, never silently filed as pending.
describe("remediation kanban status coverage (R8 Win-B1)", () => {
  it("kanban ORDER covers rejected and verify_failed", () => {
    const src = widgets();
    expect(src).toContain('"rejected"');
    expect(src).toContain('"verify_failed"');
  });

  it("unknown statuses are surfaced, never silently filed under pending_approval", () => {
    const src = widgets();
    expect(src).not.toMatch(/\?\s*t\.status\s*:\s*"pending_approval"/);
    expect(src).toContain("unrecognized status");
  });

  it("queue page lists verify_failed as a status tab (kanban deep-link target)", () => {
    const src = queue();
    expect(src).toContain('"verify_failed"');
  });
});
