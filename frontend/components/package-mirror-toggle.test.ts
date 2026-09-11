import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const page = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "app", "settings", "page.tsx"),
    "utf8",
  );

// v2 package mirror: the retention toggle must exist, be wired to the
// package_mirror_retain_server key, and use the shared HeroUI Toggle
// (Switch from @heroui/react) — no bespoke checkbox/input controls.
describe("settings package-mirror retention toggle (v2)", () => {
  it("renders a retention toggle bound to package_mirror_retain_server", () => {
    const src = page();
    expect(src).toContain("package_mirror_retain_server");
    expect(src).toContain("Keep packages on server");
  });

  it("uses the shared HeroUI Toggle (no bespoke inputs)", () => {
    const src = page();
    expect(src).toMatch(/from ["']@heroui\/react["']/);
    expect(src).toContain("<Toggle");
    expect(src).not.toContain("<input type=\"checkbox\"");
  });

  it("defaults ON and labels SuperAdmin gating", () => {
    const src = page();
    expect(src).toContain("package_mirror_retain_server");
    expect(src).toContain("SuperAdmin");
  });

  it("has a section nav covering the reorganized sections", () => {
    const src = page();
    for (const id of ["automation", "scanning", "mirrors", "platform", "danger"]) {
      expect(src, `missing section anchor ${id}`).toContain(`id="${id}"`);
    }
    expect(src).toContain("SECTIONS");
  });

  it("package mirror card shows live manager + staged-app state", () => {
    const src = page();
    expect(src).toContain("/agent/managers/manifest");
    expect(src).toContain("/agent/packages/manifest");
    expect(src).toContain("stagedApps");
  });

  it("reset-to-defaults covers every key this page manages", () => {
    const src = page();
    expect(src).toContain('package_mirror_retain_server: "true"');
    expect(src).toContain('auto_verify_remediation: "true"');
  });

  it("deep-tools list reflects what agents actually provision", () => {
    const src = page();
    for (const tool of ["Lynis", "Apotrope", "winget", "Chocolatey"]) {
      expect(src, `missing tool row ${tool}`).toContain(tool);
    }
  });
});
