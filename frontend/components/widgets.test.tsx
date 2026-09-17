import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// cwd-independent: repo root = 2 levels above components/
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const widgets = () => fs.readFileSync(path.join(repoRoot, "frontend", "components", "widgets.tsx"), "utf-8");
const dashPage = () => fs.readFileSync(path.join(repoRoot, "frontend", "app", "page.tsx"), "utf-8");
const reportsPage = () => fs.readFileSync(path.join(repoRoot, "frontend", "app", "reports", "page.tsx"), "utf-8");
const globals = () => fs.readFileSync(path.join(repoRoot, "frontend", "app", "globals.css"), "utf-8");

describe("Task 8 — widgets F11 §22 dashboard hardening", () => {
  it("exports RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff", async () => {
    const txt = widgets();
    expect(txt).toContain("export function RiskBurndown");
    expect(txt).toContain("export function KevCountdown");
    expect(txt).toContain("export function RemediationKanban");
    expect(txt).toContain("export function EvidenceDiff");
    expect(txt).toContain("export function ComplianceFooter");
    expect(txt).toContain("export function KpiCard");
  });

  it("widgets use var(--bg-surface) tokens not bg-slate1", async () => {
    const txt = widgets();
    expect(txt).not.toContain("bg-slate1");
    expect(txt).not.toContain("bg-slate0");
    expect(txt).toContain("var(--bg-surface)");
    expect(txt).toContain("var(--border-default)");
    expect(txt).toContain("var(--bg-surface)");
  });

  it("RiskBurndown supports burndown [{week, open, closed, riskAvg}] real", async () => {
    const txt = widgets();
    expect(txt).toContain("burndown");
    expect(txt).toContain("riskAvg");
    expect(txt).toContain("open");
    expect(txt).toContain("closed");
  });

  it("page.tsx imports and renders RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff", async () => {
    const txt = dashPage();
    expect(txt).toContain("RiskBurndown");
    expect(txt).toContain("KevCountdown");
    expect(txt).toContain("RemediationKanban");
    expect(txt).toContain("EvidenceDiff");
    expect(txt).toContain('from "../components/widgets"');
    expect(txt).not.toContain("bg-slate1");
  });

  it("reports/page.tsx has period selector 7d/30d/90d, burndown full-width, distribution donut/bar, compliance hash, bundle verify sha256", async () => {
    const txt = reportsPage();
    expect(txt).toContain('7d');
    expect(txt).toContain('30d');
    expect(txt).toContain('90d');
    expect(txt).toContain('Risk Burndown');
    expect(txt).toContain('burndown');
    expect(txt).toContain('OS distribution');
    expect(txt).toContain('Criticality distribution');
    expect(txt).toContain('Compliance');
    expect(txt).toContain('hash');
    expect(txt).toContain('bundle');
    expect(txt).toContain('sha256');
    expect(txt).toContain('Bundle verify');
  });

  it("globals.css fixes token bleed with slate aliases", async () => {
    const txt = globals();
    expect(txt).toContain("--slate0");
    expect(txt).toContain("--slate1");
    expect(txt).toContain("--vermilion");
    // audit-widget/.widget-* rules were dead CSS (no TSX referenced them) and
    // were removed; the token-bleed regression guard is now the widget source
    // itself (see "widgets use var(--bg-surface) tokens" above).
    expect(txt).not.toContain("audit-widget");
    expect(txt).not.toContain("bg-slate1");
  });

  it("tailwind v4 @theme maps legacy palette to vars (config file removed in HeroUI v4 trial)", async () => {
    const txt = fs.readFileSync(path.join(repoRoot, "frontend", "app", "globals.css"), "utf-8");
    expect(txt).toContain("slate0");
    expect(txt).toContain("vermilion");
    expect(txt).toContain("var(--bg-surface)");
  });

  // Fix #14: FindingStream empty state uses the shared EmptyState + retry.
  it("FindingStream empty state uses EmptyState with an onRetry action", async () => {
    const txt = widgets();
    expect(txt).toMatch(/export function FindingStream\(\{ findings, onRemediate, onRetry/);
    expect(txt).toMatch(/<EmptyState\b/);
    expect(txt).toContain("onRetry");
    // No bare plain-text empty card remains in FindingStream.
    const start = txt.indexOf("export function FindingStream");
    const block = txt.slice(start, txt.indexOf("export function RemediationKanban"));
    expect(block).not.toContain("No findings yet — install an agent");
  });

  // Fix #15: chart no-data overlays are announced (role=status aria-live).
  // Anchored on the exact overlay markup (the "No findings yet" copy also
  // appears as an EmptyState title elsewhere — bare indexOf hits that).
  it("chart no-data overlays carry role=status aria-live=polite", async () => {
    const txt = widgets();
    expect(txt).toMatch(/<div[^>]*role="status"[^>]*aria-live="polite"[^>]*><span[^>]*>No data — add a host to generate risk history<\/span><\/div>/);
    expect(txt).toMatch(/<div[^>]*role="status"[^>]*aria-live="polite"[^>]*>No findings yet<\/div>/);
    expect(txt).toMatch(/<div[^>]*role="status"[^>]*aria-live="polite"[^>]*>No hosts enrolled yet<\/div>/);
  });
});
