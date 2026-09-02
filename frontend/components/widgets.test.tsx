import { describe, it, expect } from "vitest";
import fs from "node:fs";

describe("Task 8 — widgets F11 §22 dashboard hardening", () => {
  it("exports RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff", async () => {
    const txt = fs.readFileSync("frontend/components/widgets.tsx", "utf-8");
    expect(txt).toContain("export function RiskBurndown");
    expect(txt).toContain("export function KevCountdown");
    expect(txt).toContain("export function RemediationKanban");
    expect(txt).toContain("export function EvidenceDiff");
    expect(txt).toContain("export function ComplianceFooter");
    expect(txt).toContain("export function KpiCard");
  });

  it("widgets use var(--bg-surface) tokens not bg-slate1", async () => {
    const txt = fs.readFileSync("frontend/components/widgets.tsx", "utf-8");
    expect(txt).not.toContain("bg-slate1");
    expect(txt).not.toContain("bg-slate0");
    expect(txt).toContain("var(--bg-surface)");
    expect(txt).toContain("var(--border-default)");
    expect(txt).toContain("var(--bg-surface)");
  });

  it("RiskBurndown supports burndown [{week, open, closed, riskAvg}] real", async () => {
    const txt = fs.readFileSync("frontend/components/widgets.tsx", "utf-8");
    expect(txt).toContain("burndown");
    expect(txt).toContain("riskAvg");
    expect(txt).toContain("open");
    expect(txt).toContain("closed");
  });

  it("page.tsx imports and renders RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff", async () => {
    const txt = fs.readFileSync("frontend/app/page.tsx", "utf-8");
    expect(txt).toContain("RiskBurndown");
    expect(txt).toContain("KevCountdown");
    expect(txt).toContain("RemediationKanban");
    expect(txt).toContain("EvidenceDiff");
    expect(txt).toContain('from "../components/widgets"');
    expect(txt).not.toContain("bg-slate1");
  });

  it("reports/page.tsx has period selector 7d/30d/90d, burndown full-width, distribution donut/bar, compliance hash, bundle verify sha256", async () => {
    const txt = fs.readFileSync("frontend/app/reports/page.tsx", "utf-8");
    expect(txt).toContain('7d');
    expect(txt).toContain('30d');
    expect(txt).toContain('90d');
    expect(txt).toContain('Risk Burndown');
    expect(txt).toContain('burndown');
    expect(txt).toContain('Répartition OS');
    expect(txt).toContain('Répartition criticité');
    expect(txt).toContain('Compliance');
    expect(txt).toContain('hash');
    expect(txt).toContain('bundle');
    expect(txt).toContain('sha256');
    expect(txt).toContain('Bundle verify');
  });

  it("globals.css fixes token bleed with slate aliases", async () => {
    const txt = fs.readFileSync("frontend/app/globals.css", "utf-8");
    expect(txt).toContain("--slate0");
    expect(txt).toContain("--slate1");
    expect(txt).toContain("--vermilion");
    expect(txt).toContain("audit-widget");
  });

  it("tailwind.config maps legacy palette to vars", async () => {
    const txt = fs.readFileSync("frontend/tailwind.config.js", "utf-8");
    expect(txt).toContain("slate0");
    expect(txt).toContain("vermilion");
    expect(txt).toContain("var(--bg-surface)");
  });
});
