/**
 * Recharts v3 + React 19 SSR smoke test.
 * Guards the Next 16 upgrade: every chart widget must render to string
 * without throwing (catches import-time breaks, removed APIs, type/runtime
 * mismatches). Browser layout (ResponsiveContainer measurement) degrades to
 * an empty box by design — never a crash.
 */
import { describe, it, expect, vi } from "vitest";
import { renderToString } from "react-dom/server";
// RiskBurndown (and other widgets) call useRouter() for click-to-filter
// navigation. Bare renderToString has no app-router context, so mock the
// router hook — the smoke test verifies SSR output, not navigation.
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/",
  useSearchParams: () => new URLSearchParams(),
}));
import { RiskBurndown } from "./widgets";

const burndown = [
  { week: "S1", open: 10, closed: 2, riskAvg: 72 },
  { week: "S2", open: 8, closed: 5, riskAvg: 64 },
  { week: "S3", open: 5, closed: 9, riskAvg: 48 },
  { week: "S4", open: 3, closed: 12, riskAvg: 31 },
];

describe("charts SSR smoke (recharts v3 + React 19)", () => {
  it("RiskBurndown renders burndown data without throwing", () => {
    const html = renderToString(<RiskBurndown burndown={burndown} />);
    expect(html).toContain("RISK BURNDOWN");
    expect(html).toContain("recharts-responsive-container");
  });

  it("RiskBurndown renders empty state without throwing", () => {
    const html = renderToString(<RiskBurndown burndown={[]} />);
    expect(html).toContain("No data");
  });

  it("recharts v3 core components import and render", async () => {
    const R = await import("recharts");
    for (const k of ["AreaChart", "Area", "BarChart", "Bar", "PieChart", "Pie", "Cell", "XAxis", "YAxis", "Tooltip", "Legend", "ResponsiveContainer", "LineChart", "Line"]) {
      expect((R as any)[k], k).toBeTruthy();
    }
    const { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer } = R as any;
    const html = renderToString(
      <ResponsiveContainer width="100%" height={140}>
        <AreaChart data={burndown}>
          <XAxis dataKey="week" />
          <YAxis domain={[0, 100]} />
          <Tooltip />
          <Area type="monotone" dataKey="riskAvg" stroke="#F59E0B" />
        </AreaChart>
      </ResponsiveContainer>,
    );
    expect(html.length).toBeGreaterThan(100);
  });
});
