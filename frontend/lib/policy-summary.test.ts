import { describe, expect, it } from "vitest";
import { policySummary } from "./policy-summary.js";

/**
 * The Policies table used to print the raw config JSON, truncated at 250px, so
 * every row hid its own tail. These cases pin the human derivation per policy
 * type and the honesty of the fallback for a type it does not know.
 */
describe("policySummary", () => {
  it("describes a scan frequency policy", () => {
    expect(policySummary("scan_freq", { group: "servers", cron: "0 2 * * *", criticality: 4 })).toBe(
      "group servers · daily at 02:00 · criticality >= 4",
    );
    expect(policySummary("scan_freq", { interval_hours: 12, group: "default" })).toBe("group default · every 12h");
  });

  it("describes an SLA policy", () => {
    expect(policySummary("sla", { kev: "24h", critical: "7d", high: "14d" })).toBe("KEV 24h · critical 7d · high 14d");
  });

  it("names the allowed actions of an auto-remediation policy", () => {
    expect(
      policySummary("auto_remediate", {
        riskThreshold: 60,
        allowActions: ["pkg_update", "offline_pkg_install"],
        requireApproval: true,
      }),
    ).toBe("risk >= 60 · pkg_update, offline_pkg_install · approval required");
  });

  it("describes a maintenance window with its duration", () => {
    expect(
      policySummary("maintenance_window", { group: "servers", cron: "0 2 * * 6", timezone: "UTC", durationHours: 4 }),
    ).toBe("servers · Saturdays at 02:00 · 4h window");
  });

  it("describes an exclusion with its expiry", () => {
    expect(
      policySummary("exclusion", { cve: "CVE-2024-1", deviceId: "dev_1", reason: "backport", expiresAt: "2026-09-30" }),
    ).toBe("CVE-2024-1 · dev_1 · backport · expires 2026-09-30");
  });

  it("falls back to labelled pairs without dropping the tail", () => {
    expect(policySummary("future_type", { alpha: 1, beta: "two", gamma: [3], delta: true })).toBe(
      "alpha: 1 · beta: two · gamma: 3 · delta: true",
    );
    expect(policySummary("future_type", { a: 1, b: 2, c: 3, d: 4, e: 5 })).toBe("a: 1 · b: 2 · c: 3 · d: 4 · +1 more");
  });

  it("is honest about an empty or unreadable config", () => {
    expect(policySummary("sla", {})).toBe("no settings");
    expect(policySummary("sla", "not json")).toBe("no settings");
    expect(policySummary("sla", null)).toBe("no settings");
  });
});
