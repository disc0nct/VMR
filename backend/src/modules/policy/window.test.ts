import { describe, it, expect } from "vitest";
import { isInWindow, findWindowForDevice } from "./window.js";

describe("maintenance window", () => {
  it("blocks blackout date even inside window", () => {
    const pol: any = { cron:"0 2 * * 6", timezone:"UTC", durationHours:4, group:"servers", blackouts:["2026-08-15"] };
    // 2026-08-15 is Saturday (6) at 02:30 UTC -> normally inside window Sat 02:00-06:00
    // But blackout must block
    expect(isInWindow(new Date("2026-08-15T02:30:00Z"), pol)).toBe(false);
  });

  it("allows same window when not blackout", () => {
    const pol: any = { cron:"0 2 * * 6", timezone:"UTC", durationHours:4, group:"servers", blackouts:["2026-08-10"] };
    expect(isInWindow(new Date("2026-08-15T02:30:00Z"), pol)).toBe(true);
  });

  it("handles duration spanning midnight", () => {
    const pol: any = { cron:"0 22 * * 5", timezone:"UTC", durationHours:4, group:"servers", blackouts:[] };
    // Friday 22:00 UTC, duration 4h => Sat 02:00
    // Friday 23:00 + Saturday 01:00 should both be inside
    expect(isInWindow(new Date("2026-08-14T23:00:00Z"), pol)).toBe(true); // Fri 23:00
    expect(isInWindow(new Date("2026-08-15T01:00:00Z"), pol)).toBe(true); // Sat 01:00 overflow
    expect(isInWindow(new Date("2026-08-15T03:00:00Z"), pol)).toBe(false); // Sat 03:00 outside
  });

  it("findWindowForDevice returns blackout reason", () => {
    const policies: any[] = [{
      id: "w1",
      type: "maintenance_window",
      enabled: true,
      configJson: { group:"servers", cron:"0 2 * * 6", timezone:"UTC", durationHours:4, blackouts:["2026-08-15"] }
    }];
    const res = findWindowForDevice("servers", policies, new Date("2026-08-15T02:30:00Z"));
    expect(res.allowed).toBe(false);
    expect(res.reason).toMatch(/blackout/i);
    expect(res.windowId).toBe("w1");
  });

  it("parses timezone via Intl", () => {
    // 02:30 UTC is 04:30 in Europe/Paris (CEST UTC+2 in Aug)
    // Policy is Sat 02:00 Europe/Paris (which is 00:00 UTC)
    const pol: any = { cron:"0 2 * * 6", timezone:"Europe/Paris", durationHours:2, group:"servers", blackouts:[] };
    // 2026-08-15 Sat 00:30 UTC = 02:30 Paris => inside window
    expect(isInWindow(new Date("2026-08-15T00:30:00Z"), pol)).toBe(true);
    // 2026-08-15 Sat 01:00 UTC = 03:00 Paris => still inside (02-04 Paris)
    expect(isInWindow(new Date("2026-08-15T01:30:00Z"), pol)).toBe(true);
    // 2026-08-15 Sat 03:00 UTC = 05:00 Paris => outside
    expect(isInWindow(new Date("2026-08-15T03:00:00Z"), pol)).toBe(false);
  });
});
