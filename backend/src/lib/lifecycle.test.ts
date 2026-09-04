import { describe, expect, it } from "vitest";
import { lifecycleStateFor, normalizeOs } from "./lifecycle.js";

describe("normalizeOs", () => {
  it("maps Ubuntu VERSION_ID to product+cycle", () => {
    expect(normalizeOs("Ubuntu", "22.04.5 LTS (Jammy Jellyfish)")).toEqual({ product: "ubuntu", cycle: "22.04" });
  });
  it("maps Windows build number to server cycle", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.17763]", "17763")).toEqual({ product: "windows-server", cycle: "2019" });
  });
  it("returns null for unknown os", () => {
    expect(normalizeOs("Frobnix", "1.0")).toBeNull();
  });
});

describe("lifecycleStateFor", () => {
  const rel = { product: "testos", cycle: "2099", eolDate: new Date("2026-01-01T00:00:00Z"), extendedDate: null };
  it("marks long-past EOL as eol with day count", () => {
    const r = lifecycleStateFor({ product: "testos", cycle: "2099" }, [rel], new Date("2026-09-04T00:00:00Z"));
    expect(r.state).toBe("eol");
    expect(r.daysSinceEol).toBe(246);
  });
});
