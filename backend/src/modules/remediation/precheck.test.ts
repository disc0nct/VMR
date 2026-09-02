import { describe, it, expect } from "vitest";
import { runPrecheck } from "./precheck.js";
describe("precheck", () => {
  it("fails if disk < 500MB", async () => {
    const r = await runPrecheck({ deviceId:"d1", freeDiskMb: 200, connectivity:true, version:"1.0" }, { minDiskMb:500 });
    expect(r.ok).toBe(false);
    expect(r.checks.disk.ok).toBe(false);
  });
  it("passes all green", async () => {
    const r = await runPrecheck({ deviceId:"d1", freeDiskMb: 2048, connectivity:true, version:"1.0" }, { minDiskMb:500 });
    expect(r.ok).toBe(true);
  });
});
