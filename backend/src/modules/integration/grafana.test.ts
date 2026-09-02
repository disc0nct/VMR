import { describe, it, expect } from "vitest";
import * as grafana from "./adapters/grafana.js";

describe("grafana adapter (Task 7)", () => {
  it("testConnection stubs gracefully when no GRAFANA_URL", async () => {
    const r: any = await grafana.testConnection();
    expect(typeof r.ok).toBe("boolean");
    expect(r.ok).toBe(true);
    expect(typeof r.latency).toBe("number");
    // without env should be stub
    if (!process.env.GRAFANA_URL) {
      expect(r.stub).toBe(true);
    }
  });

  it("getHealth stubs or real but returns ok boolean", async () => {
    const r: any = await grafana.getHealth();
    expect(typeof r.ok).toBe("boolean");
    expect(typeof r.latency).toBe("number");
  });

  it("dispatch stubs burndown push when no URL", async () => {
    const r: any = await grafana.dispatch("burndown.update", { weeks: ["W1", "W2"], risk: [60, 55], findings: [10, 8] });
    expect(r.delivered).toBe(true);
    expect(r.provider).toBe("grafana");
    if (!process.env.GRAFANA_URL) expect(r.stub).toBe(true);
  });

  it("dispatch handles event payload", async () => {
    const r: any = await grafana.dispatch("finding.created", { cve: "CVE-2024-3094" });
    expect(r.provider).toBe("grafana");
    expect(typeof r.delivered).toBe("boolean");
  });
});
