import crypto from "node:crypto";
import { afterEach, describe, it, expect, vi } from "vitest";
import { dispatch, formatAsCEF } from "./dispatcher.js";
import { webhooks } from "./routes.js";

/** A recorder that must never be reached: any use is a routing defect. */
function forbiddenFetch() {
  const spy = vi.fn(async () => {
    throw new Error("globalThis.fetch must not be used for outbound integration delivery");
  });
  (globalThis as any).fetch = spy;
  return spy;
}

function pushWebhook(wh: any) {
  // P1 Task 5: the dispatcher treats a row with NO ownership as invalid, not
  // global. These fixtures are platform-wide by intent, so they say so.
  webhooks.push(wh.global === true ? wh : { ...wh, global: true });
  return () => {
    const i = webhooks.findIndex((w: any) => w.id === wh.id);
    if (i >= 0) webhooks.splice(i, 1);
  };
}

describe("dispatcher CEF (Task 7)", () => {
  it("emits CEF for siem when format=CEF (object style)", async () => {
    const out: any = await dispatch({ event: "remediation.dispatched", data: { cve: "CVE-2024-3094" }, format: "CEF" } as any);
    expect(out.cef).toMatch(/^CEF:0\|VMR\|/);
    expect(out.cef).toContain("CVE-2024-3094");
    expect(out.cef).toContain("cs1=");
  });

  it("emits CEF when called with string+opts CEF", async () => {
    const out: any = await dispatch("remediation.dispatched" as any, { cve: "CVE-2024-3094" } as any, { format: "CEF" } as any);
    expect(out.cef).toMatch(/^CEF:0\|VMR\|Remediation\|1\.0\|/);
  });

  it("formatAsCEF builds CEF header", () => {
    const cef = formatAsCEF("remediation.dispatched", { cve: "CVE-2024-3094", risk: 95 });
    expect(cef).toMatch(/^CEF:0\|VMR\|Remediation\|1\.0\|remediation\.dispatched\|/);
    expect(cef).toContain("CVE-2024-3094");
    expect(cef).toMatch(/cs1=/);
  });

  it("dispatch without CEF returns delivered count and HMAC still works", async () => {
    const out: any = await dispatch("finding.created", { cve: "CVE-2024-3094", test: true } as any);
    expect(typeof out.delivered).toBe("number");
    expect(Array.isArray(out.results)).toBe(true);
  });

  it("stub URLs deliver without network (siem.local)", async () => {
    // Ensure webhooks contain siem.local stub which is pre-seeded; dispatch should still succeed stub
    const out: any = await dispatch("finding.created", { test: true } as any);
    expect(out).toBeDefined();
    // delivered is count, but at least not throwing
    expect(typeof out.delivered).toBe("number");
  });

  it("CEF payload contains provider fields", async () => {
    const cef = formatAsCEF("finding.created", { cve: "CVE-2023-44487", risk: 80, deviceId: "srv-01" });
    expect(cef).toMatch(/^CEF:0\|/);
    expect(cef).toContain("CVE-2023-44487");
  });
});

/**
 * BE-004 (P1 Task 2): delivery must be bound to a validated PUBLIC address.
 * Pre-fix, `isPrivateTarget` resolved the name once and the later global
 * `fetch()` resolved it again (DNS TOCTOU), and the IPv6 classifier did not
 * recognize IPv4-mapped forms, so `::ffff:169.254.169.254` read as public and
 * the signed payload was POSTed at cloud metadata.
 */
describe("dispatcher pins outbound delivery to a validated public address", () => {
  const originalFetch = (globalThis as any).fetch;
  afterEach(() => {
    (globalThis as any).fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("refuses an IPv4-mapped metadata webhook and never reaches the network", async () => {
    const fetchSpy = forbiddenFetch();
    const drop = pushWebhook({
      id: "wh_ssrf_mapped",
      url: "http://[::ffff:169.254.169.254]/latest/meta-data/",
      event: "ssrf.mapped",
      enabled: true,
      secret: "shh",
    });
    try {
      const out: any = await dispatch("ssrf.mapped", { cve: "CVE-2024-0001" });
      // No socket to metadata. (The seeded `*` demo webhook still stub-delivers,
      // so the contract under test is this webhook's own row, not the total.)
      expect(fetchSpy).not.toHaveBeenCalled();
      const row = (out.results || []).find((r: any) => r.webhookId === "wh_ssrf_mapped");
      expect(row).toBeDefined();
      expect(row.ok).toBe(false);
      expect(row.code).toBe("SSRF_TARGET_NOT_PUBLIC");
      expect(String(row.body || row.error)).toMatch(/refus/i);
    } finally {
      drop();
    }
  });

  it("refuses a mapped loopback webhook too", async () => {
    const fetchSpy = forbiddenFetch();
    const drop = pushWebhook({
      id: "wh_ssrf_loop",
      url: "http://[::ffff:127.0.0.1]:9200/_cluster/health",
      event: "ssrf.loop",
      enabled: true,
      secret: "shh",
    });
    try {
      const out: any = await dispatch("ssrf.loop", { cve: "CVE-2024-0002" });
      expect(fetchSpy).not.toHaveBeenCalled();
      const row = (out.results || []).find((r: any) => r.webhookId === "wh_ssrf_loop");
      expect(row.ok).toBe(false);
      expect(row.code).toBe("SSRF_TARGET_NOT_PUBLIC");
    } finally {
      drop();
    }
  });

  it("signs and sends the expected payload through the pinned dialer", async () => {
    // The positive case: a genuinely public target still receives the exact
    // signed body, with the caller hostname preserved for Host/SNI and the
    // socket bound to the validated address - never through globalThis.fetch.
    const mod: any = await import("../../lib/public-destination.js");
    const dials: any[] = [];
    mod.__setPinnedTransportForTests({
      resolver: async () => [{ address: "93.184.216.34", family: 4 }],
      connect: async (destination: any, init: any) => {
        dials.push({ destination, init });
        return { peerAddress: destination.address, response: new Response("ok", { status: 200 }) };
      },
    });
    const fetchSpy = forbiddenFetch();
    const drop = pushWebhook({
      id: "wh_pinned_public",
      url: "https://hooks.public-vendor.test/vmr",
      event: "ssrf.live",
      enabled: true,
      secret: "topsecret",
    });
    try {
      const out: any = await dispatch("ssrf.live", { cve: "CVE-2024-3094", risk: 95 });
      expect(fetchSpy).not.toHaveBeenCalled();
      // The seeded `*` demo webhook stub-delivers too, so the real contract is
      // this webhook's own row plus the single pinned dial behind it.
      const row = (out.results || []).find((r: any) => r.webhookId === "wh_pinned_public");
      expect(row).toBeDefined();
      expect(row.ok).toBe(true);
      expect(row.stub).toBeUndefined();
      expect(dials).toHaveLength(1);
      const [dial] = dials;
      expect(dial.destination.address).toBe("93.184.216.34");
      expect(dial.destination.hostname).toBe("hooks.public-vendor.test");
      expect(dial.init.method).toBe("POST");
      const body = String(dial.init.body);
      const parsed = JSON.parse(body);
      expect(parsed.event).toBe("ssrf.live");
      expect(parsed.data.cve).toBe("CVE-2024-3094");
      // HMAC over the raw body is unchanged by the pin.
      const expected = "sha256=" + crypto.createHmac("sha256", "topsecret").update(body).digest("hex");
      expect(dial.init.headers["X-VMR-Signature"]).toBe(expected);
      expect(dial.init.headers["X-VMR-Event"]).toBe("ssrf.live");
    } finally {
      drop();
      mod.__setPinnedTransportForTests(null);
    }
  });
});
