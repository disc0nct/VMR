import { describe, it, expect } from "vitest";

// Fix #8: the login gate must preserve the query string (?next=pathname+search)
// or deep links (/devices?os=Linux) degrade to the bare page after login.
// Presence-only check here is by design — real JWT verification stays
// backend-side (see comment in proxy.ts).
describe("proxy login gate (fix #8)", () => {
  it("redirect preserves pathname AND search string", async () => {
    const { proxy } = await import("./proxy");
    const { NextRequest } = await import("next/server");
    const req = new NextRequest(new Request("http://localhost:3000/devices?os=Linux&q=wks"));
    const res = proxy(req as any);
    const loc = res.headers.get("location") || "";
    expect(loc).toContain("/login");
    // The ?next= value must carry the full original path + query.
    expect(decodeURIComponent(loc)).toContain("/devices?os=Linux&q=wks");
  });

  it("documents the backend-side JWT verify contract", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const src = fs.readFileSync(
      path.join(path.dirname(fileURLToPath(import.meta.url)), "proxy.ts"),
      "utf-8",
    );
    expect(src).toMatch(/presence-only/i);
    expect(src).toMatch(/backend.*verif|verif.*backend/i);
  });
});
