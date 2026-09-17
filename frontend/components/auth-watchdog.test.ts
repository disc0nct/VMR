import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fix #2: the stale-token watchdog (auth.tsx) probes /auth/me to detect
// rotated secrets. Without credentials:include the HttpOnly vmr_token cookie
// is never sent, so cookie-only sessions always look stale AND a 401 from a
// missing cookie could wipe a valid localStorage token.
const authSrc = () =>
  fs.readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "auth.tsx"),
    "utf-8",
  );

describe("auth stale-token watchdog (fix #2)", () => {
  it("watchdog fetch(/auth/me) sends credentials:include", () => {
    const src = authSrc();
    // lastIndexOf: the first "/auth/me" mention is the explanatory comment
    // above the probe — assert on the fetch call itself.
    const idx = src.lastIndexOf("fetch(`${API}/auth/me`");
    expect(idx).toBeGreaterThan(-1);
    const probe = src.slice(idx, idx + 300);
    expect(probe).toContain("credentials");
    expect(probe).toMatch(/credentials:\s*["']include["']/);
  });
});
