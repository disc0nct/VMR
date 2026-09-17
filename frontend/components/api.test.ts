import { describe, it, expect, vi, afterEach } from "vitest";

// Fix #1: API base must be read lazily per request, not frozen at import.
// /runtime-config.js (strategy=beforeInteractive) sets window.__VMR_API_URL
// AFTER api.ts is evaluated during the race; an eager `export const API`
// keeps pointing at localhost in prod images.
describe("api base lazy getter (fix #1)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("getApiBase honors window.__VMR_API_URL set AFTER import", async () => {
    const api = await import("./api");
    expect(typeof api.getApiBase).toBe("function");
    // Simulate the beforeInteractive race: runtime config lands late.
    (globalThis as any).window = { __VMR_API_URL: "https://prod-vmr:3001/api/v1/" };
    expect(api.getApiBase()).toBe("https://prod-vmr:3001/api/v1");
    delete (globalThis as any).window;
  });

  it("API export stays getter-compatible (late runtime override visible via template concat)", async () => {
    const api = await import("./api");
    (globalThis as any).window = { __VMR_API_URL: "https://late:3001/api/v1" };
    // All call sites use `${API}/path` — this must reflect the late value.
    expect(`${(api as any).API}/auth/me`).toBe("https://late:3001/api/v1/auth/me");
    delete (globalThis as any).window;
  });

  it("precedence: runtime > build-time env > localhost fallback, trailing slash trimmed", async () => {
    const api = await import("./api");
    delete (globalThis as any).window;
    delete process.env.NEXT_PUBLIC_API_URL;
    expect(api.getApiBase()).toBe("http://localhost:3001/api/v1");
    process.env.NEXT_PUBLIC_API_URL = "https://build:3001/api/v1/";
    expect(api.getApiBase()).toBe("https://build:3001/api/v1");
    (globalThis as any).window = { __VMR_API_URL: "https://rt:3001/api/v1///" };
    // Only ONE trailing slash is trimmed by contract; multi-slash stays explicit.
    expect(api.getApiBase()).toBe("https://rt:3001/api/v1///".replace(/\/$/, ""));
    delete (globalThis as any).window;
    delete process.env.NEXT_PUBLIC_API_URL;
  });

  it("fetchApi reads the base per request (late override used for the URL)", async () => {
    const api = await import("./api");
    const seen: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      seen.push(String(url));
      return { ok: true, json: async () => ({}) } as any;
    }));
    (globalThis as any).window = { __VMR_API_URL: "https://per-req:3001/api/v1" };
    await api.fetchApi("/auth/me");
    expect(seen[0]).toBe("https://per-req:3001/api/v1/auth/me");
    delete (globalThis as any).window;
  });
});
