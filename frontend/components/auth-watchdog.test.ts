/**
 * The stale-token watchdog, driven through the REAL AuthProvider.
 *
 * The previous revision read `auth.tsx` as a string and asserted that
 * `credentials: "include"` appeared somewhere in a 300-character slice. That
 * passes for a comment, a renamed local, or a copy of the probe the component
 * no longer calls. This revision mounts the provider with the repo's hook host
 * (`lib/hook-host.ts`: real useState/useEffect, real mount effect, no jsdom)
 * and observes the actual `fetch` call and the actual 401 cleanup.
 *
 * WHY IT MATTERS. Without `credentials: "include"` the HttpOnly `vmr_token`
 * cookie is never sent, so a cookie-only session always looks stale — and a
 * 401 from a cookie-less probe could wipe a valid localStorage token.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub } from "../lib/hook-host";
import { AuthProvider } from "./auth";

beforeEach(() => {
  installDomStub();
  localStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("auth stale-token watchdog", () => {
  it("probes /auth/me with credentials:include and the bearer header", async () => {
    localStorage.setItem("vmr_token", "live-token");
    localStorage.setItem("vmr_user", JSON.stringify({ email: "admin@vmr.local", role: "SuperAdmin" }));
    const calls: Array<[string, any]> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: any) => {
        calls.push([String(url), init]);
        return { ok: true, status: 200, json: async () => ({}) } as any;
      }),
    );

    const host = createHookHost(AuthProvider, { children: null });
    host.render();
    await vi.waitFor(() => expect(calls.length, "the watchdog never probed the server").toBe(1));

    expect(calls[0][0]).toMatch(/\/auth\/me$/);
    expect(calls[0][1]?.credentials, "the cookie-only session would look stale").toBe("include");
    expect(calls[0][1]?.headers?.Authorization, "the bearer fallback was not sent").toBe("Bearer live-token");
    host.unmount();
  });

  it("drops a dead credential on 401 and announces the change", async () => {
    localStorage.setItem("vmr_token", "stale-token");
    localStorage.setItem("vmr_user", JSON.stringify({ email: "admin@vmr.local", role: "SuperAdmin" }));
    const dispatchEvent = vi.fn();
    (window as any).dispatchEvent = dispatchEvent;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: false, status: 401, statusText: "Unauthorized" }) as any),
    );

    const host = createHookHost(AuthProvider, { children: null });
    host.render();
    await vi.waitFor(() => {
      expect(localStorage.getItem("vmr_token"), "a dead token survived the 401").toBeNull();
      expect(localStorage.getItem("vmr_user"), "a dead user blob survived the 401").toBeNull();
    });
    // The shell listens for this to leave the stale UI immediately.
    expect(dispatchEvent).toHaveBeenCalledWith(expect.objectContaining({ type: "vmr-auth-change" }));
    host.unmount();
  });
});
