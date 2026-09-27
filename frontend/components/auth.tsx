"use client";
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { roleCan } from "./rbac";
import { API, authHeaders } from "./api";

export { getToken, authHeaders, notifyAuthChange } from "./api";

export type Role = "SuperAdmin" | "TenantAdmin" | "Analyst" | "Operator" | "Auditor" | "Viewer" | null;

// Permissions are NOT defined here: rbac.tsx owns the single canonical table
// (PERM_MAP) and this provider delegates to roleCan(). See the comment there
// for the rules and why the resulting import cycle is safe.

export type AuthUser = { email: string; role: string; id?: string; tenantId?: string };

function readUserSync(): AuthUser | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = localStorage.getItem("vmr_user");
    const token = localStorage.getItem("vmr_token");
    if (!raw || !token) return null;
    return JSON.parse(raw) as AuthUser;
  } catch {
    return null;
  }
}

type AuthCtx = {
  user: AuthUser | null;
  loaded: boolean;
  load: () => void;
  can: (action: string) => boolean;
  logout: () => void;
};

const AuthContext = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  // MUST start null on both server and client: initializing from localStorage
  // here makes the first client render (logged-in UI) differ from the SSR HTML
  // (logged-out UI) -> React hydration mismatch #418 on every authenticated
  // page. The mount effect below loads the session a tick later instead.
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(() => {
    const u = readUserSync();
    setUser(u);
    setLoaded(true);
  }, []);

  useEffect(() => {
    load();
    const onStorage = () => {
      const u = readUserSync();
      setUser(u);
    };
    window.addEventListener("storage", onStorage);
    // also listen for same-tab updates via custom event dispatched on login/logout
    window.addEventListener("vmr-auth-change" as any, onStorage);
    // Stale-token watchdog: after a server restart, the browser token may be
    // expired or the signing secret rotated — pages would 401 silently. Probe
    // /auth/me once on mount; 401 → clear stale creds so the proxy redirects
    // to /login on the next navigation.
    if (localStorage.getItem("vmr_token")) {
      // credentials:include: the probe must carry the HttpOnly vmr_token
      // cookie — without it cookie-only sessions never validate, and a
      // cookie-absent 401 could wipe a valid Bearer token from storage.
      fetch(`${API}/auth/me`, { headers: authHeaders(), credentials: "include" })
        .then(r => { if (r.status === 401) { localStorage.removeItem("vmr_token"); localStorage.removeItem("vmr_user"); window.dispatchEvent(new Event("vmr-auth-change")); } })
        .catch(() => {});
    }
    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener("vmr-auth-change" as any, onStorage);
    };
  }, [load]);

  const can = useCallback((action: string) => roleCan(user?.role, action), [user]);

  const logout = useCallback(() => {
    // Capture headers BEFORE clearing storage so the logout call (if any) is
    // authenticated; authHeaders() omits Authorization when logged out, so we
    // never emit `Bearer null` / `Bearer undefined`. The call is UNCONDITIONAL
    // (not gated on a localStorage token): cookie-only sessions have no Bearer
    // but still need the backend to clear the HttpOnly cookie; the endpoint is
    // safe to hit logged-out (revokes-if-present + clears, never errors).
    const headers = authHeaders();
    localStorage.removeItem("vmr_token");
    localStorage.removeItem("vmr_user");
    // Clears any legacy JS-readable cookie from older builds; the HttpOnly
    // server cookie is cleared by POST /auth/logout below (credentials carry
    // it, and the backend clearCookies it).
    document.cookie = "vmr_token=; path=/; max-age=0; SameSite=Lax";
    window.dispatchEvent(new Event("vmr-auth-change"));
    fetch(`${API}/auth/logout`, { method: "POST", headers, credentials: "include" }).catch(() => {});
  }, []);

  // P0 / BE-052: this context used to carry `isSuperAdmin`, a LITERAL
  // `user?.role === "SuperAdmin"` — a second source of truth that never consulted
  // PERM_MAP. It was read in four places on the users console and is now read
  // NOWHERE, and it is gone rather than deprecated: the settings console had
  // already moved to `manage_settings` (FE-016) and the users console has now
  // moved to `manage_users` + `create_user`, so the field had no remaining
  // reader. Leaving it would have left an unused rule in the table-shaped object
  // every page imports — the restated-expression defect from the direction that
  // is harder to see, because a grep for "isSuperAdmin" finds a real comparison
  // and reads as a live gate. Removing it from this TYPE is also the structural
  // control: a page that reached for it again would not typecheck, which
  // `app/users/users-permissions.test.tsx` backs behaviourally with a read
  // counter. If you need "may this role do X", ask `can(action)` here, or
  // `useCapability` / `capabilityFor` from ./rbac for the decision AND the
  // sentence that states it.
  return (
    <AuthContext.Provider value={{ user, loaded, load, can, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthCtx {
  const ctx = useContext(AuthContext);
  // Fail fast outside the provider: a silent local-state fallback would call
  // hooks conditionally (crash class "Rendered fewer hooks than expected").
  // AuthProvider wraps the whole app in app/layout.tsx, so this never fires.
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
