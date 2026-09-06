"use client";
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { roleCan } from "./rbac";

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
  isSuperAdmin: boolean;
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
      const api = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");
      fetch(`${api}/auth/me`, { headers: authHeaders() })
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
    // never emit `Bearer null` / `Bearer undefined`.
    const headers = authHeaders();
    const hasToken = Boolean(headers.Authorization);
    localStorage.removeItem("vmr_token");
    localStorage.removeItem("vmr_user");
    document.cookie = "vmr_token=; path=/; max-age=0; SameSite=Lax";
    window.dispatchEvent(new Event("vmr-auth-change"));
    const api = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");
    if (hasToken) fetch(`${api}/auth/logout`, { method: "POST", headers }).catch(() => {});
  }, []);

  return (
    <AuthContext.Provider value={{ user, loaded, load, can, isSuperAdmin: user?.role === "SuperAdmin", logout }}>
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

export function getToken() {
  return typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
}

export function authHeaders(): Record<string, string> {
  const t = getToken();
  const h: Record<string, string> = {};
  if (t) h.Authorization = `Bearer ${t}`;
  return h;
}

export function notifyAuthChange() {
  if (typeof window !== "undefined") window.dispatchEvent(new Event("vmr-auth-change"));
}
