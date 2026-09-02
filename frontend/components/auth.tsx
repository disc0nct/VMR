"use client";
import { createContext, useCallback, useContext, useEffect, useState } from "react";

export type Role = "SuperAdmin" | "TenantAdmin" | "Analyst" | "Operator" | "Auditor" | "Viewer" | null;

const PERMS: Record<string, string[]> = {
  triage: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  approve: ["Operator", "TenantAdmin", "SuperAdmin"],
  dispatch: ["Operator", "TenantAdmin", "SuperAdmin"],
  create_policy: ["Operator", "TenantAdmin", "SuperAdmin"],
  delete_policy: ["TenantAdmin", "SuperAdmin"],
  create_user: ["SuperAdmin"],
  rollback: ["Operator", "TenantAdmin", "SuperAdmin"],
};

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
  const [user, setUser] = useState<AuthUser | null>(() => readUserSync());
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
    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener("vmr-auth-change" as any, onStorage);
    };
  }, [load]);

  const can = useCallback(
    (action: string) => {
      if (!user) return false;
      if (user.role === "SuperAdmin" || user.role === "TenantAdmin") return true;
      return PERMS[action]?.includes(user.role) ?? false;
    },
    [user],
  );

  const logout = useCallback(() => {
    const t = localStorage.getItem("vmr_token");
    localStorage.removeItem("vmr_token");
    localStorage.removeItem("vmr_user");
    document.cookie = "vmr_token=; path=/; max-age=0; SameSite=Lax";
    window.dispatchEvent(new Event("vmr-auth-change"));
    const api = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");
    if (t) fetch(`${api}/auth/logout`, { method: "POST", headers: { Authorization: `Bearer ${t}` } }).catch(() => {});
  }, []);

  return (
    <AuthContext.Provider value={{ user, loaded, load, can, isSuperAdmin: user?.role === "SuperAdmin", logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthCtx {
  const ctx = useContext(AuthContext);
  if (ctx) return ctx;
  // fallback for pages rendered outside provider (should not happen after layout wraps)
  const [user, setUser] = useState<AuthUser | null>(() => readUserSync());
  const [loaded, setLoaded] = useState(false);
  const load = useCallback(() => {
    setUser(readUserSync());
    setLoaded(true);
  }, []);
  useEffect(() => {
    load();
  }, [load]);
  const can = useCallback(
    (action: string) => {
      if (!user) return false;
      if (user.role === "SuperAdmin" || user.role === "TenantAdmin") return true;
      return PERMS[action]?.includes(user.role) ?? false;
    },
    [user],
  );
  return { user, loaded, load, can, isSuperAdmin: user?.role === "SuperAdmin", logout: () => {} };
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
