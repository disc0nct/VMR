"use client";
import { useState, useCallback } from "react";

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

export function useAuth() {
  const [user, setUser] = useState<{ email: string; role: string } | null>(null);
  const [loaded, setLoaded] = useState(false);
  const load = useCallback(() => {
    try {
      const raw = localStorage.getItem("vmr_user");
      const token = localStorage.getItem("vmr_token");
      setUser(raw && token ? JSON.parse(raw) : null);
    } catch { setUser(null); }
    setLoaded(true);
  }, []);
  const can = (action: string) => {
    if (!user) return false;
    if (user.role === "SuperAdmin" || user.role === "TenantAdmin") return true;
    return PERMS[action]?.includes(user.role) ?? false;
  };
  const isSuperAdmin = user?.role === "SuperAdmin";
  return { user, loaded, load, can, isSuperAdmin };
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
