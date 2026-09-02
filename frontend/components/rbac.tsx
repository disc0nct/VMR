"use client";
import { useCallback, useEffect, useState } from "react";
import { useAuth } from "./auth";

export type Role = "SuperAdmin" | "TenantAdmin" | "Analyst" | "Operator" | "Auditor" | "Viewer" | null;

const ROLE_ORDER: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };

function readRoleSync(): Role {
  if (typeof window === "undefined") return null;
  try {
    const raw = localStorage.getItem("vmr_user");
    if (!raw) return null;
    return (JSON.parse(raw).role as Role) ?? null;
  } catch {
    return null;
  }
}

export function useRole(): { role: Role; can: (action: string) => boolean; is: (...roles: string[]) => boolean } {
  // Prefer shared auth context if available to avoid flicker, otherwise sync-read fallback
  let authRole: Role | undefined;
  try {
    const auth = useAuth();
    authRole = (auth.user?.role as Role) ?? null;
    // if auth is loaded, use it directly — avoids double read + flicker
    if (auth.loaded) {
      const role = authRole ?? null;
      const can = useCallback(
        (action: string): boolean => {
          if (!role) return false;
          if (role === "SuperAdmin" || role === "TenantAdmin") return true;
          const map: Record<string, string[]> = {
            triage: ["Analyst", "SuperAdmin", "TenantAdmin"],
            approve: ["Operator", "SuperAdmin", "TenantAdmin"],
            dispatch: ["Operator", "SuperAdmin", "TenantAdmin"],
            create_policy: ["Operator", "SuperAdmin", "TenantAdmin"],
            delete_policy: ["SuperAdmin", "TenantAdmin"],
            create_user: ["SuperAdmin"],
            rollback: ["Operator", "SuperAdmin", "TenantAdmin"],
            view_audit: ["Auditor", "SuperAdmin", "TenantAdmin", "Analyst", "Operator"],
          };
          const allowed = map[action];
          if (!allowed) return !!role;
          return allowed.includes(role);
        },
        [role],
      );
      return { role, can, is: (...roles: string[]) => !!role && roles.includes(role) };
    }
  } catch {}
  // fallback: standalone sync init (keeps old behavior for pages outside AuthProvider)
  const [role, setRole] = useState<Role>(() => readRoleSync());
  useEffect(() => {
    const sync = () => setRole(readRoleSync());
    window.addEventListener("storage", sync);
    window.addEventListener("vmr-auth-change" as any, sync);
    return () => {
      window.removeEventListener("storage", sync);
      window.removeEventListener("vmr-auth-change" as any, sync);
    };
  }, []);
  function can(action: string): boolean {
    if (!role) return false;
    if (role === "SuperAdmin" || role === "TenantAdmin") return true;
    const map: Record<string, string[]> = {
      triage: ["Analyst", "SuperAdmin", "TenantAdmin"],
      approve: ["Operator", "SuperAdmin", "TenantAdmin"],
      dispatch: ["Operator", "SuperAdmin", "TenantAdmin"],
      create_policy: ["Operator", "SuperAdmin", "TenantAdmin"],
      delete_policy: ["SuperAdmin", "TenantAdmin"],
      create_user: ["SuperAdmin"],
      rollback: ["Operator", "SuperAdmin", "TenantAdmin"],
      view_audit: ["Auditor", "SuperAdmin", "TenantAdmin", "Analyst", "Operator"],
    };
    const allowed = map[action];
    if (!allowed) return !!role;
    return allowed.includes(role);
  }
  function is(...roles: string[]) {
    return !!role && roles.includes(role);
  }
  return { role, can, is };
}

export function RoleGate({ action, children, fallback }: { action: string; children: React.ReactNode; fallback?: React.ReactNode }) {
  const { can } = useRole();
  if (can(action)) return <>{children}</>;
  return fallback ? <>{fallback}</> : null;
}

export function DisabledWithReason({ action, children }: { action: string; children: React.ReactNode }) {
  const { can, role } = useRole();
  if (can(action)) return <>{children}</>;
  const needed: Record<string, string> = {
    triage: "Analyst",
    approve: "Operator",
    dispatch: "Operator",
    create_policy: "Operator",
    delete_policy: "SuperAdmin",
    create_user: "SuperAdmin",
    rollback: "Operator",
  };
  const need = needed[action] || "Operator";
  return (
    <span title={`Requires ${need} role — you are ${role || "not signed in"}`} className="inline-flex">
      <span className="opacity-50 pointer-events-none">{children}</span>
    </span>
  );
}
