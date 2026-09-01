"use client";
import { useEffect, useState } from "react";

export type Role = "SuperAdmin" | "TenantAdmin" | "Analyst" | "Operator" | "Auditor" | "Viewer" | null;

const ROLE_ORDER: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };

export function useRole(): { role: Role; can: (action: string) => boolean; is: (...roles: string[]) => boolean } {
  const [role, setRole] = useState<Role>(null);
  useEffect(() => {
    try {
      const raw = localStorage.getItem("vmr_user");
      if (raw) setRole(JSON.parse(raw).role as Role);
    } catch {}
    const onStorage = () => {
      try {
        const r = localStorage.getItem("vmr_user");
        setRole(r ? JSON.parse(r).role as Role : null);
      } catch {}
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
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
