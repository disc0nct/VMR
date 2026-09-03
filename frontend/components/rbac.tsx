"use client";
import { useCallback } from "react";
import { useAuth } from "./auth";

export type Role = "SuperAdmin" | "TenantAdmin" | "Analyst" | "Operator" | "Auditor" | "Viewer" | null;

const ROLE_ORDER: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };

const PERM_MAP: Record<string, string[]> = {
  triage: ["Analyst", "SuperAdmin", "TenantAdmin"],
  approve: ["Operator", "SuperAdmin", "TenantAdmin"],
  dispatch: ["Operator", "SuperAdmin", "TenantAdmin"],
  create_policy: ["Operator", "SuperAdmin", "TenantAdmin"],
  delete_policy: ["SuperAdmin", "TenantAdmin"],
  create_user: ["SuperAdmin"],
  rollback: ["Operator", "SuperAdmin", "TenantAdmin"],
  delete_device: ["Operator", "SuperAdmin", "TenantAdmin"],
  view_audit: ["Auditor", "SuperAdmin", "TenantAdmin", "Analyst", "Operator"],
};

/**
 * Single source of truth: delegates to the shared AuthProvider context.
 * IMPORTANT: all hooks here are unconditional — a conditional early return
 * between hooks crashes React ("Rendered fewer hooks than expected").
 */
export function useRole(): { role: Role; can: (action: string) => boolean; is: (...roles: string[]) => boolean } {
  const { user, loaded } = useAuth();
  const role = (user?.role as Role) ?? null;
  const can = useCallback(
    (action: string): boolean => {
      if (!role) return false;
      if (role === "SuperAdmin" || role === "TenantAdmin") return true;
      const allowed = PERM_MAP[action];
      if (!allowed) return !!role;
      return allowed.includes(role);
    },
    [role],
  );
  const is = useCallback((...roles: string[]) => !!role && roles.includes(role), [role]);
  return { role, can, is, loaded } as any;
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
    delete_device: "Operator",
  };
  const need = needed[action] || "Operator";
  return (
    <span title={`Requires ${need} role — you are ${role || "not signed in"}`} className="inline-flex">
      <span className="opacity-50 pointer-events-none">{children}</span>
    </span>
  );
}
