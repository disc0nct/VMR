"use client";
import { useCallback } from "react";
import { useAuth } from "./auth";

export type Role = "SuperAdmin" | "TenantAdmin" | "Analyst" | "Operator" | "Auditor" | "Viewer" | null;

// CHOICE OF SOURCE OF TRUTH: the canonical permission table lives HERE in
// rbac.tsx as PERM_MAP (Action -> roles). components/auth.tsx DELEGATES to
// roleCan() below instead of keeping its own copy — the two tables had
// diverged (Operator triage allowed in one, blocked in the other), so a
// single map is the fix. NOTE the resulting auth.tsx -> rbac.tsx -> auth.tsx
// import cycle is safe: both directions are only dereferenced inside event
// handlers / hook callbacks (never at module-evaluation time).
//
// Rules encoded here (mirror the BACKEND — it is the source of truth:
// global WRITE_ROLES in backend/src/main.ts, policy routes for policies):
// - TenantAdmin is a full tenant admin EXCEPT create_user (SuperAdmin-only);
//   there is deliberately NO role-everything bypass — membership is explicit.
// - Operator CAN triage.
// - Analyst is write-tier backend-wide (approve/dispatch included) — the UI
//   must not block what the API permits (P3 drift fix).
// - Operator CAN delete_policy (backend policy/routes.ts allows it).
// - UNKNOWN actions FAIL CLOSED (deny for every role, SuperAdmin included).
// - Action names are stable API (findings/devices/policies pages + tests
//   reference triage/approve/delete_device/etc. — never rename).
// - EVERY role array is written ASCENDING by privilege
//   (Viewer < Auditor < Analyst < Operator < TenantAdmin < SuperAdmin), so
//   entries[0] is the minimum role. That ordering is what MIN_ROLE_FOR reads,
//   and rbac.test.ts asserts it, so a descending entry cannot quietly make a
//   "Requires X" string name the wrong role again.
const PERM_MAP: Record<string, string[]> = {
  triage: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  approve: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  dispatch: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  create_policy: ["Operator", "TenantAdmin", "SuperAdmin"],
  delete_policy: ["Operator", "TenantAdmin", "SuperAdmin"],
  create_user: ["SuperAdmin"],
  rollback: ["Operator", "TenantAdmin", "SuperAdmin"],
  delete_device: ["Operator", "TenantAdmin", "SuperAdmin"],
  view_audit: ["Auditor", "Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  // Mirrors backend report routes: requireRole('SuperAdmin','TenantAdmin',
  // 'Analyst','Operator') on GET /reports/export/csv. Auditor/Viewer are
  // read-only and 403 there, so the console must not offer the button.
  // ORDER = ascending privilege (see the table header), which is why this one
  // is written Analyst-first even though the backend lists it SuperAdmin-first.
  export_reports: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  // GET /reports/evidence/bundle.zip carries NO requireRole: an auditor's
  // evidence bundle is the artifact an audit EXISTS to produce, so every
  // authenticated role may pull one for a device it owns. What is SuperAdmin
  // only is the UNSCOPED bundle (an unscoped one is every tenant's evidence in
  // a single file) — the route answers 400 `deviceId query is required` for
  // anyone else. That asymmetry is why the entry below names the PLATFORM
  // scope rather than "the bundle": encoding "who may export a bundle" as
  // write-tier would hide a control the server allows, which is the mirror
  // image of the defect this file exists to prevent.
  bundle_evidence_all_tenants: ["SuperAdmin"],
  // Mirrors the backend triage RoleGate (vuln/routes.ts triageFindingById):
  // Analyst+ may triage and mark false positives; `dismissed` and
  // `risk_accepted` demand order >= 3 (Operator) AND a written justification.
  // The findings page used to gate those two on `approve`, which is
  // Analyst+ — so an Analyst was told "requires the Operator role" and then
  // got a server refusal for a request the console said it could make.
  dismiss_finding: ["Operator", "TenantAdmin", "SuperAdmin"],
};

/** Pure (hook-free) permission check shared by useRole() and AuthProvider. */
export function roleCan(role: string | null | undefined, action: string): boolean {
  if (!role) return false;
  const allowed = PERM_MAP[action];
  if (!allowed) return false; // fail closed: unknown actions are denied
  return allowed.includes(role);
}

/**
 * The MINIMUM role each action names, for "Requires X" copy.
 *
 * Derived from PERM_MAP, not a second table: the Policies page used to say
 * "Requires SuperAdmin role" for delete_policy while `can("delete_policy")` is
 * Operator+, so an Operator who COULD delete was told they could not. Every
 * "you cannot do this" string in the console must come from here or from
 * PERM_MAP, or the copy and the gate drift apart again.
 */
export const MIN_ROLE_FOR: Record<string, string> = Object.fromEntries(
  Object.entries(PERM_MAP).map(([action, roles]) => [action, roles[0] ?? "Operator"]),
);

/** The role an action needs, or "Operator" for an unknown action (fail closed). */
export function minRoleFor(action: string): string {
  return MIN_ROLE_FOR[action] ?? "Operator";
}

/**
 * Single source of truth: delegates to the shared AuthProvider context.
 * IMPORTANT: all hooks here are unconditional — a conditional early return
 * between hooks crashes React ("Rendered fewer hooks than expected").
 */
export function useRole(): { role: Role; can: (action: string) => boolean; is: (...roles: string[]) => boolean; loaded: boolean } {
  const { user, loaded } = useAuth();
  const role = (user?.role as Role) ?? null;
  const can = useCallback((action: string): boolean => roleCan(role, action), [role]);
  const is = useCallback((...roles: string[]) => !!role && roles.includes(role), [role]);
  return { role, can, is, loaded } as any;
}

export function RoleGate({ action, roles, children, fallback }: { action?: string; roles?: string[]; children: React.ReactNode; fallback?: React.ReactNode }) {
  const { can, is } = useRole();
  const okAction = action ? can(action) : true;
  const okRole = roles && roles.length ? is(...roles) : true;
  if (okAction && okRole) return <>{children}</>;
  return fallback ? <>{fallback}</> : null;
}

export function DisabledWithReason({ action, children }: { action: string; children: React.ReactNode }) {
  const { can, role } = useRole();
  if (can(action)) return <>{children}</>;
  // From PERM_MAP, not a hand-maintained copy: the two had already drifted
  // (delete_policy is Operator+ but the old local table said SuperAdmin).
  const need = minRoleFor(action);
  return (
    <span title={`Requires ${need} role — you are ${role || "not signed in"}`} className="inline-flex">
      <span className="opacity-50 pointer-events-none">{children}</span>
    </span>
  );
}
