"use client";
import { useCallback, useMemo } from "react";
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
//   and app/p2-batch.test.tsx asserts it (every row must ALLOW the role it
//   names as its minimum), so a descending entry cannot quietly make a
//   "Requires X" string name the wrong role again.
//
// PAGE READ GATES are rows of this same table, not a second mechanism: the nav
// used to carry a `roles: [...]` array per entry — ten of them, two of them
// spelled out as copies of the same four-role array, and a third copy inside
// the Posture page — so "may this role see this page" had three answers and
// nothing that could catch them disagreeing. Every row below is either a
// MIRROR of a backend read gate (the comment names the route and the gate it
// carries) or a stated CONSOLE POLICY that is deliberately NARROWER than the
// backend. The distinction is load-bearing: a mirror row that drifts from the
// route is a bug, a policy row that "drifts" is a decision somebody changed on
// purpose. `nav-backend-contract.test.ts` reads the route files and checks each
// row in the direction that matters (the console is never WIDER than the
// server), and set-compares the two mirror rows in both directions.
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
  // Platform settings writes (backend/src/modules/settings/routes.ts): PUT /,
  // POST /trivy/check, POST /packages/stage and POST /reset are ALL
  // `requireRole('SuperAdmin')`. That is NARROWER than main.ts's global
  // WRITE_ROLES write gate, so "it is a write" does not answer "may this role
  // write it" and the settings page has to ask this table. It used to ask
  // `auth.isSuperAdmin` instead — a literal `role === "SuperAdmin"` comparison
  // that never consults PERM_MAP — so the gate and the "Requires SuperAdmin"
  // strings drawn beside it were two hand-maintained answers to one question,
  // and a new settings control had to remember to update both. (This is the
  // same restated-expression defect the `EXPORT_ROLES` array was: a second
  // answer to a question the table already answers.)
  manage_settings: ["SuperAdmin"],
  // POST /remediations/preview: `bulkRoleOrder(role) < 3` -> Operator+. It is a
  // POST (so the global write gate applies) AND a stricter in-route check, and
  // the settings console offers it on the Remediation card. Before this entry
  // the button was offered to every role, so an Analyst and an Auditor each
  // pressed it and ate a 403.
  preview_auto_remediation: ["Operator", "TenantAdmin", "SuperAdmin"],
  // POST /scans/trigger carries NO route-level requireRole, so the gate is
  // main.ts's WRITE_ROLES — Analyst+. Encoding it as Operator+ would deny an
  // Analyst a fleet scan the server allows, which is the MIRROR IMAGE of the
  // defect this file exists to prevent: hiding a control the server would have
  // allowed. `settings-permissions.test.tsx` carries the test that names this
  // reason, so a later reader does not "fix" it into a denial.
  trigger_scan: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],

  // ── Page read gates ───────────────────────────────────────────────────
  // `view_lifecycle` is a MIRROR. lifecycle/routes.ts: every lifecycle-DATA GET
  // on lifecycleRouter — `/` (:29), `/releases` (:57), `/feed` (:92),
  // `/summary` (:111), `/horizons` (:187), `/kb-lookup/:cveId` (:242) and
  // `/exceptions` (:483) — carries `requireRole('SuperAdmin','TenantAdmin',
  // 'Operator','Analyst')`, four of them spelled out and three through
  // `READ_ROLES` (:74) which is that same four-role set. So a GET from an
  // Auditor or a Viewer 403s, and this is the one nav page whose gate is a
  // real mirror of a backend read gate rather than a console policy. (The
  // nav comment that used to sit above the role arrays made exactly this
  // claim; the contract test now CHECKS it instead of repeating it.)
  //
  // NOT "every GET on the router": the MSU transfer's `/kb-fetch/job/:jobId`
  // and `/kb-fetch/:kb` (:609, :624) are `requireRole(...WRITE_ROLES)` against
  // lifecycle's OWN WRITE_ROLES (:286 — SuperAdmin/TenantAdmin/Operator, no
  // Analyst), because they report air-gap job progress rather than lifecycle
  // data. They are NARROWER, so showing the page to an Analyst is not a hole;
  // nav-backend-contract.test.ts asserts that direction and names them.
  view_lifecycle: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],

  // The three rows below are CONSOLE POLICY, not mirrors, and they are
  // DELIBERATELY NARROWER than the server. Verified: none of the three reads
  // carries a role gate at all — `GET /policies` (policy/routes.ts:21),
  // every GET on integrationRouter (integration/routes.ts, first at :73), and
  // settingsRouter's reads (settings/routes.ts:73 `use('/', authRequired)`
  // then `GET /` at :75 with no requireRole) all answer ANY authenticated
  // role, so the server would have served an Auditor all three.
  //
  // They stay hidden because each is a CONFIGURATION CONSOLE whose every
  // control is a write — create/edit/delete/trigger on a policy, dispatch /
  // webhook / provider-test on an integration, `PUT /settings`
  // (`manage_settings`, SuperAdmin) on settings — and a read-only role would
  // get a page of values it cannot change and no action to take. The
  // read-only console is the pages that carry read VALUE: Dashboard,
  // Findings, Remediations, Posture, Devices, Scans, Reports, Audit.
  //
  // So these rows are a decision, and a reader who disagrees changes THEM —
  // one row each — instead of re-inventing a role array at the call site,
  // which is the defect that produced ten `roles:` entries in the nav and a
  // second copy of this four-role array in the Posture page. The test
  // "a read-only page the server would serve is a stated policy, and the
  // stated policy names the narrower console" in shell-nav-gates.test.tsx
  // exists so this is not later "corrected" into a claim about the backend.
  view_policies: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  view_integrations: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  view_settings: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],

  // The four POSTs the Posture page makes — `/posture/devices/:id/
  // audit-request` (:166), `/posture/devices/:id/remediations` (:311),
  // `/posture/remediations/:id/approve` (:385) and `/reject` (:460) —
  // carry NO route-level requireRole (posture/routes.ts imports no
  // requireRole at all), so the gate is main.ts's WRITE_ROLES global write
  // gate: Analyst+, the same answer `trigger_scan` records for the same
  // reason. The page used to compute this as `is(...["SuperAdmin",
  // "TenantAdmin","Analyst","Operator"])` — a hand-written second copy of
  // the backend's own WRITE_ROLES list — and its read-only copy then read
  // "requires Operator+", naming the WRONG minimum for the only two roles
  // that could ever see it (an Analyst may act; the page just never said so).
  // Analyst is the minimum, so that is what minRoleFor returns and what the
  // explanation beside the refused control is now built from.
  posture_remediate: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
};

/** Pure (hook-free) permission check shared by useRole() and AuthProvider. */
export function roleCan(role: string | null | undefined, action: string): boolean {
  if (!role) return false;
  const allowed = PERM_MAP[action];
  if (!allowed) return false; // fail closed: unknown actions are denied
  return allowed.includes(role);
}

/**
 * The ONE answer to "may this role have the page behind `action`".
 *
 * `action === null` is a REAL answer, not a missing one: it says the backend
 * puts no route-level role gate on that page's reads, so every authenticated
 * role may have it. An UNKNOWN action name is the opposite case and falls
 * through to roleCan, which fails closed — so a typo in a nav entry HIDES a
 * page rather than exposing it, and `roleCan` alone cannot tell the two cases
 * apart, which is exactly why the nav needs this name for the first one.
 *
 * It exists because the question had three answers: a `roles: [...]` array per
 * nav entry (ten of them, two of them spelled out as copies of the same
 * four-role array), a third copy of that array inside the Posture page, and
 * `can("create_user")` on the Users entry. Nothing compared them, so a
 * permission change in PERM_MAP moved the Users entry and left the other ten
 * exactly where they were.
 */
export function canViewPage(role: string | null | undefined, action?: string | null): boolean {
  if (!role) return false; // not signed in: no page is anybody's
  if (action === null || action === undefined) return true; // ungated read
  return roleCan(role, action); // unknown action => fail closed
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
 * ONE capability per (role, action): the decision AND the sentence that states
 * it, both read out of PERM_MAP.
 *
 * Before this, a control's gate and its explanation were two independent
 * hand-written answers. The settings page reached for `auth.isSuperAdmin` (which
 * never consults this table) and then restated "Requires SuperAdmin" in twelve
 * places, while the Policies page reached for `can()` + `minRoleFor()` and
 * spelled the same sentence a thirteenth way. A permission change could
 * therefore be applied to the gate and missed by the copy, or vice versa, with
 * nothing to fail.
 *
 * `reason` is EMPTY when the action is allowed, so a caller cannot accidentally
 * render "Requires Operator role" beside a control the current role may use.
 * The minimum role comes from `minRoleFor`, which is derived from PERM_MAP, so
 * the copy and the gate cannot drift without the table changing.
 */
export type Capability = {
  action: string;
  /** The signed-in role, or "not signed in" — the copy always names the reader. */
  role: string;
  allowed: boolean;
  /** The minimum role PERM_MAP names. The ONLY source of "Requires X". */
  needs: string;
  /** "" when allowed; otherwise the one sentence a disabled control must show. */
  reason: string;
};

/** The pure form: no hooks, so it is directly testable and reusable. */
export function capabilityFor(role: string | null | undefined, action: string): Capability {
  const label = role && String(role).trim() ? String(role) : "not signed in";
  const allowed = roleCan(role, action);
  const needs = minRoleFor(action);
  return { action, role: label, allowed, needs, reason: allowed ? "" : `Requires ${needs} role — you are ${label}` };
}

/** The hook form, for a control that wants its own capability in the tree. */
export function useCapability(action: string): Capability {
  const { role } = useRole();
  return useMemo(() => capabilityFor(role, action), [role, action]);
}

/**
 * Single source of truth: delegates to the shared AuthProvider context.
 * IMPORTANT: all hooks here are unconditional — a conditional early return
 * between hooks crashes React ("Rendered fewer hooks than expected").
 */
export function useRole(): { role: Role; can: (action: string) => boolean; canPage: (action?: string | null) => boolean; is: (...roles: string[]) => boolean; loaded: boolean } {
  const { user, loaded } = useAuth();
  const role = (user?.role as Role) ?? null;
  const can = useCallback((action: string): boolean => roleCan(role, action), [role]);
  const canPage = useCallback((action?: string | null): boolean => canViewPage(role, action), [role]);
  const is = useCallback((...roles: string[]) => !!role && roles.includes(role), [role]);
  return { role, can, canPage, is, loaded } as any;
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
