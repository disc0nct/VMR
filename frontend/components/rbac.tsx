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
//
// ── The two user-management rows, and the one array they share ──────────────
//
// User management (backend/src/modules/users/routes.ts). The WHOLE router is
// ONE `requireRole('SuperAdmin')` — read the roster, create an account, change a
// role, disable one, delete one — so all five are the same question today and
// get the same answer. TWO NAMES on one array, on purpose: they must not be
// able to drift apart, and they must be able to DIVERGE later, because a READ
// is not a CREATE.
//
//   manage_users  — the console gate: may this role open user management at all
//   create_user   — may this role mint an account (also the /users nav item,
//                   via action="create_user" in components/shell.tsx)
//
// P0 / BE-052: `create_user` was declared here and consulted by NOTHING. The
// users page gated on `auth.isSuperAdmin` — a hand-written
// `user?.role === "SuperAdmin"` literal in components/auth.tsx — in four
// places. That is the restated-expression defect from the other direction: not
// a duplicated rule but an UNUSED one, which is harder to notice than a copy,
// because a grep for the rule finds it and reads as coverage. `manage_users`
// exists because "may this role read the directory" and "may this role mint an
// account" are the two questions the console actually asks, and the server
// answers both the same way today.
//
// Why the backend's single gate does not mean ONE key here: if `GET /users`
// were ever relaxed so a tenant admin could read their own directory while only
// a SuperAdmin could create, `create_user` is the entry that has to move and
// `manage_users` is the entry that has to stay. Collapsing them under the word
// "create" would make that split inexpressible, and an inexpressible split
// becomes a hidden control the server would have allowed — the mirror image of
// the defect this file exists to remove.
//
// Nothing here mutates a role list: `roleCan` only reads and `MIN_ROLE_FOR` is
// derived from it, so both keys sharing one instance is safe by construction.
// `nav-backend-contract.test.ts` set-compares BOTH rows against the real
// `usersRouter.use('/', …, requireRole(…))` registration in both directions, so
// a divergence here is a named failure rather than a silent drift.
const USERS_ROLES: string[] = ["SuperAdmin"];

const PERM_MAP: Record<string, string[]> = {
  triage: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  approve: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  dispatch: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  create_policy: ["Operator", "TenantAdmin", "SuperAdmin"],
  delete_policy: ["Operator", "TenantAdmin", "SuperAdmin"],
  // Reopening a finding is the OTHER half of the triage RoleGate
  // (vuln/routes.ts triageFindingById): a dismissed finding goes back to
  // `open` and resumes counting against its SLA. The findings queue gates the
  // Reopen button on the same `canTriage` as Triage, and its copy already
  // said "Requires Analyst role" - this entry is what makes that copy
  // DERIVED instead of hand-written. The role array is identical to
  // `triage`, so no role's permissions change: this is a table that finally
  // describes what the page was already doing.
  reopen: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  // P0 / BE-052 — see USERS_ROLES above. `manage_users` is the page gate the
  // users console asks (may this role open user management at all), and
  // `create_user` is the Create form's gate AND the /users nav item. Both rows
  // are MIRRORS of the one `requireRole('SuperAdmin')` the whole users router
  // carries, and nav-backend-contract.test.ts set-compares both against it.
  manage_users: USERS_ROLES,
  create_user: USERS_ROLES,
  // ── The remediation QUEUE's nine actions (FE-040) ──────────────────────
  // The queue page asked ONE question — `can("approve")` — and used the answer
  // for nine controls whose server minimums are THREE different values. Every
  // row below is a MIRROR of a specific route in
  // `backend/src/modules/remediation/routes.ts`, grouped by which of the two
  // gates that route actually uses:
  //
  //  (a) No route-level check at all, so the gate is main.ts's WRITE_ROLES
  //      (SuperAdmin/TenantAdmin/Analyst/Operator) and the minimum is ANALYST:
  //        approve (:1659), reject (:1805), dispatch (:2812, `dispatchTaskCore`),
  //        verify (:3517), retry (:3439), rollback (:3255).
  //
  //  (b) NARROWER than the global write gate by an in-route
  //      `bulkRoleOrder(role) < 3` check, so the minimum is OPERATOR:
  //        cancel_remediation (`cancelTaskById`, :1829), resolve_fallback
  //        (`/:id/fallback-resolve`, :4015), bulk_remediation
  //        (`POST /remediations/bulk`, :1957 — approve/reject/delete/dispatch,
  //        one request for up to 100 tasks).
  //
  // `cancelTaskById` states the reasoning itself: "WRITE_ROLES alone would let
  // an Analyst cancel live remediation through the API even though the console
  // hides the button from them". The console did NOT hide it — the button was
  // gated on `approve`, which is Analyst+, so the server's own stated
  // assumption was false and an Analyst earned a 403 from a LIVE control.
  // That is the direction this file exists to prevent: the console being
  // WIDER than the server, which reaches the operator as a failed action
  // rather than as a missing one.
  //
  // `rollback` USED to read Operator+ here, and nothing consulted it — the key
  // was declared and no page asked it, which is the restated-expression defect
  // from the other direction and the reason a wrong minimum could survive: a
  // grep for the rule finds it and reads as coverage. The route carries no
  // in-route check, so the correct mirror is Analyst+, and an Operator+ row
  // would hide a control the server allows.
  rollback: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  cancel_remediation: ["Operator", "TenantAdmin", "SuperAdmin"],
  resolve_fallback: ["Operator", "TenantAdmin", "SuperAdmin"],
  bulk_remediation: ["Operator", "TenantAdmin", "SuperAdmin"],
  reject_remediation: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  verify_remediation: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  retry_remediation: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  delete_device: ["Operator", "TenantAdmin", "SuperAdmin"],
  // Editing a device's recorded context (criticality/group/owner/environment/
  // internet-facing) is a WRITE to PUT /devices/:id, which main.ts's global
  // WRITE_ROLES gate covers with no narrower in-route check. It used to ask
  // `can("approve")` - coincidentally the same Analyst+ set today, but wired
  // to remediation approval semantics: a change to who may APPROVE would
  // silently change who may edit owner/criticality. This row names the
  // action the route actually is; nav-backend-contract.test.ts mirrors it.
  edit_device_context: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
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
  // AI routes mirror the backend's Analyst+ gate. Team configuration is
  // deliberately narrower and matches requireAiAdmin in modules/ai/routes.ts.
  use_ai_assistant: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],
  manage_ai_settings: ["TenantAdmin", "SuperAdmin"],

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
  // Mirrors backend/src/modules/status/routes.ts: platform-wide operational
  // telemetry is available to the same write roles as the API, never read-only.
  view_status: ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"],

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

  // `lifecycle_exception` is a MIRROR, and it is the first row here that is
  // NARROWER than main.ts's global write gate for a WRITE — which is the point
  // of recording it rather than reusing `approve`.
  //
  // `POST /lifecycle/exceptions` (lifecycle/routes.ts :347) and
  // `POST /lifecycle/exceptions/:id/approve` (:458) BOTH sit behind
  // `requireRole(...WRITE_ROLES)` resolved against LIFECYCLE'S OWN `WRITE_ROLES`
  // (:287 — SuperAdmin/TenantAdmin/Operator, NO Analyst), not main.ts's
  // four-role array. The route manifest already calls both "(Operator+)"
  // (:41, :42). So a lifecycle exception is an accepted-risk record about a
  // host that is past vendor support: the server treats accepting that risk as
  // an Operator's call, and this row is that call.
  //
  // The EOL page used to ask the generic `approve` row for this, which is
  // Analyst+ because THAT is what the remediation approve route allows. So an
  // Analyst was offered a LIVE "Approve" on a pending accepted-risk exception,
  // and a live "Request an exception", and earned a 403 from each. That is the
  // console being WIDER than the server — the mirror image of the defect this
  // table exists to prevent, and the one that reaches the user as a failed
  // action rather than as a hidden one.
  //
  // `nav-backend-contract.test.ts` set-compares this row against both route
  // registrations in BOTH directions, so a backend change here is a named
  // failure rather than a drift nobody can see.
  lifecycle_exception: ["Operator", "TenantAdmin", "SuperAdmin"],
};

/**
 * What each action is CALLED on screen, and what it WOULD DO.
 *
 * FE-010. The refusal sentence this file used to compose was
 * `Requires <Role> role — you are <role>`, which names a ROLE and nothing
 * else. Ten controls across the console said it, so a screen-reader user
 * focusing a Verify button, a Roll back button and a Dispatch button learned
 * three identical things, and none of them was what the button would have
 * done. A role is a fact about the READER; a reason is a fact about the
 * ACTION, and the thing an operator needs in order to know whether to ask
 * someone for a role elevation is what the action would change.
 *
 * Two tables rather than one free-text string per call site, for the same
 * reason PERM_MAP exists: a copy that is restated at each call site is a copy
 * that drifts. `does` may still be supplied by a call site when the
 * consequence is about a SPECIFIC row ("installs build 7601 on WIN-EOL-01"),
 * and then it must replace the table entry rather than be appended to it.
 *
 * `ACTION_DOES` is REQUIRED to cover every key of PERM_MAP. The coverage
 * assertion lives in `app/unavailable-action-reasons.test.tsx` — the block
 * that walks every key of PERM_MAP and requires a label, a clause, and a
 * sentence naming both — and NOT in a `rbac.test.ts`, which does not exist:
 * the PERM_MAP ordering assertion moved to `app/p2-batch.test.tsx`. A doc
 * comment pointing at a file that is gone is how the next person grows this
 * table and ships the new row uncovered. The fallback below still names the
 * action, so a gap degrades to a thin sentence rather than to the role-only
 * one it replaced.
 */
export const ACTION_LABEL: Record<string, string> = {
  triage: "Triage finding",
  reopen: "Reopen finding",
  approve: "Approve remediation",
  dispatch: "Dispatch remediation",
  dismiss_finding: "Dismiss finding",
  create_policy: "Create policy",
  delete_policy: "Delete policy",
  create_user: "Create user",
  manage_users: "Manage user accounts",
  rollback: "Roll back remediation",
  cancel_remediation: "Cancel remediation",
  resolve_fallback: "Resolve an offline package fallback",
  bulk_remediation: "Run a bulk remediation action",
  reject_remediation: "Reject remediation",
  verify_remediation: "Verify a remediation",
  retry_remediation: "Retry a failed remediation",
  delete_device: "Delete device",
  edit_device_context: "Edit device details",
  view_audit: "View the audit trail",
  view_status: "View platform status",
  export_reports: "Export reports",
  bundle_evidence_all_tenants: "Export every tenant's evidence bundle",
  manage_settings: "Change platform settings",
  preview_auto_remediation: "Preview auto-remediation",
  trigger_scan: "Trigger a fleet scan",
  use_ai_assistant: "Use the AI assistant",
  manage_ai_settings: "Manage AI settings",
  posture_remediate: "Posture remediation",
  lifecycle_exception: "End-of-life exception",
  // The four PAGE READ GATES. No control in the console refuses them today — a
  // nav entry the role may not follow simply is not drawn — so these labels and
  // clauses are currently unreachable from the UI. They are here because the
  // coverage rule is "every key of PERM_MAP", and a rule carrying a
  // hand-maintained exemption list would itself be a second table to keep in
  // step. They are real descriptions, not placeholders: if a read gate ever
  // grows a refused control the sentence is already right, where
  // `actionDoes`'s fallback would have said only "changes the fleet".
  view_lifecycle: "View the lifecycle console",
  view_policies: "View the policies console",
  view_integrations: "View the integrations console",
  view_settings: "View the platform settings",
};

export const ACTION_DOES: Record<string, string> = {
  triage: "records your triage decision against the finding and starts its remediation clock",
  reopen: "clears the dismissal and returns the finding to the open queue, where it counts against its SLA again",
  approve: "authorises the queued task so the agent may run it on the host",
  dispatch: "sends the queued task to the host's agent, which applies the change",
  dismiss_finding: "closes the finding and writes a dismissal with your justification to the audit trail",
  create_policy: "adds a policy that starts applying to every host in the fleet on the next evaluation",
  delete_policy: "removes the policy, so the fleet stops obeying it",
  create_user: "adds an account that can sign in to this console",
  manage_users: "reads every account in this console, and can change a role, disable one or delete it",
  rollback: "orders the host to reinstall the version it was patched away from",
  cancel_remediation: "stops this task before it reaches the host, and returns its finding to the open queue",
  resolve_fallback: "pins the failed locate/version package into an offline bundle you can dispatch yourself",
  bulk_remediation: "runs approve, reject, dispatch or delete over up to 100 queued tasks in one request",
  reject_remediation: "closes the queued task without running it, and writes your reason to the audit trail",
  verify_remediation: "re-checks the host against the finding and records the evidence that it is fixed",
  retry_remediation: "clones the failed task into a fresh one that can be approved and dispatched again",
  delete_device: "removes the device and every finding recorded against it",
  edit_device_context: "changes this host's recorded context (criticality, group, owner, environment and internet-facing flag), which feeds its risk score and SLA",
  view_audit: "reads the audit trail, which every role may already do",
  view_status: "reads live process, worker, queue and scan telemetry without changing anything",
  export_reports: "writes a findings CSV to your download folder",
  bundle_evidence_all_tenants: "writes an evidence bundle containing EVERY tenant's hosts and findings to one file",
  manage_settings: "rewrites the platform settings this console owns, fleet-wide",
  preview_auto_remediation: "lists the remediation tasks auto-remediation WOULD create, without creating them",
  trigger_scan: "makes every enrolled host run a vulnerability scan now",
  use_ai_assistant: "asks the server-resolved AI provider a read-only question using the selected page context",
  manage_ai_settings: "changes tenant-wide AI features, context policy, provider defaults and token limits",
  posture_remediate: "asks the host's agent to fix a failing posture check, and records what it did",
  lifecycle_exception: "records a time-boxed acceptance that this host is past vendor support, so the fleet report stops counting it as an unapproved risk",
  view_lifecycle: "reads the fleet's end-of-life posture, the release feed and the exceptions already recorded",
  view_policies: "reads the policies this console enforces and the windows they apply",
  view_integrations: "reads the outbound dispatch targets, their webhooks and their delivery logs",
  view_settings: "reads the fleet-wide switches, the package mirrors and the agent bootstrap configuration",
};

/**
 * The consequence sentence for an action, in the operator's words.
 *
 * A call site that names a SPECIFIC consequence (a build number, a hostname)
 * supplies `override`; otherwise the table's clause is used. The fallback for
 * an action with no table entry names the action and says it changes the
 * fleet — thin, but never the role-only sentence this replaced.
 */
export function actionDoes(action: string, override?: string): string {
  if (override && override.trim()) return override.trim();
  return ACTION_DOES[action] ?? `changes the fleet — see the ${action.replace(/_/g, " ")} action`;
}

/** The sentence an unavailable control must show, composed ONCE, here. */
function refusalSentence(action: string, needs: string, role: string, does?: string): string {
  const label = ACTION_LABEL[action] ?? action.replace(/_/g, " ");
  return `${label}: ${actionDoes(action, does)}. Requires the ${needs} role — you are signed in as ${role}.`;
}

/**
 * A refusal whose ONLY subject is a role — the FE-010 defect as a decidable
 * predicate, so a test can assert its absence across every page instead of a
 * human re-reading every tooltip.
 *
 * The head of the sentence is everything before its first `:`, `.`, `,` or
 * em dash. A reason is role-shaped when that head is a "requires/needs <Role>"
 * clause and nothing else, which is exactly the shape the console used to
 * draw beside Verify, Roll back and Dispatch. A sentence that names the
 * ACTION first ("Dismiss finding: … Requires the Operator role — …") is never
 * role-shaped, whatever it says about roles afterwards.
 *
 * Two spellings existed in the console and this catches both:
 * `Requires Operator role` and the terser `Requires Operator+`.
 */
export function isRoleOnlyRefusal(reason: string): boolean {
  const t = String(reason ?? "").trim();
  if (!t) return false;
  const head = t.split(/[:.,\u2014]/)[0].trim();
  return /^(requires|needs)\b/i.test(head);
}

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
 * render a refusal beside a control the current role may use. That invariant is
 * asserted by `app/settings/settings-permissions.test.tsx` and
 * `app/policies/policy-permissions.test.tsx` and is deliberately preserved here.
 * The minimum role comes from `minRoleFor`, which is derived from PERM_MAP, so
 * the copy and the gate cannot drift without the table changing.
 *
 * FE-010: `reason` also names the ACTION and its CONSEQUENCE, composed by
 * `refusalSentence` from `ACTION_LABEL` + `actionDoes`. A role alone is a fact
 * about the reader, not a reason — ten controls said the same two words, and a
 * screen-reader user focusing three different buttons learned three identical
 * things. `does` is the optional call-site override for a consequence that is
 * about one specific row.
 */
export type Capability = {
  action: string;
  /** The signed-in role, or "not signed in" — the copy always names the reader. */
  role: string;
  allowed: boolean;
  /** The minimum role PERM_MAP names. The ONLY source of "Requires X". */
  needs: string;
  /** The consequence sentence this refusal draws, with no role clause. */
  does: string;
  /** "" when allowed; otherwise the one sentence a disabled control must show. */
  reason: string;
};

/** The pure form: no hooks, so it is directly testable and reusable. */
export function capabilityFor(role: string | null | undefined, action: string, does?: string): Capability {
  const label = role && String(role).trim() ? String(role) : "not signed in";
  const allowed = roleCan(role, action);
  const needs = minRoleFor(action);
  const consequence = actionDoes(action, does);
  return {
    action,
    role: label,
    allowed,
    needs,
    does: consequence,
    reason: allowed ? "" : refusalSentence(action, needs, label, consequence),
  };
}

/**
 * The hook form, for a control that wants its own capability in the tree.
 *
 * `does` is a string literal at every call site, so it is a stable useMemo
 * dependency and cannot cause a re-fire loop.
 */
export function useCapability(action: string, does?: string): Capability {
  const { role } = useRole();
  return useMemo(() => capabilityFor(role, action, does), [role, action, does]);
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
  const { role } = useRole();
  // The ONE composed sentence, not a fourth hand-written spelling of it.
  // Before this the component built `Requires ${minRoleFor(action)} role — you
  // are ${role}` itself, which is the role-only sentence FE-010 is about: it
  // named a role and not the action, so the operator was told who could press
  // the button and nothing about what pressing it would have done.
  const cap = capabilityFor(role, action);
  if (cap.allowed) return <>{children}</>;
  return (
    <span title={cap.reason} className="inline-flex">
      <span className="opacity-50 pointer-events-none">{children}</span>
    </span>
  );
}
