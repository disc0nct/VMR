# Frontend routes

App Router map of the console (`frontend/app/`). Each row: route, page file,
purpose, the API surface it reads/writes, and the `rbac.tsx` gate when one is
on the page (`canViewPage` predicate; `null` = any authenticated role, which is
what the backend gates at).

Nav order comes from `components/shell.tsx` `NAV`. The sidebar always shows
`Settings` at the bottom; everything else scrolls.

## Console pages

| Route | Page | Purpose | API surface | Gate |
|---|---|---|---|---|
| `/` | `app/page.tsx` — Dashboard | Security posture overview: risk score, findings count, KEV exposure, hosts online/offline, device status strip, top findings, evidence diff. Widgets are resizable/reorderable/hidden (persisted per user in localStorage under `vmr-dash-layout`); data polls every 30 s via `loadAll()` | `GET /reports/summary`, `/reports/trends`, `/findings`, `/remediations`, `/devices`, `/reports/evidence/:deviceId/:findingId/diff` | `null` (auth) |
| `/findings` | `app/findings/page.tsx` | Findings queue: filter bar (KEV flag, risk band, group, status, device, severity, date range), search (debounced, 350 ms), paged results (default page size 15), grouped or flat view (persisted as `vmr-findings-view`), triage drawer with evidence. The queue drives the dashboard widgets' links | `GET /findings?...` (the response carries `stats` + `scopedStats`), `GET /devices`, triage/dismiss/reopen mutations | `null` (auth) |
| `/remediations` | `app/remediations/page.tsx` | Task queue: status tabs (All/pending_approval/dispatched/…), exact counts from `GET /remediations/counts`, server-paged rows, per-action gates from `capabilityFor` (approve/reject/dispatch/verify/rollback/retry/cancel/fallback/bulk), result-proof view, offline fallback resolution | `GET /remediations?...`, `/remediations/counts`, `/devices`, `/findings` | `null` (auth) |
| `/posture` | `app/posture/page.tsx` | Host Posture page: per-host latest audit, catalog findings remediation via the platform-reviewed catalog (`posture_remediate`), posture remediation activity, audit-request and approve/reject POSTs. Polls on a timer, keeps last-known rows on failure | `GET /posture/findings?page=&pageSize=`, `/posture/remediations`, plus POSTs under `/posture/...` | `null` (auth) |
| `/devices` | `app/devices/page.tsx` | Fleet list: hostname, OS, group, criticality (T1–T4), online/offline, rescan triggers, paged tables, plus the **Enroll new host** wizard card ("Pick the server address… then run one command") | `GET /devices?...`, `GET /agent/server-urls`, `POST /devices/:id/scan` | `null` (auth) |
| `/devices/[id]` | `app/devices/[id]/page.tsx` | Per-host detail: overview card with the editable device-context panel (criticality, group, owner, environment, tri-state internet-facing; gated by `edit_device_context`) and exposure/risk-model summary, inventory, findings, posture, installed software, remediation tasks, evidence; triggers targeted rescans | `GET /devices/:id?...`, `PUT /devices/:id`, `/agents/:id/inventory`, `/scans/trigger` | `null` (auth) |
| `/scans` | `app/scans/page.tsx` | Scan history — "agent marks completed on next heartbeat" | `GET /scans?...` | `null` (auth) |
| `/status` | `app/status/page.tsx` | Operational snapshot: registered-worker freshness/lag, ingest and command queue depth, oldest lease age, last scan, scan/dispatch p50/p95, ingest failures, explicit stale/error/empty states, manual refresh | `GET /api/v1/status` | `view_status` |
| `/eol` | `app/eol/page.tsx` | Lifecycle / end-of-life page: EOL hosts list, pending accepted-risk exceptions (second-approver workflow), release horizons (90/180/365 d), notes. Derived gates: `lifecycle_exception` for the accept/request actions | `GET /lifecycle/summary`, `/lifecycle/expiry`, `/lifecycle/releases?days=`, `/lifecycle/horizons`, `/lifecycle/exceptions` | `view_lifecycle` |
| `/policies` | `app/policies/page.tsx` | Policy editor: scan_freq / SLA / maintenance windows / auto-remediation per policy, policy list with evaluate-all | `GET /policies?...`, mutations on `/policies` | `view_policies` |
| `/users` | `app/users/page.tsx` | Users & RBAC console: account roster (email, role, MFA ON, Active/Disabled), create form, disable/delete with inline AlertDialog confirmations, sortable tables (widths persisted) | `GET /users`, `POST /users`, `PATCH /users/:id`, `DELETE /users/:id` | `manage_users` / `create_user` |
| `/audit` | `app/audit/page.tsx` | Audit Trail: immutable hash-chained event log — each entry seals the previous (`hₙ = sha256(hₙ₋₁ ‖ event)`), paged | `GET /audit/events?...` | `view_audit` |
| `/reports` | `app/reports/page.tsx` | Reports & Compliance: KPI cards (10 metrics), risk burndown, OS distribution (click slices to filter), criticality distribution, findings by OS and severity, SLA compliance, CIS benchmarks, evidence-bundle export & verify | `GET /reports/summary`, `/reports/trends`, `/reports/os-distribution`, `/reports/criticality`, exports under `/reports/export/*` | `null` (auth) |
| `/integrations` | `app/integrations/page.tsx` | Outbound dispatch targets: Wazuh webhook — list, test, dispatch actions | `GET /integrations`, `POST /integrations/wazuh/dispatch` | `view_integrations` |
| `/settings` | `app/settings/page.tsx` | Platform configuration: automation switches (auto-remediation, auto-verify, package-mirror retention), trivy engine & DB lifecycle (check/install/status), lynis + apotrope posture installs, package/manager mirror manifests (`/agent/managers/manifest`, `/agent/packages/manifest`), danger-zone resets | `GET/PUT /settings`, `/settings/trivy?...`, `/settings/trivy/check`, `/settings/trivy/install`, `/settings/trivy/install/status`, `/settings/posture?...`, `/settings/posture/install`, `/agent/managers/manifest`, `/agent/packages/manifest` | `view_settings` (page), `manage_settings` (writes) |
| `/login` | `app/login/page.tsx` | Login form + MFA (TOTP) + session validation (`GET /auth/me`), `?next=` deep-link resume. Dev builds show seeded demo credentials | `POST /auth/login`, `GET /auth/me`, `POST /auth/logout` | none (public) |

## Router conventions

- Every page uses `Shell` (`components/shell.tsx`): sidebar nav gated by
  `canViewPage`, a topbar with theme toggle + user chip, and
  `PageHeader`/`Content` wrappers (`PageHeader` is sticky-collapsed by CSS on
  `html[data-sb="collapsed"]`, not React state).
- Pages render Skeletons while loading and never let a failed read print a
  false "empty" claim (`requireArrayField` on lists).
- The app scrolls an inner `<main>`; anything measuring scroll position
  (Settings page rail/scroll-spy) uses `resolveScroller()` (`lib/settings-navigation.ts`, re-exported from `app/settings/page.tsx`).
- See [`routes.md` consumers of `fetchApi`](./api-client.md) and
  [the permission table](./ui-system.md#rbac--permissions).
