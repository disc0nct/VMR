# VMR Module Documentation — `backend/src/modules/`

One reference page per module. Each page lists the module's purpose, its key routes (method, path, what it does, auth required), its main flows, and related files. Route paths are relative to the module's mount in `backend/src/main.ts`.

| Module | Doc | Purpose |
| --- | --- | --- |
| auth | [auth.md](auth.md) | User login/logout/MFA + device enrollment and cert verification |
| inventory | [inventory.md](inventory.md) | Device fleet rows, agent heartbeats, ingest, scans completion, posture ingest |
| vuln | [vuln.md](vuln.md) | Finding queue (list/triage/detail), vulnerability catalog, correlation |
| lifecycle | [lifecycle.md](lifecycle.md) | Windows OS lifecycle, EOL exceptions, MSU fetch/upload |
| remediation | [remediation.md](remediation.md) | Remediation task queue, auto-remediation, offline package bundles |
| policy | [policy.md](policy.md) | Tenant policies (scan_freq, SLA, auto_remediate, maintenance_window, exclusion) |
| scan | [scan.md](scan.md) | Scan queue + scan trigger via agent commands |
| report | [report.md](report.md) | Fleet KPIs, compliance, evidence bundles, CSV/PDF exports |
| audit | [audit.md](audit.md) | Append-only hash chain, verification, audit list |
| integration | [integration.md](integration.md) | Webhooks, SIEM/ticketing, AWX, provider dispatch |
| intel | [intel.md](intel.md) | Threat intel — KEV feed + intel bundle ingest |
| agent | [agent.md](agent.md) | Agent bootstrap (install scripts, artifact serving, mirrors, result keys) |
| posture | [posture.md](posture.md) | Posture audit domain — OS tool reports, catalog remediations |
| users | [users.md](users.md) | User management (SuperAdmin): create/update/delete |
| settings | [settings.md](settings.md) | Platform settings, trivy/posture mirrors, package staging, fleet reset |
| status | (in [`../architecture.md`](../architecture.md#background-workers) + [`../runbook.md`](../runbook.md)) | Operational snapshot (`GET /api/v1/status`, Analyst+) and token-protected `GET /metrics` |
| ai | [ai.md](ai.md) | Read-only Ask AI assistant, provider credentials/model discovery, pinned egress, tenant controls |

Mount map (from `backend/src/main.ts`): `auth`→`/api/v1/auth`, `inventory`→`/api/v1/devices` (+ legacy alias `/api/v1/agents`), `vuln`→`/api/v1/findings`, `lifecycle`→`/api/v1/lifecycle`, `remediation`→`/api/v1/remediations`, `policy`→`/api/v1/policies`, `scan`→`/api/v1/scans`, `report`→`/api/v1/reports`, `audit`→`/api/v1/audit`, `integration`→`/api/v1/integrations`, `intel`→`/api/v1/intel`, `agent`→`/api/v1/agent` (+ `/api/v1/agent/est`), `posture`→`/api/v1/posture`, `users`→`/api/v1/users`, `settings`→`/api/v1/settings`, `status`→`/api/v1/status`, `ai`→`/api/v1/ai`, enrollment alias→`/api/v1/enroll`. `GET /metrics` sits outside `/api/v1` behind its own fail-closed bearer token (`METRICS_TOKEN`).

Global gate (`main.ts`): all `/api/v1/auth/*` except an exact pre-auth allow-list (login, logout, enroll, enroll/validate) and a handful of exact paths go through `authRequired`; reads (GET) require any authenticated role unless `VMR_PUBLIC_READ=true`; writes require WRITE_ROLES = SuperAdmin/TenantAdmin/Analyst/Operator (Auditor/Viewer are read-only). AI is deliberately narrower: every `/api/v1/ai/*` route requires Analyst/Operator/TenantAdmin/SuperAdmin even under public-read mode, and team/config management requires TenantAdmin/SuperAdmin.
