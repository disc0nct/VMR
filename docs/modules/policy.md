# Policy — tenant policies for scan cadence, SLA, auto-remediation, maintenance windows

**Router:** `backend/src/modules/policy/routes.ts`
**Mount:** `/api/v1/policies`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | List policies (SuperAdmin + `?tenantId`; others pinned to their tenant) | any authenticated role |
| POST | / | Create policy (`type`, `name`, `configJson`, `enabled`) | write roles (SuperAdmin/TenantAdmin/Operator) |
| PATCH | /:id | Update (strict body: name/configJson/enabled) | write roles |
| DELETE | /:id | Delete | write roles |
| GET | /orchestrator/status | Report AWX vs agent orchestrator | any authenticated role |
| POST | /:id/trigger | Launch playbook via AWX (playbook, target, template, vars are policy-owned; typed receipt classes) | write roles |

Policy types (from fallback seeds + usage): `scan_freq`, `sla`, `auto_remediate`, `maintenance_window`, `exclusion`, `freeze` (used by `lib/policy/freeze.ts`), plus `rolloutGroups` (canary rings).

## Main flows

- **Scoping:** `lib/policy.ts` `policyScoped`/`policiesScoped` — override mode (permissive) for auto-remediate reads, union mode for restrictive types (freeze, windows, exclusions); never raw global `policy.findMany`.
- **AWX trigger:** read policy → refuse fleet-wide limits → `triggerAwxJob` → `classifyAwxLaunch` (accepted/simulated/refused) → audit (`policy.playbook_triggered` / `policy.playbook_launch_refused` / `policy.playbook_dry_run`).

## Related files

- `backend/src/lib/policy.ts`, `backend/src/lib/policy/freeze.ts`, `backend/src/lib/policy/rings.ts`, `backend/src/lib/policy/window.ts`, `backend/src/modules/remediation/awx.ts`, `backend/src/modules/remediation/awx-receipt.ts`.
