# Posture — posture audit domain (OS tool reports, catalog remediations)

**Router:** `backend/src/modules/posture/routes.ts`
**Mount:** `/api/v1/posture`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| POST | /devices/:id/audit-request | Request an audit (dedup: one live requested/running per device) | any authenticated role |
| POST | /devices/:id/remediations | Propose a posture remediation (checkId from the platform-reviewed catalog; Linux-only; requires failing check in latest audit; one active per check+device) | any authenticated role |
| POST | /remediations/:id/approve | Approve (two-person gate via `posture_two_approvals`; CAS on resultJson) | any authenticated role |
| POST | /remediations/:id/reject | Reject (reason ≥5 chars; CAS on status) | any authenticated role |
| GET | /devices/:id/remediations | List remediations for a device | any authenticated role |
| GET | /remediations | List remediations (fleet or `?deviceId=`; tenant-scoped) | any authenticated role |
| GET | /findings | Fleet page feed: latest audit per device + flattened findings + remediation state (paged, truncation flags) | any authenticated role |
| GET | /devices/:id/history | Audit history for a device (latest 100) | any authenticated role |
| GET | /catalog | Static catalog list (checkId, title, os, action, verifyHint, rationale) | any authenticated role |
| GET | /uncatalogued-top | Top uncatalogued checks fleet-wide (latest-per-device) | any authenticated role |

## Main flows

- **Audit:** operator clicks → `PostureAuditRequest` → `collectPostureCommands` (inventory heartbeat) delivers signed `posture_audit` command → agent runs read-only auditor → POSTs report → `POST /:id/posture` ingests (schema, stale-48h drop, one-commit transaction).
- **Remediation:** propose → approve → `collectPostureRemediationCommands` delivers signed remediation → result posts via `handlePostureCommandResult` (proof gate; dispatched→verify_pending/failed) → verify via `verifyPostureRemediations` (a checkId absent from the new findings → verified, evidence = audit id).
- **Sweep:** `worker/posture-sweep.ts` → `sweepPostureStuck` — re-delivers stuck-dispatched rows (≤5 attempts), expires stale requests; keyset CAS walks.

## Related files

- `backend/src/lib/posture-catalog.ts`, `backend/src/lib/posture-meta.ts`, `backend/src/lib/posture-grade.ts`, `backend/src/worker/posture-sweep.ts`, `backend/src/modules/inventory/routes.ts`, `backend/src/lib/db.ts`, `backend/src/lib/command-store.ts`.
