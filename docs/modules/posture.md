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

## Report truth and audit time

- **One finding per check.** A Lynis test can emit several rows for the same id (SSH-7408 emits one per option); the agent merges them into one finding with every distinct detail/solution, and the ingest repeats the merge as a trust boundary. `failedCount`/`warnedCount` are derived from the normalized findings; the agent's counts are recorded in the audit event but are not stored or used for verification.
- **A missing score is not zero.** A report without `hardening_index` (Lynis) or `score` (Apotrope) is refused, never graded F. Apotrope's explicit severity is honored; only explicit pass rows count as passed.
- **`auditedAt` is the audit instant.** `createdAt` is the delivery time. Latest-audit selection, the device snapshot, the fleet feed and history use `auditedAt` (with `createdAt` as the legacy fallback), and the snapshot is monotonic: a delayed older report stays in history but cannot overwrite a fresher score.
- **Verification has two time/completeness guards.** A report whose `auditedAt` predates the remediation's last transition verifies nothing, and a report with `passed+failed+warned = 0` verifies nothing; both defer with an audit event. The existing tool-family and findings-count bindings remain.
- **One live audit request per device.** A partial unique index enforces `requested|running` uniqueness; a fresh report completes both states, because the request's goal is a fresh audit, not a particular delivery. Retention keeps audits referenced by completed requests.

## Related files

- `backend/src/lib/posture-catalog.ts`, `backend/src/lib/posture-meta.ts`, `backend/src/lib/posture-grade.ts`, `backend/src/worker/posture-sweep.ts`, `backend/src/modules/inventory/routes.ts`, `backend/src/lib/db.ts`, `backend/src/lib/command-store.ts`.
