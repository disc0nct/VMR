# Remediation — task queue, auto-remediation, offline package bundles

**Router:** `backend/src/modules/remediation/routes.ts`
**Secondary router:** `offlinePkgRouter` (mounted at `/api/v1/agent/offline-pkg`)
**Mount:** `/api/v1/remediations`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | Task queue (status/deviceId/errorCode filters; `in_progress` = dispatched+executing; paginated) | any authenticated role |
| GET | /counts | Per-status totals + overall total (one groupBy) | any authenticated role |
| GET | /breaker | Auto-remediation circuit breaker snapshot | any authenticated role |
| GET | /digest | Last-24h activity rollup (auto_created, retried, timedOut, suppressed, ringWaiting, needsAttention) | any authenticated role |
| POST | /preview | Operator+: dry-run of what auto-remediation WOULD create (wouldCreate/blocked with reasons) | Operator+ |
| POST | /bulk-create | Operator+: findings → approval-ready tasks (kernel-pinned → `software_remove`, pip/npm-routed, dedupe) | Operator+ |
| POST | /breaker/reset | SuperAdmin, audited | SuperAdmin |
| GET | /:id | Task detail | any authenticated role (tenant-scoped, 404-never-403) |
| POST | / | Create task (zod schema incl. KB/script param contracts; KB/MSI stamping; idempotency; FE-002 dedupe) | any authenticated role |
| POST | /:id/approve | Approve (two-approval quorum for KEV/critical-asset, per `approval.ts`) | any authenticated role |
| POST | /:id/reject | Reject (only never-dispatched scheduled or pending_approval) | write roles |
| POST | /:id/cancel | Cancel (live states only; work on host runs out — no remote abort) | write roles |
| POST | /bulk | Batch approve/reject/delete/dispatch (Operator+) | Operator+ |
| POST | /:id/schedule | Dispatch through `dispatchTaskCore` (shared with auto-dispatch worker) | any authenticated role |
| POST | /:id/result | Agent result (device-signed proof gate, AG-003/AG-030; TOOL_MISSING/NOT_APPLICABLE/needsAttention handling) | device identity |
| POST | /:id/rollback | Mark `rolled_back` + create inverse task + dispatch it | any authenticated role |
| POST | /:id/retry | Clone failed/verify_failed tasks; the durable `retryClaimedAt` CAS allows exactly one clone, and the source stays terminal | any authenticated role |
| POST | /:id/verify | Re-correlate software; flip to `verified_fixed` | any authenticated role |
| POST | /:id/fallback-resolve | Operator+: pin a failed locate/version package into a content-addressed bundle + creates the reservation task | Operator+ |
| GET | /api/v1/agent/offline-pkg/:sha256 | Serve a pinned bundle (device-identity auth: cert pin or write-role JWT) | device identity |

## Main flows

- **Lifecycle:** create → approve (quorum) → `schedule`/dispatch (KB gate, manager-capability gate, package mutex, precheck disk floor, maintenance window, freeze, blast radius, orchestrator routing) → `result` (CAS transition, finding promoted to `in_progress`) → `verify` (re-correlate → `verified_fixed`) → `rollback` (inverse task created scheduled and driven through the same gate stack).
- **Auto-remediation:** `maybeAutoRemediate` from inventory ingest (open-status guard, circuit breaker, device-health gate, policy `auto_remediate` risk threshold + allowActions, kernel-pin reroute, empty-pkg suppression, dedup, 24h verify-loop window, freeze, canary rings, `runInTransaction` claim).
- **Offline bundles:** `fallback-resolve` → `reserveResolvedOfflineBundle` (the task IS the reservation; decline via `POST /remediations/:id/reject`).

## Related files

- `backend/src/lib/command-store.ts`, `backend/src/lib/command-envelope.ts`, `backend/src/lib/remediation-contract.ts`, `backend/src/lib/remediation-dedupe.ts`, `backend/src/lib/remediation-breaker.ts` + `modules/remediation/breaker-instance.ts`, `backend/src/lib/auto-verify.ts`, `backend/src/lib/finding-package.ts`, `backend/src/lib/finding-index.ts`, `backend/src/lib/policy.ts`, `backend/src/worker/auto-dispatch.ts`, `backend/src/worker/task-timeouts.ts`, `backend/src/modules/integration/awx.ts`, `backend/src/modules/integration/dispatcher.ts`, `backend/src/modules/inventory/routes.ts`, `backend/src/modules/posture/routes.ts`.
