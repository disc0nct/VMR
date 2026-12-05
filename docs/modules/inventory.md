# Inventory — fleet devices, agent heartbeats, ingest, scans completion, posture ingest

**Router:** `backend/src/modules/inventory/routes.ts`
**Mount:** `/api/v1/devices` (+ legacy alias `/api/v1/agents`)

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | Device list; tenant-scoped; `q`/`group` filters; adds `hostId`, `online`, `lifecycle`, `pendingReboot`, `hotfixCoverage`, `provisionHealth` | any authenticated role |
| GET | /:id | Device detail (software, `scannerPatchedNames`, `selfUpdate` status, ports/services snapshots) | any authenticated role |
| POST | / | Create device (tenant resolution + transaction with `device.created` audit) | write roles |
| PUT | /:id | Update hostname/os/osVersion/arch/group/criticality and operator device context (`owner`, lowercase-slug `environment`, tri-state `internetFacing`); context changes recompute open-finding risk in a bounded keyset pass under `RISK_MODEL_V2` (DurableWrite + `device.updated`) | write roles |
| DELETE | /:id | Delete device: online → signed `uninstall_agent` command (202); offline → delete + cert revocation; `?force=true` | write roles |
| POST | /:id/inventory | Agent ingest (202 + jobId via `worker/ingest-queue.ts`; sync under `VMR_SYNC_INGEST=1`/test) | any authenticated role (device identity) |
| GET | /ingest/:jobId | Ingest job status (`status`/`attempts`/`lastError`, never the payload) | any authenticated role |
| POST | /:id/heartbeat | Long-poll heartbeat (up to 25s): liveness, agent version, disk telemetry, provision streaks, `collectCommands` (signed envelopes + attempt leases), scan delivery, posture commands, `self_update` push, `?wait=ms` | device identity |
| POST | /:id/posture | Agent pushes OS-tool posture report (Posture schema; `posture_auto_audit` gate, 48h staleness drop, one-commit ingest) | device identity |
| GET | /:id/posture | Latest posture audit for the device (or honest skip reason) | any authenticated role |

## Main flows

- **Ingest:** `POST /:id/inventory` → `processInventoryJob` (resumable via `runRecorded`) → `ingestPipeline`: software upsert/prune, trivy upsert + findings, alias-correlation findings, scanner-absence and version-compare resolution passes, deferred auto-remediation flush, osquery merge, lifecycle sync, scan completion, batch package verification, auto-verify.
- **Heartbeat:** `markAlive` → agent upsert → `collectCommands` (FIFO dispatched tasks re-signed, AG-022 attempt-lease suppression, run_scan + posture commands, self-update push) → `?wait` long-poll → response `{status, commands, serverUrls, serverPublicKey, unissuable, suppressed, selfUpdate}`.
- **Device delete:** online → create `uninstall_agent` task (persisted via `issueCommandEnvelope`) and push command; result from the agent route deletes the device row.

## Related files

- `backend/src/worker/ingest-queue.ts`, `backend/src/worker/liveness.ts`, `backend/src/worker/command-bus.ts`, `backend/src/lib/lifecycle-sync.ts`, `backend/src/lib/provision-health.ts`, `backend/src/lib/auto-verify.ts`, `backend/src/lib/finding-index.ts`, `backend/src/lib/posture-catalog.ts`, `backend/src/lib/agent-mirror.ts`, `backend/src/lib/agent-binary.ts`, `backend/src/lib/msu-fetch.ts`, `backend/src/lib/msu-job.ts`, `backend/src/modules/lifecycle/routes.ts`, `backend/src/modules/posture/routes.ts`, `backend/src/modules/remediation/routes.ts`, `backend/src/modules/vuln/routes.ts`.
