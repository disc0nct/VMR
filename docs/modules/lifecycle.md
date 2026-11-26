# Lifecycle — Windows OS lifecycle, EOL exceptions, MSU fetch/upload

**Router:** `backend/src/modules/lifecycle/routes.ts`
**Mount:** `/api/v1/lifecycle`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | JSON index of subpaths (discoverable root) | any authenticated role |
| GET | /releases | LifecycleRelease catalog (`?product=`) | any authenticated role |
| GET | /summary | Fleet rollup: `fleetPctEol`, `meanDaysPastEol`, `kevOnEol`, `exceptionCoverage`, `byState` | any authenticated role |
| GET | /horizons | Approaching-EOL devices ordered by urgency (`?within=90|180|365`) | any authenticated role |
| GET | /kb-lookup/:cveId | Windows KB articles per CVE (`?deviceId=` ranks for the host) | any authenticated role |
| GET | /feed | endoflife.date sync freshness | any authenticated role |
| GET | /exceptions | List EOL exceptions (`?deviceId=`) | any authenticated role |
| POST | /exceptions | Create per-device EOL exception (deviceId, state, reason, owner, expiresAt ≤ 180d) | WRITE_ROLES |
| POST | /exceptions/:id/approve | Two-person quorum approval (CAS on the raw approvals JSON, bounded re-read/merge) | WRITE_ROLES |
| POST | /evaluate/:deviceId | Manual Windows OS evaluation (`evaluateWindowsOs`) | WRITE_ROLES |
| POST | /msrc/refresh | MSRC CVE→KB map refresh (clamped 1..100/call, DB-gated) | WRITE_ROLES |
| POST | /kb-fetch/:kb | Start or attach to a running MSU fetch job (202 + durable `jobId`) | WRITE_ROLES |
| GET | /kb-fetch/job/:jobId | Poll durable fetch job by id | WRITE_ROLES |
| GET | /kb-fetch/:kb | Poll by KB (precedence: active job → catalog → terminal job → idle) | WRITE_ROLES |
| POST | /msu-upload | Air-gap MSU upload (2 GB cap, multer disk storage) | WRITE_ROLES |

## Main flows

- **EOL exception lifecycle:** create → quorum approve (two distinct identities); `accepted-risk` activates only with 2 approvals, `compensated`/`scheduled-replacement` activate on create; expired rows stay as history.
- **MSU auto-fetch:** `submitMsuFetchJob` accepts, detaches the download/verify/catalog pipeline, and rides an onSettled audit hook (`lifecycle.msu_fetch_ready`/`_failed`).
- **Air-gap upload:** `ingestMsu` with streamed sha256 verification (no redirects), indexing into `lib/msu-store.ts`.

## Related files

- `backend/src/lib/lifecycle-sync.ts`, `backend/src/lib/eol-exception.ts`, `backend/src/lib/msu-fetch.ts`, `backend/src/lib/msu-job.ts`, `backend/src/lib/msu-egress.ts`, `backend/src/lib/msu-store.ts`, `backend/src/worker/lifecycle-feed.ts`, `backend/src/worker/msrc-refresh.ts`, `backend/src/modules/inventory/routes.ts`.
