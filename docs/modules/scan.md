# Scan — scan queue

**Router:** `backend/src/modules/scan/routes.ts`
**Mount:** `/api/v1/scans`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | Scan list (tenant scoped via the device relation; `?deviceId=` filter) | any authenticated role |
| POST | /trigger | Trigger scans: `deviceId`/`deviceIds` (≤500) or fleet-wide via `{confirmAll: true}`; creates Scan rows (`scan.requested` audit) and pushes signed `run_scan` envelopes | any authenticated role |
| GET | /:id | Scan detail | any authenticated role |

## Main flows

- Scans are requested via POST /trigger; delivery happens when the agent is online (push via `lib/realtime.ts` `publishCommand`, or long-poll on heartbeat); completion is stamped by `inventory/routes.ts` ingest (conditional `scan.completed` claim, `scan.delivered` audits); `running` rows older than 30min are re-armed by the scan watchdog.
- Fleet trigger requires explicit `confirmAll: true` — an empty body or `{confirmAll:false}` returns 400.

## Related files

- `backend/src/lib/realtime.ts`, `backend/src/lib/command-store.ts`, `backend/src/worker/command-bus.ts`, `backend/src/modules/inventory/routes.ts`.
