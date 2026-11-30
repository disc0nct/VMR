# Report — fleet KPIs, compliance, evidence bundles, CSV/PDF exports

**Router:** `backend/src/modules/report/routes.ts`
**Mount:** `/api/v1/reports`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | /summary | Fleet KPIs: risk score, trend, burndown, devices/findings/remediation/compliance metrics, OS distribution + severity matrix, next-Kev | any authenticated role |
| GET | /compliance | Compliance table + persisted history (hash per row) + synthesized live row when empty | any authenticated role |
| GET | /export/csv | Findings CSV export (`vmr-findings-all.csv`), key-set paged with row/byte budget + truncation flags | write roles |
| GET | /trends | Weekly risk/open/closed/remediated trend series | any authenticated role |
| GET | /evidence/:deviceId/:findingId/diff | Evidence diff for a finding (H4: tenant-owned, 404 cross-tenant) | any authenticated role |
| POST | /evidence | Store pre/post evidence (device-signed result proof required) | any authenticated role |
| GET | /evidence/bundle.zip | Evidence bundle zip (optional `?deviceId`; hash headers) | any authenticated role |
| POST | /compliance/persist | Persist a compliance snapshot (per-tenant; nightly cron in the module) | any authenticated role |
| GET | /schedule | The caller tenant's schedule, `nextRunAt`, and whether SMTP is configured | any authenticated role |
| PUT | /schedule | Create/update the tenant schedule (UTC cadence, recipients, period) | SuperAdmin / TenantAdmin |
| POST | /schedule/test | Send a bounded SMTP test message; 409 when SMTP is not configured | SuperAdmin / TenantAdmin |
| POST | /schedule/run | Send the stored report now and advance the anchor | SuperAdmin / TenantAdmin |
| GET | /compliance/pdf | Compliance PDF export (audit sample, KEV table, severity breakdown) | any authenticated role |

## Main flows

- **Summary:** `computeSummaryData(window, limit, scope)` — period contract (`periodWindow`/`parseReportPeriod`), exact fleet-wide counts, capped slice metrics, `totalCapped`/`totalUncapped` flags; fails 503 when the DB cannot answer on a configured deployment.
- **Compliance history:** `persistComplianceSnapshot` — platform fan-out (one row per tenant, ≤200), per-tenant run via `runInTransaction`; nightly cron + on-demand POST.
- **Evidence:** three-state ownership (`ok` / `not-owned` / `unavailable`), stored under `report/evidence.ts` on disk.
- **Scheduled email (F-16):** `worker/report-scheduler.ts` ticks every 5 minutes. A `ReportSchedule` (one per tenant) is due at the next UTC occurrence after `lastRunAt`; the worker computes the period-contract summary, sends text+HTML through the `smtp` integration credential, and records `delivered`/`failed` in the same `withDurableWrite` transaction as its audit entry. A failed delivery advances the anchor and is retried at the next cadence; without SMTP the pass declines and nothing is marked sent. See [`decisions/2026-11-28-scheduled-report-delivery.md`](../decisions/2026-11-28-scheduled-report-delivery.md).

## Related files

- `backend/src/modules/report/evidence.ts`, `backend/src/modules/report/period-contract.ts`, `backend/src/modules/report/pdf.ts`, `backend/src/lib/db.ts`, `backend/src/lib/tenant.ts`, `backend/src/modules/vuln/routes.ts`.
