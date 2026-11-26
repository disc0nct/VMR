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
| GET | /compliance/pdf | Compliance PDF export (audit sample, KEV table, severity breakdown) | any authenticated role |

## Main flows

- **Summary:** `computeSummaryData(window, limit, scope)` — period contract (`periodWindow`/`parseReportPeriod`), exact fleet-wide counts, capped slice metrics, `totalCapped`/`totalUncapped` flags; fails 503 when the DB cannot answer on a configured deployment.
- **Compliance history:** `persistComplianceSnapshot` — platform fan-out (one row per tenant, ≤200), per-tenant run via `runInTransaction`; nightly cron + on-demand POST.
- **Evidence:** three-state ownership (`ok` / `not-owned` / `unavailable`), stored under `report/evidence.ts` on disk.

## Related files

- `backend/src/modules/report/evidence.ts`, `backend/src/modules/report/period-contract.ts`, `backend/src/modules/report/pdf.ts`, `backend/src/lib/db.ts`, `backend/src/lib/tenant.ts`, `backend/src/modules/vuln/routes.ts`.
