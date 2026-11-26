# Intel — threat intelligence (KEV feed, CVE bundle ingest)

**Router:** `backend/src/modules/intel/routes.ts`
**Mount:** `/api/v1/intel`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | /status | Intel status: `lastImport`, `cveCount`, `kevCount`, `sources` (NVD 2.0, CISA KEV, MSRC, RHSA, Ubuntu OVAL) | any authenticated role |
| POST | /import | Ingest an intel bundle (multipart `bundle` + `signature`; signature via field/file/header) | any authenticated role |
| POST | /refresh | Refresh the CISA KEV feed (60s timeout, offline-safe: keeps data on failure, returns `{refreshed:false, reason}`) | any authenticated role |
| GET | /kev | Paginated KEV list (`cve`, `product`, `dueDate`, `notes`, `cvss`, `fixedVersion`; default limit 100, max 500) | any authenticated role |

## Main flows

- **Bundle ingest:** `modules/intel/ingestor.ts` → upserts CVE rows, recomputes affected findings (SuperAdmin = platform-wide; other callers tenant-scoped), signature verification per provider.
- **KEV refresh:** fetch CISA feed → upsert/flag `kev: true` on `vulnerability` rows via `withDbWrite` (fail-closed on outage).

## Related files

- `backend/src/modules/intel/ingestor.ts`, `backend/src/worker/epss-refresh.ts`, `backend/src/worker/msrc-refresh.ts`, `backend/src/modules/vuln/routes.ts`, `backend/src/lib/finding-risk.ts`.
