# Vuln — finding queue, vulnerability catalog, correlation

**Router:** `backend/src/modules/vuln/routes.ts`
**Mount:** `/api/v1/findings`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | Findings list: filters (`kev`, `status`, `risk_min/max`, severity bands `critical/high/medium/low`, `firstSeen` window, `deviceId`, `group`, `q`/`pkg:`/KB queries, `limit`/`offset`, `sort`), returns rows + global `stats` + `scopedStats` | any authenticated role |
| GET | /:id | Finding detail (vulnerability, device, `linkedTasks` w/ failure diagnosis) | any authenticated role |
| POST | /bulk | Batch triage/dismiss/reopen/false_positive/risk_accept (≤100 ids; per-row verdicts) | write roles |
| POST | /:id/triage | Single triage/dismiss/risk accept with role gates (Analyst+ triage; Operator+ dismiss/accept; reasons ≥5 chars) | write roles |
| GET | /vulns/list | Vulnerability catalog (CVE rows carry no tenant; FINDINGS are tenant-scoped) | any authenticated role |
| POST | /correlate | Software → matched vulnerabilities (alias index + semantic version compare) | any authenticated role |
| GET | /vulns/kev-by-device | Exact per-device KEV counts (groupBy, truncation-aware) | any authenticated role |

## Main flows

- **Triage:** `triageFindingById` — role gate, tenant-scoped write via `withDurableWrite` (status change + `finding.triage` audit in one transaction); operator-closed findings carry a written `dismissedReason` and sibling findings for batch-apply.
- **Ingest-time reopen:** findings re-opened by scanner rediscovery use a compare-and-set restricted to `FINDING_REOPENABLE_CAS`.

## Related files

- `backend/src/lib/statuses.ts`, `backend/src/lib/finding-risk.ts`, `backend/src/lib/finding-package.ts`, `backend/src/lib/version.ts`, `backend/src/lib/policy.ts`, `backend/src/lib/eol-exception.ts`, `backend/src/lib/db.ts`, `backend/src/modules/remediation/routes.ts`.
