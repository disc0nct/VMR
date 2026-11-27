# A posture finding is one check, and the audit's instant is the audit's time

Date: 2026-11-27
Status: Accepted
Subject: posture audit report ingestion, latest-state selection, and verification
Decision shape: see `docs/decisions/README.md`
Implemented by: `agent/supervisor/posture.go`,
`backend/src/lib/posture-report.ts`,
`backend/src/modules/inventory/routes.ts`,
`backend/src/modules/posture/routes.ts`,
`backend/src/worker/posture-sweep.ts`,
`backend/prisma/migrations/20261127003000_posture_truth/migration.sql`
Pinned by: `backend/src/lib/posture-report.test.ts`,
`backend/src/modules/posture/posture-ingest-truth.test.ts`,
`backend/src/modules/posture/posture-lifecycle.test.ts`,
`backend/src/worker/posture-sweep.test.ts`

```json
{
  "id": "posture-report-truth",
  "date": "2026-11-27",
  "report": {
    "score": "a report without hardening_index (Lynis) or score (Apotrope) is refused; it is not a score of 0",
    "counts": "failedCount/warnedCount are DERIVED from the normalized findings; the agent's failed/warned are claims and are not stored or used for verification",
    "findings": "one per checkId; rows sharing an id merge (fail wins over warn, highest severity, every distinct detail/suggestion)",
    "apotrope": "an explicit severity is honored; only explicit pass rows count as passed; skipped/error/unknown is neither a finding nor a pass",
    "lynisRows": "a Lynis test can emit one row per option (SSH-7408); those rows are merged, never dropped after the first"
  },
  "time": {
    "auditedAt": "the agent's audit instant, stored on PostureAudit; createdAt is the delivery instant",
    "latest": "latest by auditedAt, with createdAt as the legacy fallback; delivery order never decides",
    "snapshot": "the device postureScore/Grade/At updates only when the audit instant is at least as new as the current snapshot",
    "verification": "a report whose auditedAt predates the remediation's last transition verifies nothing; a report with passed+failed+warned = 0 verifies nothing"
  },
  "requests": {
    "uniqueness": "at most one live (requested|running) PostureAuditRequest per device, enforced by a partial unique index",
    "completion": "a fresh report completes both requested and running requests for the device; the request's goal is a fresh audit, not a particular delivery"
  },
  "retention": "an audit referenced by a completed PostureAuditRequest is retained like verifiedAuditId evidence",
  "outOfScope": [
    "an auditor-version compatibility policy for verification",
    "comparing Lynis and Apotrope scores to each other or to a fleet average",
    "changing a finding lifecycle from an external tool"
  ]
}
```

**Chosen: one finding per check.** Remediation is proposed and verified per
`checkId`, so the report model must be per-`checkId` too. A Lynis test may emit
several `suggestion[]` rows for one test id (SSH-7408 emits one per weak
option); those are not duplicates. The agent merges them into one finding and
carries every distinct detail/solution. The backend repeats the merge as a
trust boundary, so a buggy or malicious report cannot store duplicate rows.
The Go side of this contract is pinned by `agent/supervisor/posture_test.go`
(a `go test` file, not a vitest suite, so it is named here rather than in the
Pinned-by list above).

**Chosen: the server derives its own counts.** `passed` cannot be derived
without the number of tests the auditor ran, but `failed` and `warned` can, and
the completeness guard that protects remediation verification must use the
server's numbers. The agent's counts are retained in the audit event for
diagnosis, not in the row that drives the UI and verification.

**Chosen: an incomplete report is refused.** Defaulting a missing
`hardening_index`/`score` to 0 grades an incomplete report F and can move a
host's snapshot backwards. The parser rejects it; the agent logs the refusal
and does not push.

**Chosen: the audit's instant controls "latest".** A queued report can be
delivered hours after it ran. Ordering by `createdAt` made the report that
arrived last the newest, even when a fresher audit already existed. Storing
`auditedAt`, selecting the latest by it, and updating the device snapshot
monotonically keeps the displayed score and the verification evidence tied to
the moment the host was actually measured.

**Chosen: an audit older than the change cannot verify it.** Remediation
verification is "the check is absent from the next audit". An audit that ran
before the change was applied is not a next audit, however late it arrives, so
the hook defers when `auditedAt` precedes the remediation's last transition.
A report that measured nothing is deferred for the same reason: absence from
an empty measurement is not evidence.

**Chosen: the request uniqueness is a database fact.** The route's
findFirst-then-create left a window in which two concurrent clicks could each
create a live request. A partial unique index on
`(deviceId) WHERE status IN ('requested','running')` makes the invariant
durable; the route returns the winner's row on the losing insert.

**Rejected: consuming the agent's `failed`/`warned` counts.** It made the
completeness guard and the UI depend on a claim the server could check, and a
report that understated failures could verify a remediation by omission.

**Rejected: ordering by `createdAt` with a display-only `auditedAt`.** The
snapshot, the page feed, and the history would still describe the delivery
order; a stale queued report would appear as the newest audit.

**Out of scope:** an auditor-version compatibility policy (a Lynis upgrade can
rename checks; whether to defer verification on a version change is a product
decision), cross-tool score comparison, and any finding lifecycle change
driven by the auditor. Those are separate decisions.

## Check a change against this

- A change grades a report with no `hardening_index`/`score` as 0/F, or lets it
  update the device snapshot: **reject**.
- A change stores `PostureAudit.failedCount`/`warnedCount` from the agent's
  claims instead of the normalized findings: **reject**.
- A change stores two findings with the same `checkId` in one audit, or drops
  same-id rows instead of merging their details: **reject**.
- A change treats a skipped/error/unknown Apotrope status as passed: **reject**.
- A change selects the latest audit, page row or history entry by
  `createdAt`/delivery order when `auditedAt` is present: **reject**.
- A change lets an audit whose `auditedAt` predates the remediation's last
  transition verify it, or verifies from a report with
  `passed+failed+warned = 0`: **reject**.
- A change allows a second live `PostureAuditRequest` for one device, or
  removes the partial unique index: **reject**.
- A change deletes an audit referenced by a completed audit request while the
  request row stands: **reject**.
- A change auto-transitions a finding from an auditor result: **reject**.
