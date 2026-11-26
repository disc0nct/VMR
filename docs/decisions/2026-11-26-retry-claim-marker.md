# A failed task is retried once, and the claim is durable

Date: 2026-11-26
Status: Accepted
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/modules/remediation/routes.ts`,
`backend/prisma/migrations/20261126233000_task_retry_claim/migration.sql`,
`backend/prisma/schema.sqlite.prisma`, `backend/prisma/schema.prisma`
Pinned by: `backend/src/modules/remediation/be-015.test.ts`

```json
{
  "id": "durable-retry-claim",
  "date": "2026-11-26",
  "field": "RemediationTask.retryClaimedAt",
  "claim": "compare-and-set where id + status is failed/verify_failed + retryClaimedAt is null; set retryClaimedAt",
  "clone": "exactly one pending_approval clone per claimed source",
  "sourceAfterClaim": "still failed; never rewritten to the clone status",
  "lateReader": "sees retryClaimedAt non-null and answers 409 CONFLICT",
  "release": "clear the marker when the clone is refused by the open-task rule or its insert throws",
  "concurrencyScope": "database-backed, so it holds across processes"
}
```

Bumping `updatedAt` alone was not a claim: a request that read the row after
the bump still saw `status = failed` and could claim the new version, creating a
second clone. The nullable marker is the durable half; the CAS requires it to be
null and sets it in the same write. The source row stays `failed` because it is
history, not the new work item. The marker is released only when no clone was
created, so a corrected retry is not blocked forever.

## Check a change against this

- Two concurrent retries produce two 201s, or two clones: **reject**.
- A late sequential retry of the same source produces another clone: **reject**.
- The source row's status is rewritten to the clone's pending state: **reject**.
- A clone creation failure leaves the marker set and blocks a corrected retry:
  **reject**.
- The claim is checked only in process memory: **reject** (the database CAS is
  the arbiter).
