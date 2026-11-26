# A mitigation is evidenced, and an owner is a same-tenant user

Date: 2026-11-25
Status: Accepted
Finding: F-05, F-06 — `backend/src/modules/vuln/routes.ts`,
`backend/src/lib/statuses.ts`, `backend/src/worker/exception-expiry.ts`,
`frontend/app/findings/page.tsx`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/lib/statuses.ts`,
`backend/src/modules/vuln/routes.ts`,
`backend/src/worker/exception-expiry.ts`
Pinned by: `backend/src/modules/vuln/assign-mitigation.test.ts`,
`backend/src/worker/exception-expiry.test.ts`,
`frontend/lib/findings-triage.test.ts`

```json
{
  "id": "mitigated-and-ownership",
  "date": "2026-11-25",
  "mitigated": {
    "isSettled": false,
    "countsAsOpen": true,
    "countsAsFixed": false,
    "includedInSlaAndOverdue": true,
    "requires": ["controlType", "reference"],
    "controlTypes": ["waf", "service_disabled", "network", "config", "other"],
    "reference": { "minChars": 3, "maxChars": 200 },
    "notesMaxChars": 500,
    "role": "Operator+",
    "expiry": {
      "field": "mitigationExpiresAt",
      "dateOnlyMeans": "end of that UTC day",
      "pastRefused": true,
      "onExpiry": "status becomes open, mitigationJson and mitigationExpiresAt are cleared, audited finding.mitigation_expired"
    },
    "automation": {
      "mayAutoCreateTask": false,
      "mayMarkFailed": false,
      "mayResolveToVerifiedFixed": true
    }
  },
  "ownership": {
    "scope": "individual user, stored as Finding.assigneeId",
    "mustBeSameTenant": true,
    "role": "Analyst+",
    "unassignedValue": null,
    "reassignment": "audited finding.assigned with before/after assignee",
    "staleWrite": "compare-and-set on expectedStatus; 409 CONFLICT"
  }
}
```

## What was decided

**A mitigation is a claim with evidence, not a closure.** `mitigated` is a
finding status but it is NOT in `FINDING_SETTLED`: the vulnerability is still
present, it still counts as open, and it still carries SLA/overdue pressure.
What changes is that an operator has asserted a compensating control, and the
platform records what that control is (type + reference + optional notes and
review date). A status without the evidence is refused.

**The control does not silence automation's ability to see a real fix.** A
rescan or a verified remediation MAY move a mitigated finding to
`verified_fixed` (the vulnerability is actually gone). Automation may NOT create
a new task for it (`FINDING_AUTOMATION_MUTABLE` excludes it) and may NOT demote
it to `failed` because a no-op command ran.

**The review date is a real clock.** When `mitigationExpiresAt` passes, the
finding returns to `open`, the control evidence is cleared, and
`finding.mitigation_expired` is written. A past date is refused at write time;
a date-only value means through the end of that UTC day.

**An owner is a user in the finding's tenant.** `assigneeId` is a scalar on
`Finding` (not a Prisma relation) so both provider schemas stay identical; the
API validates that the user exists, is enabled, and belongs to the same tenant.
Assignment is Analyst+, every change is audited, and the write is a
compare-and-set on the status the caller saw.

## What was rejected

- Treating `mitigated` as settled (would remove it from SLA/overdue and count it
  as fixed). A WAF rule is not a patch.
- Accepting a mitigation without a reference. "Mitigated" alone is an
  unbacked claim and cannot be audited.
- A free-text status with no expiry. A control that is never reviewed becomes a
  permanent silent acceptance.
- A Prisma relation for `assigneeId`. The relation would need mirrored deletion
  semantics and a second migration surface; the API already validates the
  tenant boundary, and the scalar keeps the schemas symmetrical.
- Cross-tenant assignment for SuperAdmin. The owner must be in the finding's
  tenant even for a platform admin; otherwise the finding appears owned in a
  queue that tenant cannot see.

## Check a change against this

- A change counts a `mitigated` finding as fixed: **reject**.
- A change lets `mitigated` be written without `controlType` and `reference`:
  **reject**.
- A change lets auto-verify demote `mitigated` to `failed`: **reject**.
- A change lets a rescan resolve `mitigated` to `verified_fixed`: **allow** (the
  vulnerability may genuinely be gone).
- A change accepts an assignee from another tenant: **reject**.
- A change makes assignment a Viewer/Auditor write: **reject**.
- A change removes the `finding.assigned` audit: **reject**.

## Out of scope

Owner notification (it needs the email delivery chosen for F-16), team/queue
ownership, and ticket ownership are separate decisions. This record settles the
evidence shape and the individual owner boundary only.
