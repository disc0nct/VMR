# A finding is due at the earlier of its SLA and its CISA KEV deadline

Date: 2026-11-25
Status: Accepted
Finding: F-01 — `backend/src/lib/finding-due.ts`,
`backend/src/worker/slaChecker.ts`, `backend/src/modules/vuln/routes.ts`,
`backend/src/modules/report/routes.ts`, `frontend/app/findings/page.tsx`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/lib/finding-due.ts`
Pinned by: `backend/src/lib/finding-due.test.ts`,
`backend/src/worker/sla-kev-due.test.ts`,
`backend/src/modules/vuln/scoped-stats.test.ts`

```json
{
  "id": "finding-effective-due",
  "date": "2026-11-25",
  "clocks": {
    "slaDue": "firstSeen + the tenant SLA window",
    "kevDueDate": "the CISA-mandated deadline, read only when vulnerability.kev === true"
  },
  "effectiveDue": "min(slaDue, kevDueDate)",
  "overduePredicate": "effectiveDue < now AND status NOT IN FINDING_SETTLED",
  "equalInstants": "not overdue at the exact instant; overdue strictly after it",
  "settledStatuses": ["verified_fixed", "verified", "dismissed", "false_positive", "risk_accepted"],
  "withdrawnKev": "kev === false ignores kevDueDate entirely",
  "missingClocks": "no slaDue and no KEV deadline is not overdue",
  "reportedNumbers": {
    "stats.overdue": "count over both clocks, settled excluded",
    "fleet.overdue": "same rule, tenant-scoped",
    "nextKev": "the open KEV whose effectiveDue is earliest, not the nearest slaDue"
  },
  "escalation": "the SLA sweep walks BOTH clocks, unions by finding id, and reports dueSource (sla|kev|both)",
  "notNotified": {
    "notified": "findings handed to the dispatcher",
    "delivered": "non-stub channel successes",
    "simulated": "stub channel successes (no network)"
  }
}
```

## What was decided

**Two clocks, one deadline.** `slaDue` answers "when did our policy say this
must be fixed"; `kevDueDate` answers "when did CISA say it must be fixed". Both
are real, they are independent, and the earlier one is the one an operator is
accountable for. Reporting only `slaDue` let a KEV whose CISA deadline had
passed read as on-time for weeks (measured 2026-11-25: 250 KEV findings,
`stats.overdue = 0`, while several CISA dates were already in 2021-2026).

**Settled means settled.** A finding that is verified, dismissed, a false
positive, or risk-accepted cannot breach an SLA it already met. The predicate
therefore excludes `FINDING_SETTLED` on BOTH clocks; a past date is history,
not a live breach.

**The KEV flag is the gate, not the date.** `kevDueDate` is a vulnerability
column. If CISA removes the entry (`kev = false`), a stale date on the row must
not keep the finding overdue. The derivation checks the flag first.

**One implementation, two forms.** JS paths call the helpers; SQL counts use
`overdueWhere(now)`, which expresses the same union as an `OR` predicate. The
two forms are covered together by the tests above. Compose `overdueWhere` with
`AND`; spreading it into a `where` that already has an `OR` replaces that `OR`.

## What was rejected

- **Using `kevDueDate` alone when present.** It would hide the platform SLA for
  KEV rows and make "due in 2 days by policy, already 3 years past CISA" read as
  one date.
- **Replacing `slaDue` with the KEV date in the database.** The two clocks have
  different owners and different semantics; denormalising one into the other
  loses which clock breached.
- **Counting a settled row as overdue** because its historical date is past.
  That inflates the breach count with rows nobody can act on.

## Check a change against this

- A proposed change makes `overdue` ignore a past `kevDueDate` on an open KEV
  row: **reject**, it reintroduces F-01.
- A proposed change counts a `verified_fixed` row with a past `slaDue` as
  overdue: **reject**, settled rows never breach.
- A proposed change uses `kevDueDate` when `vulnerability.kev === false`:
  **reject**, the flag is the gate.
- A proposed change adds a third clock (e.g. exploit-maturity date) without
  updating `effectiveDue` and both test files: **reject as incomplete**.
- A proposed change makes the SLA sweep report `notified` as if it were
  `delivered`: **reject**, they are separate numbers.

## Out of scope

Risk-score calculation, SLA policy windows, the KEV catalog refresh, and
ticketing/escalation channels are separate decisions. This record settles only
which deadline is authoritative and how "overdue" is counted.
