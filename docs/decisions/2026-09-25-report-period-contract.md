# The report period is period-specific, and the server owns the window

Date: 2026-09-25
Status: Accepted
Finding: `FE-022` (P2 Task 14) — `frontend/app/reports/page.tsx`,
`backend/src/modules/report/routes.ts`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/modules/report/period-contract.ts`
Pinned by: `backend/src/modules/report/period-contract.test.ts`,
`frontend/app/reports/period-contract.test.tsx`

```json
{
  "id": "report-period-contract",
  "date": "2026-09-25",
  "contract": "period-specific",
  "timezone": "UTC",
  "bound": "from<=observedAt<to",
  "defaultPeriod": "30d",
  "periods": {
    "7d": { "days": 7 },
    "30d": { "days": 30 },
    "90d": { "days": 90 },
    "all": { "days": null }
  },
  "unknownPeriod": {
    "answer": 400,
    "code": "INVALID_PERIOD",
    "coercedTo": null
  },
  "stockMetrics": "period-invariant; identical for every period",
  "flowMetrics": "scoped to the window; the only numbers a period may change",
  "emptyWindow": "a real zero, when the source was read successfully",
  "failedComputation": {
    "answer": 503,
    "code": "REPORT_COMPUTATION_UNAVAILABLE",
    "rendersAs": "unavailable, not zero"
  },
  "serverAuthoritative": ["period", "window", "window.label", "generatedAt"],
  "clientAuthoritative": [],
  "allTimeArtifacts": ["GET /reports/export/csv", "GET /reports/evidence/bundle.zip"],
  "burndownWindowDays": 28
}
```

## What was decided

**The period is period-specific.** The alternative — dropping the 7d/30d/90d
control and labelling every card "all time" — was rejected because the
executive view the control exists for ("are we fixing things faster than we
find them?") is a question about *change over time*, and an all-time number
cannot answer it. Keeping the control while answering it with all-time numbers
was the defect.

**The period moves FLOWS only. It never moves a STOCK.** This is the part that
was not written down anywhere and is the reason the control is safe to expose:

- A **flow** is placed in the window by a row timestamp: findings *introduced*
  (`firstSeen`), findings *active* (`lastSeen`), findings *fixed*
  (`lastSeen`, and only in a `FINDING_VERIFIED` status), remediation tasks
  *created* (`createdAt`).
- A **stock** describes the population **as of** the window's upper bound:
  open/critical/overdue/KEV findings, hosts online, coverage, the CIS score,
  the remediation pipeline, and every ratio over all rows on record (MTTR,
  playbook success, auto rate, validation rate). Scoping a stock to a shorter
  window would *understate* the risk an operator is accountable for — an
  executive must never see "3 open critical" because they picked 7d when the
  fleet carries 400 — so stocks are all-time, always, and the console says so.
- A **bounded** metric is neither: a read of the most recent N rows.
  `findings.reappeared` (the last 200 audit events) and `burndown` (its own
  fixed 28-day window, `S1..S4`) are period-invariant by construction and are
  labelled as samples, never as "in the selected period".

The full per-metric table is `PERIOD_METRIC_KINDS` in
`backend/src/modules/report/period-contract.ts`. A response metric that is not
in that table is a contract question: `metricKind()` answers `unknown` and the
test fails, so a new number cannot ship unclassified and silently inherit a
period label.

## Window boundaries

- **Half-open, `from <= observedAt < to`.** `to` is the instant the request was
  served, carried as `generatedAt` on the same response. A row landing exactly
  on a cutoff instant therefore belongs to exactly one of two adjacent windows,
  never both and never neither. Inclusive lower, exclusive upper.
- **UTC.** The window is computed in UTC and every instant is ISO-8601 with a
  `Z`. The server does not accept an operator-chosen timezone for a report
  window: a fleet spanning sites in several zones would then get a number that
  changes with who asked. A future per-timezone window is a new decision, not a
  parameter.
- **`all` has no lower bound** (`from: null`). It is a *named* absence of a
  bound, not a synonym for the largest finite window, and no finite window may
  stand in for it. Its upper bound still exists, so a future-dated row is never
  counted.
- **An unparseable or absent timestamp is not in the window.** It is not
  silently treated as "now", which is how a row with a missing `firstSeen`
  would otherwise be counted as newly introduced.

## Legal periods, and what an illegal one gets

`7d`, `30d`, `90d`, `all`; absent means `30d`. Anything else is
`400 {"code":"INVALID_PERIOD","accepted":[...]}`. The route used to coerce
unknown spellings to 30 days (`period === '7d' ? 7 : period === '90d' ? 90 :
30`), so `?period=all` was answered with 30-day numbers, and
`POST /compliance/persist {"period":"banana"}` persisted a row labelled
`banana` holding 30-day metrics. There is no prefix matching and no repeated
parameter reduction: two different windows in one query is a caller that has
not chosen one.

## Zero versus unknown

- **A window with no rows is a real zero.** The read succeeded; the fleet
  simply had nothing in that window. It is rendered as `0` and must be
  distinguishable from a broken read.
- **A computation that failed is unknown, and is not a zero.** The summary,
  compliance and trends routes used to answer `200` with a fabricated body on
  any internal error — `slaCompliance: 100`, `conformite: 50`, every count
  `0` — which the console labelled with the selected period. That is the worst
  possible answer: a failure that reads as a clean fleet. They now answer `503
  {"code":"REPORT_COMPUTATION_UNAVAILABLE"}`, and the console's existing
  "KPIs are unavailable, not zero" state is what the operator sees.
- **A 2xx body that is not the contract is unknown, not empty.** The console
  reads `/reports/compliance` through `requireArrayField(..., "reports", ...)`
  and `/reports/summary` and `/reports/trends` through their declared
  `burndown` list, so `{}` is an error state rather than "0 reports" (the
  `d.report || []` shape). A missing key is a failure; an explicit `[]` is a
  real answer.

## Server-authoritative versus client-authoritative

The **server** owns `period`, `window` (including `from`, `to`, `days`,
`bound`, `timezone` and the operator-facing `label`) and `generatedAt`, and it
states them on every report response.

The **client** owns nothing numeric and not even the period label: the console
renders the label the server sent, and it may only say "Period 7d" when the
server's own `window.period` is `7d`. If the body carries no window, or a
window for a different period than the one requested, the page says the period
is unconfirmed instead of repeating what it asked for. A client that labelled
itself from its own request state is exactly the `FE-022` defect: it would
happily caption a body that answered a different question, and it would keep
the caption while the request was failing.

## Artifacts that are NOT period-scoped

`GET /reports/export/csv` and `GET /reports/evidence/bundle.zip` take no
`?period=`: both are whole-population exports. They are named and described as
all-time in the console (`…-all.csv`, `…-all-….zip`) rather than carrying the
selected period in their filename, which is a period label on an artifact that
does not honour it. The compliance PDF and the synthesized live compliance row
DO carry the window, because both routes accept `?period=` and are labelled
with it.

## Persistence limitation (stated, not hidden)

`ComplianceReport` stores the period KEY and nothing else; the window instants
are not persisted (no schema change, so no migration on either provider). A row
written for `30d` therefore records "the 30-day view as of generation time" and
a later `30d` request recomputes a *different* window — the history table
compares like with like, but a row is not reproducible from its key alone. This
is the one place the contract is weaker than the prose, and it is deliberate for
this change; persisting the instants is a follow-up that needs both provider
migrations.

## Check a change against this

1. **A new period** (say `180d`) is refused until it appears in
   `REPORT_PERIODS` *and* in `PERIOD_DAYS`, *and* `periodWindow()` returns a
   window for it. The test walks `REPORT_PERIODS` and requires a rule for each,
   so a period with no rule cannot pass.
2. **A new metric** in a report response is refused until it appears in
   `PERIOD_METRIC_KINDS`. A metric with no classification is a period label
   nobody agreed to.
3. **A metric that claims to be period-scoped** must be a flow, must be placed
   by a single named row timestamp, and must be exact regardless of the
   `?limit` cap (count it with a `count()` + `windowPredicate()`, never over the
   capped slice).
4. **A metric that is a stock** must be byte-identical across `7d`, `30d`,
   `90d` and `all` for a fixed fleet. If it moves with the period, it is a flow
   and must say so.
5. **A period label on the console** must come from the response's `window`
   block. Local request state is not a label.
6. **A failure path** must not answer `200` with numbers. Either it is an
   honest `503`/`4xx`, or the metric is absent.
7. **A boundary row** (a timestamp exactly equal to `from`, or to `to`) is
   checked by the test suite, not reasoned about: `from` is in, `to` is out.
