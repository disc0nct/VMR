# The auto-remediation create is serialised by a self-releasing `OperationRun` claim, and that claim is narrower than a database constraint

**Date taken:** 2026-09-29
**Status:** decided, NOT implemented. The claim half of `WK-008` is designed here and stays open;
what shipped in earlier waves is the indexed dedup READ, which is explicitly not a closure.
**Ledger row:** `WK-008` (P1, Workers) — the create is `backend/src/modules/inventory/routes.ts`
line 367 and its post-create side effects are lines 381-390; the sweep's redundant pre-filter is
`backend/src/worker/auto-dispatch.ts` lines 609-612.

```json
{
  "id": "wk008-auto-remediate-claim-release-point",
  "date": "2026-09-29",
  "ledgerRow": "WK-008",
  "decision": "The one open-task-per-finding window on the AUTO path is closed by a caller-derived OperationRun claim taken around the authoritative dedup re-check AND the create, with both on ctx.tx. The claim needs NO migration. The row stays open, because the claim is opt-in per writer and is not the database invariant the row filed for.",
  "closes": [],
  "leavesOpen": ["WK-008"],
  "rowFramingCorrection": "the row names two findFirst-then-create pairs. There is ONE pair, reached by FOUR entry points: the only prisma.remediationTask.create() on the auto path is modules/inventory/routes.ts:367, and its callers are inventory/routes.ts:1267, :1487, :1504 and worker/auto-dispatch.ts:621. worker/auto-dispatch.ts:269-290, which the row cites, is the WORKER_FAULT backoff block and is not a duplicate-task site at all.",
  "answerToTheCentralQuestion": "YES, there is a claim with a natural release point, and it is NOT the same shape as WK-012 or WK-018. It does NOT need a migration. Saying it needs one is a stale verdict from wave 2.",
  "discriminator": "A claim closes this row when, and only when, the operation's own OUTPUT has its creation instant INSIDE the claimed window, so the next caller can re-run its check and find it. WK-008's output is a RemediationTask created inside the claim. WK-012's output is a bundle directory created by a route outside any window a worker can hold. That is the whole difference between the two rows, and it is decidable by asking one question: where is the output row created?",
  "runId": "auto_remediate:<deviceId>:<cveId>:<action>",
  "whyThatKey": "Finding @@unique([deviceId, vulnerabilityId]) means one finding per (device, cve), and the kernel-pin reroute at inventory/routes.ts:253-256 happens BEFORE the dedup read at :288, so `action` is already final. All three OR arms of the dedup predicate at :293-299 (targetCve, findingId, targetPkg) are therefore covered by one id. If Finding's unique key ever changes, this key must change with it.",
  "whyNoTimeComponent": "a device legitimately needs a NEW task for the same CVE after the previous one reached a terminal state and the 24h verify-loop window at :307-318 elapsed. A time bucket would make that second legitimate remediation collide with the first and be refused. This is the OPPOSITE of WK-010, whose run id carries a cron anchor on purpose.",
  "whyItIsSelfReleasing": "claimRun (lib/operation-run.ts) refuses only a `running` row with a LIVE lease (:706-709) and treats a `succeeded` row as claimable, so once the task exists the next caller re-claims the id, re-runs its re-check on ctx.tx, finds the task, and converges on its id. No external releaser is required and no durable state is pinned. That is exactly what WK-012's reservation lacks, and the absence of a releaser is what makes WK-012 unfixable from worker/**.",
  "needsMigration": false,
  "theFiledRecommendationNeedsMigration": true,
  "andTheFiledRecommendationIsAlsoInsufficientAsWritten": "targetCve and targetPkg are NULLABLE and both SQLite and PostgreSQL treat NULLs as distinct inside a unique index, so a plain unique index on (deviceId, action, targetCve) would NOT dedupe a row whose targetCve is null. The real invariant is 'only while the status is open', which needs a PARTIAL index Prisma does not model declaratively. The migration route is not free either.",
  "shippedThisRowSoFar": [
    "the dedup READ is an indexed lookup on the stamped RemediationTask.targetCve / targetPkg columns rather than a paramsJson substring scan, and both writers agree on the key via lib/finding-index.ts taskIndexFields",
    "that is explicitly NOT a closure: it makes the check cheaper and the audit trail legible, and it does not make two concurrent inserts converge"
  ],
  "rejected": [
    { "option": "the filed unique constraint on (deviceId, action, targetCve)", "why": "needs a migration, which is forbidden for every lane in this campaign, AND is insufficient as written because the indexed columns are nullable and the invariant is conditional on status" },
    { "option": "an in-process Set, a module-level inflight map, or a try/catch around the create", "why": "per-process, and the row is explicitly about two backend processes; any lane that reaches for one of these will be green and wrong" },
    { "option": "bucketing the run id by time, as WK-010 does", "why": "collides the second legitimate remediation of the same CVE with the first, because a task may legally reach a terminal state and be re-queued after the 24h window" },
    { "option": "deleting the redundant pre-filter at worker/auto-dispatch.ts:609-612", "why": "acceptable as CLEANUP and rejected as a CLOSURE. It is not a gate (:476 says so explicitly) and the sweep's candidate feed is a fan-out class of thousands of rows per pass, so removing it is a throughput change made for tidiness" },
    { "option": "closing the row on the strength of the indexed dedup read", "why": "the read is not the window; a read can be serialised by nothing" }
  ],
  "cost": [
    "the invariant becomes per-WRITER, not per-DATABASE: manual create (modules/remediation/routes.ts:1415) and bulk create (:1050 findFirst then :1117 create) never take the claim, so a manual create racing an auto create can still produce two tasks",
    "the two paths do not even agree on what a duplicate IS: the auto path dedups per (device, action, cve-or-package) at inventory/routes.ts:288-301, while the bulk path coalesces per (device, action, package) at remediation/routes.ts:1050. 'One open task per (finding, action)' is therefore not the platform's rule and must not be documented as one",
    "a refusal is a DEFERRAL and not a result: claimRun THROWS OPERATION_RUN_BUSY, and a caller that treats it as 'already queued' has turned a race into a SILENT GAP, because a claim holder that then rolls back leaves no task. The refusal needs its own counter and audit event",
    "the converging second caller must not re-run the post-create side effects: remediation.auto_created at inventory/routes.ts:381-384 is not idempotency-guarded, so two processes would emit two audit rows for one task",
    "OperationRun is retained through a fleet reset BY DESIGN (schema.sqlite.prisma:564-565) and no production code deletes a row - every operationRun.deleteMany in the tree is a test's cleanup. A claim per (device, cve, action) therefore adds one UNREAPED row per auto-remediation ever performed, over a fan-out class measured in thousands of findings. A unique index has no rows; a claim table has one row per claim and no reaper",
    "the refactor is not local: maybeAutoRemediate writes through the module-level prisma at :367, and runInTransaction's own doc (lib/operation-run.ts:338-342) states that a work function issuing its own writes through the module client CANNOT be wrapped - on SQLite the transaction holds the single write connection while the work's queries queue behind it, which is a deadlock surfacing as a query timeout"
  ]
}
```

## What is actually true today, and one correction to the row's own framing

The row says there are two `findFirst`-then-`create` pairs, at
`backend/src/modules/inventory/routes.ts:235-250,311-327` and
`backend/src/worker/auto-dispatch.ts:269-290`. Re-read against the current source, that is not
what the code does, and the difference matters because it decides whether the fix is a one-site
change or a two-site coordination:

- There is **one** `findFirst`-then-`create` pair. The only `prisma.remediationTask.create()` on the
  auto path is `inventory/routes.ts:367`, inside `maybeAutoRemediate()`.
- The backlog sweep creates **nothing** of its own. `worker/auto-dispatch.ts:621` CALLS
  `maybeAutoRemediate`. The sweep's own `findFirst` at `:609-612` is an explicitly-labelled
  pre-filter and not a gate — `:476` says so in as many words ("maybeAutoRemediate re-gates
  authoritatively; this is only the candidate feed").
- `worker/auto-dispatch.ts:269-290`, which the row cites as a second create site, is the
  `WORKER_FAULT` backoff block. It contains no `create`.
- The four entry points into the one function are `inventory/routes.ts:1267`, `:1487`, `:1504` and
  the sweep.

**A claim at the single create site therefore covers every caller.** This is the good half of the
correction.

The invariant as filed — "at most one OPEN task per (finding, action) at a time" — is still true
as an aspiration and still absent as a guarantee. `RemediationTask` in
`backend/prisma/schema.sqlite.prisma` carries an `@id` and four `@@index`es —
`[tenantId, status]`, `[deviceId]`, `[deviceId, action, targetCve]`,
`[deviceId, action, targetPkg]` — and **no unique constraint of any kind**. That was re-measured
for this record rather than taken from a previous cell.

## Is there a claim with a natural release point? Yes, and it is not `WK-012`'s shape

The question is whether some `OperationRun` id can be held across the create and released by the
create itself, so that nothing has to release it later. The answer is yes, and the mechanism is one
fact in `lib/operation-run.ts`:

- `claimRun` refuses only a row whose `state === 'running'` **and** whose lease is still live
  (`:706-709`). A `succeeded`, `failed` or `abandoned` row — and an absent one — is claimable, and
  claiming increments `attempt`.
- A caller that loses the primary key on the create is refused outright, with a *different message*
  (`:697-698`, raised at `:462-467`), because losing the key means the row was created by someone
  else in the same instant.

So a run id of `auto_remediate:<deviceId>:<cveId>:<action>` is **self-releasing**. The claim is
held only across the authoritative re-check plus the create; the moment the task exists the next
caller re-claims the same id, re-runs its re-check on `ctx.tx`, finds the task, and converges. No
external releaser is required and no durable state is pinned.

**That is the discriminator, and it is decidable on one sentence:** a claim closes this row when
and only when the operation's own *output* has its creation instant **inside** the claimed window.
`WK-008`'s output is a `RemediationTask`, created at `inventory/routes.ts:367`. `WK-012`'s output is
a bundle directory, created by `POST /remediations` in a route no worker holds a window over — which
is why `WK-012`'s record has to reject the lease as "a duration covering unbounded operator
think-time" while this one can adopt the same primitive. `WK-018` is a third shape again: it needed
neither, because a unique key on the output table already exists in both schemas. So: **same
primitive, three rows, three different answers, and the question that separates them is where the
output is created.**

### Why the key is what it is

The dedup predicate at `inventory/routes.ts:288-301` is `OR: [{targetCve}, {findingId},
...(kernelPinned ? [{targetPkg}] : [])]` over `(deviceId, action, status in openTaskStatuses())`. A
CVE-keyed claim covers all three arms, and that is not a coincidence — it rests on
`Finding @@unique([deviceId, vulnerabilityId])`, which makes `(deviceId, cveId)` determine the
finding. `action` must be in the key because the dedup itself is per-action, and it is knowable at
claim time because the kernel-pin reroute (`:253-256`) happens **before** the dedup read. **If
`Finding`'s unique key ever changes, this claim key must change with it**, and that dependency is
the single most likely way this record goes stale.

### Why the key must NOT carry a time component — the opposite of `WK-010`

A device legitimately needs a **new** task for the same CVE after the previous one reached a
terminal state and the 24-hour verify-loop window at `:307-318` elapsed. A run id bucketed by time
would make that second, legitimate remediation collide with the first and be refused forever. So
`WK-008`'s key is a pure content key and `WK-010`'s carries a cron anchor on purpose; the two rows
must not be "fixed" the same way.

### What the claim still does not reach, and the migration route is not free either

The claim is **opt-in per writer**. `POST /remediation` single-create and bulk create live in
`backend/src/modules/remediation/routes.ts` (`:1415`, and `:1050` find-then-`:1117` create) and take
no claim, so a manual create racing an auto create can still produce two tasks. Worse, the two paths
do not agree on what a duplicate *is*: the auto path dedups per
`(device, action, cve-or-package)`, the bulk path coalesces per `(device, action, package)` — 42
CVEs on one package become one task there. So "one open task per (finding, action)" must not be
written down anywhere as a platform rule after this change. It is a rule about the auto path.

And the recommendation the row filed — a unique constraint — would reach every writer, which is why
it is the better fix. It is worth being precise that it is not free even once migrations are
allowed: `targetCve` and `targetPkg` are **nullable**, and both SQLite and PostgreSQL treat NULLs
as distinct inside a unique index, so a plain unique index on `(deviceId, action, targetCve)` would
not dedupe a row whose `targetCve` is null. The actual invariant is conditional on status — "only
while the task is open" — which requires a partial index, and Prisma does not model partial indexes
declaratively. A future migration would be raw SQL in a hand-written migration for both the SQLite
and the postgres schema.

## Check a change against this

A proposed change to `maybeAutoRemediate` or to the sweep passes if and only if all of these
answer YES:

1. **Is the authoritative dedup re-read performed on `ctx.tx` inside the claim, together with the
   create?** If the re-check still goes through the module-level `prisma`, it is not inside the
   transaction and the claim authorises two creates. REJECT. The cheap outer read at `:288` may
   stay, but it may not be the read the claim depends on.
2. **Does the run id carry no time component?** A date, a tick, `now`, or a cron anchor in
   `auto_remediate:...` REJECTs — see the 24-hour verify-loop reason above. This is the check most
   likely to be "helpfully" fixed into `WK-010`'s shape.
3. **Is the claim taken only after `action` is final?** Taking it at the top of
   `maybeAutoRemediate`, before the kernel-pin reroute at `:253-256`, produces an id that does not
   match the dedup predicate. REJECT.
4. **Does an `OPERATION_RUN_BUSY` refusal produce a counter and an audit event naming the finding,
   and leave the finding re-evaluable?** A refusal that returns silently, or that treats itself as
   "already queued", REJECTs: a claim holder that rolled back leaves no task, so the silent reading
   converts a race into a lost remediation that nothing would report.
5. **On the converging path — the claim was re-claimed and the re-check found an existing task —
   is `remediation.auto_created` suppressed?** Two audit rows for one task REJECTs. The
   `finding.updateMany` promotion at `:387-390` is naturally re-runnable; the audit is not.
6. **Does any comment, commit message or console line claim the invariant is now a DATABASE
   guarantee?** REJECT. It is opt-in per writer, and two other create paths do not take it.
7. **Does the change name the cost?** One unreaped `OperationRun` row per auto-remediation, on a
   table no production code prunes. A change that does not say so has not been reviewed.

## Where the code and the test are

Implemented by: `backend/src/lib/finding-index.ts` (the taskIndexFields derivation at line 82 that stamps RemediationTask.targetCve and targetPkg at every writer) and `backend/src/modules/inventory/routes.ts` (the dedup read and the create).
Pinned by: `backend/src/worker/kernel-purge.test.ts`.

The pin holds the half that shipped, and its load-bearing assertion is the case
`sweep creates ONE software_remove purge task for the superseded package, not one per CVE`: three
CVE findings on one package, one sweep, `expect(tasks.length).toBe(1)` plus `targetPkg` stamped and
`params.purge` true. That is the SEQUENTIAL convergence property — the second evaluation finds the
first evaluation's task — and it is genuinely useful. It is **not** the concurrent property, which
is the whole blast radius of this row, and no test in the tree drives `maybeAutoRemediate` twice
concurrently.

**There is no behavioural test for the claim, because the claim is not implemented.** A future
lane that lands it must add one, and the honest shape is the one `wk010_scan_claim.test.ts` already
demonstrates: drive the real `maybeAutoRemediate` twice for one `(device, cve, action)` through two
independent claims against one database, with `Promise.all`, and read the task count back **from the
database** — asserting on returned counters alone would be a test of the predicate with the caller
possibly inactive, which is the failure this repository has already shipped. It also needs a
positive control in the same file: a single call must create exactly one task, or "only one row
exists" is satisfied by a caller that creates nothing.

## Known automation gap

Nothing enforces checks 1-7. In particular there is no guard that the claim key is time-free, none
that a refusal is observable, and none that the dedup re-read is on `ctx.tx` — all three are
readable from the source by a human and invisible to CI. The row staying open in the ledger is the
only machine-readable record that the claim has not been built.
