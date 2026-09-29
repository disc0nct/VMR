# The scan slot's mutual exclusion is the in-transaction count, not the `OperationRun` claim, and the platform-default cadence path has neither

**Date taken:** 2026-09-29
**Status:** decided, PARTIALLY implemented. The per-policy path's claim shipped and is
revert-proven. The row stays open, and this record says exactly which sentence in the shipped code
carries the invariant and which one only carries the record of it.
**Ledger row:** `WK-010` (P2, Workers) — `backend/src/worker/scan-scheduler.ts` lines 148-167 and
213-225 (per-policy claim) and lines 290-347 (platform-default cadence, which has no claim);
`backend/prisma/schema.sqlite.prisma` lines 241-252 was the row's cited `Scan` location and the
model is now at lines 354-365.

```json
{
  "id": "wk010-scan-claim-is-a-record-not-the-lock",
  "date": "2026-09-29",
  "ledgerRow": "WK-010",
  "decision": "The scan claim stays EXACTLY as shipped: run id scan_dispatch:<deviceId>:<anchorMs>, leased, audited, with the inflight re-check inside it. What is recorded here is that the ONE-INFLIGHT-PER-DEVICE invariant is NOT attributable to that claim, and is not reachable without a migration. The row therefore stays open. No code changes with this record.",
  "closes": [],
  "leavesOpen": ["WK-010"],
  "whatCarriesTheInvariant": "the stillInflight count at worker/scan-scheduler.ts:231, executed on ctx.tx INSIDE the claim",
  "whatTheClaimCarries": "a durable, leased, audited record that a dispatch was attempted, with the contention visible as claimRefused and claimFailed",
  "whyTheCountAndNotTheClaim": "the claim's run id carries the CRON ANCHOR, so it is a per-TICK claim. Two callers on the SAME tick collide and one is refused. Two callers on DIFFERENT ticks hold different ids, and only the count stands between them. The count is authoritative only while the engines serialise the two transactions: SQLite does; PostgreSQL at READ COMMITTED does not, so the postgres twin can still create a second requested row for one device from two overlapping ticks, and no claim covers it because the ids differ.",
  "whatWouldHaveToBeTrue": "the run id must be scan_dispatch:<deviceId> with NO anchor, and something must release it when the scan reaches a terminal state - otherwise the device is scanned once ever",
  "reachableWithoutAMigration": false,
  "whyNot": "releasing on terminal state means attaching to every transition out of requested/running, and they live in other files: modules/inventory/routes.ts:1790 (the agent's inventory POST completes it) and worker/scan-watchdog.ts:64 (the budget watchdog fails it). A claim released by neither is a device that never scans again, which is a worse outage than the duplicate this row is about. Attaching to both is a cross-file change, and the durable per-device slot that makes it expressible is a new model - i.e. a migration.",
  "residualFoundWhileWritingThis": "the platform-default cadence path at worker/scan-scheduler.ts:327-340 still runs the EXACT count -> create -> findFirst oldest -> delete loser the row was filed about, with no claim, no claimRefused and no claimFailed. It is dormant unless an operator sets scan_frequency_hours (Settings > Scan behavior), which the seed does not set - so it is a live code path behind a setting, not a dead branch.",
  "residualIsNotACopyPaste": "that path's anchor is now - hours*3600000 (a ROLLING wall-clock value), so two schedulers computing it a millisecond apart get DIFFERENT ids and the recipe does not transfer verbatim. A future lane must bucket it - floor now to the cadence, or key on the device's last completed scan - before copying the per-policy claim.",
  "residualHasNoTest": "wk010_scan_claim.test.ts's fixture() creates a scan_freq POLICY, so every case in that file goes through the per-policy path. No test in the tree exercises the platform-default dispatch path at all.",
  "rejected": [
    { "option": "attribute one-inflight-per-device to the claim and close the row", "why": "the id is per (device, tick); the per-device property is the count's, and on the postgres twin the count is not serialising either. Closing on this would be a plausible-sounding overclaim" },
    { "option": "a per-device claim scan_dispatch:<deviceId> with no anchor", "why": "nothing releases it, so a device is scanned once ever. A claim that outlives its owner is a worse outage than the duplicate" },
    { "option": "force SERIALIZABLE isolation on the per-device transaction", "why": "buys nothing on SQLite, which already serialises, and on postgres it aborts one of the two callers - so the per-device hot path grows a retry loop for a property a release-on-terminal slot would hold for free" },
    { "option": "leave the oldest-wins cleanup in place 'just in case' after the claim", "why": "it was removed deliberately and correctly: after the claim MY row IS legitimately the only one, and the cleanup's prisma.scan.delete is unconditional on its branch, so a match would have deleted a scan an agent had already collected - the exact failure this row was filed for" },
    { "option": "delete the redundant pre-filter, as WK-008's record allows for the remediation sweep", "why": "not applicable here: this scheduler has one create site and the pre-filter at :185 IS the cheap fast path the comment at :229 calls it" }
  ],
  "cost": [
    "one unreaped scan_dispatch OperationRun row per device per dispatch, on a table no production code prunes and which is retained through a fleet reset BY DESIGN (schema.sqlite.prisma:564-565); the scheduler ticks every 5 minutes, and the outer guards mean the rate is bounded by the scan-completion rate rather than the tick rate, so a daily cadence and a 500-host fleet is roughly 500 rows/day and 180k rows/year - one ORDER OF MAGNITUDE below the sweep row claims in WK-008, and still unbounded",
    "a scan.dispatch_claim_refused audit row per contended device per tick, and a scan.dispatch_claim_failed per claim that could not be taken; both are the point, and both are volume that did not exist before",
    "on the postgres twin the residual duplicate is still reachable, so the row's original harm - an agent collecting a row the scheduler then deletes - remains possible on that engine until a release-on-terminal slot exists"
  ]
}
```

## Which sentence carries the invariant, and which one carries the record

This distinction is the whole row, and it is worth stating before anything else because attributing
the wrong one is how a row gets closed on a plausible-sounding overclaim.

**The invariant is the `stillInflight` count at `worker/scan-scheduler.ts:231`.** It is executed
inside the claim, on `ctx.tx`, and it is the thing that decides whether a row is created. That it
is *authoritative* rests on the engines serialising the two interactive transactions — which SQLite
does, and which PostgreSQL at READ COMMITTED does not.

**The claim is the record.** `runInTransaction` is called with run id
`scan_dispatch:<deviceId>:<anchor.getTime()>` (line 213), a 120 s lease, and
`onConcurrentDuplicate: 'refuse'`. Its contributions are: the dispatch is durably recorded; a
contended device is refused rather than duplicated; and the refusal is **observable** —
`claimRefused` with a `scan.dispatch_claim_refused` audit event, and `claimFailed` with its own
event, because "another scheduler owns this host and tick" and "this worker has stopped scheduling"
are different facts. The old `findFirst oldest` / `delete loser` cleanup is gone, deliberately.

**Why the claim cannot be the lock, exactly.** The run id carries the **cron anchor**, and that is
the right choice — a device legitimately needs a new scan each tick, so a per-device claim with no
anchor would pin the device after its first scan forever. But it makes the claim a *per-tick*
claim:

- Two schedulers on the **same tick** compute the same anchor, the same run id, and one loses the
  primary key and is refused. The claim is a complete exclusion here, on both engines, because
  `claimRun` runs *before* the interactive transaction opens.
- Two schedulers on **different ticks** hold different run ids. Nothing in the claim stands between
  them. The only instrument left is the count — and the count sees the other tick's row only if
  that row has committed.

So on SQLite the count serialises and the row is effectively safe; on the postgres twin it is not,
and two overlapping ticks can still produce two `requested` rows for one device. That residual is
the row, and it is engine-dependent, which is why it survived a fix that is correct about
everything it touches.

## What would have to be true for the claim to carry it, and whether that is reachable

Two conditions, both required:

1. **The run id must be `scan_dispatch:<deviceId>` with no anchor.** Then any two schedulers for
   one device collide regardless of tick, and the primary key is a genuine per-device mutual
   exclusion on both engines.
2. **Something must release it when the scan reaches a terminal state.** Without that, condition 1
   alone is catastrophic: the device is scanned exactly once, ever.

**It is not reachable without a migration**, and the reason is concrete rather than procedural. A
scan leaves `requested`/`running` in at least two other files:

- `backend/src/modules/inventory/routes.ts:1790-1793` — the agent's inventory POST completes the
  open scans, as a conditional `updateMany` whose WHERE clause is the claim.
- `backend/src/worker/scan-watchdog.ts:64-67` — the budget watchdog fails any scan older than
  `SCAN_BUDGET_MS`, with the same conditional `updateMany` shape.

A per-device slot released by neither is a device that never scans again, which is a worse outage
than a duplicate row. So the release must be attached to **every** terminal transition, across both
of those files, and it must be attached to a durable per-device row that says which claim to
release — a new model, which is a migration. `OperationRun` cannot express it either: its ids are
content-derived and immutable, and "release `scan_dispatch:<deviceId>`" is not something any
existing caller can be asked to do without every terminal path learning about a second resource.
That is the same structural fact `WK-012`'s record runs into, arrived at from the other direction.

## A residual this record found, which is a code defect and not mine to fix

While confirming the above, the platform-default cadence path was read, and it still runs the
**exact sequence the row was filed about**:

- `backend/src/worker/scan-scheduler.ts:327` — `prisma.scan.count` for `requested`/`running`
- `:331` — `prisma.scan.create`
- `:334-336` — `findFirst` oldest, and `prisma.scan.delete` on the loser, unconditionally on the
  branch
- no claim, no `claimRefused`, no `claimFailed`, no audit for contention

This is the Settings > Scan behavior cadence (`scan_frequency_hours` plus
`default_scan_group`, exposed in `backend/src/modules/settings/routes.ts:21`). It is **dormant
until an operator sets the value** — `backend/src/seed.ts` does not seed it — so it is a live code
path behind a setting, not a dead branch, and a deployment that configures it has the original
defect in full.

Two things a future lane needs before copying the per-policy recipe there:

1. **The anchor is not a cron anchor.** Line 296 computes `new Date(now.getTime() -
   hours * 3600000)`, a rolling wall-clock value. Two schedulers computing it a millisecond apart
   get different ids and never collide, so `scan_dispatch:<deviceId>:<anchorMs>` copied verbatim
   would be **a fix in appearance**: every scheduler would get its own id and create its own row.
   The id has to be bucketed — floor `now` to the cadence, or derive it from the device's last
   completed scan.
2. **No test reaches it.** `wk010_scan_claim.test.ts`'s `fixture()` creates a `scan_freq` policy, so
   every case in that file exercises the per-policy path. The platform-default dispatch path is
   untested; the only reference to `scan_frequency_hours` in any test is
   `backend/src/modules/settings/reset.test.ts:102`, which sets the setting and asserts nothing
   about dispatch.

This is recorded rather than fixed because a documents lane does not own `worker/scan-scheduler.ts`.
It is a real defect, it is named with file and line, and it belongs to whichever lane next takes
`worker/scan-scheduler.ts`.

## Check a change against this

A proposed change to the scan scheduler passes if and only if all of these answer YES:

1. **Does the run id still carry the cron anchor?** If a change removes `anchor.getTime()` from
   `scan_dispatch:...` without adding a release-on-terminal slot, REJECT — every device is scanned
   once, ever. If a change ADDS a time component to a per-device id for the same reason, equally
   REJECT.
2. **Does any comment, docstring, audit `reason` or commit message attribute one-inflight-per-device
   to the claim?** REJECT unless the id is per device and a release exists. "The claim prevents two
   schedulers from double-dispatching a host" is false across ticks and must not be written down.
3. **Is the inflight re-check still inside the claim, on `ctx.tx`?** Moving it outside for speed
   REJECTs: the outer count is a fast path, not the authoritative one, and on the postgres twin the
   difference is the entire residual.
4. **Do `claimRefused` and `claimFailed` remain separately counted and separately audited?** They
   are two different facts. Folding them into one number, or dropping either, REJECTs — and so does
   adding a third path that creates a row without a counter, because that is how the residual below
   survived a correct fix.
5. **Does any path that creates a `Scan` row take a claim?** A proposed change that adds a new
   dispatch path, or that revives the platform-default cadence, must either take a claim or state
   that it deliberately does not and why. Silence REJECTs.
6. **If the platform-default path is claimed, is the id bucketed rather than wall-clocked?** A run id
   containing `now.getTime() - hours*3600000` verbatim REJECTs: every scheduler would get its own
   id. The bucket must be a function of the cadence, not of the current instant.
7. **Does the change name the cost?** One unreaped `OperationRun` row per dispatch on a table no
   production code prunes, plus one audit row per contended device per tick.

## Where the code and the test are

Implemented by: `backend/src/worker/scan-scheduler.ts` (the claim at lines 190-283, the reporting half at lines 238-268, the removed cleanup explained at lines 271-278) and `backend/src/lib/operation-run.ts` (the provenance-based concurrent refusal inside claimRun).
Pinned by: `backend/src/worker/wk010_scan_claim.test.ts` and `backend/src/lib/operation-run.test.ts`.

`wk010_scan_claim.test.ts` holds the one-inflight property, and holds it the only way that is worth
anything: the real `scheduleScansByPolicy` is called **twice for the same tick** against one
database, and every case counts `prisma.scan` rows itself rather than trusting the returned
counters — because asserting on the counters alone is a test of the predicate with the caller
possibly inactive. Its positive control comes first: a single pass must actually dispatch, or "only
one row exists" is satisfied by a scheduler that dispatches nothing. It is silent about the
cross-tick residual and about the platform-default path, and that silence is the gap the two
paragraphs above name.

`operation-run.test.ts` is the regression surface for the resume-after-crash half of the shared
primitive fix, and the probe worth having was in the other direction: **removing the resume path
entirely turns five tests red**. A plausible fix for the take-over defect that broke
`lifecycleSyncRunId` would otherwise have shipped with nothing noticing.

One revert did not fire and is reported rather than hidden: removing `leaseMs` from the scheduler
left the suite green, because the recovery case builds its own expired-lease row and passes its own
`leaseMs`. That case proves `operation-run.ts`'s recovery behaviour, not that the scheduler sets a
lease — a parameter that is not observable from outside. `SCAN_DISPATCH_LEASE_MS` is therefore
unpinned.

## Known automation gap

Nothing enforces checks 1-7. In particular:

- No test covers the platform-default cadence dispatch path, and none drives two schedulers for
  **different ticks** on one device — the exact case the residual lives in.
- `SCAN_DISPATCH_LEASE_MS` is unpinned, as above.
- No guard attributes anything: a future comment claiming the claim owns the per-device invariant
  would be caught by a reader, not by CI.

The row staying open in the ledger is the only machine-readable record of the cross-tick residual
and of the unclaimed platform-default path.
