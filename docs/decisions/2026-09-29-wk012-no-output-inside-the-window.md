# `WK-012` has no output inside its own window, and the reason is a mismatch of media rather than a missing lease

**Date taken:** 2026-09-29
**Status:** decided. Refines `2026-09-29-offline-bundle-gc-reservation.md`, which reached the
right conclusion about the *lease* and did not ask the question this record answers. `WK-012`
**remains open**; one separable window inside it was closed in the same pass and is named
separately below.
**Ledger row:** `WK-012` (P1, Workers) — `backend/src/worker/offline-bundle-gc.ts` and
`backend/src/modules/remediation/routes.ts`.

```json
{
  "id": "wk012-no-output-inside-the-window",
  "date": "2026-09-29",
  "ledgerRow": "WK-012",
  "refines": "docs/decisions/2026-09-29-offline-bundle-gc-reservation.md",
  "question": "Applying WK-008's discriminator to WK-012: is there an output of the resolver whose creation instant falls INSIDE the resolver-return / create window?",
  "answer": "NO. And the reason is not that no lease is long enough. It is that the claim is read from a DATABASE ROW while the resolver's output is a FILESYSTEM DIRECTORY. In WK-008 output and claim are the same kind of object in the same store, so 'the output exists' and 'the claim holds' are one fact. In WK-012 they are different objects in different stores, and the only way to put a row inside the window is to make the resolver write a RemediationTask - which is candidate (a), a product change.",
  "discriminatorVerdict": "WK-008 PASSES it and WK-012 FAILS it, and the question that separates them is not 'is there a lease' but 'do the output and the claim live in the same store'.",
  "closes": [],
  "leavesOpen": ["WK-012"],
  "candidateClosures": [
    { "option": "fallback-resolve CREATES the offline_pkg_install task itself", "needsMigration": false, "satisfiesDiscriminator": true, "blockedBy": "a PRODUCT decision, not a technical one", "correctionToTheEarlierRecord": "the earlier record prices this as 'the task would exist before a human approves it'. That overstates it. pending_approval IS 'exists, not approved' - it is the exact state POST /remediations produces today (routes.ts:1425), so the approval gate is unchanged. The real cost is narrower and different: an operator who resolves a bundle and then decides against it leaves a task they must find and cancel." },
    { "option": "a BundleReservation model released by POST /remediations", "needsMigration": true, "blockedBy": "migrations are forbidden for every lane in this campaign" }
  ],
  "noThirdWay": "Any closure needs a durable per-sha record naming the bundle between resolve and create. The two ways to get one are 'the resolver writes a task' (a) and 'a new model' (b). There is no third: OperationRun needs a lease (a duration over unbounded think-time, and nothing in this repository can release it), and an in-process Set is per-process while the row is explicitly about two processes.",
  "closedThisPass": {
    "what": "the reference set is RE-READ immediately before the pass's FIRST removal, so a task created while the directory walk is running is seen before the walk acts on it",
    "whyItIsSeparateFromTheFiledWindow": "the filed window is bounded by OPERATOR THINK-TIME. This one is bounded by ONE DIRECTORY WALK. They are different windows with different widths and only one of them was open.",
    "whyItIsNotCoveredByTheCreateSide409": "at the moment POST /remediations runs, the bytes ARE on disk, so mirroredBundleOnDisk reports present and the create answers 201. The same sweep then removes the bundle that task points at. That is the row's own filed blast radius - 'agent fetch failure or a partial install attempt' - reached by a path no previous cell named.",
    "isItAClosure": false,
    "whyNot": "at re-read time a task the operator has not yet created still does not exist, so the think-time window is untouched. This BOUNDS the sweep window; it does not close the row.",
    "andTheCountersAreNowActuallyReported": "the scheduled run discarded the returned SweepOfflineOutcome on the floor, so every counter on it - the three tombstone ones shipped in wave 5 and the three added here - was read only by tests. sweepOutcomeLine() now emits the one line a pass produces, and is deliberately QUIET on a no-op pass so the line that matters is not trained away."
  },
  "rejected": [
    { "option": "a grace period / seen-before marker", "why": "unchanged from the earlier record: a duration over the same unbounded quantity" },
    { "option": "an OperationRun lease held from resolver-return until task-create", "why": "a duration, and nothing in this repository can release it" },
    { "option": "an in-process Set, inflight map, or try/catch around the create", "why": "per-process; the row is explicitly about two backend processes" },
    { "option": "re-reading the reference set per CANDIDATE bundle", "why": "a database query per candidate turns one sweep into N. The re-read runs once, before the first removal, which is the last moment an unacted decision can still be corrected, so a pass that deletes nothing pays nothing." },
    { "option": "falling back to the stale set when the re-read fails", "why": "the re-read exists to correct a stale set; falling back to it is not a degraded mode, it is the defect. A re-read that cannot load fails CLOSED and says so on the outcome." }
  ],
  "invariant": "A bundle is removed from the live namespace only when the reference set - read at the top of the pass AND re-read immediately before the first removal - does not name its sha.",
  "invariantIsEnforcedBy": "backend/src/worker/offline-bundle-gc.ts :: the re-read block immediately above tombstoneBundle()",
  "invariantIsTestedBy": "backend/tests/wk-012-reference-reread.test.ts"
}
```

## The question, and the answer

`WK-008`'s record states a discriminator this row can be decided against: *a claim closes a
row when, and only when, the operation's own output has its creation instant inside the claimed
window, so the next caller can re-run its check and find it.* Applied to `WK-008` the output is a
`RemediationTask` created at `inventory/routes.ts:367`; the claim and the output are the same row,
so the claim is self-releasing. Applied to `WK-012` the answer is **no**, and the useful thing
about the no is that it is not the no anyone expected.

The expected no is the lease: a lease is a duration, the quantity to cover is operator
think-time, think-time is unbounded, so no lease closes the window. That is correct and the
earlier record has it. But it is a statement about the *instrument*, and it leaves open the
possibility that some other instrument would work. It does not survive being asked about the
*output*.

**The claim is read from a database row; the resolver's output is a directory.**
`referencedBundleShas()` (`offline-bundle-gc.ts:222-259`) pages `RemediationTask`. The thing
`fallback-resolve` produces is `backend/data/offline-pkg/<sha256>/` on the filesystem
(`routes.ts:5010-5063`). In `WK-008` the output and the claim are the same kind of object in the
same store, which is why "the output exists" and "the claim holds" are one fact and no releaser
is needed. In `WK-012` they are different objects in different stores. **That is the whole
difference between the two rows, and it is decidable on one question: does the output land in
the store the claim is read from?**

So the discriminator is not really "is there a lease". It is "can the operation's output be the
claim's own input". `WK-008`: yes, it already is. `WK-012`: no, and the only way to make it yes
is to make the resolver write a `RemediationTask` — candidate (a).

## The two candidates, and what each actually costs

**Candidate (a), the resolver creates the task. No migration. Satisfies the discriminator.**
`pending_approval` is already in `NON_TERMINAL_OFFLINE_TASK_STATUSES`, so the task names the sha
from the instant it exists, and the task is its own release point — approve it, cancel it, or let
it fail, and the reference goes away on its own. This is structurally the `WK-008` shape.

It is blocked, and the earlier record's reason for blocking it is wrong in a way worth
correcting. It says the cost is "the operator's review step: the task would exist before a human
approves it". But a task created by `POST /remediations` today is *also* `pending_approval`
(`routes.ts:1425`) and *also* waits for a human to approve it, so the approval gate is not what
changes. The real cost is narrower: an operator who resolves a bundle to look at it and then
decides against installing it leaves a task in the queue that they must find and cancel, where
today resolving leaves nothing behind. That is a product decision about what a resolve means, and
it is not a defect to be closed by a lane.

**Candidate (b), a `BundleReservation` model.** A migration, forbidden for every lane in this
campaign. Confirmed, and unchanged.

**There is no third way.** Any closure needs a durable per-sha record naming the bundle between
resolve and create. The ways to get one are: the resolver writes a task (a), a new model (b), an
`OperationRun` lease (a duration over the same unbounded quantity, with no releaser), or
in-process state (per-process, and the row is explicitly about two processes). The search space
is closed.

## What WAS closed in the same pass, and why it is not the same window

Re-reading the code against the question turned up a second, narrower window that no earlier
cell names, and it is real.

`sweepOfflineBundles` read its reference set **once**, at the top of the sweep, and then walked
the directory. A walk over a content-addressed store is not instantaneous, so for its whole
duration the set is a snapshot. A task created by `POST /remediations` *during* that walk names a
sha the pass has already decided is unreferenced — and wave 4's `BUNDLE_NOT_MIRRORED` does not
catch it, because at create time the bytes are still on disk. The create answers **201**, and the
same pass then removes the bundle that task points at. That is the row's own filed blast radius
("agent fetch failure or a partial install attempt") reached by a path nobody had named.

The fix is small and it is in the sweeper's own file: **re-read the reference set immediately
before the pass's first removal.** The boundary is what makes it safe to describe as a bound
rather than a fix — at re-read time a task the operator has not yet created still does not exist,
so the think-time window is untouched. It closes the walk window, not the row.

Two details are load-bearing and are recorded because getting either wrong turns a bound into a
new defect:

- **Once, before the first removal — not per candidate.** The re-read is a database query.
  Per-candidate turns one sweep into N.
- **Fail closed, and report it.** A re-read that cannot load the reference set means every
  remaining candidate might now be referenced, so the pass stops and removes nothing. It does
  **not** fall back to the stale set: the re-read exists to correct a stale set, and falling back
  to it is the defect, not a degraded mode of the fix. A pass that deleted nothing because the
  database went away is indistinguishable from a pass that had nothing to delete, so
  `rereadFailed` is on the outcome.

## Check a change against this

A proposed change to the sweeper or to the resolver/create handoff passes if and only if all of
these answer YES against the text above:

1. **Does the change add a duration to the decision to delete?** A lease TTL, a grace period, a
   "seen before" marker, or an age threshold on an unreferenced-but-resolved bundle is a bound,
   not a closure. REJECT — and note that the wave-7 re-read is *not* one of these, because it
   adds no duration; it re-evaluates an existing predicate later.
2. **Can a bundle resolved by `fallback-resolve` and never dispatched be pinned forever?** If the
   change introduces durable per-sha state the answer must be NO, which requires a release
   path. A claim with no releaser is a leak that replaces the race.
3. **Does the change preserve "a sha-named directory in the live namespace is a bundle"?** The
   only test for a bundle remains the sha-shaped name, and `.tombstones/` stays a SIBLING.
4. **Is every reaper and re-read step counted on `SweepOfflineOutcome`, AND does anything print
   the outcome?** A rename whose unlink failed, a tombstone reaped from an earlier pass, and a
   bundle saved by the re-read are three different facts; folding them into one number REJECTs.
   And a counter that is computed and then discarded by the caller is not a count — it is a
   variable. `sweepOutcomeLine` is the only thing that makes these numbers observable, so a
   change that adds a counter without routing it through that line REJECTs.
5. **Does a re-read failure stop the pass, and is that stop reported?** Falling back to the stale
   set REJECTs outright.
6. **Does any comment, commit message or ledger cell claim the row is closed?** The re-read
   closes the walk window. `WK-012` stays open on the think-time window until the resolver
   creates a task or a reservation model exists. REJECT.

## Where the code and the test are

Implemented by: `backend/src/worker/offline-bundle-gc.ts` (the re-read block immediately above the
tombstoneBundle() call, the referencedLoader option on sweepOfflineBundles — a test seam that
defaults to referencedBundleShas, and which a caller that injected a set owns outright — the
rereads / rereadsKept / rereadFailed counters on SweepOfflineOutcome, and sweepOutcomeLine, which
is what finally makes any of those counters observable).

Pinned by: `backend/tests/wk-012-reference-reread.test.ts` (11 cases).

**The instrument is the same shape as the tombstone suite's, and for the same reason.** A
concurrent writer scheduled on a timer proves nothing — the sweep is synchronous filesystem work
between `await`s, and on a temp directory it finishes before anything else is scheduled into the
window. What is deterministic is the *consequence*: drive the real `sweepOfflineBundles` with a
first read that does not name the sha and a `referencedLoader` that does, exactly as a task
created mid-walk looks, and assert the bundle **survives**. The positive control sits in the same
case and uses **its own base directory** — the first half deliberately leaves the kept bundle on
disk as its evidence, and when the control shared the directory it deleted that leftover too, so
its `deleted` count came back 2 and it was measuring a number unrelated to the bundle it claimed
to exercise.

Revert proof, with `tsc -p tsconfig.check.json --noEmit` **0 on the reverted tree**: 5 of the 11
cases fail, and the decidable one is the consequence — `the sweep deleted a bundle a task had
started referencing - the re-read did not happen, or happened after the decision: expected false
to be true`. The 6 that pass on the reverted tree are the pre-existing guarantees that must
survive the change (one re-read per pass, no re-read on a no-op pass, and the first-read keep).

The counters are read through a widened local type and the options are passed through a cast,
and `sweepOutcomeLine` is reached through a **module namespace import** read as `any`. All three
are for one reason: a direct `out.rereads` or a named import of `sweepOutcomeLine` is a `tsc` error
on the reverted tree, so the suite would not compile and the revert would prove nothing. The
namespace read degrades to a **throwing** fallback rather than a stub, so a tree without the
export fails with `sweepOutcomeLine is not exported - the sweep reports nothing, which is the
defect this case pins` instead of quietly passing.

### Three defects this pass's own review found in its own change

Recorded because each is the campaign's dominant class and each was invisible to the tests that
were already green:

1. **`rereadsKept` under-counted.** The counter only fired on the bundle the re-read was
   performed *for*, so a pass that saved three bundles reported 1. Caught by the `counts EVERY
   bundle the re-read saved` case, which exists only because a reviewer asked what happens with
   more than one candidate. Every earlier case had a single candidate, so none of them could see
   it — a suite that is green because its fixtures are too small.
2. **The fail-closed pass reported nothing about the work it stopped.** It returned the outcome
   as it stood, which is right, but nothing in the tree read it.
3. **The whole outcome was discarded by the scheduled `run`.** Every counter on
   `SweepOfflineOutcome` — including the three wave 5 shipped for exactly this reason — was read
   only by tests. A pending tombstone is a disk leak nobody could see; a `rereadFailed` pass that
   deleted nothing because the database went away was indistinguishable from a quiet tick. This
   is the same absence the row is about, one level down, sitting inside the fix for it.

## Known automation gap

Nothing enforces check 1, 2 or 6. In particular there is no guard that the re-read runs *once*,
that a failed re-read stops the pass rather than falling back, or that no comment claims the row
is closed — the last of those is the one that matters most, because a future lane reading "the
GC half is done" would be reading a true statement about a different window. The row staying
open in the ledger is the only machine-readable record that the think-time window is unclosed.
