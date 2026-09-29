# The offline-bundle GC's reference set is a point-in-time read, and no duration-shaped answer closes the resolver/create window

**Date taken:** 2026-09-29
**Status:** decided, NOT implemented. The reservation half of `WK-012` remains open and is
recorded here rather than closed, because the honest answer is a design change that spans two
files this campaign's lanes do not jointly own.
**Ledger row:** `WK-012` (P1, Workers) — `backend/src/worker/offline-bundle-gc.ts:95-132,135-181`
and `backend/src/modules/remediation/routes.ts:3050-3053,3179-3182`.

```json
{
  "id": "offline-bundle-gc-reservation",
  "date": "2026-09-29",
  "ledgerRow": "WK-012",
  "decision": "The GC's reference set stays a point-in-time read of non-terminal offline_pkg_install tasks. No lease, grace period, or OperationRun claim is added to the sweeper. The resolver-return/create window is closed instead by one of two DESIGN changes, both of which need modules/remediation/routes.ts, and neither of which is a bug fix in worker/**.",
  "closes": [],
  "leavesOpen": ["WK-012"],
  "invariant": "backend/data/offline-pkg/<sha256>/ is removed from the live namespace only by an atomic rename, so a concurrent reader observes a complete bundle or none.",
  "invariantIsEnforcedBy": "backend/src/worker/offline-bundle-gc.ts :: tombstoneBundle()",
  "invariantIsTestedBy": "backend/tests/wk-012-bundle-tombstone.test.ts",
  "windowShape": "resolver returns params and creates no task -> operator think-time (unbounded) -> POST /remediations creates the task",
  "rejected": [
    { "option": "grace period (first sighting marks, a later pass deletes)", "why": "bounds the window, does not close it: the reference set is read at delete time either way, so an operator who has not yet pressed the button is indistinguishable from one who never will" },
    { "option": "OperationRun lease held from resolver-return until task-create", "why": "a lease is a DURATION and the quantity to cover is operator think-time, which is unbounded; a lease long enough to be safe pins every never-dispatched resolve, and nothing in this repository can release it" },
    { "option": "in-process Set / inflight map / try-catch around the create", "why": "per-process, and the row is explicitly about two processes" },
    { "option": "recheck the reference set immediately before deletion", "why": "narrows the window from a whole GC pass to a single rename, and is still not a closure: at recheck time the task still does not exist" }
  ],
  "candidateClosures": [
    { "option": "fallback-resolve CREATES the offline_pkg_install task itself", "closes": "the window by construction", "costs": "the operator's review step; the task would exist before a human approves it" },
    { "option": "a BundleReservation model with an explicit release from POST /remediations", "closes": "the window", "costs": "a migration (forbidden for every lane in this campaign) plus teaching the create route and remediation-dedupe.ts about a second resource" }
  ],
  "implementedThisPass": ["atomic rename-to-tombstone instead of recursive delete", "tombstoned / tombstonesPending / tombstonesReaped counters on the sweep outcome", "an age-gated tombstone reaper"]
}
```

## What is actually true today

`worker/offline-bundle-gc.ts` builds its reference set from non-terminal
`offline_pkg_install` tasks, keyset-paged over the whole live set, and fails closed (deletes
nothing) when that set cannot be loaded. That part is correct and should not be re-litigated.

`modules/remediation/routes.ts`'s fallback resolver returns `agentParams` and explicitly creates
NO task (its own comment says "Creates NO task"). The task is created later, by
`POST /remediations`. Between those two points no row anywhere names the sha.

The window is therefore real, and worth stating precisely rather than as the row's prose
implies: a **freshly** resolved bundle has `storedAt = now`, so it is not expired for 7 days and
cannot be swept at all. The race needs a resolve whose bytes are already 7+ days old — a
re-resolve of an existing sha — plus a GC tick inside the operator's think-time. That makes it
narrow, not absent, and "narrow" is not a closure.

## What is closed as of this record

The second half of the row, which *is* in the sweeper's file and is now shipped: removal is an
**atomic rename** out of the live content-addressed namespace into `<base>/.tombstones/`, followed
by an unlink that may be deferred. `fs.rmSync(dir, { recursive: true })` unlinks children one at a
time, so a reader that resolves `<base>/<sha>` and then opens `<sha>/package.deb` — which is
exactly what `GET /agent/offline-pkg/:sha256` does — could observe a directory still present with
its payload or its `meta.json` already gone. The failure reaches a fleet as a truncated or missing
artifact mid-install with nothing server-side to find afterwards. A rename is atomic, so the
reader sees a complete bundle or none.

Every reaper step is counted on the sweep outcome (`tombstoned`, `tombstonesPending`,
`tombstonesReaped`) rather than being a silent filesystem effect. This is the same discipline the
rest of the campaign has been asking for: a bound reached silently, or a deletion that failed
quietly, is the same defect one level down.

## What was rejected, and why

**A grace period** (mark on first sighting, delete on a later pass). It does not close the
window. The reference set is read at delete time either way, so an operator who has NOT yet
pressed the button looks exactly like one who never will. A 24h grace on a 7-day TTL makes the
race rarer, not absent. Waves 2, 3 and 4 reached this conclusion independently, and it is
restated here because it is the tempting wrong answer.

**An `OperationRun` lease.** `runInTransaction` accepts `kind: string & {}` and `OperationRun.id`
is caller-derived, so `offline_bundle_reserve:<sha>` would work mechanically — this is the same
primitive `WK-010` was closed on. It is still wrong here, for two reasons:

1. A lease is a DURATION. The quantity that has to be covered is operator think-time, which is
   unbounded. A lease long enough to be safe pins every bundle an operator resolved and never
   dispatched.
2. **Nothing in this repository can release such a claim.** The release point is task creation,
   so `POST /remediations` would have to transition the run — which means teaching
   `remediation-dedupe.ts` and the create route about a second resource. That is a design change,
   not a bug fix.

**An in-process `Set`, an `inflight` map, or a `try/catch` around the create.** All per-process.
The row is explicitly about two backend processes. Any lane that reaches for one of these will be
green and wrong.

**Rechecking the reference set immediately before deletion.** This genuinely helps and is the
cheapest of the four, but it is recorded as rejected-for-closure for a precise reason: it narrows
the window from "a whole GC pass" to "one rename", and at recheck time the not-yet-created task
still does not exist. It is worth doing on its own merits and is not a substitute for ownership.

## The two options that would actually close it

1. **`fallback-resolve` creates the `offline_pkg_install` task itself.** Removes the gap by
   construction — the sha is named by a row from the moment it is staged. The cost is the
   operator's review step: the task exists before a human approves it, which changes the approval
   workflow's meaning and is a product decision, not a technical one.
2. **A `BundleReservation` model with an explicit release from `POST /remediations`.** Keeps the
   review step. The cost is a migration — forbidden for every lane in this campaign — plus the
   create-path change above.

Both live in `modules/remediation/routes.ts`. That is the blocking fact, and it is why this row
stays open rather than being closed with a compromise that reads like a fix.

## Check a change against this

A proposed change to `worker/offline-bundle-gc.ts` or to the resolver/create handoff passes if and
only if all of these answer YES against the text above:

1. **Does the change add a duration to the decision to delete?** A lease TTL, a grace period, a
   "seen before" marker, or an age threshold on a bundle that is unreferenced-but-resolved is a
   bound, not a closure. REJECT — the row stays open and a narrower race must not be reported as a
   closed row.
2. **Can a bundle resolved by `fallback-resolve` and never dispatched be pinned forever?** If the
   change introduces any durable per-sha state, the answer must be NO, which requires a release
   path. A claim with no release path is a leak that replaces the race.
3. **Does the change preserve "a sha-named directory in the live namespace is a bundle"?** The
   only test for a bundle remains the sha-shaped name. A tombstone inside the live namespace under
   any name that a future reader might treat as a bundle REJECTs; `<base>/.tombstones/` as a
   SIBLING is required, not a convention.
4. **Is every reaper step counted on `SweepOfflineOutcome`?** A rename whose target is later
   unlinked, a rename whose unlink failed, and a tombstone reaped from an earlier pass are three
   different facts. If the change folds them into one number, REJECT.
5. **Is a sweep that cannot load the reference set still touching nothing?** Including the
   tombstone reaper. "Fail closed" means the filesystem is untouched, not merely that no bundle
   was deleted.

## Where the code and the test are

Implemented by: `backend/src/worker/offline-bundle-gc.ts` (the tombstoneBundle and
reapTombstones functions, the TOMBSTONE_DIR and TOMBSTONE_MIN_AGE_MS constants, and the
tombstoned / tombstonesPending / tombstonesReaped counters on the sweep outcome).
Pinned by: `backend/tests/wk-012-bundle-tombstone.test.ts`.

The `with the unlink IMPOSSIBLE, the bundle is still out of the live namespace` case is the
decidable one — it makes a recursive unlink of a live bare-sha-named directory throw and requires
the live path to be gone anyway, which is only true of a rename. That case was revert-proven: with
`offline-bundle-gc.ts` reverted and `tsc` at 0, it fails with `the bundle is STILL in the live
namespace although its unlink was impossible - the removal is not a rename: expected true to be
false`.

The test deliberately reads the tombstone counters through a widened local type, so the file
COMPILES against the reverted source. A `tsc` failure would show that a type changed, not that the
behaviour did, and a build failure is not a proof.

## Known automation gap

Nothing enforces the five checks above automatically, and that should not be mistaken for "the
decision is safe". The one part that is test-enforced is the atomicity invariant, and it is
enforced on the sweeper only. If a future change alters the resolver or the create route, nothing
in CI will notice that the reservation was never added — the row staying open in the ledger is the
only thing recording it.
