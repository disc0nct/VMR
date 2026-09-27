# One owner at a time for the trivy mirror, and a refusal is a reported outcome

Date: 2026-09-27
Status: Accepted
Finding: `WK-023` (P1) — `backend/src/worker/trivy-release.ts`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/worker/trivy-release.ts` (ownership claim block)
Pinned by: `backend/src/worker/trivy-mirror-ownership.test.ts`

```json
{
  "id": "trivy-mirror-ownership",
  "date": "2026-09-27",
  "resource": "the trivy mirror directory, resolved per call by lib/agent-mirror.ts",
  "operations": ["engine", "db-seed"],
  "sharedWriter": "refreshDbSeed",
  "sharedPaths": [
    ".staging-db",
    ".staging-db/trivy-db.tar.gz",
    "trivy-db.tar.gz"
  ],
  "granularity": "one claim per mirror, held for the whole operation",
  "sameOperationSecondCaller": "joins the single-flight promise; nothing is declined",
  "differentOperationSecondCaller": "DECLINED, never queued and never joined",
  "declinedOutcome": {
    "answer": "a value, not a throw and not a silent skip",
    "dbSeed": { "ok": false, "skipped": "<holder named>", "declinedBy": { "op": "…", "id": "…", "since": "…" } },
    "engine": { "ok": false, "stage": "busy", "skipped": "…", "holder": { "op": "…", "id": "…", "startedAt": "…" } },
    "audit": ["trivy.sync_declined", "trivy.engine_update_declined"],
    "reader": "trivyMirrorOwnership().{holder,refusals}"
  },
  "declinedArmsBackoff": false,
  "declinedArmsFailureAudit": false,
  "unownedCallToSharedWriter": { "answer": "refused", "stage": "ownership", "touchesNothing": true },
  "claimScope": "one process",
  "claimScopeLimit": "a second backend replica over one agent/dist is NOT covered; no shipped deployment does that",
  "preserved": {
    "firstDelayMs": 60000,
    "intervalFloorMs": 3600000,
    "workerName": "trivy-release",
    "tickShape": "still fire-and-forget for both operations"
  }
}
```

## What was chosen

**One claim on the mirror, held for the whole operation, and a second operation of a
DIFFERENT kind DECLINES.** The decline is a value carrying the identity and start time of
who holds the mirror, and it is recorded in three independent places.

The single-flight guards that already existed (`dbInFlight`, `mirrorInFlight`) are kept for
what they were for — collapsing two callers of the *same* entrypoint onto one run, so a tick
and the operator's button cost one attempt. They are not sufficient and were never meant to
be: each guards its own entrypoint, and the two entrypoints share a writer, so neither could
see the other.

## The shared surface, measured rather than assumed

The premise was checked before anything was designed, because a lane in this campaign nearly
recorded a false finding and two more were caught the same way. The result:

- `syncTrivyDbIfStale` → `runDbSync` → `refreshDbSeed` writes `.staging-db/`,
  `.staging-db/trivy-db.tar.gz`, `trivy-db.tar.gz`. **Nothing else.**
- `syncTrivyMirror` → `runMirrorSync` writes `.staging-engine/` (plus `x-*/`, `ready-*/`
  entries), the three engine binaries and `trivy-meta.json` — **and then calls
  `refreshDbSeed`**, so it writes the same three seed paths.

The operations are therefore not adjacent, they are the same writer. The engine operation's
ARTIFACT writes are disjoint from the seed's, which is measured by the test and is why the
claim is coarse on purpose rather than by default: `makeStagingDir` opens by `rmSync`-ing the
whole staging root, so "the paths we each write are different" does not imply "we cannot
destroy each other".

## What was rejected, and why

**Queueing the second operation instead of declining it.** It is the gentler answer and it is
wrong here. A db seed request that waited behind a 900s engine download would be answered with
whatever the engine's own trailing refresh left, and a caller could not tell that from a
genuine result. The engine's trailing `refreshDbSeed` already subsumes the db-seed operation,
so declining loses no work — it defers to a request that was going to happen anyway.

**Joining the in-flight promise (i.e. returning the other operation's result).** That is the
silent-retention failure this repository treats as worse than a wrong answer: the caller
receives a result that is not the result of the thing it asked for, and the decline becomes
visible only as the absence of a `trivy.db_synced` row — which is byte-for-byte what a sync
that never ran looks like.

**A per-path comparison against the measured write sets.** Sound as a description, unsound as
a lock, for the `makeStagingDir` reason above. The write sets are still recorded and the
comparison is still exported (`trivyMirrorWritesCollide`), because the coarse claim has to be
justified against the alternative it rejected, and a justification asserted in a comment is
not one.

**Locking the whole tick.** The tick stays fire-and-forget for both operations. A tick must
not hold a 900s child open, and serialising the two would make every tick pay the engine's
whole download. The claim is what makes the unawaited pair safe.

**A cross-process (replica) lock.** Not claimed. The `WK-023` evidence block mentions a second
backend replica; no deployment this repository ships runs two backends over one `agent/dist`
(`docker-compose.yml` declares a single `backend` service and does not mount the mirror;
`run-windows.ps1` starts one), so the claim is a **single-process** ownership protocol and is
described as exactly that. Reclaiming that clause honestly would mean a filesystem lock with a
pid-liveness proof, which is a separate piece of work and is not smuggled in here.

## The failure mode this is designed against

**A scan running against a torn or half-written `trivy-db.tar.gz`.** Two runs of the shared
writer building the same `.staging-db` at once, one `rmSync`-ing the tree the other's live
`tar` child is writing into, and the loser's `finally` deleting the winner's staging tree. On
NTFS the second removal fails outright (EPERM on the open handle) and the attempt is lost; on
POSIX it succeeds and a half-written archive can be renamed onto the published path. Agents
download that archive by sha and scan against it.

Every remaining risk — a mirror already owned at boot, a caller reaching the shared writer
without a claim, an operation that could not proceed — resolves toward **declined and
reported**. A guard that occasionally declines is strictly better than one that occasionally
lets two runs into the same staging root.

## Boundaries

- **A decline arms no backoff.** It is a scheduling decision, not a dependency outage, and
  backoff on it (30 min growing to 6 h) could hold a stale seed for hours because of it.
- **A decline is not a failure audit.** `checkTrivyRelease` records
  `trivy.engine_update_declined`, never `trivy.engine_auto_update_failed`, so a scheduling
  decision is never read as a dependency outage.
- **Same-op second callers still join.** Nothing is declined, so nothing needs reporting, and
  the existing `expect(a).toBe(b)` single-flight contract is unchanged.
- **The claim is released in the same `finally` that nulls the single-flight slot**, matched by
  identity so a stale release cannot free a live claim.
- **The 60s first delay, the 3600s interval floor, the `trivy-release` name and the tick's
  fire-and-forget shape are all unchanged**, and the registration is asserted by name with a
  positive control in the new suite, because a merge in this campaign was lost to a change
  that silently dropped a worker registration while staying green.

## Check a change against this

A proposed change to the ownership claim, the two single-flight guards, or `refreshDbSeed` is
acceptable **only if all of these answer yes on the text alone**:

1. Can two operations of DIFFERENT kinds still be inside `refreshDbSeed` at the same moment?
   If yes, it is rejected.
2. Is every DECLINE observable in the returned value, in the audit chain, and in
   `trivyMirrorOwnership()`? A decline visible in only one of the three is a silent retention
   whenever the other two are unavailable.
3. Does a decline arm a backoff or a failure audit? Either is rejected on the boundaries above.
4. Can `refreshDbSeed` be reached without a claim? If yes, it must return `stage:
   'ownership'` and touch nothing — `acquireMirrorClaim` is deliberately not exported, so a
   caller outside this file cannot construct a valid claim.
5. Is the shared surface still exactly the three seed paths? If a new writer was added, the
   measured collision sets in the test are what will change, and they are read from the
   worker's own recorded writes rather than from a list someone maintains.
6. Did the change touch the tick, the 60s first delay, the 3600s floor, or the worker name? If
   so, is it justified in the same commit?
7. Is the claim still described as single-process? A comment calling it a distributed lock is
   rejected on the measurement above.

## Why the implementation can be trusted to keep this

The gate is `backend/src/worker/trivy-mirror-ownership.test.ts`, and it is mutation-proven
rather than merely present. Removing the claim, the decline branches, and the
`holdsMirror` refusals fails 7 of its 12 tests — including the filesystem assertion on the
owner's staged bytes, which is the assertion that goes red when the second operation's
`rmSync` reaches the first operation's staging tree. The 5 that stay green are the deliberate
counterweights: the shared-surface measurement, the no-collision control, the no-contention
control, the same-op single-flight control, and the registration assertions — none of which
depend on the protocol existing, which is what makes them counterweights rather than
duplicates.
