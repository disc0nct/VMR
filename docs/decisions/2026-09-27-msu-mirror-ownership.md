# A test-harness mirror is abandoned only when its owning pid is provably gone

Date: 2026-09-27
Status: Accepted
Finding: `BE-051` (P1) - `backend/tests/provision-isolated-db.mjs`,
`backend/tests/msu-mirror-reaper.mjs`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/tests/msu-mirror-reaper.mjs`, `backend/tests/provision-isolated-db.mjs`, `backend/tests/global-setup-isolated-db.mjs`
Pinned by: `backend/tests/msu-mirror-reaper.test.ts`

```json
{
  "id": "msu-mirror-ownership",
  "date": "2026-09-27",
  "mirrorPrefix": "vmr-msu-mirror-",
  "ownerFile": ".vmr-mirror-owner.json",
  "ownerVersion": 1,
  "abandonedWhen": "ownerPidIsProvablyDead",
  "proof": "process.kill(pid, 0) throws ESRCH",
  "ageIsEvidence": false,
  "laneNameIsEvidence": false,
  "requiredProofs": [
    "name matches MIRROR_NAME_RE",
    "lstat says a real directory (never stat: stat follows a symlink/junction)",
    "owner file parses and ownerVersion === 1",
    "owner pid is provably dead"
  ],
  "unresolvedPidState": {
    "states": ["EPERM", "malformed marker", "future ownerVersion", "unreadable"],
    "answer": "retain",
    "alsoReport": true
  },
  "liveClaimOverlapsOwnReap": true,
  "neverCollected": {
    "what": "an unmarked directory matching mirrorPrefix",
    "why": "the module cannot prove it is not a sibling lane's fixtures",
    "ageFallbackAllowed": false
  },
  "measured": {
    "accumulatedDirs": 179,
    "accumulatedBytes": 1570000000,
    "sixHourAgeGateRemoved": 4,
    "underSixHoursOld": 175,
    "ageGateEffectivenessPercent": 2.2
  }
}
```

## What was chosen

A per-run MSU fixture directory is **abandoned** if and only if the pid recorded in its
owner marker is **provably gone** — `process.kill(pid, 0)` answering `ESRCH`, and nothing
else. All four of those proofs are required, and each is checked independently:

1. the directory name matches `MIRROR_NAME_RE` (anchored, not a substring search);
2. `lstat` says it is a **real directory** — never `stat`, which follows a link and would
   make a junction to a live tree read as a removable directory;
3. the owner file parses and its `ownerVersion` is the current `OWNER_VERSION`;
4. the recorded pid is provably dead.

Anything that leaves a question open **retains the mirror and reports it**. `EPERM` is
explicitly *not* proof of death — it means the pid exists but belongs to another user — so
it resolves to `unknown` and the mirror stays.

## What was rejected, and why

**An age gate.** This is the rejection that matters, because it is the obvious answer and
it is measurably wrong here. The condition that prompted the work was a full backend suite
hitting `ENOSPC` at 905 MB free because one test writes more than 2 GB and nothing reaped
the per-run mirrors. Measured on this machine: **179 directories, 1.57 GB**, and a
six-hour gate removes **4** of them — **175 were under six hours old**, made by ordinary
lane runs. That is **2.2% effective**. A machine running five lanes outruns any fixed age:
too short deletes live fixtures, too long *is* the `ENOSPC`.

**A lane-name gate.** The mirror names are `vmr-msu-mirror-` plus six random characters, so
there is no lane in them to key on. The marker now *records* a lane and the reaper *reports*
it, but **nothing in the decision reads it**. A lane name is a hint; a pid is a proof.

**A file-lock probe.** Tempting, because it would reclaim the unmarked population below. It
is not sound: a suite reads its fixtures during import and does not hold them open
afterwards, so "no open handle" is true of live mirrors too. It would answer "is anyone
reading right now", which is not the question.

## The failure mode this is designed against

**Deleting a live run's fixtures.** That failure is invisible: the suite reports a missing
`.msu` file, not "a reaper ate my directory", so it reads as a broken test rather than as
the sabotage it is. Every remaining risk — a recycled pid, an unreadable marker, `EPERM`,
a failed removal — is resolved toward *declined to clean*. **A reaper that occasionally
declines to clean is strictly better than one that occasionally breaks a sibling.**

One live-claim detail falls out of this: a mirror the reaper is *itself* creating is
protected from the reap that runs before the create, so the reaper can never delete the
directory it is about to populate. That protection compares **canonical** paths, and
canonicalisation matters more than it looks — see "Boundaries".

## Boundaries

- **Windows 8.3 short names.** `protect` must compare canonical paths, never `path.resolve`
  output. `os.tmpdir()` returns `C:\Users\DISC0N~1\...` on this box, and `path.resolve` does
  **not** expand a short name, so a resolve-based comparison silently misses and the reaper
  deletes the run's own live fixtures. This was a real defect caught by the tests, and it is
  the exact outcome the whole design exists to prevent, reached by a tilde.
- **Windows pid release is a race.** A mirror may be retained for one extra run and collected
  by the next pre-staging reap. Bounded, not eliminated, and always in the safe direction.
- **`OWNER_VERSION` is `1`, and a bump orphans the existing population exactly the way the
  pre-marker population is orphaned.** That is a known, accepted consequence: a version bump
  makes every older marker unparseable-as-current, so those mirrors are retained and reported
  until something reclaims them. It is a deliberate trade, because the alternative — reading
  a marker whose shape you do not recognise — is how a reaper deletes the wrong thing.

## Explicitly out of scope

- The **unmarked** population. An unmarked directory matching `mirrorPrefix` is **never
  collected**, at any age, and the age fallback is not permitted. The module cannot prove it
  is not a sibling lane's fixtures, and "aged out" and "someone's fixtures" overlap
  completely on a machine with live lanes. At the time of writing, 62 unmarked directories
  totalling ~739 MB sit in `%TEMP%` and are **permanently** unreclaimable by this tool. That
  is recorded here as the decision it is, not left to be rediscovered: **the only supported
  way to clear them is a human, once no lane is running a suite.**
- Clearing `%TEMP%` by hand while lanes are live. The correct fix is the merged marker, and
  hand-clearing during a run is the exact sabotage described above.
- Reclaiming space on a machine that is not out of space. The reaper runs opportunistically
  on staging and teardown; it is not a janitor with a schedule.

## Check a change against this

A proposed change to the reaper, the marker, or the staging path is acceptable **only if all
of these answer yes on the text alone**:

1. Does it still refuse to remove a mirror whose pid is not *provably* dead — including when
   the pid check returns `EPERM`, the marker is malformed, or `ownerVersion` is not current?
2. Is every directory that was **declined** also **reported**? Silent retention is
   indistinguishable from a reaper that did not run.
3. Does it still use `lstat`, never `stat`, for the directory check?
4. Does the live-claim protection compare **canonical** paths, and does it still cover a
   mirror the reaper is itself about to create?
5. Does it introduce an **age** as evidence of abandonment? If so, it is rejected on the
   measurement above: 2.2% effective, and the failure mode is deleting a live run's
   fixtures.
6. Can it now remove an **unmarked** directory? If so, it is rejected — see out of scope.
7. Does a mirror belonging to a **live** pid survive a reap, with the survival and the
   removal asserted **in the same invocation**? A test that asserts only survival passes
   trivially if the reaper never ran.

## Why the implementation can be trusted to keep this

The gate that would otherwise rot is
`backend/tests/msu-mirror-reaper.test.ts`, and it is mutation-proven rather than merely
present. Reverting the test file fails 4 tests; making the reaper never remove fails 8;
**removing the liveness proof fails 6**, the first assertion being *"a mirror owned by a live
pid must never be removed"*. The `protect` case additionally carries an identical
**unprotected control** that must be removed, so "the claim exists" cannot pass as a string
in a file. The teardown hook is proven against a **real vitest 4.1.11 child run** rather
than an `typeof === "function"` check — a default export returning `undefined` satisfies
that check, and a teardown wired to a hook Vitest removed would pass it and never run.
