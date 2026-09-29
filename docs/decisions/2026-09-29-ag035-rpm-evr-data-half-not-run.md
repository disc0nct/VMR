# AG-035's rpm EVR correction ships in the collector only; no stored row is rewritten, and the row stays open

**Date taken:** 2026-09-29
**Status:** decided, PARTIALLY implemented. The query half is shipped and revert-proven. The data
half is a standing decision NOT to act, and the row stays `open` because the defect the row names
is a defect in the DATA.
**Decided by:** the operator, in response to a lane that asked whether to run the backfill.
Their answer verbatim: **"Confirm: ship the fix and tool, do NOT run it."**
**Ledger row:** `AG-035` (P1, Agent) — `agent/supervisor/collectors.go:448` (pre-fix line; the
query is now composed at `agent/supervisor/collectors.go` in `rpmAllQueryFormat`, fed by
`rpmQueryFormat` in `agent/supervisor/versiondialect.go:59`).

```json
{
  "id": "ag035-rpm-evr-data-half-not-run",
  "date": "2026-09-29",
  "ledgerRow": "AG-035",
  "decision": "The rpm EVR correction ships in the collector and in a read-only audit tool. NO stored Software row is rewritten, NO migration is added, and backend/prisma/dev.db is not opened for writing. The row stays open because its claim is about the data, and no shipped code changed the data.",
  "closes": [],
  "leavesOpen": ["AG-035"],
  "operatorAnswer": "Confirm: ship the fix and tool, do NOT run it.",
  "optionChosenVerbatim": "Keeps AG-035 open with the data half explicitly outstanding, and records that the shipped query fix prevents new drift. No write to dev.db, no migration, enrolled identities and seeds untouched.",
  "shippedQueryPrevents": "every SUBSEQUENT inventory stores the full [epoch:]version-release identity an advisory names, so no NEW prefix row can be written and the row's growth stops",
  "shippedQueryDoesNot": "change any row already stored; the collector is only reached by an agent that next reports in",
  "remainsTrue": "every Software row written by an agent built before this change holds a bare %{VERSION} for vendor=rpm, which is a strict prefix of the advisory's version and therefore compares as older under every comparator",
  "whyNotRewritable": "a stored '1.2.3' is indistinguishable after the fact from a genuine release-less '1.2.3'; the release was never collected, so any value written is invented, and an invented release makes the postcheck pass for the WRONG reason",
  "theOnlySanctionedRepair": "a fresh inventory from each affected host, through an agent built from the current agent/supervisor",
  "closureEvidence": "a postcheck measurement on the re-inventoried hosts - an rpm package whose update genuinely succeeded must answer SUCCESS - NOT the audit's candidate count, which says which rows are wrong and not that they became right",
  "rejected": [
    { "option": "a backfill that writes a release into every prefixed row", "why": "the release is not recoverable; inventing one converts 'this host failed' into 'this host passed' with no evidence, which is the exact failure this record exists to rule out" },
    { "option": "an --apply mode on the audit that rewrites rows", "why": "there is nothing correct to write, so any rewriter is a guess wearing a flag" },
    { "option": "run the audit now, against dev.db, and act on its output", "why": "the operator declined; and the audit is a decision input, not a repair - acting on it would mean re-inventorying a fleet, which is a production change this record does not authorise" },
    { "option": "close the row on the strength of the collector change", "why": "the row's own claim is about stored data; the collector change is correct going forward and wrong in the present, which is the same shape as BE-053" }
  ],
  "knownInstrumentGap": "backend/scripts/backfill-rpm-evr.mjs cannot distinguish 'no prefixed rows' from 'no database'. A per-model read failure is swallowed and the script prints 'Nothing to repair' and exits 0. A fresh worktree has no dev.db at all, so that all-clear is the DEFAULT outcome of running the audit there, and it is the first step of any future closure.",
  "cost": "RHEL hosts already in the database keep failing their postcheck - the row measured 9 of 10 real package/advisory pairs answering FAIL including every genuine success - until each one re-inventories. The remediation feature stays visibly broken on RHEL by choice, and the P1 open list carries a row whose code half is complete, which is the most expensive kind of open row to read."
}
```

## What is true right now, and what each half is worth

The **code half is shipped and correct.** The collector asks rpm for three separate
tab-delimited columns and composes them in Go:

- `rpmQueryFormat` is `"%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}` — three columns, declared once.
- `rpmAllQueryFormat()` composes `"%{NAME}\t" + rpmQueryFormat + "\n"` rather than restating the
  three, because a literal here would be a second answer for the same question and the two would
  drift the moment a field was added to one of them.
- `parseRpmQueryOutput` splits on four fields and **skips** any line that does not produce all four,
  and skips a row whose `NAME` is blank. That second skip is not cosmetic: a nameless row enters
  every finding correlation as an unmatchable ghost.

What that buys is narrow and worth stating precisely: **the row stops growing.** No new prefix can
be written. What it does not buy is one single character of repair in the database.

The **data half is untouched and stays untouched.** Every `Software` row written by an agent built
before this change holds a bare `%{VERSION}` for `vendor = rpm` — `1.2.3` where an advisory names
`1.2.3-4.el9`. That is a strict prefix, and a strict prefix compares as *older* under every
comparator in this repository, which is why the postcheck on an RHEL host was measured answering
FAIL on 9 of 10 real pairs **including every case where the update had genuinely succeeded**. The
comparator fix from `AG-019` makes the comparison correct *given correct inputs*; these are not
correct inputs, and no comparator change reaches them.

## Why there is no rewriter, stated as a limit rather than a preference

A stored `1.2.3` is, after the fact, indistinguishable from a genuine release-less `1.2.3`. The
release was never collected, so it is not in the database, not in the audit trail, and not in the
evidence bundle. Any value written into that column would be invented, and an invented release
would make the postcheck pass **for the wrong reason** — which is worse than leaving the row
wrong, because a wrong row is at least visible.

So `backend/scripts/backfill-rpm-evr.mjs` is an **audit**, and its `--apply` emits a JSON manifest
of the rows that need a fresh inventory. It does not have a rewriting mode and must not be given
one. The one sanctioned writer of an rpm version is a fresh agent inventory through
`parseRpmQueryOutput`.

## The defect this record found while writing it

The first step of any future closure is "run the audit to get the authoritative list". **That step
is currently a trap, and it is a textbook instance of this campaign's own dominant defect class: a
verdict derived from something that did not happen.**

In `backend/scripts/backfill-rpm-evr.mjs`:

- `refuseLiveDatabase` returns the honest note `<path> does not exist; nothing to audit` (line 64).
- `main` prints that note and then **does not consult it** (lines 82-85).
- Every model's read is wrapped in `try { ... } catch { continue; }` (lines 98-102), so a database
  that cannot be opened produces **zero candidates and zero errors**.
- `total === 0` therefore prints `Nothing to repair: no rpm row stores a bare version.` and returns
  success (lines 115-119).

So the audit run against a path that cannot be opened reports a confident all-clear. And this
worktree has no `backend/prisma/dev.db` at all — it is gitignored and never provisioned here — so
**that all-clear is the default outcome of running the tool from a fresh worktree.** The
`backend/tests/ag035-rpm-evr-audit.test.ts` suite is green throughout, because it pins
`refuseLiveDatabase`'s *return value* for a missing file while the defect is that the *caller*
ignores the helper's verdict. Pinning the predicate does not catch an inactive caller.

This record does not fix it, because a documents lane does not own that script. It is recorded
here because it is load-bearing: the audit is the instrument any future lane must trust, and today
it can report "nothing to repair" about a database it never read.

## Check a change against this

A proposed change to the rpm EVR story passes if and only if every one of these answers NO:

1. **Does the change set, patch or infer a release or epoch into an `rpm` `Software.version` row?**
   REJECT. The release was never collected. Any value is invention, and invention here makes the
   postcheck pass for the wrong reason. The only sanctioned writer is a fresh inventory through
   `parseRpmQueryOutput`.
2. **Does the change add a rewriting mode to `backfill-rpm-evr.mjs`?** REJECT. `--apply` emits a
   manifest and writes **no database row**; that is not a limitation to be fixed, it is the reason
   the tool is honest.
3. **Does anything treat the audit's `Nothing to repair` line as evidence that no row needs
   repair?** REJECT until the caller distinguishes an absent or unopenable database from a clean
   one. As shipped, a failed read and a clean database print the same words and exit 0.
4. **Does the change propose to close `AG-035` on the strength of the collector change?** REJECT.
   The row's claim is about stored data, and the collector only reaches the database when an agent
   next reports in.
5. **Does the change open `backend/prisma/dev.db` for writing, for any reason, including "only to
   count"?** REJECT. The audit refuses `dev.db` without `--i-know-this-is-dev`, and the override
   exists for an operator with a reason, not for a lane that wants a number.

## What would let a future lane close the row safely, in order

1. **Fix the all-clear first** (the instrument gap above), or, without fixing it, read the printed
   target note and confirm the file existed and was non-zero before believing any count. A closure
   built on an instrument that can report a clean database it never opened is a fabricated
   closure.
2. Run the audit against a **restore or a copy**, never `dev.db` in place, and take the manifest as
   the worklist. `--database file:./somewhere-else/dev.db` is also refused: the refusal is a NAME
   rule, so a copy under another name is the only way in, which is the intended behaviour.
3. Re-inventory every host the manifest names, with an agent built from the current
   `agent/supervisor`. There is no server-side trigger for this; it is a fleet operation.
4. **Measure the postcheck on those hosts.** An `rpm` package whose update genuinely succeeded must
   now answer SUCCESS. This — not the candidate count — is the closure evidence: the count says
   which rows were wrong, not that they became right.
5. Only then set the Status cell and let the lead re-derive the totals.

## Where the code and the test are

Implemented by: `agent/supervisor/collectors.go` (the rpmAllQueryFormat and parseRpmQueryOutput functions, lines 452-493) and `backend/scripts/backfill-rpm-evr.mjs`.
Pinned by: `agent/supervisor/rpm_evr_contract_test.go` and `backend/tests/ag035-rpm-evr-audit.test.ts`.

The two pins hold different claims and both are load-bearing. The Go file is the only place the
query and the parser can be compared, because a vitest process cannot execute Go and `rpm -qa`
cannot be executed in a test: it asserts the **field count, the field order, and that a conforming
line yields a row**, which is the assertion whose absence let the first version of this fix ship a
test that could not fail (reverting the query to `%{VERSION}` alone left the suite green, because
the tests exercised `composeRpmVersion` directly and said nothing about whether the collector
*asks* for the fields it consumes). The TypeScript file pins the audit's two refusals and its
predicate — and, as noted above, does not pin the caller's use of them.

## Known automation gaps

Nothing enforces checks 1-5 automatically. In particular there is **no** test asserting that the
audit refuses to report a clean database it could not open, and no test asserting that no code path
writes a release into an rpm version row. The row staying open in the ledger, and this record, are
the only things recording either fact. The audit tool also reaches into `db._runtimeDataModel` to
discover the package model rather than assuming a name — correct, and deliberate, but it is an
internal Prisma API, and it has been executed on exactly one kind of client, a generated one.
