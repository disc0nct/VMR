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
  "knownInstrumentGap": "backend/scripts/backfill-rpm-evr.mjs DOES NOT RUN AT ALL on Windows. Its entrypoint guard compares import.meta.url against 'file://' + argv[1], and import.meta.url is a WHATWG file: URL - always three slashes and always absolute - so the comparison is false for every invocation on Windows, including the two forms its own docstring documents. The script prints NOTHING and exits 0. Measured: `node scripts/backfill-rpm-evr.mjs` and `node <abs>\\scripts\\backfill-rpm-evr.mjs --i-know-this-is-dev` both produced zero bytes of output and exit code 0. The guard fires only for a POSIX ABSOLUTE path. This is the FIRST step of any future closure, on the platform this repository's own AGENTS.md calls primary.",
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

## The defect this record found while writing it, and the one that corrected it

The first step of any future closure is "run the audit to get the authoritative list". **That step
does not work, and it fails SILENTLY on the platform this repository's own `AGENTS.md` calls
primary.**

**The entrypoint guard never fires on Windows.** `backend/scripts/backfill-rpm-evr.mjs` ends with:

```js
if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}`) {
```

`import.meta.url` is a WHATWG `file:` URL: it is **always** exactly three slashes followed by an
**absolute** path, whatever the operator typed. The guard builds `'file://' + argv[1]`, which is
two slashes and whatever `argv[1]` happened to be. Measured on this box:

| platform | `argv[1]` | guard fires? |
|---|---|---|
| Windows | `scripts\backfill-rpm-evr.mjs` (**as documented**) | **no** — builds `file://scripts/...` |
| Windows | `C:\...\backend\scripts\backfill-rpm-evr.mjs` | **no** — builds `file://C:/...`, real is `file:///C:/...` |
| POSIX | `scripts/backfill-rpm-evr.mjs` (as documented) | **no** — builds a relative `file://scripts/...` |
| POSIX | `/home/.../scripts/backfill-rpm-evr.mjs` | yes |

Observed, verbatim, for both of the tool's own documented Windows invocations:

```
> node scripts\backfill-rpm-evr.mjs
exit=0
> node "<abs>\scripts\backfill-rpm-evr.mjs" --i-know-this-is-dev
exit=0
```

**Zero bytes of output, exit code 0, in both cases.** The script does not audit, does not refuse,
does not print `Nothing to repair` — it does not start. `main()` is never called, so the
`--i-know-this-is-dev` refusal never runs either, which means the guard that looks like a safety
interlock is in fact an unconditional no-op. This is the campaign's dominant defect class at its
worst: **a verdict derived from something that did not happen, where the "nothing found" is not
even a message — it is silence.**

`backend/tests/ag035-rpm-evr-audit.test.ts` is green throughout and cannot catch this, because it
`import`s the two exported helpers and calls them directly. Testing an exported function is not
testing that the program starts. A positive control — invoke the script as a child process and
require output — is what was missing, and this record is the evidence that it is missing.

**A second, independent defect sits behind the first, and it is what my own first draft of this
record described.** Inside `main()`:

- `refuseLiveDatabase` returns the honest note `<path> does not exist; nothing to audit` (line 64).
- `main` prints that note and then **does not consult it** (lines 82-85).
- Every model's read is wrapped in `try { ... } catch { continue; }` (lines 98-102), so a database
  that cannot be opened produces **zero candidates and zero errors**.
- `total === 0` therefore prints `Nothing to repair: no rpm row stores a bare version.` and returns
  success (lines 115-119).

So even once the entrypoint is fixed, a closure step that trusts the tool's "all clear" is trusting
an instrument that cannot tell a clean database from one it never opened. Both defects are recorded;
both are for whichever lane owns that script, because a documents lane owns no source file.

## Check a change against this

A proposed change to the rpm EVR story passes if and only if every one of these answers NO:

1. **Does the change set, patch or infer a release or epoch into an `rpm` `Software.version` row?**
   REJECT. The release was never collected. Any value is invention, and invention here makes the
   postcheck pass for the wrong reason. The only sanctioned writer is a fresh inventory through
   `parseRpmQueryOutput`.
2. **Does the change add a rewriting mode to `backfill-rpm-evr.mjs`?** REJECT. `--apply` emits a
   manifest and writes **no database row**; that is not a limitation to be fixed, it is the reason
   the tool is honest.
3. **Does anything treat the audit's silence, or its `Nothing to repair` line, as evidence that no
   row needs repair?** REJECT, and note that today the tool produces **no output at all** on
   Windows because its entrypoint guard never fires. An audit that cannot be made to start is not an
   audit, and an all-clear from a program that did not run is not a measurement. Before any
   closure step trusts this tool, the tool must be demonstrated to print its `AG-035 rpm EVR audit`
   banner on this platform, and the caller must distinguish an absent or unopenable database from a
   clean one.
4. **Does the change propose to close `AG-035` on the strength of the collector change?** REJECT.
   The row's claim is about stored data, and the collector only reaches the database when an agent
   next reports in.
5. **Does the change open `backend/prisma/dev.db` for writing, for any reason, including "only to
   count"?** REJECT. The audit refuses `dev.db` without `--i-know-this-is-dev`, and the override
   exists for an operator with a reason, not for a lane that wants a number.

## What would let a future lane close the row safely, in order

1. **Make the tool start, and prove it starts, before reading a single line of its output.** As
   shipped it produces nothing on Windows (the entrypoint guard above). Require the `AG-035 rpm EVR
   audit` banner on stdout as the evidence that `main()` ran at all — silence is not a result.
   Then fix the all-clear (`Nothing to repair` is printed for a database that was never read), or,
   without fixing it, read the printed target note and confirm the file existed and was non-zero
   before believing any count. A closure built on an instrument that cannot report a clean database
   it never opened is a fabricated closure.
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

Nothing enforces checks 1-5 automatically, and the two defects above are the proof of that rather
than a caveat:

- There is **no test that invokes the tool as a program.** `backend/tests/ag035-rpm-evr-audit.test.ts`
  imports the two exported helpers and calls them, so the entrypoint guard — the one thing that
  makes the tool a no-op on Windows — is never executed by anything. A test that only ever calls an
  exported function is a test of the predicate with the CALLER unverified, which is the failure mode
  this repository has already shipped more than once.
- There is **no test** asserting that the audit refuses to report a clean database it could not
  open.
- There is **no test** asserting that no code path writes a release into an rpm version row.

The row staying open in the ledger, and this record, are the only things recording any of it. The
audit tool also reaches into `db._runtimeDataModel` to discover the package model rather than
assuming a name — correct, and deliberate, but it is an internal Prisma API, and it has been
executed on exactly one kind of client, a generated one. After the entrypoint fix it will be
executed on zero.
