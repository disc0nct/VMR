# Decisions

Dated records of decisions that a reader has to be able to CHECK later.

## When a decision goes here

Write a file in this directory when a piece of behaviour has a **shape** that
code alone cannot settle: which inputs are legal, what a boundary means, which
side of a decision is authoritative, or what a value does *not* mean. A bug fix
does not need one. A product/metric choice does — because the code that
implements it will keep working long after the reason for it is forgotten, and
the next person needs to know which parts are negotiable.

## Required shape

1. `YYYY-MM-DD-<slug>.md`, dated the day the decision was taken.
2. A title stating the decision, not the topic: "The report period is
   server-authoritative", not "Report periods".
3. A fenced ` ```json ` block near the top, holding the decision AS DATA. This
   is the part tooling and tests can read without prose interpretation, and it
   is the part that fails loudly when the prose and the code disagree.
4. Prose that answers: what was chosen, what was rejected and why, what the
   boundaries are, and what is explicitly OUT of scope.
5. A "Check a change against this" section — the decidable part. It must be
   possible to take a proposed change and answer yes/no against the text alone.
6. A pointer to the code that implements it, and to the test that fails when the
   implementation drifts.

## Relationship to `docs/adr/`

`docs/adr/` holds numbered, task-scoped records of what a delivery phase
actually shipped (one file today: `0017-spec-drift-closure.md`). It answers
"what did we do, and what is still stubbed". This directory answers "what is
true, and how would we know if it stopped being true". A decision record that
also ships implementation phases gets an ADR that links back here; the ADR does
not restate the contract, it points at it.

## Known automation gaps

A decision that is true but only checked by hand is worth naming, so "the record
exists" is not mistaken for "the claim is enforced".

### The Win7 agent flavor is not built by any CI lane (2026-09-28)

`scripts/build-agents.ps1` is the single implementation of every agent flavor
build, and its decisions are pinned by `scripts/build-agents.contract.test.ps1`
in the `e2e-contract` job. But **no CI lane compiles the Win7 flavor.** The
`agent` job builds `linux-amd64` and `windows-amd64` with Go 1.27; the Win7
artifact needs the legacy Go 1.20 toolchain at `C:\tools\go-1.20.14`, a Windows
path absent from the `ubuntu-latest` runner.

The contract suite is deliberately written not to need that toolchain - it uses
forged artifacts and a stub toolchain - so it proves the build's *verdicts* are
correct without proving the Win7 compile still succeeds against a moved
`golang.org/x/sys`. Closing that last gap needs either Go 1.20 installed in CI
or an explicit acceptance that the operator-run build is the only real check.
See `2026-09-28-win7-flavor-single-derivation.md`.
