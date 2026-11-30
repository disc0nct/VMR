# Weak-match auto-remediation requires analyst confirmation

Date: 2026-11-29
Status: Accepted
Finding: F-20 — composite closure trust
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/modules/inventory/auto-remediate.ts`,
`backend/src/modules/inventory/ingest.ts`, `backend/src/worker/auto-dispatch.ts`
Pinned by: `backend/src/modules/inventory/auto-remediate-open-status.test.ts`,
`backend/src/worker/auto-dispatch.test.ts`

```json
{
  "id": "weak-match-auto-remediation",
  "date": "2026-11-29",
  "finding": "F-20",
  "discriminator": "finding source, not evidence.matchedAlias",
  "sourceRule": {
    "correlation": "never auto-remediate; analyst confirmation required",
    "trivy": "retain the existing automatic path",
    "omitted": "persisted evidenceKind is authoritative; only unknown source retains legacy behavior",
    "corroboration": "a mutable correlation row is CAS-promoted to trivy evidence and enters the automatic candidate list"
  },
  "audit": {
    "action": "remediation.auto_suppressed_recent",
    "window": "weak-match"
  },
  "backlog": "correlation rows are counted blocked and never reach the task creator",
  "manual": "unchanged"
}
```

## Context

The live remediation campaign found correlation-only findings whose package
identity was a weak/alias match. Those findings could auto-create a remediation
task, fail verification, and flap between open and failed. The frontend already
labels `matchedAlias` evidence as **weak match — confirm before remediating**.

`matchedAlias` itself cannot be the automatic gate: the correlation pipeline
sets it on every correlation row, including rows later corroborated by a scanner.
Using it as a veto would disable automatic remediation for the entire correlation
class rather than distinguishing weak from confirmed evidence.

## Decision

Use the finding's **source**, not the ubiquitous evidence flag:

- `evidenceKind: 'correlation'` — never auto-remediate. The ingest trigger emits
  `remediation.auto_suppressed_recent` with `window: 'weak-match'`; the backlog
  sweep counts the row as blocked and does not call the task creator. An analyst
  may still create and approve a task manually.
- `evidenceKind: 'trivy'` — scanner-confirmed findings keep the existing automatic
  path and all of its policy, health, package, dedupe and approval gates. When a
  later trivy scan corroborates an open correlation row, the row is CAS-promoted
  to trivy evidence (operator-closed rows are untouched) and enters the automatic
  candidate list.
- Direct/legacy callers may omit `source`; the persisted `evidenceKind` is then
  authoritative, so a stale backlog page cannot authorize a row that has become
  correlation-only since it was read. Every production caller now supplies the
  source explicitly.

This is a policy boundary, not a claim that correlation findings are false. It
prevents the automatic path from acting on a detection hypothesis that requires
human confirmation.

## Consequences

- Automatic remediation no longer creates tasks for correlation-only findings.
  This intentionally trades automatic recall for closure trust.
- The UI warning and the backend policy now agree.
- No schema, URL, status-code or manual-remediation change.
- The sweep's `blocked` count includes suppressed weak matches, so the backlog
  outcome remains observable rather than silently dropping them.

## Verification

- `auto-remediate-open-status.test.ts` proves a persisted correlation-source
  context creates no task and writes the weak-match audit, while the
  trivy-source positive control still creates a task. The fixture carries
  `matchedAlias: true` in both cases. Real `processInventoryJob` tests cover
  correlation-only suppression, trivy-positive creation, and later scanner
  corroboration/promotion.
- `worker/auto-dispatch.test.ts` proves a correlation backlog row is blocked and a
  trivy backlog row is queued.
- The full backend suite remains the release gate.

## Check a change against this

A proposed change is compatible only if every answer is yes:

1. Does a correlation-source finding still create **no** automatic remediation
   task, both at ingest and in the backlog sweep?
2. Does a trivy-source finding still pass through the existing automatic gates,
   and does later trivy corroboration CAS-promote a mutable correlation row?
3. Is the suppression visible as `remediation.auto_suppressed_recent` with
   `window: "weak-match"` on the ingest path, and as a blocked row in the sweep?
4. Can an analyst still create and approve a task manually for a correlation
   finding?
5. Does the implementation avoid using `evidence.matchedAlias` as the veto?
